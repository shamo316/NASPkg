/* NASPkg - background jobs (copies) and install tracking.
   SPDX-License-Identifier: GPL-3.0-or-later */
#include <dirent.h>
#include <stdarg.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "jobs.h"
#include "platform.h"
#include "smbconn.h"

#define MAX_JOBS 16
#define MAX_INSTALLS 16
#define COPY_CHUNK (1024 * 1024)

typedef struct job {
  int  id;
  int  used;
  int  is_smb;
  nas_t nas;
  char src[1024];
  char dest[1024];
  char current[256];        /* file being copied now */
  volatile int cancel;
  int  state;               /* 0 running, 1 done, 2 failed, 3 cancelled */
  char error[256];
  uint64_t total;           /* bytes of the current file */
  uint64_t done;            /* bytes of the current file copied */
  uint64_t bytes_all;       /* bytes copied in total */
  int files_done;
  time_t started;
} job_t;

typedef struct install {
  int  used;
  char key[1024];
  char title[256];
  char content_id[48];
  int  result;              /* return value of the install call */
  uint64_t size;
  uint64_t served;          /* highest offset handed to the installer */
  uint64_t sent;            /* bytes handed to the installer in total */
  time_t started;
  time_t last;
} install_t;

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static job_t g_jobs[MAX_JOBS];
static install_t g_inst[MAX_INSTALLS];
static int g_next_id = 1;

static const char *base_name(const char *p) {
  const char *s = strrchr(p, '/');
  return s ? s + 1 : p;
}

static int mkdirs(const char *path) {
  char tmp[1024];
  snprintf(tmp, sizeof tmp, "%s", path);
  for(char *p = tmp + 1; *p; p++) {
    if(*p == '/') {
      *p = 0;
      mkdir(tmp, 0777);
      *p = '/';
    }
  }
  if(mkdir(tmp, 0777) && errno != EEXIST) return -1;
  return 0;
}

/* ---------- SMB -> local ---------- */

static int smb_copy_file(job_t *j, smbconn_t *c, const char *inner, const char *dest) {
  struct smb2fh *fh = smb2_open(c->smb2, inner, O_RDONLY);
  struct smb2_stat_64 st;
  if(!fh) {
    snprintf(j->error, sizeof j->error, "open %s: %s", inner, smb2_get_error(c->smb2));
    return -1;
  }
  if(smb2_fstat(c->smb2, fh, &st) < 0) st.smb2_size = 0;

  int fd = open(dest, O_WRONLY | O_CREAT | O_TRUNC, 0666);
  if(fd < 0) {
    snprintf(j->error, sizeof j->error, "create %s: %s", dest, strerror(errno));
    smb2_close(c->smb2, fh);
    return -1;
  }
  uint8_t *buf = malloc(COPY_CHUNK);
  uint32_t maxr = smb2_get_max_read_size(c->smb2);
  if(!maxr || maxr > COPY_CHUNK) maxr = COPY_CHUNK;

  pthread_mutex_lock(&g_lock);
  snprintf(j->current, sizeof j->current, "%s", base_name(inner));
  j->total = st.smb2_size;
  j->done = 0;
  pthread_mutex_unlock(&g_lock);

  int rc = buf ? 0 : -1;
  uint64_t off = 0;
  while(!rc && !j->cancel) {
    int n = smb2_pread(c->smb2, fh, buf, maxr, off);
    if(n < 0) {
      snprintf(j->error, sizeof j->error, "read: %s", smb2_get_error(c->smb2));
      rc = -1;
      break;
    }
    if(n == 0) break;
    for(int w = 0; w < n;) {
      ssize_t k = write(fd, buf + w, (size_t)(n - w));
      if(k <= 0) {
        snprintf(j->error, sizeof j->error, "write: %s (disk full?)", strerror(errno));
        rc = -1;
        break;
      }
      w += (int)k;
    }
    off += (uint64_t)n;
    pthread_mutex_lock(&g_lock);
    j->done = off;
    j->bytes_all += (uint64_t)n;
    pthread_mutex_unlock(&g_lock);
  }
  free(buf);
  close(fd);
  smb2_close(c->smb2, fh);
  if(rc || j->cancel) unlink(dest);
  else j->files_done++;
  return j->cancel ? -1 : rc;
}

static int smb_copy_tree(job_t *j, smbconn_t *c, const char *inner, const char *dest, int depth) {
  struct smb2_stat_64 st;
  if(depth > 16) return 0;
  if(smb2_stat(c->smb2, inner, &st) < 0) {
    snprintf(j->error, sizeof j->error, "stat %s: %s", inner, smb2_get_error(c->smb2));
    return -1;
  }
  if(st.smb2_type != SMB2_TYPE_DIRECTORY) return smb_copy_file(j, c, inner, dest);

  if(mkdirs(dest)) {
    snprintf(j->error, sizeof j->error, "mkdir %s: %s", dest, strerror(errno));
    return -1;
  }
  struct smb2dir *dir = smb2_opendir(c->smb2, inner);
  if(!dir) {
    snprintf(j->error, sizeof j->error, "opendir %s: %s", inner, smb2_get_error(c->smb2));
    return -1;
  }
  /* Collect names first: nested SMB calls while a dir is open are fine in
     libsmb2, but keep it simple and bounded. */
  struct smb2dirent *ent;
  int rc = 0;
  while(!rc && !j->cancel && (ent = smb2_readdir(c->smb2, dir))) {
    if(!strcmp(ent->name, ".") || !strcmp(ent->name, "..")) continue;
    char sub[1024], dsub[1024];
    snprintf(sub, sizeof sub, "%s%s%s", inner, *inner ? "/" : "", ent->name);
    snprintf(dsub, sizeof dsub, "%s/%s", dest, ent->name);
    rc = smb_copy_tree(j, c, sub, dsub, depth + 1);
  }
  smb2_closedir(c->smb2, dir);
  return rc;
}

/* ---------- local -> local ---------- */

static int local_copy_file(job_t *j, const char *src, const char *dest) {
  struct stat st;
  int in = open(src, O_RDONLY);
  if(in < 0) {
    snprintf(j->error, sizeof j->error, "open %s: %s", src, strerror(errno));
    return -1;
  }
  fstat(in, &st);
  int out = open(dest, O_WRONLY | O_CREAT | O_TRUNC, 0666);
  if(out < 0) {
    snprintf(j->error, sizeof j->error, "create %s: %s", dest, strerror(errno));
    close(in);
    return -1;
  }
  pthread_mutex_lock(&g_lock);
  snprintf(j->current, sizeof j->current, "%s", base_name(src));
  j->total = (uint64_t)st.st_size;
  j->done = 0;
  pthread_mutex_unlock(&g_lock);

  char *buf = malloc(COPY_CHUNK);
  int rc = buf ? 0 : -1;
  while(!rc && !j->cancel) {
    ssize_t n = read(in, buf, COPY_CHUNK);
    if(n < 0) { snprintf(j->error, sizeof j->error, "read: %s", strerror(errno)); rc = -1; break; }
    if(n == 0) break;
    for(ssize_t w = 0; w < n;) {
      ssize_t k = write(out, buf + w, (size_t)(n - w));
      if(k <= 0) { snprintf(j->error, sizeof j->error, "write: %s", strerror(errno)); rc = -1; break; }
      w += k;
    }
    pthread_mutex_lock(&g_lock);
    j->done += (uint64_t)n;
    j->bytes_all += (uint64_t)n;
    pthread_mutex_unlock(&g_lock);
  }
  free(buf);
  close(in);
  close(out);
  if(rc || j->cancel) unlink(dest);
  else j->files_done++;
  return j->cancel ? -1 : rc;
}

static int local_copy_tree(job_t *j, const char *src, const char *dest, int depth) {
  struct stat st;
  if(depth > 32) return 0;
  if(stat(src, &st)) {
    snprintf(j->error, sizeof j->error, "stat %s: %s", src, strerror(errno));
    return -1;
  }
  if(!S_ISDIR(st.st_mode)) return local_copy_file(j, src, dest);
  /* refuse to copy a folder into itself */
  size_t sl = strlen(src);
  if(!strncmp(dest, src, sl) && (dest[sl] == '/' || !dest[sl])) {
    snprintf(j->error, sizeof j->error, "cannot copy a folder into itself");
    return -1;
  }
  if(mkdirs(dest)) {
    snprintf(j->error, sizeof j->error, "mkdir %s: %s", dest, strerror(errno));
    return -1;
  }
  DIR *d = opendir(src);
  if(!d) {
    snprintf(j->error, sizeof j->error, "opendir %s: %s", src, strerror(errno));
    return -1;
  }
  struct dirent *e;
  int rc = 0;
  while(!rc && !j->cancel && (e = readdir(d))) {
    if(!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
    char s2[1024], d2[1024];
    snprintf(s2, sizeof s2, "%s/%s", src, e->d_name);
    snprintf(d2, sizeof d2, "%s/%s", dest, e->d_name);
    rc = local_copy_tree(j, s2, d2, depth + 1);
  }
  closedir(d);
  return rc;
}

/* ---------- job plumbing ---------- */

static void *job_thread(void *arg) {
  job_t *j = arg;
  int rc;
  char dest[1024];

  snprintf(dest, sizeof dest, "%s/%s", j->dest, base_name(j->src));
  if(j->is_smb) {
    smbconn_t c;
    char buf[1024];
    char *share, *inner;
    snprintf(buf, sizeof buf, "%s", j->src);
    smb_split_path(buf, &share, &inner);
    if(smbconn_open(&c, &j->nas, share, j->error, sizeof j->error)) {
      rc = -1;
    } else {
      rc = smb_copy_tree(j, &c, inner, dest, 0);
      smbconn_close(&c);
    }
  } else {
    rc = local_copy_tree(j, j->src, dest, 0);
  }

  pthread_mutex_lock(&g_lock);
  j->state = j->cancel ? 3 : (rc ? 2 : 1);
  pthread_mutex_unlock(&g_lock);
  platform_notify("NASPkg: copy of %s %s", base_name(j->src),
                  j->state == 1 ? "finished" : j->state == 3 ? "cancelled" : "failed");
  return 0;
}

static job_t *job_alloc(void) {
  job_t *slot = 0;
  for(int i = 0; i < MAX_JOBS; i++) {
    if(!g_jobs[i].used) { slot = &g_jobs[i]; break; }
  }
  if(!slot) {   /* reuse the oldest finished job */
    for(int i = 0; i < MAX_JOBS; i++) {
      if(g_jobs[i].state != 0 && (!slot || g_jobs[i].id < slot->id)) slot = &g_jobs[i];
    }
  }
  if(!slot) return 0;
  memset(slot, 0, sizeof *slot);
  slot->used = 1;
  slot->id = g_next_id++;
  slot->started = time(0);
  return slot;
}

static int job_launch(job_t *j, char *err, size_t errlen) {
  pthread_t th;
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  pthread_attr_setstacksize(&attr, 1024 * 1024);
  int r = pthread_create(&th, &attr, job_thread, j);
  pthread_attr_destroy(&attr);
  if(r) {
    snprintf(err, errlen, "could not start thread");
    j->used = 0;
    return -1;
  }
  return j->id;
}

int job_start_smb_copy(const nas_t *nas, const char *smb_path, const char *dest_dir,
                       char *err, size_t errlen) {
  pthread_mutex_lock(&g_lock);
  job_t *j = job_alloc();
  if(!j) {
    pthread_mutex_unlock(&g_lock);
    snprintf(err, errlen, "too many running jobs");
    return -1;
  }
  j->is_smb = 1;
  j->nas = *nas;
  snprintf(j->src, sizeof j->src, "%s", smb_path);
  snprintf(j->dest, sizeof j->dest, "%s", dest_dir);
  pthread_mutex_unlock(&g_lock);
  return job_launch(j, err, errlen);
}

int job_start_local_copy(const char *src, const char *dest_dir, char *err, size_t errlen) {
  pthread_mutex_lock(&g_lock);
  job_t *j = job_alloc();
  if(!j) {
    pthread_mutex_unlock(&g_lock);
    snprintf(err, errlen, "too many running jobs");
    return -1;
  }
  snprintf(j->src, sizeof j->src, "%s", src);
  snprintf(j->dest, sizeof j->dest, "%s", dest_dir);
  pthread_mutex_unlock(&g_lock);
  return job_launch(j, err, errlen);
}

int job_cancel(int id) {
  int r = -1;
  pthread_mutex_lock(&g_lock);
  for(int i = 0; i < MAX_JOBS; i++) {
    if(g_jobs[i].used && g_jobs[i].id == id && g_jobs[i].state == 0) {
      g_jobs[i].cancel = 1;
      r = 0;
    }
  }
  pthread_mutex_unlock(&g_lock);
  return r;
}

#define LOG_LINES 40
static char g_log[LOG_LINES][200];
static int  g_log_next;

void install_log(const char *fmt, ...) {
  char line[200];
  va_list ap;
  time_t now = time(0);
  struct tm tm;
  localtime_r(&now, &tm);
  int n = (int)strftime(line, sizeof line, "%H:%M:%S ", &tm);
  va_start(ap, fmt);
  vsnprintf(line + n, sizeof line - (size_t)n, fmt, ap);
  va_end(ap);
  printf("[installer] %s\n", line);
  pthread_mutex_lock(&g_lock);
  snprintf(g_log[g_log_next], sizeof g_log[0], "%s", line);
  g_log_next = (g_log_next + 1) % LOG_LINES;
  pthread_mutex_unlock(&g_lock);
}

void install_track_result(const char *key, int err) {
  pthread_mutex_lock(&g_lock);
  for(int i = 0; i < MAX_INSTALLS; i++) {
    if(g_inst[i].used && !strcmp(g_inst[i].key, key)) g_inst[i].result = err;
  }
  pthread_mutex_unlock(&g_lock);
}

void install_track_start(const char *key, const char *title, uint64_t size,
                         const char *content_id) {
  pthread_mutex_lock(&g_lock);
  install_t *slot = 0;
  for(int i = 0; i < MAX_INSTALLS; i++) {
    if(g_inst[i].used && !strcmp(g_inst[i].key, key)) { slot = &g_inst[i]; break; }
  }
  if(!slot) {
    for(int i = 0; i < MAX_INSTALLS; i++) {
      if(!g_inst[i].used) { slot = &g_inst[i]; break; }
      if(!slot || g_inst[i].last < slot->last) slot = &g_inst[i];
    }
  }
  memset(slot, 0, sizeof *slot);
  slot->used = 1;
  snprintf(slot->key, sizeof slot->key, "%s", key);
  snprintf(slot->title, sizeof slot->title, "%s", title);
  snprintf(slot->content_id, sizeof slot->content_id, "%s", content_id ? content_id : "");
  slot->size = size;
  slot->started = slot->last = time(0);
  pthread_mutex_unlock(&g_lock);
}

int install_track_get(const char *key, uint64_t *size, uint64_t *sent, time_t *last) {
  int found = -1;
  pthread_mutex_lock(&g_lock);
  for(int i = 0; i < MAX_INSTALLS; i++) {
    if(g_inst[i].used && !strcmp(g_inst[i].key, key)) {
      *size = g_inst[i].size; *sent = g_inst[i].sent; *last = g_inst[i].last;
      found = 0;
      break;
    }
  }
  pthread_mutex_unlock(&g_lock);
  return found;
}

void install_track_served(const char *key, uint64_t end_offset, uint64_t nbytes) {
  pthread_mutex_lock(&g_lock);
  for(int i = 0; i < MAX_INSTALLS; i++) {
    if(g_inst[i].used && !strcmp(g_inst[i].key, key)) {
      if(end_offset > g_inst[i].served) g_inst[i].served = end_offset;
      g_inst[i].sent += nbytes;
      g_inst[i].last = time(0);
      break;
    }
  }
  pthread_mutex_unlock(&g_lock);
}

void jobs_json(strbuf_t *sb) {
  static const char *states[] = {"running", "done", "failed", "cancelled"};
  time_t now = time(0);
  int first = 1;
  pthread_mutex_lock(&g_lock);
  strbuf_append(sb, "{\"jobs\":[");
  for(int i = 0; i < MAX_JOBS; i++) {
    job_t *j = &g_jobs[i];
    if(!j->used) continue;
    if(!first) strbuf_append(sb, ",");
    first = 0;
    strbuf_printf(sb, "{\"id\":%d,\"kind\":\"%s\",\"state\":\"%s\",\"src\":", j->id,
                  j->is_smb ? "nas-copy" : "copy", states[j->state]);
    strbuf_json_str(sb, j->src);
    strbuf_append(sb, ",\"dest\":");
    strbuf_json_str(sb, j->dest);
    strbuf_append(sb, ",\"current\":");
    strbuf_json_str(sb, j->current);
    strbuf_append(sb, ",\"error\":");
    strbuf_json_str(sb, j->error);
    strbuf_printf(sb, ",\"total\":%llu,\"done\":%llu,\"bytes\":%llu,\"files\":%d,\"elapsed\":%ld}",
                  (unsigned long long)j->total, (unsigned long long)j->done,
                  (unsigned long long)j->bytes_all, j->files_done, (long)(now - j->started));
  }
  strbuf_append(sb, "],\"log\":[");
  first = 1;
  for(int k = 0; k < LOG_LINES; k++) {
    const char *l = g_log[(g_log_next + k) % LOG_LINES];
    if(!*l) continue;
    if(!first) strbuf_append(sb, ",");
    first = 0;
    strbuf_json_str(sb, l);
  }
  /* copy installs out, then ask the console for their status unlocked */
  static install_t snap[MAX_INSTALLS];
  static pthread_mutex_t snap_lock = PTHREAD_MUTEX_INITIALIZER;
  pthread_mutex_lock(&snap_lock);
  memcpy(snap, g_inst, sizeof snap);
  pthread_mutex_unlock(&g_lock);

  strbuf_append(sb, "],\"installs\":[");
  first = 1;
  for(int i = 0; i < MAX_INSTALLS; i++) {
    install_t *in = &snap[i];
    install_status_t st;
    if(!in->used) continue;
    if(!first) strbuf_append(sb, ",");
    first = 0;
    strbuf_append(sb, "{\"title\":");
    strbuf_json_str(sb, in->title);
    strbuf_append(sb, ",\"path\":");
    strbuf_json_str(sb, in->key);
    strbuf_append(sb, ",\"content_id\":");
    strbuf_json_str(sb, in->content_id);
    /* "served" = bytes sent (capped at the size): the PS5 reads the end of a
       PS5 package first, so the highest offset says nothing about progress */
    uint64_t sent = in->sent < in->size ? in->sent : in->size;
    strbuf_printf(sb, ",\"result\":%d,\"size\":%llu,\"served\":%llu,\"idle\":%ld,\"elapsed\":%ld",
                  in->result, (unsigned long long)in->size, (unsigned long long)sent,
                  (long)(now - in->last), (long)(now - in->started));
    if(!platform_install_status(in->content_id, &st) && st.known) {
      strbuf_append(sb, ",\"ps5\":{\"status\":");
      strbuf_json_str(sb, st.status);
      strbuf_printf(sb, ",\"downloaded\":%llu,\"total\":%llu,\"error\":%d,\"error_text\":",
                    st.downloaded, st.total, st.error_code);
      strbuf_json_str(sb, st.error_text);
      strbuf_append(sb, "}");
    }
    strbuf_append(sb, "}");
  }
  pthread_mutex_unlock(&snap_lock);
  strbuf_append(sb, "]}");
}
