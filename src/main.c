/* NASPkg - PS5 file manager that installs .pkg files from a NAS (SMB).
   SPDX-License-Identifier: GPL-3.0-or-later */
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#ifdef __linux__
#include <sys/vfs.h>
#else
#include <sys/mount.h>
#endif
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "config.h"
#include "ftpd.h"
#include "httpd.h"
#include "jobs.h"
#include "pkginfo.h"
#include "platform.h"
#include "smbconn.h"
#include "util.h"

#define NASPKG_VERSION "1.0"
#define NASPKG_PORT    3333
#define NASPKG_FTP_PORT 2121

extern const unsigned char index_html[];
extern const unsigned int  index_html_len;

/* ------------------------------------------------------------------ */
/* helpers                                                             */
/* ------------------------------------------------------------------ */

static void get_ip(char *buf, size_t n) {
  struct ifaddrs *ifs, *i;
  snprintf(buf, n, "<PS5-IP>");
  if(getifaddrs(&ifs)) return;
  for(i = ifs; i; i = i->ifa_next) {
    if(!i->ifa_addr || i->ifa_addr->sa_family != AF_INET) continue;
    if(i->ifa_flags & IFF_LOOPBACK) continue;
    struct sockaddr_in *sin = (struct sockaddr_in*)i->ifa_addr;
    if(sin->sin_addr.s_addr == htonl(INADDR_LOOPBACK)) continue;
    inet_ntop(AF_INET, &sin->sin_addr, buf, (socklen_t)n);
    break;
  }
  freeifaddrs(ifs);
}

static int send_ok(http_req_t *req, const char *extra_json) {
  char buf[512];
  snprintf(buf, sizeof buf, "{\"ok\":true%s%s}", extra_json ? "," : "",
           extra_json ? extra_json : "");
  return http_send_json(req, 200, buf);
}

static int send_sb(http_req_t *req, strbuf_t *sb) {
  int r;
  if(!sb->data) r = http_send_error(req, 500, "out of memory");
  else r = http_send_json(req, 200, sb->data);
  strbuf_free(sb);
  return r;
}

/* Look up the NAS named by the "id" parameter. */
static int need_nas(http_req_t *req, nas_t *nas) {
  const char *id = http_param(req, "id");
  if(!id || config_get(id, nas)) {
    http_send_error(req, 404, "Unknown NAS. Add it first.");
    return -1;
  }
  return 0;
}

/* Copy the "path" parameter as a share-relative SMB path. */
static int need_smb_path(http_req_t *req, char *buf, size_t n) {
  const char *p = http_param(req, "path");
  snprintf(buf, n, "%s", p ? p : "");
  if(path_normalize_rel(buf) || !*buf) {
    http_send_error(req, 400, "Bad path");
    return -1;
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* NASPkg's own folder is off limits to the web app                     */
/* It holds nas.cfg and nas.key: with both, anyone could decrypt the    */
/* saved NAS passwords. So nothing reachable over HTTP may read, list,  */
/* write, move or delete it, or a folder that contains it. (Same idea   */
/* as ps5upload's path policy for its saved shares.)                    */
/* ------------------------------------------------------------------ */
enum { PROT_IN = 1, PROT_CONTAINS = 2 };
#define PROTECTED_MSG "NASPkg keeps its settings and the key to your saved NAS passwords " \
                      "in that folder, so the web app can't open or change it."

static int lower_ascii(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }

/* p equals dir or is below it, ignoring case and repeated or trailing
   slashes in either. */
static int path_under(const char *p, const char *dir) {
  if(*p != '/' || *dir != '/') return 0;
  for(;;) {
    while(*p == '/') p++;
    while(*dir == '/') dir++;
    if(!*dir) return 1;                       /* all of dir matched */
    while(*dir && *dir != '/') {
      if(lower_ascii((unsigned char)*p) != lower_ascii((unsigned char)*dir)) return 0;
      p++; dir++;
    }
    if(*p && *p != '/') return 0;             /* "naspkg2" is not "naspkg" */
  }
}

/* Canonical form: realpath, else the deepest existing parent's realpath
   plus the rest (for paths that don't exist yet). */
static void canonical_path(const char *p, char *out, size_t cap) {
  char tmp[PATH_MAX], res[PATH_MAX];
  if(realpath(p, res)) { snprintf(out, cap, "%s", res); return; }
  snprintf(tmp, sizeof tmp, "%s", p);
  for(;;) {
    char *slash = strrchr(tmp, '/');
    if(!slash || slash == tmp) { snprintf(out, cap, "%s", p); return; }
    *slash = 0;
    if(realpath(tmp, res)) break;
  }
  snprintf(out, cap, "%s%s", strcmp(res, "/") ? res : "", p + strlen(tmp));
}

/* Every name of the data folder: as configured, its real path, and the
   /user and /original_user names of /data (a mount realpath can't see). */
static int protected_dirs(char out[][PATH_MAX], int max) {
  const char *d = platform_data_dir();
  char abs[PATH_MAX];
  int n = 0;
  if(d[0] == '/') snprintf(abs, sizeof abs, "%s", d);
  else if(!realpath(d, abs)) { char cwd[PATH_MAX]; snprintf(abs, sizeof abs, "%s/%s", getcwd(cwd, sizeof cwd) ? cwd : "", d); }
  snprintf(out[n++], PATH_MAX, "%s", abs);
  if(n < max) { canonical_path(abs, out[n], PATH_MAX); n++; }
  if(!strncasecmp(abs, "/data/", 6)) {
    if(n < max) snprintf(out[n++], PATH_MAX, "/user%s", abs);
    if(n < max) snprintf(out[n++], PATH_MAX, "/original_user%s", abs);
  }
  return n;
}

/* 1 if p (absolute, normalized) touches the data folder in the given way. */
static int path_protected(const char *p, int mode) {
  char dirs[4][PATH_MAX], canon[PATH_MAX];
  int n = protected_dirs(dirs, 4);
  canonical_path(p, canon, sizeof canon);
  for(int i = 0; i < n; i++) {
    if(path_under(p, dirs[i]) || path_under(canon, dirs[i])) return 1;
    if((mode & PROT_CONTAINS) && (path_under(dirs[i], p) || path_under(dirs[i], canon))) return 1;
  }
  return 0;
}

/* The FTP server asks this for every path it touches. */
static int ftp_hidden(const char *p, int contains) {
  return path_protected(p, contains ? (PROT_IN | PROT_CONTAINS) : PROT_IN);
}
static int g_ftp_ok;

/* Local paths must be absolute and must not contain "..". mode says how
   the path may relate to NASPkg's own folder (see above). */
static int need_local_path(http_req_t *req, const char *key, char *buf, size_t n, int mode) {
  const char *p = http_param(req, key);
  if(!p || p[0] != '/') {
    http_send_error(req, 400, "Path must start with /");
    return -1;
  }
  snprintf(buf, n, "%s", p);
  if(path_normalize_rel(buf)) {
    http_send_error(req, 400, "Bad path");
    return -1;
  }
  memmove(buf + 1, buf, strlen(buf) + 1);
  buf[0] = '/';
  if(path_protected(buf, mode)) {
    http_send_error(req, 403, PROTECTED_MSG);
    return -1;
  }
  return 0;
}

/* Reuse the SMB connection cached on this HTTP client if it matches. */
static smbconn_t *get_smb_c(smbconn_t *c, const nas_t *nas, const char *share,
                            char *err, size_t errlen) {
  if(c->smb2 && !strcmp(c->nas_id, nas->id) && !strcasecmp(c->share, share)) return c;
  smbconn_close(c);
  if(smbconn_open(c, nas, share, err, errlen)) return 0;
  return c;
}
static smbconn_t *get_smb(http_req_t *req, const nas_t *nas, const char *share,
                          char *err, size_t errlen) {
  return get_smb_c(req->smb, nas, share, err, errlen);
}

/* ------------------------------------------------------------------ */
/* pkg info cache                                                      */
/* ------------------------------------------------------------------ */

#define PKGCACHE_MAX 512

typedef struct pkgcache_entry {
  char key[512];
  uint64_t size;
  uint64_t mtime;
  pkg_info_s info;
} pkgcache_entry_t;

static pkgcache_entry_t *g_pkgcache;
static int g_pkgcache_next;
static pthread_mutex_t g_pkgcache_lock = PTHREAD_MUTEX_INITIALIZER;

static int pkgcache_get(const char *key, uint64_t size, uint64_t mtime, pkg_info_s *out) {
  int r = -1;
  pthread_mutex_lock(&g_pkgcache_lock);
  for(int i = 0; g_pkgcache && i < PKGCACHE_MAX; i++) {
    pkgcache_entry_t *e = &g_pkgcache[i];
    if(e->size == size && e->mtime == mtime && !strcmp(e->key, key)) {
      *out = e->info;
      r = 0;
      break;
    }
  }
  pthread_mutex_unlock(&g_pkgcache_lock);
  return r;
}

static void pkgcache_put(const char *key, uint64_t size, uint64_t mtime, const pkg_info_s *in) {
  pthread_mutex_lock(&g_pkgcache_lock);
  if(!g_pkgcache) g_pkgcache = calloc(PKGCACHE_MAX, sizeof *g_pkgcache);
  if(g_pkgcache) {
    pkgcache_entry_t *e = &g_pkgcache[g_pkgcache_next];
    g_pkgcache_next = (g_pkgcache_next + 1) % PKGCACHE_MAX;
    snprintf(e->key, sizeof e->key, "%s", key);
    e->size = size;
    e->mtime = mtime;
    e->info = *in;
  }
  pthread_mutex_unlock(&g_pkgcache_lock);
}

typedef struct smb_reader {
  struct smb2_context *smb2;
  struct smb2fh *fh;
} smb_reader_t;

static long smb_read_at(void *ctx, uint64_t off, void *buf, size_t len) {
  smb_reader_t *r = ctx;
  uint32_t maxr = smb2_get_max_read_size(r->smb2);
  size_t got = 0;
  if(!maxr) maxr = 65536;
  while(got < len) {
    uint32_t want = (uint32_t)((len - got) < maxr ? (len - got) : maxr);
    int n = smb2_pread(r->smb2, r->fh, (uint8_t*)buf + got, want, off + got);
    if(n < 0) return -1;
    if(n == 0) break;
    got += (size_t)n;
  }
  return (long)got;
}

static long fd_read_at(void *ctx, uint64_t off, void *buf, size_t len) {
  int fd = *(int*)ctx;
  size_t got = 0;
  while(got < len) {
    ssize_t n = pread(fd, (char*)buf + got, len - got, (off_t)(off + got));
    if(n < 0) return -1;
    if(n == 0) break;
    got += (size_t)n;
  }
  return (long)got;
}

static void pkginfo_json(strbuf_t *sb, const pkg_info_s *pi) {
  strbuf_printf(sb, "{\"valid\":%s,\"ps5\":%s,\"title\":", pi->valid ? "true" : "false",
                pi->ps5_native ? "true" : "false");
  strbuf_json_str(sb, pi->title);
  strbuf_append(sb, ",\"title_id\":");
  strbuf_json_str(sb, pi->title_id);
  strbuf_append(sb, ",\"content_id\":");
  strbuf_json_str(sb, pi->content_id);
  strbuf_append(sb, ",\"category\":");
  strbuf_json_str(sb, pkginfo_category_name(pi->category));
  strbuf_append(sb, ",\"version\":");
  strbuf_json_str(sb, pi->app_ver[0] ? pi->app_ver : pi->version);
  strbuf_append(sb, ",\"sys_ver\":");
  strbuf_json_str(sb, pi->sys_ver);
  strbuf_printf(sb, ",\"has_icon\":%s}", pi->icon_size ? "true" : "false");
}

/* Opens an SMB file and reads its pkg info (cached). */
static int smb_pkginfo(smbconn_t *slot, const nas_t *nas, const char *path,
                       pkg_info_s *pi, char *err, size_t errlen) {
  char buf[1024], key[512];
  char *share, *inner;
  struct smb2_stat_64 st;
  snprintf(buf, sizeof buf, "%s", path);
  smb_split_path(buf, &share, &inner);
  smbconn_t *c = get_smb_c(slot, nas, share, err, errlen);
  if(!c) return -1;
  if(smb2_stat(c->smb2, inner, &st) < 0) {
    snprintf(err, errlen, "%s", smb2_get_error(c->smb2));
    return -1;
  }
  snprintf(key, sizeof key, "%s/%s", nas->id, path);
  if(!pkgcache_get(key, st.smb2_size, st.smb2_mtime, pi)) return 0;

  smb_reader_t r = {c->smb2, smb2_open(c->smb2, inner, O_RDONLY)};
  if(!r.fh) {
    snprintf(err, errlen, "%s", smb2_get_error(c->smb2));
    return -1;
  }
  pkginfo_read(smb_read_at, &r, pi);
  smb2_close(c->smb2, r.fh);
  pkgcache_put(key, st.smb2_size, st.smb2_mtime, pi);
  return 0;
}

/* ------------------------------------------------------------------ */
/* NAS settings                                                        */
/* ------------------------------------------------------------------ */

static void api_nas_list(http_req_t *req) {
  static nas_t list[NAS_MAX];   /* guarded by the lock below */
  static pthread_mutex_t lk = PTHREAD_MUTEX_INITIALIZER;
  strbuf_t sb;
  strbuf_init(&sb);
  pthread_mutex_lock(&lk);
  int n = config_list(list, NAS_MAX);
  strbuf_append(&sb, "{\"ok\":true,\"nas\":[");
  for(int i = 0; i < n; i++) {
    if(i) strbuf_append(&sb, ",");
    strbuf_append(&sb, "{\"id\":");
    strbuf_json_str(&sb, list[i].id);
    strbuf_append(&sb, ",\"name\":");
    strbuf_json_str(&sb, list[i].name);
    strbuf_append(&sb, ",\"host\":");
    strbuf_json_str(&sb, list[i].host);
    strbuf_append(&sb, ",\"user\":");
    strbuf_json_str(&sb, list[i].user);
    strbuf_append(&sb, ",\"domain\":");
    strbuf_json_str(&sb, list[i].domain);
    strbuf_append(&sb, ",\"share\":");
    strbuf_json_str(&sb, list[i].share);
    /* never send the password back, only whether one is set */
    strbuf_printf(&sb, ",\"has_password\":%s}", list[i].pass[0] ? "true" : "false");
  }
  strbuf_append(&sb, "]}");
  pthread_mutex_unlock(&lk);
  send_sb(req, &sb);
}

static void api_nas_save(http_req_t *req) {
  nas_t nas, old;
  char id[16], extra[64];
  const char *v;
  memset(&nas, 0, sizeof nas);

  if((v = http_param(req, "id")) && *v) {
    snprintf(nas.id, sizeof nas.id, "%s", v);
    if(config_get(v, &old)) { http_send_error(req, 404, "Unknown NAS"); return; }
  } else {
    memset(&old, 0, sizeof old);
  }
  if(!(v = http_param(req, "host")) || !*v) { http_send_error(req, 400, "Host is required"); return; }
  snprintf(nas.host, sizeof nas.host, "%s", v);
  /* accept "smb://host/share" or "\\host\share" pasted into the host box */
  {
    char *h = nas.host;
    if(!strncasecmp(h, "smb://", 6)) memmove(h, h + 6, strlen(h + 6) + 1);
    while(*h == '\\' || *h == '/') memmove(h, h + 1, strlen(h));
    char *sep = strpbrk(h, "/\\");
    if(sep) {
      *sep = 0;
      if(!(http_param(req, "share") && *http_param(req, "share")))
        snprintf(nas.share, sizeof nas.share, "%s", sep + 1);
    }
  }
  if((v = http_param(req, "name")) && *v) snprintf(nas.name, sizeof nas.name, "%s", v);
  else snprintf(nas.name, sizeof nas.name, "%s", nas.host);
  if((v = http_param(req, "user"))) snprintf(nas.user, sizeof nas.user, "%s", v);
  if((v = http_param(req, "domain"))) snprintf(nas.domain, sizeof nas.domain, "%s", v);
  if((v = http_param(req, "share")) && *v) snprintf(nas.share, sizeof nas.share, "%s", v);
  path_normalize_rel(nas.share);
  /* empty password field on edit keeps the stored password */
  v = http_param(req, "pass");
  if(v && *v) snprintf(nas.pass, sizeof nas.pass, "%s", v);
  else if(!http_param(req, "clear_pass")) snprintf(nas.pass, sizeof nas.pass, "%s", old.pass);

  if(config_put(&nas, id, sizeof id)) {
    http_send_error(req, 500, "Could not save settings");
    return;
  }
  snprintf(extra, sizeof extra, "\"id\":\"%s\"", id);
  send_ok(req, extra);
}

static void api_nas_delete(http_req_t *req) {
  const char *id = http_param(req, "id");
  if(!id || config_delete(id)) { http_send_error(req, 404, "Unknown NAS"); return; }
  send_ok(req, 0);
}

/* ------------------------------------------------------------------ */
/* SMB browsing                                                        */
/* ------------------------------------------------------------------ */

static void api_smb_shares(http_req_t *req) {
  nas_t nas;
  char err[256] = "";
  strbuf_t sb;
  if(need_nas(req, &nas)) return;
  strbuf_init(&sb);
  strbuf_append(&sb, "{\"ok\":true,\"shares\":");
  if(smb_list_shares(&nas, &sb, err, sizeof err)) {
    strbuf_free(&sb);
    char msg[400];
    snprintf(msg, sizeof msg, "Could not list shares on %s: %s. "
             "You can type the share name instead.", nas.host, err);
    http_send_error(req, 502, msg);
    return;
  }
  strbuf_append(&sb, "}");
  send_sb(req, &sb);
}

static void api_smb_list(http_req_t *req) {
  nas_t nas;
  char path[1024], buf[1024], err[256] = "";
  char *share, *inner;
  if(need_nas(req, &nas) || need_smb_path(req, path, sizeof path)) return;
  snprintf(buf, sizeof buf, "%s", path);
  smb_split_path(buf, &share, &inner);

  smbconn_t *c = get_smb(req, &nas, share, err, sizeof err);
  if(!c) { http_send_error(req, 502, err); return; }
  struct smb2dir *dir = smb2_opendir(c->smb2, inner);
  if(!dir) {
    snprintf(err, sizeof err, "%s", smb2_get_error(c->smb2));
    smbconn_close(c);
    http_send_error(req, 502, err);
    return;
  }
  strbuf_t sb;
  strbuf_init(&sb);
  strbuf_append(&sb, "{\"ok\":true,\"path\":");
  strbuf_json_str(&sb, path);
  strbuf_append(&sb, ",\"entries\":[");
  struct smb2dirent *ent;
  int first = 1;
  while((ent = smb2_readdir(c->smb2, dir))) {
    if(!strcmp(ent->name, ".") || !strcmp(ent->name, "..")) continue;
    if(!first) strbuf_append(&sb, ",");
    first = 0;
    strbuf_append(&sb, "{\"name\":");
    strbuf_json_str(&sb, ent->name);
    strbuf_printf(&sb, ",\"dir\":%s,\"size\":%llu,\"mtime\":%llu}",
                  ent->st.smb2_type == SMB2_TYPE_DIRECTORY ? "true" : "false",
                  (unsigned long long)ent->st.smb2_size,
                  (unsigned long long)ent->st.smb2_mtime);
  }
  smb2_closedir(c->smb2, dir);
  strbuf_append(&sb, "]}");
  send_sb(req, &sb);
}

static void api_smb_pkginfo(http_req_t *req) {
  nas_t nas;
  char path[1024], err[256] = "";
  pkg_info_s pi;
  if(need_nas(req, &nas) || need_smb_path(req, path, sizeof path)) return;
  if(smb_pkginfo(req->smb, &nas, path, &pi, err, sizeof err)) {
    http_send_error(req, 502, err);
    return;
  }
  strbuf_t sb;
  strbuf_init(&sb);
  strbuf_append(&sb, "{\"ok\":true,\"info\":");
  pkginfo_json(&sb, &pi);
  strbuf_append(&sb, "}");
  send_sb(req, &sb);
}

static void api_smb_icon(http_req_t *req) {
  nas_t nas;
  char path[1024], buf[1024], err[256] = "";
  char *share, *inner;
  pkg_info_s pi;
  if(need_nas(req, &nas) || need_smb_path(req, path, sizeof path)) return;
  if(smb_pkginfo(req->smb, &nas, path, &pi, err, sizeof err)) { http_send_error(req, 502, err); return; }
  if(!pi.icon_size || pi.icon_size > 4 * 1024 * 1024) { http_send_error(req, 404, "No icon"); return; }

  snprintf(buf, sizeof buf, "%s", path);
  smb_split_path(buf, &share, &inner);
  smbconn_t *c = get_smb(req, &nas, share, err, sizeof err);
  if(!c) { http_send_error(req, 502, err); return; }
  smb_reader_t r = {c->smb2, smb2_open(c->smb2, inner, O_RDONLY)};
  uint8_t *img = malloc(pi.icon_size);
  long n = -1;
  if(r.fh && img) n = smb_read_at(&r, pi.icon_offset, img, pi.icon_size);
  if(r.fh) smb2_close(c->smb2, r.fh);
  if(n != (long)pi.icon_size) {
    free(img);
    http_send_error(req, 502, "Could not read icon");
    return;
  }
  http_send_head(req, 200, "image/png", n, "Cache-Control: max-age=86400\r\n");
  http_write(req, img, (size_t)n);
  free(img);
}

/* Recursive search for .pkg files, for the Games view. */
typedef struct scan_state {
  strbuf_t *sb;
  int count;
  int first;
} scan_state_t;

static void scan_dir(smbconn_t *c, const char *share, const char *inner, int depth,
                     scan_state_t *st) {
  if(depth > 4 || st->count >= 2000) return;
  struct smb2dir *dir = smb2_opendir(c->smb2, inner);
  if(!dir) return;
  /* gather subdirectories first so we don't nest open directories deeply */
  char **subs = 0;
  int nsubs = 0, cap = 0;
  struct smb2dirent *ent;
  while((ent = smb2_readdir(c->smb2, dir))) {
    if(ent->name[0] == '.' || ent->name[0] == '$' || ent->name[0] == '#') continue;
    char full[1024];
    snprintf(full, sizeof full, "%s%s%s", inner, *inner ? "/" : "", ent->name);
    if(ent->st.smb2_type == SMB2_TYPE_DIRECTORY) {
      if(nsubs == cap) {
        cap = cap ? cap * 2 : 16;
        char **p = realloc(subs, sizeof(char*) * (size_t)cap);
        if(!p) break;
        subs = p;
      }
      subs[nsubs++] = strdup(full);
    } else if(ends_with_ci(ent->name, ".pkg") && st->count < 2000) {
      if(!st->first) strbuf_append(st->sb, ",");
      st->first = 0;
      st->count++;
      strbuf_append(st->sb, "{\"name\":");
      strbuf_json_str(st->sb, ent->name);
      char spath[1200];
      snprintf(spath, sizeof spath, "%s/%s", share, full);
      strbuf_append(st->sb, ",\"path\":");
      strbuf_json_str(st->sb, spath);
      strbuf_printf(st->sb, ",\"size\":%llu,\"mtime\":%llu}",
                    (unsigned long long)ent->st.smb2_size,
                    (unsigned long long)ent->st.smb2_mtime);
    }
  }
  smb2_closedir(c->smb2, dir);
  for(int i = 0; i < nsubs; i++) {
    if(subs[i]) scan_dir(c, share, subs[i], depth + 1, st);
    free(subs[i]);
  }
  free(subs);
}

static void api_smb_scan(http_req_t *req) {
  nas_t nas;
  char path[1024], buf[1024], err[256] = "";
  char *share, *inner;
  if(need_nas(req, &nas) || need_smb_path(req, path, sizeof path)) return;
  snprintf(buf, sizeof buf, "%s", path);
  smb_split_path(buf, &share, &inner);
  smbconn_t *c = get_smb(req, &nas, share, err, sizeof err);
  if(!c) { http_send_error(req, 502, err); return; }
  strbuf_t sb;
  strbuf_init(&sb);
  scan_state_t st = {&sb, 0, 1};
  strbuf_append(&sb, "{\"ok\":true,\"pkgs\":[");
  scan_dir(c, share, inner, 0, &st);
  strbuf_printf(&sb, "],\"truncated\":%s}", st.count >= 2000 ? "true" : "false");
  send_sb(req, &sb);
}

/* ------------------------------------------------------------------ */
/* install                                                             */
/* ------------------------------------------------------------------ */

static void pkgsrc_add(const nas_t *nas, const char *path, const char *key,
                       const pkg_info_s *pi, char *token, size_t toklen);


/* Starts one install from the NAS. Fills title/content_id/key. Returns the
   installer's code (0 = accepted), or -1 with err set if NASPkg couldn't get
   that far. */
static int start_smb_install(smbconn_t *slot, const nas_t *nas, const char *path,
                             char *title, size_t tcap, char *cid, size_t ccap,
                             char *key, size_t kcap, install_status_t *base,
                             char *err, size_t errlen) {
  char url[2048];
  pkg_info_s pi;
  if(!ends_with_ci(path, ".pkg")) { snprintf(err, errlen, "Not a .pkg file"); return -1; }
  memset(&pi, 0, sizeof pi);
  if(smb_pkginfo(slot, nas, path, &pi, err, errlen)) return -1;
  if(!pi.valid) { snprintf(err, errlen, "This file is not a PS4/PS5 package"); return -1; }

  char token[24], icon_url[96];
  snprintf(key, kcap, "%s/%s", nas->id, path);
  pkgsrc_add(nas, path, key, &pi, token, sizeof token);
  snprintf(url, sizeof url, "http://127.0.0.1:%d/pkg/%s.pkg", NASPKG_PORT, token);
  if(pi.icon_size) snprintf(icon_url, sizeof icon_url, "http://127.0.0.1:%d/pkg/%s.png", NASPKG_PORT, token);
  else icon_url[0] = 0;

  /* size for progress */
  char buf[1024];
  char *share, *inner;
  struct smb2_stat_64 st;
  uint64_t size = 0;
  snprintf(buf, sizeof buf, "%s", path);
  smb_split_path(buf, &share, &inner);
  smbconn_t *c = get_smb_c(slot, nas, share, err, errlen);
  if(c && smb2_stat(c->smb2, inner, &st) >= 0) size = st.smb2_size;

  const char *name = pi.title[0] ? pi.title : strrchr(path, '/') ? strrchr(path, '/') + 1 : path;
  snprintf(title, tcap, "%s", name);
  snprintf(cid, ccap, "%s", pi.content_id);
  install_track_start(key, name, size, pi.content_id);
  /* what the PS5 says about this content id before we ask it to install */
  memset(base, 0, sizeof *base);
  platform_install_status(pi.content_id, base);
  install_log("install %s (%s) from %s", name, pi.content_id, url);
  int rc = platform_install_pkg(url, pi.content_id, name, icon_url);
  install_log("install call returned 0x%08x", (unsigned)rc);
  install_track_result(key, rc);
  if(!rc) platform_notify("NASPkg: installing %s", name);
  return rc;
}

static int start_local_install(const char *path, char *title, size_t tcap,
                               char *cid, size_t ccap, char *err, size_t errlen) {
  struct stat st;
  if(stat(path, &st) || !S_ISREG(st.st_mode)) { snprintf(err, errlen, "File not found"); return -1; }
  pkg_info_s pi;
  memset(&pi, 0, sizeof pi);
  int fd = open(path, O_RDONLY);
  if(fd >= 0) { pkginfo_read(fd_read_at, &fd, &pi); close(fd); }
  if(!pi.valid) { snprintf(err, errlen, "This file is not a PS4/PS5 package"); return -1; }
  const char *name = pi.title[0] ? pi.title : strrchr(path, '/') + 1;
  snprintf(title, tcap, "%s", name);
  snprintf(cid, ccap, "%s", pi.content_id);
  char icon_url[1400] = "";
  if(pi.icon_size) {
    char *enc = url_encode_path(path);
    if(enc) snprintf(icon_url, sizeof icon_url, "http://127.0.0.1:%d/api/local/icon?path=%s", NASPKG_PORT, enc);
    free(enc);
  }
  install_track_start(path, name, (uint64_t)st.st_size, pi.content_id);
  install_log("install %s (%s) from %s", name, pi.content_id, path);
  int rc = platform_install_pkg(path, pi.content_id, name, icon_url);
  install_log("install call returned 0x%08x", (unsigned)rc);
  install_track_result(path, rc);
  if(!rc) platform_notify("NASPkg: installing %s", name);
  return rc;
}

/* ------------------------------------------------------------------ */
/* install queue                                                       */
/* Installs run one at a time. The next one starts when the PS5 has    */
/* downloaded the current package from the NAS (it then installs it on */
/* its own), so two big downloads never compete for the network.       */
/* Packages already on the console (Console files) start right away:   */
/* the PS5 reads those from its own drive.                             */
/* ------------------------------------------------------------------ */
#define QMAX 64
enum { Q_WAIT, Q_RUN, Q_DONE, Q_FAIL, Q_REMOVED };
static const char *q_state_names[] = {"waiting", "installing", "sent", "failed", "removed"};

typedef struct qitem {
  int  used, id, is_smb, state, rc;
  char nas_id[16];
  char path[1024];
  char key[1100];
  char title[256];
  char content_id[48];
  char error[256];
  time_t added, started, ended;
  /* What the PS5 already reported for this content id when the install
     started. An update shares its game's content id, so an old "done" or an
     old error can be left over from before; trust those only once this
     install has shown progress of its own. */
  int  base_known, base_done, saw_partial;
  unsigned base_err;
} qitem_t;

static qitem_t g_q[QMAX];
static pthread_mutex_t g_qlock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_qcond = PTHREAD_COND_INITIALIZER;
static int g_qnext = 1;
static int g_qskip = 0;        /* id of the item "Start next now" was pressed for */

#define Q_STALL_SECONDS (20 * 60)

/* 1 = this NAS download is finished (or given up on), 0 = still going. */
static int queue_check(qitem_t *q, char *why, size_t n) {
  install_status_t st;
  uint64_t size = 0, sent = 0;
  time_t last = q->started;
  install_track_get(q->key, &size, &sent, &last);
  if(!platform_install_status(q->content_id, &st) && st.known) {
    int done = st.total && st.downloaded >= st.total;
    if(st.total && st.downloaded < st.total) q->saw_partial = 1;
    if(st.error_code && (q->saw_partial || !q->base_known || st.error_code != q->base_err)) {
      snprintf(why, n, "PS5 error 0x%08x %s", (unsigned)st.error_code, st.error_text);
      return -1;
    }
    if(done && !st.error_code && (q->saw_partial || !q->base_done)) return 1;
  }
  if(size && sent >= size) return 1;
  if(time(0) - (last > q->started ? last : q->started) > Q_STALL_SECONDS) {
    snprintf(why, n, "The PS5 stopped downloading (nothing for %d minutes). Moved on to the next game.",
             Q_STALL_SECONDS / 60);
    return -1;
  }
  return 0;
}

static void *queue_thread(void *arg) {
  static smbconn_t conn;
  (void)arg;
  for(;;) {
    pthread_mutex_lock(&g_qlock);
    qitem_t *run = 0, *next = 0;
    for(int i = 0; i < QMAX; i++) {
      if(!g_q[i].used) continue;
      if(g_q[i].state == Q_RUN) run = &g_q[i];
      else if(g_q[i].state == Q_WAIT && (!next || g_q[i].id < next->id)) next = &g_q[i];
    }
    if(run) {
      qitem_t copy = *run;
      int skip = g_qskip == run->id;
      g_qskip = 0;
      pthread_mutex_unlock(&g_qlock);
      char why[256] = "";
      int r = skip ? 1 : queue_check(&copy, why, sizeof why);
      pthread_mutex_lock(&g_qlock);
      if(run->used && run->id == copy.id) run->saw_partial = copy.saw_partial;
      if(r && run->used && run->id == copy.id && run->state == Q_RUN) {
        run->state = r > 0 ? Q_DONE : Q_FAIL;
        snprintf(run->error, sizeof run->error, "%s", why);
        run->ended = time(0);
        pthread_mutex_unlock(&g_qlock);
        continue;
      }
      struct timespec ts;
      clock_gettime(CLOCK_REALTIME, &ts);
      ts.tv_sec += 3;
      pthread_cond_timedwait(&g_qcond, &g_qlock, &ts);
      pthread_mutex_unlock(&g_qlock);
      continue;
    }
    if(!next) {
      g_qskip = 0;
      pthread_cond_wait(&g_qcond, &g_qlock);
      pthread_mutex_unlock(&g_qlock);
      continue;
    }
    next->state = Q_RUN;
    next->started = time(0);
    g_qskip = 0;                  /* a press meant for an earlier item */
    qitem_t copy = *next;
    pthread_mutex_unlock(&g_qlock);

    char err[256] = "", title[256] = "", cid[48] = "", key[1100] = "";
    install_status_t base;
    memset(&base, 0, sizeof base);
    int rc;
    if(copy.is_smb) {
      nas_t nas;
      if(config_get(copy.nas_id, &nas)) { rc = -1; snprintf(err, sizeof err, "That NAS was removed"); }
      else {
        rc = start_smb_install(&conn, &nas, copy.path, title, sizeof title, cid, sizeof cid,
                               key, sizeof key, &base, err, sizeof err);
        if(rc == -1) {
          /* the kept connection may have gone stale (NAS asleep, network
             blip): reconnect once and try again */
          smbconn_close(&conn);
          err[0] = 0;
          rc = start_smb_install(&conn, &nas, copy.path, title, sizeof title, cid, sizeof cid,
                                 key, sizeof key, &base, err, sizeof err);
        }
      }
    } else {
      snprintf(key, sizeof key, "%s", copy.path);
      rc = start_local_install(copy.path, title, sizeof title, cid, sizeof cid, err, sizeof err);
    }

    pthread_mutex_lock(&g_qlock);
    for(int i = 0; i < QMAX; i++) {
      qitem_t *q = &g_q[i];
      if(!q->used || q->id != copy.id) continue;
      if(title[0]) snprintf(q->title, sizeof q->title, "%s", title);
      snprintf(q->content_id, sizeof q->content_id, "%s", cid);
      snprintf(q->key, sizeof q->key, "%s", key);
      q->rc = rc;
      if(!rc && base.known) {
        q->base_known = 1;
        q->base_err = base.error_code;
        q->base_done = base.total && base.downloaded >= base.total;
      }
      if(rc) {
        q->state = Q_FAIL;
        q->ended = time(0);
        if(err[0]) snprintf(q->error, sizeof q->error, "%s", err);
        else snprintf(q->error, sizeof q->error, "The PS5 installer returned error 0x%08x", (unsigned)rc);
      } else if(!copy.is_smb) {
        q->state = Q_DONE;          /* the PS5 reads it from its own drive */
        q->ended = time(0);
      } else if(q->state == Q_REMOVED) {
        /* removed while starting: nothing to wait for */
      }
      break;
    }
    pthread_mutex_unlock(&g_qlock);
  }
  return 0;
}

static void queue_start_thread(void) {
  static int started = 0;
  if(started) return;
  started = 1;
  pthread_t th;
  if(!pthread_create(&th, 0, queue_thread, 0)) pthread_detach(th);
}

/* Adds one install. Returns its position (1 = starts now) or -1 if full. */
static int queue_add(int is_smb, const char *nas_id, const char *path, const char *title) {
  int pos = 1;
  pthread_mutex_lock(&g_qlock);
  qitem_t *slot = 0;
  for(int i = 0; i < QMAX; i++) {
    qitem_t *q = &g_q[i];
    if(q->used && (q->state == Q_WAIT || q->state == Q_RUN)) {
      pos++;
      /* already queued: don't add it twice */
      if(q->is_smb == is_smb && !strcmp(q->path, path) && (!is_smb || !strcmp(q->nas_id, nas_id))) {
        pthread_mutex_unlock(&g_qlock);
        return 0;
      }
    }
  }
  for(int i = 0; i < QMAX && !slot; i++) if(!g_q[i].used) slot = &g_q[i];
  if(!slot) {   /* reuse the oldest finished entry */
    for(int i = 0; i < QMAX; i++) {
      qitem_t *q = &g_q[i];
      if(q->state != Q_WAIT && q->state != Q_RUN && (!slot || q->id < slot->id)) slot = q;
    }
  }
  if(!slot) { pthread_mutex_unlock(&g_qlock); return -1; }
  memset(slot, 0, sizeof *slot);
  slot->used = 1;
  slot->id = g_qnext++;
  slot->is_smb = is_smb;
  slot->state = Q_WAIT;
  slot->added = time(0);
  snprintf(slot->nas_id, sizeof slot->nas_id, "%s", is_smb ? nas_id : "");
  snprintf(slot->path, sizeof slot->path, "%s", path);
  const char *base = strrchr(path, '/');
  snprintf(slot->title, sizeof slot->title, "%s", title && *title ? title : base ? base + 1 : path);
  pthread_cond_broadcast(&g_qcond);
  pthread_mutex_unlock(&g_qlock);
  queue_start_thread();
  return pos;
}

static void queue_reply(http_req_t *req, int pos, const char *title) {
  char extra[160];
  if(pos < 0) { http_send_error(req, 503, "The install queue is full"); return; }
  snprintf(extra, sizeof extra, "\"position\":%d", pos);
  (void)title;
  send_ok(req, extra);
}

static void api_smb_install(http_req_t *req) {
  nas_t nas;
  char path[1024];
  if(need_nas(req, &nas) || need_smb_path(req, path, sizeof path)) return;
  if(!ends_with_ci(path, ".pkg")) { http_send_error(req, 400, "Not a .pkg file"); return; }
  queue_reply(req, queue_add(1, nas.id, path, http_param(req, "title")), path);
}

static void api_local_install(http_req_t *req) {
  char path[1024];
  struct stat st;
  if(need_local_path(req, "path", path, sizeof path, PROT_IN)) return;
  if(stat(path, &st) || !S_ISREG(st.st_mode)) { http_send_error(req, 404, "File not found"); return; }
  queue_reply(req, queue_add(0, "", path, http_param(req, "title")), path);
}

static void api_queue(http_req_t *req) {
  strbuf_t sb;
  time_t now = time(0);
  int first = 1;
  strbuf_init(&sb);
  strbuf_append(&sb, "{\"ok\":true,\"queue\":[");
  pthread_mutex_lock(&g_qlock);
  for(int i = 0; i < QMAX; i++) {
    qitem_t *q = &g_q[i];
    if(!q->used || q->state == Q_REMOVED) continue;
    if(!first) strbuf_append(&sb, ",");
    first = 0;
    strbuf_printf(&sb, "{\"id\":%d,\"state\":\"%s\",\"nas\":", q->id, q_state_names[q->state]);
    strbuf_json_str(&sb, q->nas_id);
    strbuf_append(&sb, ",\"path\":");
    strbuf_json_str(&sb, q->path);
    strbuf_append(&sb, ",\"title\":");
    strbuf_json_str(&sb, q->title);
    strbuf_append(&sb, ",\"error\":");
    strbuf_json_str(&sb, q->error);
    strbuf_printf(&sb, ",\"rc\":%d,\"waited\":%ld}", q->rc,
                  (long)(now - (q->started ? q->started : q->added)));
  }
  pthread_mutex_unlock(&g_qlock);
  strbuf_append(&sb, "]}");
  send_sb(req, &sb);
}

/* POST /api/queue/action  id=<n>|all  action=remove|next|clear */
static void api_queue_action(http_req_t *req) {
  const char *act = http_param(req, "action");
  const char *ids = http_param(req, "id");
  int id = ids ? atoi(ids) : 0, done = 0;
  if(!act) { http_send_error(req, 400, "action is required"); return; }
  pthread_mutex_lock(&g_qlock);
  for(int i = 0; i < QMAX; i++) {
    qitem_t *q = &g_q[i];
    if(!q->used) continue;
    if(!strcmp(act, "remove") && q->id == id && q->state == Q_WAIT) { q->state = Q_REMOVED; done = 1; }
    else if(!strcmp(act, "clear") && q->state != Q_WAIT && q->state != Q_RUN) { q->used = 0; done = 1; }
    else if(!strcmp(act, "next") && q->state == Q_RUN) { g_qskip = q->id; done = 1; }
  }
  pthread_cond_broadcast(&g_qcond);
  pthread_mutex_unlock(&g_qlock);
  if(!done && strcmp(act, "clear")) { http_send_error(req, 404, "Nothing to do"); return; }
  send_ok(req, 0);
}

/* ------------------------------------------------------------------ */
/* games already on the console                                        */
/* ------------------------------------------------------------------ */
static int is_title_id(const char *s) {
  if(strlen(s) != 9) return 0;
  for(int i = 0; i < 4; i++) if(s[i] < 'A' || s[i] > 'Z') return 0;
  for(int i = 4; i < 9; i++) if(s[i] < '0' || s[i] > '9') return 0;
  return 1;
}

/* Higher of two dotted version strings ("01.05" vs "01.002.000"). */
static int ver_cmp(const char *a, const char *b) {
  while(*a || *b) {
    while(*a && (*a < '0' || *a > '9')) a++;
    while(*b && (*b < '0' || *b > '9')) b++;
    unsigned long x = strtoul(a, (char**)&a, 10), y = strtoul(b, (char**)&b, 10);
    if(x != y) return x < y ? -1 : 1;
    if(!*a && !*b) break;
  }
  return 0;
}

/* GET /api/installed - titles in /user/appmeta, with version (the higher of
   the app's and any installed patch's) and name. */
static void api_installed(http_req_t *req) {
  const char *root = platform_installed_root();
  DIR *d = opendir(root);
  strbuf_t sb;
  int first = 1;
  strbuf_init(&sb);
  strbuf_append(&sb, "{\"ok\":true,\"titles\":{");
  if(d) {
    struct dirent *e;
    while((e = readdir(d))) {
      if(!is_title_id(e->d_name) || !strncmp(e->d_name, "NPXS", 4) ||
         !strcmp(e->d_name, PLATFORM_HOME_TITLE_ID)) continue;
      char dir[512];
      pkg_info_s pi, pp;
      snprintf(dir, sizeof dir, "%s/%s", root, e->d_name);
      memset(&pi, 0, sizeof pi);
      pkginfo_read_param_dir(dir, &pi);
      /* a patch can carry the newer version */
      snprintf(dir, sizeof dir, "%s/%s/sce_sys", platform_patch_root(), e->d_name);
      memset(&pp, 0, sizeof pp);
      if(!pkginfo_read_param_dir(dir, &pp)) {
        const char *pv = pp.app_ver[0] ? pp.app_ver : pp.version;
        const char *av = pi.app_ver[0] ? pi.app_ver : pi.version;
        if(pv[0] && ver_cmp(pv, av) > 0) snprintf(pi.app_ver, sizeof pi.app_ver, "%s", pv);
      }
      if(!first) strbuf_append(&sb, ",");
      first = 0;
      strbuf_json_str(&sb, e->d_name);
      strbuf_append(&sb, ":{\"title\":");
      strbuf_json_str(&sb, pi.title);
      strbuf_append(&sb, ",\"version\":");
      strbuf_json_str(&sb, pi.app_ver[0] ? pi.app_ver : pi.version);
      strbuf_append(&sb, "}");
    }
    closedir(d);
  }
  strbuf_append(&sb, "}}");
  send_sb(req, &sb);
}

/* ------------------------------------------------------------------ */
/* uninstall: one game at a time, in the background, because the PS5    */
/* can take minutes to delete a big one                                 */
/* ------------------------------------------------------------------ */
#define UNINSTALL_WAIT_SECONDS 60   /* after the PS5 accepted */
static struct {
  int  state;                /* 0 none yet, 1 running, 2 done, 3 failed */
  char title_id[16];
  char title[256];
  char error[256];
} g_un;
static pthread_mutex_t g_unlock = PTHREAD_MUTEX_INITIALIZER;

static void *uninstall_thread(void *arg) {
  char tid[16], title[256], err[256] = "";
  (void)arg;
  pthread_mutex_lock(&g_unlock);
  snprintf(tid, sizeof tid, "%s", g_un.title_id);
  snprintf(title, sizeof title, "%s", g_un.title);
  pthread_mutex_unlock(&g_unlock);

  int rc = platform_uninstall_title(tid);
  int there = platform_title_present(tid);
  for(int i = 0; there && !rc && i < UNINSTALL_WAIT_SECONDS; i++) {
    sleep(1);
    there = platform_title_present(tid);
  }
  /* judge by what is left on the console, not by the return code alone */
  if(there && rc)
    snprintf(err, sizeof err, "The PS5 refused to uninstall it (error 0x%08x). Close the game, or "
             "delete it in Settings > Storage on the PS5.", (unsigned)rc);
  else if(there)
    snprintf(err, sizeof err, "The PS5 accepted, but the game is still there. It may still be "
             "deleting: press Refresh in a few minutes, or check Settings > Storage on the PS5.");
  install_log("uninstall %s -> 0x%08x, %s", tid, (unsigned)rc, there ? "still there" : "gone");
  if(!there) platform_notify("NASPkg: uninstalled %s", title);

  pthread_mutex_lock(&g_unlock);
  snprintf(g_un.error, sizeof g_un.error, "%s", err);
  g_un.state = there ? 3 : 2;
  pthread_mutex_unlock(&g_unlock);
  return 0;
}

/* 1 while the queue is installing something of this title. Content ids look
   like EP0000-PPSA00000_00-XXXXXXXXXXXXXXXX. */
static int title_installing(const char *tid) {
  int busy = 0;
  pthread_mutex_lock(&g_qlock);
  for(int i = 0; i < QMAX; i++) {
    if(g_q[i].used && g_q[i].state == Q_RUN && strstr(g_q[i].content_id, tid)) busy = 1;
  }
  pthread_mutex_unlock(&g_qlock);
  return busy;
}

/* POST /api/uninstall title_id=... - starts removing an installed game from
   the PS5. Never touches packages on the NAS or in Console files. */
static void api_uninstall(http_req_t *req) {
  const char *tid = http_param(req, "title_id");
  char dir[512];
  pkg_info_s pi;
  pthread_t th;
  if(!tid || !is_title_id(tid)) { http_send_error(req, 400, "title_id is required"); return; }
  if(!strncmp(tid, "NPXS", 4) || !strcmp(tid, PLATFORM_HOME_TITLE_ID)) {
    http_send_error(req, 403, "NASPkg doesn't uninstall system apps or its own icon");
    return;
  }
  if(!platform_title_present(tid)) { http_send_error(req, 404, "This game isn't installed on the PS5"); return; }
  if(platform_title_mounted(tid)) {
    http_send_error(req, 409, "This game runs from a folder or disk image that another app added. "
                              "Remove it with that app.");
    return;
  }
  if(platform_title_running(tid)) {
    http_send_error(req, 409, "This game is running. Close it on the PS5 first.");
    return;
  }
  if(title_installing(tid)) {
    http_send_error(req, 409, "This game is installing right now. Wait until it finishes.");
    return;
  }
  snprintf(dir, sizeof dir, "%s/%s", platform_installed_root(), tid);
  memset(&pi, 0, sizeof pi);
  pkginfo_read_param_dir(dir, &pi);

  pthread_mutex_lock(&g_unlock);
  if(g_un.state == 1) {
    pthread_mutex_unlock(&g_unlock);
    http_send_error(req, 409, "Another game is being uninstalled. Try again when it's done.");
    return;
  }
  snprintf(g_un.title_id, sizeof g_un.title_id, "%s", tid);
  snprintf(g_un.title, sizeof g_un.title, "%s", pi.title[0] ? pi.title : tid);
  g_un.error[0] = 0;
  g_un.state = 1;
  if(pthread_create(&th, 0, uninstall_thread, 0)) {
    g_un.state = 0;
    pthread_mutex_unlock(&g_unlock);
    http_send_error(req, 500, "Could not start the uninstall");
    return;
  }
  pthread_detach(th);
  pthread_mutex_unlock(&g_unlock);
  send_ok(req, 0);
}

/* GET /api/uninstall - the current or last uninstall. */
static void api_uninstall_status(http_req_t *req) {
  static const char *names[] = {"none", "running", "done", "failed"};
  strbuf_t sb;
  strbuf_init(&sb);
  pthread_mutex_lock(&g_unlock);
  strbuf_printf(&sb, "{\"ok\":true,\"state\":\"%s\",\"title_id\":", names[g_un.state]);
  strbuf_json_str(&sb, g_un.title_id);
  strbuf_append(&sb, ",\"title\":");
  strbuf_json_str(&sb, g_un.title);
  strbuf_append(&sb, ",\"error\":");
  strbuf_json_str(&sb, g_un.error);
  pthread_mutex_unlock(&g_unlock);
  strbuf_append(&sb, "}");
  send_sb(req, &sb);
}

/* GET /smb/<nas id>/<share>/<path> - the bridge the PS5 installer
   downloads from. Supports HEAD and Range. */
static void serve_smb_file(http_req_t *req, const nas_t *nas_in, const char *path,
                           const char *key);

static void smb_bridge(http_req_t *req) {
  char buf[1100], key[1100];
  nas_t nas;
  snprintf(buf, sizeof buf, "%s", req->path + 5);  /* after "/smb/" */
  char *slash = strchr(buf, '/');
  if(!slash) { http_send_error(req, 404, "Not found"); return; }
  *slash = 0;
  if(config_get(buf, &nas)) { http_send_error(req, 404, "Unknown NAS"); return; }
  char *path = slash + 1;
  if(path_normalize_rel(path) || !*path) { http_send_error(req, 400, "Bad path"); return; }
  snprintf(key, sizeof key, "%s/%s", nas.id, path);
  serve_smb_file(req, &nas, path, key);
}

/* Streams one NAS file over HTTP (HEAD and single Range supported). Every
   request is written to the installer log so failed installs can be traced. */
static void serve_smb_file(http_req_t *req, const nas_t *nas_in, const char *path,
                           const char *key) {
  char err[256] = "";
  nas_t nas = *nas_in;
  char tmp[1100];
  char *share, *inner;
  snprintf(tmp, sizeof tmp, "%s", path);
  smb_split_path(tmp, &share, &inner);
  smbconn_t *c = get_smb(req, &nas, share, err, sizeof err);
  if(!c) {
    install_log("%s %s -> 502 NAS connect failed: %s", req->method, req->raw_path, err);
    http_send_error(req, 502, err);
    return;
  }

  struct smb2fh *fh = smb2_open(c->smb2, inner, O_RDONLY);
  struct smb2_stat_64 st;
  if(!fh) {
    snprintf(err, sizeof err, "%s", smb2_get_error(c->smb2));
    smbconn_close(c);     /* connection may be dead, reconnect next time */
    install_log("%s %s -> 404 open failed: %s", req->method, req->raw_path, err);
    http_send_error(req, 404, err);
    return;
  }
  if(smb2_fstat(c->smb2, fh, &st) < 0) {
    smb2_close(c->smb2, fh);
    install_log("%s %s -> 502 stat failed", req->method, req->raw_path);
    http_send_error(req, 502, "stat failed");
    return;
  }

  uint64_t size = st.smb2_size, start = 0, end = size ? size - 1 : 0;
  int pr = http_parse_range(req->range, size, &start, &end);
  install_log("%s %s range=%s -> %d", req->method, req->raw_path,
              req->range ? req->range : "none", pr < 0 ? 416 : pr > 0 ? 206 : 200);
  if(pr < 0) {
    char extra[96];
    snprintf(extra, sizeof extra, "Content-Range: bytes */%llu\r\n", (unsigned long long)size);
    http_send_head(req, 416, "text/plain", 0, extra);
    smb2_close(c->smb2, fh);
    return;
  }
  uint64_t len = size ? end - start + 1 : 0;
  char extra[256];
  int n = snprintf(extra, sizeof extra, "Accept-Ranges: bytes\r\n");
  if(pr > 0) {
    snprintf(extra + n, sizeof extra - (size_t)n, "Content-Range: bytes %llu-%llu/%llu\r\n",
             (unsigned long long)start, (unsigned long long)end, (unsigned long long)size);
  }
  if(http_send_head(req, pr > 0 ? 206 : 200, "application/octet-stream", (int64_t)len, extra) ||
     !strcmp(req->method, "HEAD")) {
    smb2_close(c->smb2, fh);
    return;
  }

  uint32_t maxr = smb2_get_max_read_size(c->smb2);
  if(!maxr || maxr > 1024 * 1024) maxr = 1024 * 1024;
  uint8_t *data = malloc(maxr);
  uint64_t off = start, remaining = len;
  while(data && remaining) {
    uint32_t want = (uint32_t)(remaining < maxr ? remaining : maxr);
    int got = smb2_pread(c->smb2, fh, data, want, off);
    if(got <= 0) { req->keep_alive = 0; break; }
    if(http_write(req, data, (size_t)got)) { req->keep_alive = 0; break; }
    off += (uint64_t)got;
    remaining -= (uint64_t)got;
    install_track_served(key, off, (uint64_t)got);
  }
  if(remaining) {
    req->keep_alive = 0;
    install_log("  stopped at %llu of %llu bytes (%s)", (unsigned long long)(len - remaining),
                (unsigned long long)len, "connection closed or NAS read failed");
  }
  free(data);
  smb2_close(c->smb2, fh);
}

/* ------------------------------------------------------------------ */
/* install sources: short URLs the PS5 installer downloads from        */
/*   /pkg/<token>.pkg  and  /pkg/<token>.png (icon)                     */
/* (web-file-mgr uses the same idea: a short token, no spaces or        */
/*  special characters in the URL the installer sees)                  */
/* ------------------------------------------------------------------ */
#define PKGSRC_MAX 32

typedef struct pkgsrc {
  int  used;
  char token[24];
  char nas_id[16];
  char path[1024];
  char key[1100];
  uint64_t icon_offset;
  uint32_t icon_size;
  time_t created;
} pkgsrc_t;

static pkgsrc_t g_src[PKGSRC_MAX];
static pthread_mutex_t g_src_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned g_src_counter;

static void pkgsrc_add(const nas_t *nas, const char *path, const char *key,
                       const pkg_info_s *pi, char *token, size_t toklen) {
  pthread_mutex_lock(&g_src_lock);
  pkgsrc_t *slot = 0;
  for(int i = 0; i < PKGSRC_MAX; i++) {     /* same file again: reuse */
    if(g_src[i].used && !strcmp(g_src[i].key, key)) { slot = &g_src[i]; break; }
  }
  if(!slot) {
    for(int i = 0; i < PKGSRC_MAX; i++) {
      if(!g_src[i].used) { slot = &g_src[i]; break; }
      if(!slot || g_src[i].created < slot->created) slot = &g_src[i];
    }
    memset(slot, 0, sizeof *slot);
    slot->used = 1;
    snprintf(slot->token, sizeof slot->token, "%08x%04x",
             (unsigned)time(0), (++g_src_counter) & 0xffff);
  }
  snprintf(slot->nas_id, sizeof slot->nas_id, "%s", nas->id);
  snprintf(slot->path, sizeof slot->path, "%s", path);
  snprintf(slot->key, sizeof slot->key, "%s", key);
  slot->icon_offset = pi->icon_offset;
  slot->icon_size = pi->icon_size;
  slot->created = time(0);
  snprintf(token, toklen, "%s", slot->token);
  pthread_mutex_unlock(&g_src_lock);
}

static int pkgsrc_get(const char *token, pkgsrc_t *out) {
  int r = -1;
  pthread_mutex_lock(&g_src_lock);
  for(int i = 0; i < PKGSRC_MAX; i++) {
    if(g_src[i].used && !strcmp(g_src[i].token, token)) { *out = g_src[i]; r = 0; break; }
  }
  pthread_mutex_unlock(&g_src_lock);
  return r;
}

/* GET /pkg/<token>.pkg or /pkg/<token>.png */
static void pkg_source(http_req_t *req) {
  char token[64];
  pkgsrc_t src;
  nas_t nas;
  snprintf(token, sizeof token, "%s", req->path + 5);
  char *dot = strrchr(token, '.');
  int want_icon = dot && !strcmp(dot, ".png");
  if(dot) *dot = 0;
  if(pkgsrc_get(token, &src) || config_get(src.nas_id, &nas)) {
    install_log("%s %s -> 404 unknown install token", req->method, req->raw_path);
    http_send_error(req, 404, "Unknown package");
    return;
  }
  if(!want_icon) {
    serve_smb_file(req, &nas, src.path, src.key);
    return;
  }
  char buf[1100], err[256];
  char *share, *inner;
  if(!src.icon_size || src.icon_size > 4 * 1024 * 1024) { http_send_error(req, 404, "No icon"); return; }
  snprintf(buf, sizeof buf, "%s", src.path);
  smb_split_path(buf, &share, &inner);
  smbconn_t *c = get_smb(req, &nas, share, err, sizeof err);
  if(!c) { http_send_error(req, 502, err); return; }
  smb_reader_t r = {c->smb2, smb2_open(c->smb2, inner, O_RDONLY)};
  uint8_t *img = malloc(src.icon_size);
  long n = -1;
  if(r.fh && img) n = smb_read_at(&r, src.icon_offset, img, src.icon_size);
  if(r.fh) smb2_close(c->smb2, r.fh);
  if(n != (long)src.icon_size) { free(img); http_send_error(req, 502, "Could not read icon"); return; }
  http_send_head(req, 200, "image/png", n, 0);
  if(strcmp(req->method, "HEAD")) http_write(req, img, (size_t)n);
  free(img);
}

/* ------------------------------------------------------------------ */
/* local file manager                                                  */
/* ------------------------------------------------------------------ */

static void api_local_list(http_req_t *req) {
  char path[1024];
  if(need_local_path(req, "path", path, sizeof path, PROT_IN)) return;
  DIR *d = opendir(path);
  if(!d) {
    char msg[300];
    snprintf(msg, sizeof msg, "%s: %s", path, strerror(errno));
    http_send_error(req, 404, msg);
    return;
  }
  strbuf_t sb;
  strbuf_init(&sb);
  strbuf_append(&sb, "{\"ok\":true,\"path\":");
  strbuf_json_str(&sb, path);
  strbuf_append(&sb, ",\"entries\":[");
  struct dirent *e;
  int first = 1;
  while((e = readdir(d))) {
    if(!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
    char full[2048];
    struct stat st;
    snprintf(full, sizeof full, "%s%s%s", path, path[1] ? "/" : "", e->d_name);
    if(path_protected(full, PROT_IN)) continue;   /* NASPkg's own folder stays hidden */
    int ok = !stat(full, &st);
    if(!first) strbuf_append(&sb, ",");
    first = 0;
    strbuf_append(&sb, "{\"name\":");
    strbuf_json_str(&sb, e->d_name);
    strbuf_printf(&sb, ",\"dir\":%s,\"size\":%llu,\"mtime\":%lld}",
                  (ok ? S_ISDIR(st.st_mode) : e->d_type == DT_DIR) ? "true" : "false",
                  ok ? (unsigned long long)st.st_size : 0ULL,
                  ok ? (long long)st.st_mtime : 0LL);
  }
  closedir(d);
  strbuf_append(&sb, "]}");
  send_sb(req, &sb);
}

static void api_local_pkginfo(http_req_t *req, int want_icon) {
  char path[1024];
  struct stat st;
  pkg_info_s pi;
  if(need_local_path(req, "path", path, sizeof path, PROT_IN)) return;
  int fd = open(path, O_RDONLY);
  if(fd < 0 || fstat(fd, &st)) {
    if(fd >= 0) close(fd);
    http_send_error(req, 404, "File not found");
    return;
  }
  if(pkgcache_get(path, (uint64_t)st.st_size, (uint64_t)st.st_mtime, &pi)) {
    pkginfo_read(fd_read_at, &fd, &pi);
    pkgcache_put(path, (uint64_t)st.st_size, (uint64_t)st.st_mtime, &pi);
  }
  if(want_icon) {
    if(!pi.icon_size || pi.icon_size > 4 * 1024 * 1024) {
      close(fd);
      http_send_error(req, 404, "No icon");
      return;
    }
    uint8_t *img = malloc(pi.icon_size);
    long n = img ? fd_read_at(&fd, pi.icon_offset, img, pi.icon_size) : -1;
    close(fd);
    if(n != (long)pi.icon_size) { free(img); http_send_error(req, 500, "Could not read icon"); return; }
    http_send_head(req, 200, "image/png", n, "Cache-Control: max-age=86400\r\n");
    http_write(req, img, (size_t)n);
    free(img);
    return;
  }
  close(fd);
  strbuf_t sb;
  strbuf_init(&sb);
  strbuf_append(&sb, "{\"ok\":true,\"info\":");
  pkginfo_json(&sb, &pi);
  strbuf_append(&sb, "}");
  send_sb(req, &sb);
}

/* Refuse to modify the top of the filesystem, e.g. "/data" itself. */
static int protected_path(const char *p) {
  int depth = 0;
  for(const char *s = p; *s; s++) if(*s == '/' && s[1]) depth++;
  return depth < 2;
}

static int rm_rf(const char *path, int depth) {
  struct stat st;
  if(depth > 64) return -1;
  if(lstat(path, &st)) return -1;
  if(S_ISDIR(st.st_mode)) {
    DIR *d = opendir(path);
    if(!d) return -1;
    struct dirent *e;
    while((e = readdir(d))) {
      if(!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
      char sub[2048];
      snprintf(sub, sizeof sub, "%s/%s", path, e->d_name);
      rm_rf(sub, depth + 1);
    }
    closedir(d);
    return rmdir(path);
  }
  return unlink(path);
}

static void api_local_delete(http_req_t *req) {
  char path[1024], msg[300];
  if(need_local_path(req, "path", path, sizeof path, PROT_CONTAINS)) return;
  if(protected_path(path)) { http_send_error(req, 403, "Refusing to delete a top-level folder"); return; }
  if(rm_rf(path, 0)) {
    snprintf(msg, sizeof msg, "Delete failed: %s", strerror(errno));
    http_send_error(req, 500, msg);
    return;
  }
  send_ok(req, 0);
}

static void api_local_mkdir(http_req_t *req) {
  char path[1024], msg[300];
  if(need_local_path(req, "path", path, sizeof path, PROT_IN)) return;
  if(mkdir(path, 0777)) {
    snprintf(msg, sizeof msg, "Could not create folder: %s", strerror(errno));
    http_send_error(req, 500, msg);
    return;
  }
  send_ok(req, 0);
}

static void api_local_rename(http_req_t *req) {
  char from[1024], to[1024], msg[300];
  if(need_local_path(req, "from", from, sizeof from, PROT_CONTAINS) ||
     need_local_path(req, "to", to, sizeof to, PROT_IN)) return;
  if(protected_path(from)) { http_send_error(req, 403, "Refusing to move a top-level folder"); return; }
  if(rename(from, to)) {
    snprintf(msg, sizeof msg, "Rename failed: %s", strerror(errno));
    http_send_error(req, 500, msg);
    return;
  }
  send_ok(req, 0);
}

static void api_local_copy(http_req_t *req) {
  char from[1024], to[1024], err[256], extra[32];
  if(need_local_path(req, "from", from, sizeof from, PROT_CONTAINS) ||
     need_local_path(req, "to", to, sizeof to, PROT_IN)) return;
  int id = job_start_local_copy(from, to, err, sizeof err);
  if(id < 0) { http_send_error(req, 500, err); return; }
  snprintf(extra, sizeof extra, "\"job\":%d", id);
  send_ok(req, extra);
}

static void api_smb_copy(http_req_t *req) {
  nas_t nas;
  char path[1024], to[1024], err[256], extra[32];
  if(need_nas(req, &nas) || need_smb_path(req, path, sizeof path) ||
     need_local_path(req, "to", to, sizeof to, PROT_IN)) return;
  int id = job_start_smb_copy(&nas, path, to, err, sizeof err);
  if(id < 0) { http_send_error(req, 500, err); return; }
  snprintf(extra, sizeof extra, "\"job\":%d", id);
  send_ok(req, extra);
}

static void api_local_upload(http_req_t *req) {
  char path[1024], msg[300];
  if(need_local_path(req, "path", path, sizeof path, PROT_IN)) return;
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0666);
  if(fd < 0) {
    snprintf(msg, sizeof msg, "Could not create file: %s", strerror(errno));
    http_send_error(req, 500, msg);
    return;
  }
  char *buf = malloc(256 * 1024);
  long n;
  int failed = !buf;
  while(buf && (n = http_read_body(req, buf, 256 * 1024)) > 0) {
    if(write(fd, buf, (size_t)n) != n) { failed = 1; break; }
  }
  if(req->content_length) failed = 1;   /* client went away */
  free(buf);
  close(fd);
  if(failed) {
    unlink(path);
    http_send_error(req, 500, "Upload failed");
    return;
  }
  send_ok(req, 0);
}

/* GET /fs/<absolute path> - download a local file (Range supported). */
static void local_download(http_req_t *req) {
  char path[1024];
  struct stat st;
  snprintf(path, sizeof path, "%s", req->path + 3);
  if(path_normalize_rel(path)) { http_send_error(req, 400, "Bad path"); return; }
  memmove(path + 1, path, strlen(path) + 1);
  path[0] = '/';
  if(path_protected(path, PROT_IN)) { http_send_error(req, 403, PROTECTED_MSG); return; }
  int fd = open(path, O_RDONLY);
  if(fd < 0 || fstat(fd, &st) || S_ISDIR(st.st_mode)) {
    if(fd >= 0) close(fd);
    http_send_error(req, 404, "Not found");
    return;
  }
  uint64_t size = (uint64_t)st.st_size, start = 0, end = size ? size - 1 : 0;
  int pr = http_parse_range(req->range, size, &start, &end);
  if(pr < 0) {
    close(fd);
    http_send_head(req, 416, "text/plain", 0, 0);
    return;
  }
  char extra[256];
  int n = snprintf(extra, sizeof extra, "Accept-Ranges: bytes\r\n");
  if(pr > 0) {
    snprintf(extra + n, sizeof extra - (size_t)n, "Content-Range: bytes %llu-%llu/%llu\r\n",
             (unsigned long long)start, (unsigned long long)end, (unsigned long long)size);
  }
  uint64_t len = size ? end - start + 1 : 0;
  if(http_send_head(req, pr > 0 ? 206 : 200, "application/octet-stream", (int64_t)len, extra) ||
     !strcmp(req->method, "HEAD")) {
    close(fd);
    return;
  }
  char *buf = malloc(256 * 1024);
  while(buf && len) {
    ssize_t r = pread(fd, buf, len < 256 * 1024 ? (size_t)len : 256 * 1024, (off_t)start);
    if(r <= 0 || http_write(req, buf, (size_t)r)) { req->keep_alive = 0; break; }
    start += (uint64_t)r;
    len -= (uint64_t)r;
  }
  free(buf);
  close(fd);
}

/* ------------------------------------------------------------------ */
/* router                                                              */
/* ------------------------------------------------------------------ */

static void api_info(http_req_t *req) {
  char ip[64], buf[256];
  get_ip(ip, sizeof ip);
  snprintf(buf, sizeof buf, "{\"ok\":true,\"name\":\"NASPkg\",\"version\":\"%s\",\"ip\":\"%s\",\"port\":%d,"
           "\"ftp_port\":%d,\"ftp_clients\":%d}",
           NASPKG_VERSION, ip, NASPKG_PORT, g_ftp_ok ? NASPKG_FTP_PORT : 0, ftpd_clients());
  http_send_json(req, 200, buf);
}

/* Folder the Games tab opens automatically. */
static void api_settings(http_req_t *req) {
  char nas[64], path[1024];
  strbuf_t sb;
  settings_get("games_nas", nas, sizeof nas);
  settings_get("games_path", path, sizeof path);
  strbuf_init(&sb);
  strbuf_append(&sb, "{\"ok\":true,\"games_nas\":");
  strbuf_json_str(&sb, nas);
  strbuf_append(&sb, ",\"games_path\":");
  strbuf_json_str(&sb, path);
  strbuf_append(&sb, "}");
  send_sb(req, &sb);
}

static void api_settings_games(http_req_t *req) {
  const char *id = http_param(req, "id");
  char path[1024];
  nas_t nas;
  if(!id || !*id) {           /* clear */
    settings_set("games_nas", "");
    settings_set("games_path", "");
    send_ok(req, 0);
    return;
  }
  if(config_get(id, &nas)) { http_send_error(req, 404, "Unknown NAS"); return; }
  if(need_smb_path(req, path, sizeof path)) return;
  if(settings_set("games_nas", id) || settings_set("games_path", path)) {
    http_send_error(req, 500, "Could not save settings");
    return;
  }
  send_ok(req, 0);
}

static void *home_app_thread(void *arg) {
  (void)arg;
  int r = platform_install_home_app(NASPKG_PORT);
  if(r == 1) platform_notify("NASPkg: added the NASPkg icon to your home screen");
  else if(r < 0) platform_notify("NASPkg: could not add the home screen icon (%d)", r);
  return 0;
}

static void api_home_app(http_req_t *req) {
  int r = platform_install_home_app(NASPKG_PORT);
  if(r < 0) {
    char msg[96];
    snprintf(msg, sizeof msg, "Could not add the home screen icon (error %d)", r);
    http_send_error(req, 500, msg);
    return;
  }
  send_ok(req, r == 1 ? "\"installed\":true" : "\"installed\":false");
}

/* Free space on the console's drives, for the install dialog. */
static void api_storage(http_req_t *req) {
  static const struct { const char *path, *label; } drives[] = {
    {"/user", "Console storage"}, {"/mnt/ext1", "M.2 / extended (ext1)"},
    {"/mnt/ext0", "Extended storage (ext0)"}, {"/mnt/usb0", "USB (usb0)"}, {"/mnt/usb1", "USB (usb1)"},
  };
  strbuf_t sb;
  int first = 1;
  strbuf_init(&sb);
  strbuf_append(&sb, "{\"ok\":true,\"drives\":[");
  for(size_t i = 0; i < sizeof drives / sizeof drives[0]; i++) {
    struct statfs fs;
    if(statfs(drives[i].path, &fs)) continue;
#ifndef __linux__
    if(i && !strcmp(fs.f_mntonname, "/")) continue;   /* not mounted */
#endif
    if(!first) strbuf_append(&sb, ",");
    first = 0;
    strbuf_append(&sb, "{\"path\":");
    strbuf_json_str(&sb, drives[i].path);
    strbuf_append(&sb, ",\"label\":");
    strbuf_json_str(&sb, drives[i].label);
    strbuf_printf(&sb, ",\"free\":%llu,\"total\":%llu}",
                  (unsigned long long)fs.f_bavail * fs.f_bsize,
                  (unsigned long long)fs.f_blocks * fs.f_bsize);
  }
  strbuf_append(&sb, "]}");
  send_sb(req, &sb);
}

static void *quit_thread(void *arg) {
  (void)arg;
  usleep(300000);
  platform_notify("NASPkg stopped");
  exit(0);
  return 0;
}

/* POST /api/quit - stop NASPkg (also used by a newer copy to replace us). */
static void api_quit(http_req_t *req) {
  pthread_t th;
  send_ok(req, 0);
  if(!pthread_create(&th, 0, quit_thread, 0)) pthread_detach(th);
}

static void api_jobs(http_req_t *req) {
  strbuf_t sb;
  strbuf_init(&sb);
  strbuf_append(&sb, "{\"ok\":true,\"data\":");
  jobs_json(&sb);
  strbuf_append(&sb, "}");
  send_sb(req, &sb);
}

static void api_job_cancel(http_req_t *req) {
  const char *id = http_param(req, "job");
  if(!id || job_cancel(atoi(id))) { http_send_error(req, 404, "No such running job"); return; }
  send_ok(req, 0);
}

typedef struct route {
  const char *method;   /* "GET" also matches HEAD */
  const char *path;
  void (*fn)(http_req_t*);
} route_t;

static void api_local_pkginfo_json(http_req_t *r) { api_local_pkginfo(r, 0); }
static void api_local_icon(http_req_t *r) { api_local_pkginfo(r, 1); }

static const route_t ROUTES[] = {
  {"GET",  "/api/info",           api_info},
  {"GET",  "/api/jobs",           api_jobs},
  {"POST", "/api/jobs/cancel",    api_job_cancel},
  {"GET",  "/api/settings",       api_settings},
  {"POST", "/api/settings/games", api_settings_games},
  {"POST", "/api/home-app",       api_home_app},
  {"GET",  "/api/storage",        api_storage},
  {"POST", "/api/quit",           api_quit},
  {"GET",  "/api/nas",            api_nas_list},
  {"POST", "/api/nas/save",       api_nas_save},
  {"POST", "/api/nas/delete",     api_nas_delete},
  {"GET",  "/api/smb/shares",     api_smb_shares},
  {"GET",  "/api/smb/list",       api_smb_list},
  {"GET",  "/api/smb/scan",       api_smb_scan},
  {"GET",  "/api/smb/pkginfo",    api_smb_pkginfo},
  {"GET",  "/api/smb/icon",       api_smb_icon},
  {"POST", "/api/smb/install",    api_smb_install},
  {"POST", "/api/smb/copy",       api_smb_copy},
  {"GET",  "/api/local/list",     api_local_list},
  {"GET",  "/api/local/pkginfo",  api_local_pkginfo_json},
  {"GET",  "/api/local/icon",     api_local_icon},
  {"POST", "/api/local/install",  api_local_install},
  {"GET",  "/api/queue",          api_queue},
  {"POST", "/api/queue/action",   api_queue_action},
  {"GET",  "/api/installed",      api_installed},
  {"POST", "/api/uninstall",      api_uninstall},
  {"GET",  "/api/uninstall",      api_uninstall_status},
  {"POST", "/api/local/delete",   api_local_delete},
  {"POST", "/api/local/mkdir",    api_local_mkdir},
  {"POST", "/api/local/rename",   api_local_rename},
  {"POST", "/api/local/copy",     api_local_copy},
  {"POST", "/api/local/upload",   api_local_upload},
};

static void handle(http_req_t *req) {
  int is_get = !strcmp(req->method, "GET") || !strcmp(req->method, "HEAD");
  int known = 0;

  if(is_get && (!strcmp(req->path, "/") || !strcmp(req->path, "/index.html"))) {
    http_send(req, 200, "text/html; charset=utf-8", index_html, index_html_len);
    return;
  }
  if(is_get && !strncmp(req->path, "/smb/", 5)) { smb_bridge(req); return; }
  if(is_get && !strncmp(req->path, "/pkg/", 5)) { pkg_source(req); return; }
  if(is_get && !strncmp(req->path, "/fs/", 4)) { local_download(req); return; }

  for(size_t i = 0; i < sizeof ROUTES / sizeof ROUTES[0]; i++) {
    if(strcmp(ROUTES[i].path, req->path)) continue;
    int match = !strcmp(ROUTES[i].method, "GET") ? is_get : !strcmp(req->method, ROUTES[i].method);
    known = 1;
    if(!match) continue;      /* the same path can be listed for GET and POST */
    ROUTES[i].fn(req);
    return;
  }
  if(known) { http_send_error(req, 405, "Method not allowed"); return; }
  http_send_error(req, 404, "Not found");
}

static void ask_old_instance_to_quit(void) {
  struct sockaddr_in a;
  static const char rq[] = "POST /api/quit HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                           "Content-Length: 0\r\nConnection: close\r\n\r\n";
  char buf[256];
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if(fd < 0) return;
  memset(&a, 0, sizeof a);
  a.sin_family = AF_INET;
  a.sin_port = htons(NASPKG_PORT);
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if(!connect(fd, (struct sockaddr*)&a, sizeof a)) {
    if(write(fd, rq, sizeof rq - 1) > 0) { ssize_t n = read(fd, buf, sizeof buf); (void)n; }
  }
  close(fd);
}

int main(int argc, char **argv) {
  char ip[64];
  (void)argc; (void)argv;

  signal(SIGPIPE, SIG_IGN);
  printf("NASPkg v%s starting\n", NASPKG_VERSION);

  if(platform_init()) {
    platform_notify("NASPkg: package installer unavailable, installs will fail");
  }
  config_load();
  {
    /* log what the folder block covers, for troubleshooting from klog */
    char dirs[4][PATH_MAX];
    int n = protected_dirs(dirs, 4);
    for(int i = 0; i < n; i++) printf("NASPkg: web app can't open %s\n", dirs[i]);
  }

  int srv = httpd_listen(NASPKG_PORT);
  if(srv < 0) {
    /* An older NASPkg is probably running: ask it to quit, then take over. */
    ask_old_instance_to_quit();
    for(int i = 0; i < 20 && srv < 0; i++) {
      usleep(250000);
      srv = httpd_listen(NASPKG_PORT);
    }
  }
  if(srv < 0) {
    platform_notify("NASPkg: port %d is busy and the other program didn't stop", NASPKG_PORT);
    return 1;
  }

  g_ftp_ok = !ftpd_start(NASPKG_FTP_PORT, ftp_hidden);
  get_ip(ip, sizeof ip);
  if(g_ftp_ok)
    platform_notify("NASPkg v%s\nOpen http://%s:%d\nFTP %s port %d", NASPKG_VERSION, ip, NASPKG_PORT,
                    ip, NASPKG_FTP_PORT);
  else
    platform_notify("NASPkg v%s\nOpen http://%s:%d\nFTP port %d is busy (another FTP payload?)",
                    NASPKG_VERSION, ip, NASPKG_PORT, NASPKG_FTP_PORT);
  {
    pthread_t th;
    if(!pthread_create(&th, 0, home_app_thread, 0)) pthread_detach(th);
  }
  httpd_run(srv, handle);
  return 0;
}
