/* NASPkg - saved NAS servers.
   Stored as one line per NAS, tab separated, in <data dir>/nas.cfg.
   SPDX-License-Identifier: GPL-3.0-or-later */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "config.h"
#include "platform.h"

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static nas_t g_nas[NAS_MAX];
static int   g_count = 0;

/* Escape tab, newline and backslash so fields fit on one line. */
static void write_field(FILE *fp, const char *s) {
  for(; *s; s++) {
    if(*s == '\\') fputs("\\\\", fp);
    else if(*s == '\t') fputs("\\t", fp);
    else if(*s == '\n') fputs("\\n", fp);
    else if(*s == '\r') fputs("\\r", fp);
    else fputc(*s, fp);
  }
}

static void read_field(char *dst, size_t cap, const char *src, size_t n) {
  size_t w = 0;
  for(size_t i = 0; i < n && w + 1 < cap; i++) {
    char c = src[i];
    if(c == '\\' && i + 1 < n) {
      c = src[++i];
      if(c == 't') c = '\t';
      else if(c == 'n') c = '\n';
      else if(c == 'r') c = '\r';
    }
    dst[w++] = c;
  }
  dst[w] = 0;
}

static void cfg_path(char *buf, size_t n) {
  snprintf(buf, n, "%s/nas.cfg", platform_data_dir());
}

void config_load(void) {
  char path[256], line[2048];
  FILE *fp;

  cfg_path(path, sizeof path);
  pthread_mutex_lock(&g_lock);
  g_count = 0;
  if((fp = fopen(path, "r"))) {
    while(g_count < NAS_MAX && fgets(line, sizeof line, fp)) {
      char *fields[7] = {0};
      size_t lens[7] = {0};
      int nf = 0;
      char *p = line, *start = line;
      line[strcspn(line, "\r\n")] = 0;
      if(!*line || *line == '#') continue;
      for(;; p++) {
        if(*p == '\\' && p[1]) { p++; continue; }
        if(*p == '\t' || *p == 0) {
          if(nf < 7) { fields[nf] = start; lens[nf] = (size_t)(p - start); nf++; }
          if(!*p) break;
          start = p + 1;
        }
      }
      if(nf < 3) continue;
      nas_t *n = &g_nas[g_count];
      memset(n, 0, sizeof *n);
      char *dst[7] = {n->id, n->name, n->host, n->user, n->pass, n->domain, n->share};
      size_t cap[7] = {sizeof n->id, sizeof n->name, sizeof n->host, sizeof n->user,
                       sizeof n->pass, sizeof n->domain, sizeof n->share};
      for(int i = 0; i < nf; i++) read_field(dst[i], cap[i], fields[i], lens[i]);
      if(n->id[0] && n->host[0]) g_count++;
    }
    fclose(fp);
  }
  pthread_mutex_unlock(&g_lock);
}

static int config_save_locked(void) {
  char path[256], tmp[272];
  FILE *fp;

  cfg_path(path, sizeof path);
  snprintf(tmp, sizeof tmp, "%s.tmp", path);
  if(!(fp = fopen(tmp, "w"))) return -1;
  fputs("# NASPkg - id name host user password domain share\n", fp);
  for(int i = 0; i < g_count; i++) {
    nas_t *n = &g_nas[i];
    const char *f[7] = {n->id, n->name, n->host, n->user, n->pass, n->domain, n->share};
    for(int j = 0; j < 7; j++) {
      if(j) fputc('\t', fp);
      write_field(fp, f[j]);
    }
    fputc('\n', fp);
  }
  fflush(fp);
  fsync(fileno(fp));
  fclose(fp);
  return rename(tmp, path);
}

int config_save(void) {
  pthread_mutex_lock(&g_lock);
  int r = config_save_locked();
  pthread_mutex_unlock(&g_lock);
  return r;
}

int config_get(const char *id, nas_t *out) {
  int r = -1;
  pthread_mutex_lock(&g_lock);
  for(int i = 0; i < g_count; i++) {
    if(!strcmp(g_nas[i].id, id)) {
      *out = g_nas[i];
      r = 0;
      break;
    }
  }
  pthread_mutex_unlock(&g_lock);
  return r;
}

int config_put(nas_t *nas, char *id_out, int id_out_len) {
  int r = -1;
  pthread_mutex_lock(&g_lock);
  if(nas->id[0]) {
    for(int i = 0; i < g_count; i++) {
      if(!strcmp(g_nas[i].id, nas->id)) {
        g_nas[i] = *nas;
        r = 0;
        break;
      }
    }
  }
  if(r && g_count < NAS_MAX) {
    int next = 1;
    for(int i = 0; i < g_count; i++) {
      int v = atoi(g_nas[i].id + 1);
      if(v >= next) next = v + 1;
    }
    snprintf(nas->id, sizeof nas->id, "n%d", next);
    g_nas[g_count++] = *nas;
    r = 0;
  }
  if(!r) {
    snprintf(id_out, (size_t)id_out_len, "%s", nas->id);
    r = config_save_locked();
  }
  pthread_mutex_unlock(&g_lock);
  return r;
}

int config_delete(const char *id) {
  int r = -1;
  pthread_mutex_lock(&g_lock);
  for(int i = 0; i < g_count; i++) {
    if(!strcmp(g_nas[i].id, id)) {
      memmove(&g_nas[i], &g_nas[i + 1], sizeof(nas_t) * (size_t)(g_count - i - 1));
      g_count--;
      r = config_save_locked();
      break;
    }
  }
  pthread_mutex_unlock(&g_lock);
  return r;
}

int config_list(nas_t *out, int max) {
  pthread_mutex_lock(&g_lock);
  int n = g_count < max ? g_count : max;
  memcpy(out, g_nas, sizeof(nas_t) * (size_t)n);
  pthread_mutex_unlock(&g_lock);
  return n;
}

/* ------------------------------------------------------------------ */
/* settings.cfg: one "key=value" per line                              */
/* ------------------------------------------------------------------ */

#define SETTINGS_MAX 16

static void settings_path(char *buf, size_t n) {
  snprintf(buf, n, "%s/settings.cfg", platform_data_dir());
}

int settings_get(const char *key, char *out, size_t outlen) {
  char path[256], line[1200];
  size_t klen = strlen(key);
  int r = -1;
  FILE *fp;
  out[0] = 0;
  settings_path(path, sizeof path);
  pthread_mutex_lock(&g_lock);
  if((fp = fopen(path, "r"))) {
    while(fgets(line, sizeof line, fp)) {
      line[strcspn(line, "\r\n")] = 0;
      if(!strncmp(line, key, klen) && line[klen] == '=') {
        snprintf(out, outlen, "%s", line + klen + 1);
        r = 0;
        break;
      }
    }
    fclose(fp);
  }
  pthread_mutex_unlock(&g_lock);
  return r;
}

int settings_set(const char *key, const char *value) {
  char path[256], tmp[272], line[1200];
  char *keep[SETTINGS_MAX];
  int nkeep = 0, r;
  size_t klen = strlen(key);
  FILE *fp;

  if(strchr(key, '=') || strpbrk(key, "\r\n") || strpbrk(value, "\r\n")) return -1;
  settings_path(path, sizeof path);
  snprintf(tmp, sizeof tmp, "%s.tmp", path);
  pthread_mutex_lock(&g_lock);
  if((fp = fopen(path, "r"))) {
    while(nkeep < SETTINGS_MAX && fgets(line, sizeof line, fp)) {
      line[strcspn(line, "\r\n")] = 0;
      if(!*line || (!strncmp(line, key, klen) && line[klen] == '=')) continue;
      keep[nkeep++] = strdup(line);
    }
    fclose(fp);
  }
  r = -1;
  if((fp = fopen(tmp, "w"))) {
    for(int i = 0; i < nkeep; i++) if(keep[i]) fprintf(fp, "%s\n", keep[i]);
    if(*value) fprintf(fp, "%s=%s\n", key, value);
    fflush(fp);
    fsync(fileno(fp));
    fclose(fp);
    r = rename(tmp, path);
  }
  for(int i = 0; i < nkeep; i++) free(keep[i]);
  pthread_mutex_unlock(&g_lock);
  return r;
}
