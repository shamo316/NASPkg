/* NASPkg - saved NAS servers.
   Stored as one line per NAS, tab separated, in <data dir>/nas.cfg.

   Passwords are never written as text. The password field holds
   "enc1:<hex of nonce(24) || mac(16) || ciphertext>", XChaCha20-Poly1305
   (Monocypher) under a random per-console key kept in <data dir>/nas.key
   (32 random bytes as hex, mode 0600). Same scheme as ps5upload's saved
   SMB shares. It keeps passwords out of anything that copies nas.cfg alone;
   it is not a defence against someone who can read both files, which is why
   the web app refuses to open the data folder at all (main.c).
   Files from v0.7 and older (plain-text passwords) are encrypted the first
   time they are loaded.
   SPDX-License-Identifier: GPL-3.0-or-later */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "config.h"
#include "platform.h"
#include "../third_party/monocypher/monocypher.h"

#define ENC_PREFIX "enc1:"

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

/* ---- password encryption ---------------------------------------- */

static void hex_of(const uint8_t *b, size_t n, char *out) {
  static const char hx[] = "0123456789abcdef";
  for(size_t i = 0; i < n; i++) { out[2 * i] = hx[b[i] >> 4]; out[2 * i + 1] = hx[b[i] & 15]; }
  out[2 * n] = 0;
}

static int unhex(const char *h, uint8_t *out, size_t n) {
  for(size_t i = 0; i < n; i++) {
    int v = 0;
    for(int k = 0; k < 2; k++) {
      char c = h[2 * i + k];
      v <<= 4;
      if(c >= '0' && c <= '9') v |= c - '0';
      else if(c >= 'a' && c <= 'f') v |= c - 'a' + 10;
      else if(c >= 'A' && c <= 'F') v |= c - 'A' + 10;
      else return -1;
    }
    out[i] = (uint8_t)v;
  }
  return 0;
}

static uint8_t g_key[32];
static int g_key_ok = 0;

/* The per-console key, made on first use. A new key is made only when the
   file doesn't exist or holds no key. Any other failure to read it is an
   error, not a reason to replace it (that would make every saved password
   undecryptable). Called with g_lock held. */
static int load_key_locked(void) {
  char path[256], tmp[272], hex[65];
  if(g_key_ok) return 0;
  snprintf(path, sizeof path, "%s/nas.key", platform_data_dir());
  int fd = open(path, O_RDONLY);
  if(fd >= 0) {
    ssize_t got = read(fd, hex, 64);
    close(fd);
    if(got == 64) {
      hex[64] = 0;
      if(!unhex(hex, g_key, 32)) { g_key_ok = 1; return 0; }
    }
    if(got < 0) return -1;
    /* empty or garbled: make a new one below */
  } else if(errno != ENOENT) {
    return -1;
  }
  arc4random_buf(g_key, sizeof g_key);
  hex_of(g_key, 32, hex);
  snprintf(tmp, sizeof tmp, "%s.tmp", path);
  fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if(fd < 0) { crypto_wipe(g_key, sizeof g_key); return -1; }
  int ok = write(fd, hex, 64) == 64 && !fsync(fd);
  close(fd);
  crypto_wipe(hex, sizeof hex);
  if(!ok || rename(tmp, path)) { unlink(tmp); crypto_wipe(g_key, sizeof g_key); return -1; }
  g_key_ok = 1;
  return 0;
}

/* "enc1:<hex>" of the password, into out. 0 or -1. */
static int seal_pass(const char *pass, char *out, size_t cap) {
  size_t n = strlen(pass);
  uint8_t nonce[24], mac[16], ct[sizeof(((nas_t*)0)->pass)];
  if(n >= sizeof ct || cap < sizeof ENC_PREFIX + 2 * (24 + 16 + n)) return -1;
  arc4random_buf(nonce, sizeof nonce);
  crypto_aead_lock(ct, mac, g_key, nonce, NULL, 0, (const uint8_t*)pass, n);
  char *w = out + snprintf(out, cap, "%s", ENC_PREFIX);
  hex_of(nonce, 24, w); w += 48;
  hex_of(mac, 16, w);   w += 32;
  hex_of(ct, n, w);
  return 0;
}

/* Decrypts an "enc1:" field into out. 0 or -1 (wrong key or damaged). */
static int open_pass(const char *field, char *out, size_t cap) {
  const char *h = field + strlen(ENC_PREFIX);
  size_t hl = strlen(h);
  uint8_t nonce[24], mac[16], ct[128];
  if(hl < 80 || hl % 2) return -1;
  size_t n = (hl - 80) / 2;
  if(n >= cap || n > sizeof ct) return -1;
  if(unhex(h, nonce, 24) || unhex(h + 48, mac, 16) || unhex(h + 80, ct, n)) return -1;
  if(crypto_aead_unlock((uint8_t*)out, mac, g_key, nonce, NULL, 0, ct, n)) {
    crypto_wipe(out, cap);
    return -1;
  }
  out[n] = 0;
  return 0;
}

static int config_save_locked(void);
static int g_needs_migration = 0;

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
      /* the sealed password is longer than nas_t.pass, so read it aside */
      char field[sizeof ENC_PREFIX + 2 * (24 + 16 + sizeof n->pass)] = "";
      dst[4] = field; cap[4] = sizeof field;
      for(int i = 0; i < nf; i++) read_field(dst[i], cap[i], fields[i], lens[i]);
      if(field[0]) {
        if(!strncmp(field, ENC_PREFIX, strlen(ENC_PREFIX))) {
          if(load_key_locked() || open_pass(field, n->pass, sizeof n->pass)) {
            /* key missing or file damaged: the NAS stays, re-enter its password */
            printf("NASPkg: could not decrypt the saved password for %s\n", n->name);
            n->pass[0] = 0;
          }
        } else {
          snprintf(n->pass, sizeof n->pass, "%s", field);
          g_needs_migration = 1;   /* plain text from v0.7 or older */
        }
        crypto_wipe(field, sizeof field);
      }
      if(n->id[0] && n->host[0]) g_count++;
    }
    fclose(fp);
    crypto_wipe(line, sizeof line);
  }
  if(g_needs_migration) {
    if(!config_save_locked()) {
      g_needs_migration = 0;
      printf("NASPkg: saved NAS passwords are now encrypted\n");
    }
  }
  pthread_mutex_unlock(&g_lock);
}


static int config_save_locked(void) {
  char path[256], tmp[272];
  FILE *fp;

  /* never write a password as text: no key, no save */
  int any_pass = 0;
  for(int i = 0; i < g_count; i++) if(g_nas[i].pass[0]) any_pass = 1;
  if(any_pass && load_key_locked()) {
    printf("NASPkg: no encryption key, settings not saved\n");
    return -1;
  }
  cfg_path(path, sizeof path);
  snprintf(tmp, sizeof tmp, "%s.tmp", path);
  int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if(fd < 0 || !(fp = fdopen(fd, "w"))) { if(fd >= 0) close(fd); return -1; }
  fputs("# NASPkg - id name host user password(encrypted) domain share\n", fp);
  int bad = 0;
  for(int i = 0; i < g_count; i++) {
    nas_t *n = &g_nas[i];
    char sealed[sizeof ENC_PREFIX + 2 * (24 + 16 + sizeof n->pass)] = "";
    if(n->pass[0] && seal_pass(n->pass, sealed, sizeof sealed)) bad = 1;
    const char *f[7] = {n->id, n->name, n->host, n->user, sealed, n->domain, n->share};
    for(int j = 0; j < 7; j++) {
      if(j) fputc('\t', fp);
      write_field(fp, f[j]);
    }
    fputc('\n', fp);
  }
  fflush(fp);
  fsync(fileno(fp));
  fclose(fp);
  if(bad) { unlink(tmp); return -1; }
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
