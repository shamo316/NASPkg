/* NASPkg - shared helpers.
   SPDX-License-Identifier: GPL-3.0-or-later */
#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "util.h"

void strbuf_init(strbuf_t *sb) {
  sb->cap = 1024;
  sb->len = 0;
  sb->data = malloc(sb->cap);
  if(sb->data) sb->data[0] = 0;
}

void strbuf_free(strbuf_t *sb) {
  free(sb->data);
  sb->data = 0;
  sb->len = sb->cap = 0;
}

static int strbuf_reserve(strbuf_t *sb, size_t extra) {
  if(!sb->data) return -1;
  if(sb->len + extra + 1 <= sb->cap) return 0;
  size_t cap = sb->cap;
  while(sb->len + extra + 1 > cap) cap *= 2;
  char *p = realloc(sb->data, cap);
  if(!p) return -1;
  sb->data = p;
  sb->cap = cap;
  return 0;
}

void strbuf_appendn(strbuf_t *sb, const char *s, size_t n) {
  if(strbuf_reserve(sb, n)) return;
  memcpy(sb->data + sb->len, s, n);
  sb->len += n;
  sb->data[sb->len] = 0;
}

void strbuf_append(strbuf_t *sb, const char *s) {
  strbuf_appendn(sb, s, strlen(s));
}

void strbuf_printf(strbuf_t *sb, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(0, 0, fmt, ap);
  va_end(ap);
  if(n < 0 || strbuf_reserve(sb, (size_t)n)) return;
  va_start(ap, fmt);
  vsnprintf(sb->data + sb->len, (size_t)n + 1, fmt, ap);
  va_end(ap);
  sb->len += (size_t)n;
}

void strbuf_json_str(strbuf_t *sb, const char *s) {
  strbuf_append(sb, "\"");
  if(s) {
    for(const unsigned char *p = (const unsigned char*)s; *p; p++) {
      char tmp[8];
      switch(*p) {
      case '"':  strbuf_append(sb, "\\\""); break;
      case '\\': strbuf_append(sb, "\\\\"); break;
      case '\n': strbuf_append(sb, "\\n"); break;
      case '\r': strbuf_append(sb, "\\r"); break;
      case '\t': strbuf_append(sb, "\\t"); break;
      default:
        if(*p < 0x20) {
          snprintf(tmp, sizeof tmp, "\\u%04x", *p);
          strbuf_append(sb, tmp);
        } else {
          strbuf_appendn(sb, (const char*)p, 1);
        }
      }
    }
  }
  strbuf_append(sb, "\"");
}

static int hexval(int c) {
  if(c >= '0' && c <= '9') return c - '0';
  if(c >= 'a' && c <= 'f') return c - 'a' + 10;
  if(c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

char *url_decode(char *s) {
  char *r = s, *w = s;
  while(*r) {
    if(*r == '%' && hexval(r[1]) >= 0 && hexval(r[2]) >= 0) {
      *w++ = (char)(hexval(r[1]) * 16 + hexval(r[2]));
      r += 3;
    } else if(*r == '+') {
      *w++ = ' ';
      r++;
    } else {
      *w++ = *r++;
    }
  }
  *w = 0;
  return s;
}

char *url_encode_path(const char *s) {
  static const char hex[] = "0123456789ABCDEF";
  size_t n = strlen(s);
  char *out = malloc(n * 3 + 1);
  char *w = out;
  if(!out) return 0;
  for(const unsigned char *p = (const unsigned char*)s; *p; p++) {
    if(isalnum(*p) || strchr("/-_.~", *p)) {
      *w++ = (char)*p;
    } else {
      *w++ = '%';
      *w++ = hex[*p >> 4];
      *w++ = hex[*p & 15];
    }
  }
  *w = 0;
  return out;
}

int ends_with_ci(const char *name, const char *suffix) {
  size_t n = strlen(name), m = strlen(suffix);
  if(m > n) return 0;
  return strcasecmp(name + n - m, suffix) == 0;
}

int path_normalize_rel(char *path) {
  char *r = path, *w = path;
  while(*r) {
    while(*r == '/' || *r == '\\') r++;
    if(!*r) break;
    char *start = r;
    while(*r && *r != '/' && *r != '\\') r++;
    size_t len = (size_t)(r - start);
    if(len == 2 && start[0] == '.' && start[1] == '.') return -1;
    if(len == 1 && start[0] == '.') continue;
    if(w != path) *w++ = '/';
    memmove(w, start, len);
    w += len;
  }
  *w = 0;
  return 0;
}
