/* NASPkg - shared helpers.
   SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <stddef.h>
#include <stdint.h>

/* Growable string buffer, used to build JSON responses. */
typedef struct strbuf {
  char  *data;
  size_t len;
  size_t cap;
} strbuf_t;

void strbuf_init(strbuf_t *sb);
void strbuf_free(strbuf_t *sb);
void strbuf_append(strbuf_t *sb, const char *s);
void strbuf_appendn(strbuf_t *sb, const char *s, size_t n);
void strbuf_printf(strbuf_t *sb, const char *fmt, ...)
  __attribute__((format(printf, 2, 3)));
/* Append s as a quoted JSON string (with escaping). NULL becomes "". */
void strbuf_json_str(strbuf_t *sb, const char *s);

/* Decode %XX and '+' in place. Returns s. */
char *url_decode(char *s);
/* Percent-encode a path, keeping '/' as is. Caller frees. */
char *url_encode_path(const char *s);

/* Return 1 if name ends with suffix, ignoring case. */
int ends_with_ci(const char *name, const char *suffix);

/* Strip leading/trailing slashes and collapse "//"; rejects ".." parts.
   Returns 0 on success, -1 if the path tries to escape. Works in place. */
int path_normalize_rel(char *path);
