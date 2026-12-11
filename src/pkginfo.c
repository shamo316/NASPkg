/* NASPkg - read title, title id and icon from a .pkg.
   SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <strings.h>

#include "pkginfo.h"

#define PKG_MAGIC_PS4 0x7F434E54u
#define PKG_MAGIC_PS5 0x7F464948u
#define ENTRY_PARAM_SFO 0x1000u
#define ENTRY_ICON0     0x1200u
#define MAX_ENTRIES     4096u
#define MAX_SFO_SIZE    (64u * 1024u)
#define ENTRY_PARAM_JSON 0x2000u
#define MAX_JSON_SIZE   (256u * 1024u)
#define CNT_ENCRYPTED   0x80000000u

static uint32_t be32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8) | p[3];
}
static uint32_t le32(const uint8_t *p) {
  return ((uint32_t)p[3] << 24) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[1] << 8) | p[0];
}
static uint16_t le16(const uint8_t *p) {
  return (uint16_t)(p[0] | (p[1] << 8));
}

static uint64_t le64(const uint8_t *p) {
  return (uint64_t)le32(p) | ((uint64_t)le32(p + 4) << 32);
}

static int read_full(pkg_read_fn rd, void *ctx, uint64_t off, void *buf, size_t len) {
  long n = rd(ctx, off, buf, len);
  return (n == (long)len) ? 0 : -1;
}

static void copy_str(char *dst, size_t cap, const uint8_t *src, size_t len) {
  size_t n = 0;
  while(n < len && n + 1 < cap && src[n]) { dst[n] = (char)src[n]; n++; }
  dst[n] = 0;
}

static void parse_sfo(const uint8_t *sfo, size_t size, pkg_info_s *out) {
  if(size < 20 || memcmp(sfo, "\0PSF", 4)) return;
  uint32_t key_start = le32(sfo + 8);
  uint32_t data_start = le32(sfo + 12);
  uint32_t count = le32(sfo + 16);
  if(key_start > size || data_start > size || 20 + (uint64_t)count * 16 > size) return;

  for(uint32_t i = 0; i < count; i++) {
    const uint8_t *e = sfo + 20 + i * 16;
    uint32_t koff = key_start + le16(e);
    uint16_t fmt = le16(e + 2);
    uint32_t dlen = le32(e + 4);
    uint32_t doff = data_start + le32(e + 12);
    if(koff >= size || doff >= size || doff + (uint64_t)dlen > size) continue;
    const char *key = (const char*)sfo + koff;
    if(!memchr(key, 0, size - koff)) continue;
    const uint8_t *val = sfo + doff;

    if(fmt == 0x0404 && dlen >= 4) {
      if(!strcmp(key, "SYSTEM_VER")) {
        uint32_t v = le32(val);
        /* 0x05050000 -> 5.50 */
        char tmp[16];
        tmp[0] = (char)('0' + ((v >> 28) & 0xF));
        int k = ((v >> 28) & 0xF) ? 1 : 0;
        tmp[k++] = (char)('0' + ((v >> 24) & 0xF));
        tmp[k++] = '.';
        tmp[k++] = (char)('0' + ((v >> 20) & 0xF));
        tmp[k++] = (char)('0' + ((v >> 16) & 0xF));
        tmp[k] = 0;
        memcpy(out->sys_ver, tmp, (size_t)k + 1);
      }
      continue;
    }
    if(!strcmp(key, "TITLE")) copy_str(out->title, sizeof out->title, val, dlen);
    else if(!strcmp(key, "TITLE_ID")) copy_str(out->title_id, sizeof out->title_id, val, dlen);
    else if(!strcmp(key, "CATEGORY")) copy_str(out->category, sizeof out->category, val, dlen);
    else if(!strcmp(key, "APP_VER")) copy_str(out->app_ver, sizeof out->app_ver, val, dlen);
    else if(!strcmp(key, "VERSION")) copy_str(out->version, sizeof out->version, val, dlen);
    else if(!strcmp(key, "CONTENT_ID") && !out->content_id[0])
      copy_str(out->content_id, sizeof out->content_id, val, dlen);
  }
}

/* --- PS5 param.json ------------------------------------------------- */

/* Tiny JSON helpers, enough for param.json. They work on a NUL-terminated
   buffer and only look for string/number values of known keys. */
static const char *json_skip_ws(const char *p) {
  while(*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
  return p;
}

/* p points at '"'. Copies the decoded string into dst (may be NULL) and
   returns the position after the closing quote, or NULL. */
static const char *json_string(const char *p, char *dst, size_t cap) {
  size_t n = 0;
  if(*p != '"') return NULL;
  p++;
  while(*p && *p != '"') {
    unsigned c = (unsigned char)*p++;
    if(c == '\\') {
      char e = *p++;
      if(!e) return NULL;
      if(e == 'u') {
        unsigned cp = 0;
        for(int i = 0; i < 4; i++) {
          char h = *p++;
          cp <<= 4;
          if(h >= '0' && h <= '9') cp |= (unsigned)(h - '0');
          else if(h >= 'a' && h <= 'f') cp |= (unsigned)(h - 'a' + 10);
          else if(h >= 'A' && h <= 'F') cp |= (unsigned)(h - 'A' + 10);
          else return NULL;
        }
        /* write as UTF-8 (surrogate pairs are rare in titles; keep BMP) */
        char tmp[3]; size_t k = 0;
        if(cp < 0x80) tmp[k++] = (char)cp;
        else if(cp < 0x800) { tmp[k++] = (char)(0xC0 | (cp >> 6)); tmp[k++] = (char)(0x80 | (cp & 0x3F)); }
        else { tmp[k++] = (char)(0xE0 | (cp >> 12)); tmp[k++] = (char)(0x80 | ((cp >> 6) & 0x3F)); tmp[k++] = (char)(0x80 | (cp & 0x3F)); }
        for(size_t i = 0; i < k; i++) if(dst && n + 1 < cap) dst[n++] = tmp[i];
        continue;
      }
      c = (unsigned char)(e == 'n' ? '\n' : e == 't' ? '\t' : e == 'r' ? '\r' :
                          e == 'b' ? '\b' : e == 'f' ? '\f' : e);
    }
    if(dst && n + 1 < cap) dst[n++] = (char)c;
  }
  if(*p != '"') return NULL;
  if(dst && cap) dst[n] = 0;
  return p + 1;
}

/* Skips any JSON value. Returns the position after it, or NULL. */
static const char *json_skip_value(const char *p) {
  p = json_skip_ws(p);
  if(*p == '"') return json_string(p, NULL, 0);
  if(*p == '{' || *p == '[') {
    int depth = 0;
    while(*p) {
      if(*p == '"') { p = json_string(p, NULL, 0); if(!p) return NULL; continue; }
      if(*p == '{' || *p == '[') depth++;
      else if(*p == '}' || *p == ']') { if(--depth == 0) return p + 1; }
      p++;
    }
    return NULL;
  }
  while(*p && *p != ',' && *p != '}' && *p != ']') p++;
  return p;
}

/* Finds key in the object starting at obj ('{'). Returns a pointer to the
   value (whitespace skipped), or NULL. Only looks at this object's own keys. */
static const char *json_find(const char *obj, const char *key) {
  char k[64];
  const char *p = json_skip_ws(obj);
  if(*p != '{') return NULL;
  p++;
  for(;;) {
    p = json_skip_ws(p);
    if(*p != '"') return NULL;
    p = json_string(p, k, sizeof k);
    if(!p) return NULL;
    p = json_skip_ws(p);
    if(*p != ':') return NULL;
    p = json_skip_ws(p + 1);
    if(!strcmp(k, key)) return p;
    p = json_skip_value(p);
    if(!p) return NULL;
    p = json_skip_ws(p);
    if(*p == ',') { p++; continue; }
    return NULL;
  }
}

static void json_get_str(const char *obj, const char *key, char *dst, size_t cap) {
  const char *v = obj ? json_find(obj, key) : NULL;
  if(v && *v == '"') json_string(v, dst, cap);
}

/* "0x0450000000000000" -> "4.50"; "0x10010000..." -> "10.01" */
static void ps5_fw_string(const char *hex, char *dst, size_t cap) {
  if(strncasecmp(hex, "0x", 2) || strlen(hex) < 6) return;
  unsigned major = 0, minor = 0;
  for(int i = 2; i < 4; i++) major = major * 16 + (unsigned)((hex[i] >= '0' && hex[i] <= '9') ? hex[i] - '0' : 0);
  for(int i = 4; i < 6; i++) minor = minor * 16 + (unsigned)((hex[i] >= '0' && hex[i] <= '9') ? hex[i] - '0' : 0);
  /* stored as BCD: 0x04 0x50 -> 4.50 */
  unsigned maj = (major >> 4) * 10 + (major & 0xF);
  snprintf(dst, cap, "%u.%02x", maj, minor);
}

static void parse_param_json(char *json, pkg_info_s *out) {
  const char *root = json_skip_ws(json);
  if(*root != '{') return;

  char lang[16] = "";
  const char *loc = json_find(root, "localizedParameters");
  if(loc && *loc == '{') {
    json_get_str(loc, "defaultLanguage", lang, sizeof lang);
    const char *lp = lang[0] ? json_find(loc, lang) : NULL;
    if(!lp) lp = json_find(loc, "en-US");
    if(!lp) lp = json_find(loc, "en-GB");
    if(lp && *lp == '{') json_get_str(lp, "titleName", out->title, sizeof out->title);
    if(!out->title[0]) {
      /* any language with a titleName */
      const char *p = json_skip_ws(loc) + 1;
      char k[32];
      for(;;) {
        p = json_skip_ws(p);
        if(*p != '"' || !(p = json_string(p, k, sizeof k))) break;
        p = json_skip_ws(p);
        if(*p != ':') break;
        p = json_skip_ws(p + 1);
        if(*p == '{') { json_get_str(p, "titleName", out->title, sizeof out->title); if(out->title[0]) break; }
        if(!(p = json_skip_value(p))) break;
        p = json_skip_ws(p);
        if(*p != ',') break;
        p++;
      }
    }
  }
  json_get_str(root, "titleId", out->title_id, sizeof out->title_id);
  char cid[40] = "";
  json_get_str(root, "contentId", cid, sizeof cid);
  if(cid[0] && !out->content_id[0]) snprintf(out->content_id, sizeof out->content_id, "%s", cid);
  json_get_str(root, "contentVersion", out->app_ver, sizeof out->app_ver);
  json_get_str(root, "masterVersion", out->version, sizeof out->version);
  char fw[32] = "";
  json_get_str(root, "requiredSystemSoftwareVersion", fw, sizeof fw);
  if(fw[0]) ps5_fw_string(fw, out->sys_ver, sizeof out->sys_ver);

  const char *cat = json_find(root, "applicationCategoryType");
  if(cat) {
    long v = strtol(cat, NULL, 0);
    /* 0 = game; patches/add-ons are told apart by the content id */
    snprintf(out->category, sizeof out->category, "%s", v == 0 ? "gd" : "gde");
  }
}

static void parse_ps5(pkg_read_fn rd, void *ctx, const uint8_t *hdr, pkg_info_s *out) {
  uint64_t cnt = le64(hdr + 0x58);
  uint8_t ch[0x80];
  if(!cnt || read_full(rd, ctx, cnt, ch, sizeof ch)) return;
  if(be32(ch) != PKG_MAGIC_PS4) return;  /* embedded CNT uses the 7F CNT magic */

  copy_str(out->content_id, sizeof out->content_id, ch + 0x40, 0x24);

  uint32_t entry_count = be32(ch + 0x10);
  uint32_t table_off = be32(ch + 0x18);
  if(entry_count == 0 || entry_count > MAX_ENTRIES) return;

  size_t tsize = (size_t)entry_count * 32;
  uint8_t *table = malloc(tsize);
  if(!table) return;
  if(read_full(rd, ctx, cnt + table_off, table, tsize)) { free(table); return; }

  uint64_t json_off = 0; uint32_t json_size = 0;
  for(uint32_t i = 0; i < entry_count; i++) {
    const uint8_t *e = table + i * 32;
    uint32_t id = be32(e);
    uint32_t flags1 = be32(e + 8);
    if(flags1 & CNT_ENCRYPTED) continue;
    if(id == ENTRY_PARAM_JSON) { json_off = cnt + be32(e + 16); json_size = be32(e + 20); }
    else if(id == ENTRY_ICON0) { out->icon_offset = cnt + be32(e + 16); out->icon_size = be32(e + 20); }
  }
  free(table);

  if(out->icon_size) {
    uint8_t sig[8];
    if(read_full(rd, ctx, out->icon_offset, sig, 8) || memcmp(sig, "\x89PNG\r\n\x1a\n", 8)) {
      out->icon_offset = 0; out->icon_size = 0;
    }
  }
  if(json_off && json_size && json_size <= MAX_JSON_SIZE) {
    char *json = malloc((size_t)json_size + 1);
    if(json) {
      if(!read_full(rd, ctx, json_off, json, json_size)) {
        json[json_size] = 0;
        parse_param_json(json, out);
      }
      free(json);
    }
  }
  /* content flags (CNT 0x78): first/subsequent patch bits -> an update */
  if(be32(ch + 0x78) & (0x00100000u | 0x40000000u))
    snprintf(out->category, sizeof out->category, "gp");
}

int pkginfo_read(pkg_read_fn rd, void *ctx, pkg_info_s *out) {
  uint8_t hdr[0x80];
  memset(out, 0, sizeof *out);

  if(read_full(rd, ctx, 0, hdr, sizeof hdr)) return -1;
  uint32_t magic = be32(hdr);
  if(magic == PKG_MAGIC_PS5) {
    out->valid = 1;
    out->ps5_native = 1;
    parse_ps5(rd, ctx, hdr, out);
    return 0;
  }
  if(magic != PKG_MAGIC_PS4) return -1;

  out->valid = 1;
  copy_str(out->content_id, sizeof out->content_id, hdr + 0x40, 0x24);

  uint32_t entry_count = be32(hdr + 0x10);
  uint32_t table_off = be32(hdr + 0x18);
  if(entry_count == 0 || entry_count > MAX_ENTRIES) return 0;

  size_t tsize = (size_t)entry_count * 32;
  uint8_t *table = malloc(tsize);
  if(!table) return 0;
  if(read_full(rd, ctx, table_off, table, tsize)) { free(table); return 0; }

  uint32_t sfo_off = 0, sfo_size = 0;
  for(uint32_t i = 0; i < entry_count; i++) {
    const uint8_t *e = table + i * 32;
    uint32_t id = be32(e);
    if(id == ENTRY_PARAM_SFO) { sfo_off = be32(e + 16); sfo_size = be32(e + 20); }
    else if(id == ENTRY_ICON0) { out->icon_offset = be32(e + 16); out->icon_size = be32(e + 20); }
  }
  free(table);

  if(sfo_off && sfo_size && sfo_size <= MAX_SFO_SIZE) {
    uint8_t *sfo = malloc(sfo_size);
    if(sfo) {
      if(!read_full(rd, ctx, sfo_off, sfo, sfo_size)) parse_sfo(sfo, sfo_size, out);
      free(sfo);
    }
  }
  return 0;
}

static char *read_small_file(const char *path, size_t max, size_t *len) {
  FILE *f = fopen(path, "rb");
  if(!f) return NULL;
  char *buf = malloc(max + 1);
  size_t n = buf ? fread(buf, 1, max, f) : 0;
  fclose(f);
  if(!buf || !n) { free(buf); return NULL; }
  buf[n] = 0;
  *len = n;
  return buf;
}

int pkginfo_read_param_dir(const char *dir, pkg_info_s *out) {
  char path[600];
  size_t len;
  char *buf;
  snprintf(path, sizeof path, "%s/param.json", dir);
  if((buf = read_small_file(path, MAX_JSON_SIZE, &len))) {
    parse_param_json(buf, out);
    free(buf);
    out->valid = 1;
    return 0;
  }
  snprintf(path, sizeof path, "%s/param.sfo", dir);
  if((buf = read_small_file(path, MAX_SFO_SIZE, &len))) {
    parse_sfo((const uint8_t*)buf, len, out);
    free(buf);
    out->valid = 1;
    return 0;
  }
  return -1;
}

const char *pkginfo_category_name(const char *cat) {
  if(!cat || !*cat) return "";
  if(!strcmp(cat, "gd")) return "Game";
  if(!strcmp(cat, "gp")) return "Update";
  if(!strcmp(cat, "ac")) return "Add-on";
  if(!strcmp(cat, "gde") || !strcmp(cat, "gdk")) return "App";
  if(!strncmp(cat, "gd", 2)) return "App";
  return cat;
}
