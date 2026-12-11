/* NASPkg - read title, title id and icon from a .pkg.
   Reads PS4 packages (magic 7F 43 4E 54, param.sfo) and PS5 packages
   (magic 7F 46 49 48, embedded CNT with param.json).
   SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <stdint.h>
#include <stddef.h>

/* Reads len bytes at offset into buf. Returns bytes read or <0 on error. */
typedef long (*pkg_read_fn)(void *ctx, uint64_t offset, void *buf, size_t len);

typedef struct pkg_info_s {
  int  valid;              /* 1 if the header was recognised */
  int  ps5_native;         /* 1 for PS5-format packages (param.json read) */
  char content_id[40];
  char title[256];
  char title_id[16];
  char category[8];        /* gd = game, gp = patch, ac = add-on, ... */
  char app_ver[16];
  char version[16];
  char sys_ver[16];        /* required firmware, from SYSTEM_VER */
  uint64_t icon_offset;    /* icon0.png inside the package, 0 if none */
  uint32_t icon_size;
} pkg_info_s;

int pkginfo_read(pkg_read_fn rd, void *ctx, pkg_info_s *out);

/* Reads <dir>/param.json (PS5) or <dir>/param.sfo (PS4) into out.
   Returns 0 if one was found. */
int pkginfo_read_param_dir(const char *dir, pkg_info_s *out);

/* Human-readable category, e.g. "Game", "Update". */
const char *pkginfo_category_name(const char *cat);
