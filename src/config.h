/* NASPkg - saved NAS servers.
   SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <stddef.h>

#define NAS_MAX 32

typedef struct nas {
  char id[16];       /* short stable id, e.g. "n1" */
  char name[64];     /* label shown in the UI */
  char host[128];    /* IP address or hostname of the NAS */
  char user[64];     /* empty for guest access */
  char pass[128];
  char domain[64];   /* usually empty, or WORKGROUP */
  char share[128];   /* optional default share to open */
} nas_t;

void config_load(void);
int  config_save(void);

/* Copies the entry into out. Returns 0 if found. */
int  config_get(const char *id, nas_t *out);
/* Adds (empty id) or replaces an entry. Writes the new id to id_out. */
int  config_put(nas_t *nas, char *id_out, int id_out_len);
int  config_delete(const char *id);
/* Copies up to max entries into out, returns the count. */
int  config_list(nas_t *out, int max);

/* Small key=value settings (e.g. the folder the Games tab opens). */
int  settings_get(const char *key, char *out, size_t outlen);
int  settings_set(const char *key, const char *value);
