/* NASPkg - SMB connections (libsmb2).
   SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <stdint.h>
#include <time.h>
#include <smb2/smb2.h>
#include <smb2/libsmb2.h>

#include "config.h"
#include "util.h"

/* One connection to one share. Not thread safe: use from a single thread. */
typedef struct smbconn {
  struct smb2_context *smb2;
  char nas_id[16];
  char share[128];
} smbconn_t;

/* Connects to nas/share. On failure returns -1 and writes a message to err. */
int  smbconn_open(smbconn_t *c, const nas_t *nas, const char *share,
                  char *err, size_t errlen);
void smbconn_close(smbconn_t *c);

/* Appends the share names of nas to sb as a JSON array of strings. */
int  smb_list_shares(const nas_t *nas, strbuf_t *sb, char *err, size_t errlen);

/* Splits "share/dir/file" into share and the path inside the share.
   Both outputs point into buf, which is modified. */
void smb_split_path(char *buf, char **share, char **inner);
