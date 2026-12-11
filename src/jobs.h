/* NASPkg - background jobs (copies) and install tracking.
   SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <stdint.h>
#include <time.h>

#include "config.h"
#include "util.h"

/* Copy a file or folder from the NAS (share/path) to a local folder. */
int job_start_smb_copy(const nas_t *nas, const char *smb_path, const char *dest_dir,
                       char *err, size_t errlen);
/* Copy a local file or folder into dest_dir. */
int job_start_local_copy(const char *src, const char *dest_dir, char *err, size_t errlen);
int job_cancel(int id);

/* Installs streamed through the SMB bridge. key is "nasid/share/path". */
void install_track_start(const char *key, const char *title, uint64_t size,
                         const char *content_id);
void install_track_result(const char *key, int err);
/* Remembers one line about what the PS5 installer asked for (shown in
   Activity, to troubleshoot failed installs). */
void install_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void install_track_served(const char *key, uint64_t end_offset, uint64_t nbytes);
/* Size, bytes sent so far and time of the last request, for queue pacing. */
int install_track_get(const char *key, uint64_t *size, uint64_t *sent, time_t *last);

/* JSON object {"jobs":[...],"installs":[...]} */
void jobs_json(strbuf_t *sb);
