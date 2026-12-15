/* NASPkg - small FTP server (anonymous, no login).
   SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <stdint.h>

/* Asked for every path the FTP server touches (absolute, normalized).
   contains=0: is p hidden (the folder itself or anything inside it)?
   contains=1: also true when p is a parent folder of a hidden folder
               (used before renaming or deleting p).
   Hidden folders are left out of listings and act as if they don't exist. */
typedef int (*ftpd_hidden_fn)(const char *p, int contains);

/* Starts the FTP server on its own thread. Returns 0 when it is listening,
   -1 if the port stayed busy (it retries for a few seconds first). */
int ftpd_start(uint16_t port, ftpd_hidden_fn hidden);

/* Number of FTP clients connected right now. */
int ftpd_clients(void);
