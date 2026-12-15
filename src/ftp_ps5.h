/* NASPkg - PS5 extras for the FTP server (ported from ps5-payload-dev/ftpsrv).
   SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <stddef.h>

/* 1 if path is a PS4/PS5 SELF file, 0 if not, -1 on error. */
int self_is_valid(const char *path);
/* Size of the ELF inside a SELF file, 0 if it isn't one. */
size_t self_get_elfsize(const char *path);
/* Writes the decrypted ELF inside self_fd to elf_fd. -1 on error; errno
   EBADMSG means the ELF was written but its digest didn't match. */
int self_extract_elf(int self_fd, int elf_fd);

/* Remounts /preinst, /system and /system_ex writable. 0 on success, else -1
   with errno set and *failed naming the mount point that failed. */
int ftp_ps5_mtrw(const char **failed);
