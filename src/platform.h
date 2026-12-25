/* NASPkg - console specific calls.
   platform_ps5.c implements these on the console, platform_host.c is a
   stand-in so the server can be built and tested on a Linux/macOS PC.
   SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

/* Called once at startup. Returns 0 on success. */
int platform_init(void);

/* Show a toast notification on the PS5 screen (printf to stdout on PC). */
void platform_notify(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/* Queue a .pkg install. uri is either an absolute local path such as
   /data/pkg/game.pkg, or an http:// URL the PS5 installer downloads from.
   content_id, name and icon_url may be "" (icon_url: an http:// URL to a PNG).
   Returns 0 when the console accepted the request, else an error code. */
int platform_install_pkg(const char *uri, const char *content_id,
                         const char *name, const char *icon_url);

/* Progress of an install as the PS5 reports it. */
typedef struct install_status {
  int  known;                 /* 0 if the console can't tell us */
  char status[24];            /* e.g. transferring, promoting, playable, error */
  unsigned long long downloaded;
  unsigned long long total;
  int  error_code;
  char error_text[160];
} install_status_t;
int platform_install_status(const char *content_id, install_status_t *out);

/* Removes an installed title (game, updates and all) from the console, like
   Settings > Storage does. Blocks until the console answers, which can take
   minutes for a big game. Returns 0 when it accepted, else an error code;
   check platform_title_present() to know whether the title is really gone. */
int platform_uninstall_title(const char *title_id);
/* 1 while the console still has the title's metadata or its app.pkg. */
int platform_title_present(const char *title_id);
/* 1 while the title is running or suspended. */
int platform_title_running(const char *title_id);
/* 1 when another payload put the title on the home screen from a folder or
   disk image (there is no installed package to remove). */
int platform_title_mounted(const char *title_id);

/* Name of this process as shown in process lists (e.g. Payload Manager). */
#define PLATFORM_PROCESS_NAME "naspkg.elf"

/* Where the console keeps installed titles' metadata (one folder per title
   id, with param.json or param.sfo), and installed patches. */
const char *platform_installed_root(void);
const char *platform_patch_root(void);
/* Title id of NASPkg's own home-screen tile. */
#define PLATFORM_HOME_TITLE_ID "NASP00001"

/* Directory where settings are stored. */
const char *platform_data_dir(void);

/* Adds (or refreshes) a NASPkg tile on the PS5 home screen that opens the
   browser at http://127.0.0.1:<port>/. Returns 0 on success or if the tile
   is already up to date, 1 if it was installed/updated now, <0 on error. */
int platform_install_home_app(int port);
