/* NASPkg - PC stand-in for testing the server without a PS5.
   Installs are only logged. Settings go to ./naspkg-data.
   SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>

#include "platform.h"

int platform_init(void) {
  mkdir("naspkg-data", 0777);
  return 0;
}

void platform_notify(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  printf("[notify] ");
  vprintf(fmt, ap);
  printf("\n");
  fflush(stdout);
  va_end(ap);
}

int platform_install_pkg(const char *uri, const char *content_id,
                         const char *name, const char *icon_url) {
  printf("[install] %s cid=%s name=%s icon=%s\n", uri, content_id, name, icon_url);
  fflush(stdout);
  return 0;
}

/* For testing on a PC: ./appmeta/<TITLEID>/param.json|param.sfo */
const char *platform_installed_root(void) { return "appmeta"; }
const char *platform_patch_root(void) { return "patch"; }

const char *platform_data_dir(void) {
  const char *e = getenv("NASPKG_DATA");
  return e ? e : "naspkg-data";
}

int platform_install_home_app(int port) {
  printf("[home-app] would install launcher for http://127.0.0.1:%d/\n", port);
  return 0;
}

int platform_install_status(const char *content_id, install_status_t *out) {
  (void)content_id;
  out->known = 0;
  return -1;
}
