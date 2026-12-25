/* NASPkg - console implementation.
   The installer call follows the PKG installer sample shipped with
   ps5-payload-dev/websrv (homebrew/PKGInstall/pkg_install.c).
   SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/sysctl.h>
#include <pthread.h>
#include <ps5/kernel.h>

#include "platform.h"

typedef struct notify_request {
  char useless1[45];
  char message[3075];
} notify_request_t;

int sceKernelSendNotificationRequest(int, notify_request_t*, size_t, int);

/* The PS5 installer reads past icon_url. The commonly published six-pointer
   struct is too short: the next 8 bytes were stack garbage, which the
   installer can take as "install as a patch" and refuse with 0x80B2116F
   (found by ps5upload, measured on FW 13.60; web-file-mgr also passes a
   zeroed 7th field). Keep everything after icon_url zero. */
typedef struct pkg_metadata {
  const char *uri;
  const char *ex_uri;
  const char *playgo_scenario_id;
  const char *content_id;
  const char *content_name;
  const char *icon_url;
  uint64_t    unknown_30;   /* must be 0 for a normal install */
  uint64_t    reserved[7];  /* zero */
} pkg_metadata_t;
_Static_assert(sizeof(pkg_metadata_t) == 0x70, "MetaInfo size");

typedef struct pkg_info {
  char content_id[48];
  int  type;
  int  platform;
} pkg_info_t;

/* Layout from the etaHEN pkg write-up. Must be 0x2700 bytes: the installer
   clears that much, and v0.1-v0.3 passed a buffer ~3 KB too small. */
typedef struct playgo_info {
  char languages[30][8];
  char playgo_scenario_ids[64][3];
  char content_ids[64][0x30];
  unsigned char unknown[6480];
} playgo_info_t;
_Static_assert(sizeof(playgo_info_t) == 0x2700, "PlayGoInfo size");

int sceAppInstUtilInitialize(void);
int sceAppInstUtilInstallByPackage(const pkg_metadata_t*, pkg_info_t*,
                                   playgo_info_t*);

int sceAppInstUtilAppUnInstall(const char*, int*, int*);

static int g_appinst_ready = 0;
/* One installer call at a time. */
static pthread_mutex_t g_appinst_lock = PTHREAD_MUTEX_INITIALIZER;

int platform_init(void) {
  int err;
  /* Show up as "naspkg.elf" in process lists (Payload Manager's Active
     Processes), like ftpsrv.elf / websrv.elf / pldmgr.elf do. */
  syscall(SYS_thr_set_name, -1, PLATFORM_PROCESS_NAME);
  /* Same privileged authid ps5-payload-dev/websrv and ftpsrv use before
     talking to the app installer. */
  kernel_set_ucred_authid(-1, 0x4801000000000013L);
  mkdir("/data/naspkg", 0777);
  if((err = sceAppInstUtilInitialize())) {
    printf("sceAppInstUtilInitialize failed: 0x%x\n", err);
    return err;
  }
  g_appinst_ready = 1;
  return 0;
}

void platform_notify(const char *fmt, ...) {
  notify_request_t req;
  va_list args;

  memset(&req, 0, sizeof req);
  va_start(args, fmt);
  vsnprintf(req.message, sizeof req.message, fmt, args);
  va_end(args);

  printf("[notify] %s\n", req.message);
  sceKernelSendNotificationRequest(0, &req, sizeof req, 0);
}

int platform_install_pkg(const char *uri, const char *content_id,
                         const char *name, const char *icon_url) {
  static playgo_info_t playgo;   /* 10 KB, keep it off the thread stack */
  char local[1100];
  pkg_info_t info;
  /* The installer sees /data as /user/data (same mapping web-file-mgr uses). */
  if(!strncmp(uri, "/data/", 6)) {
    snprintf(local, sizeof local, "/user%s", uri);
    uri = local;
  }
  pkg_metadata_t meta;
  memset(&meta, 0, sizeof meta);
  meta = (pkg_metadata_t){
    .uri = uri,
    .ex_uri = "",
    .playgo_scenario_id = "",
    .content_id = content_id ? content_id : "",
    .content_name = name ? name : "",
    .icon_url = icon_url ? icon_url : "",
  };
  int err;

  if(!g_appinst_ready && (err = sceAppInstUtilInitialize())) {
    return err;
  }
  g_appinst_ready = 1;

  pthread_mutex_lock(&g_appinst_lock);
  memset(&info, 0, sizeof info);
  memset(&playgo, 0, sizeof playgo);
  err = sceAppInstUtilInstallByPackage(&meta, &info, &playgo);
  pthread_mutex_unlock(&g_appinst_lock);
  printf("InstallByPackage(%s, %s) = 0x%x\n", uri, meta.content_id, err);
  return err;
}

/* ------------------------------------------------------------------ */
/* Uninstall. The call, the authid it needs and the "is it really gone" */
/* check follow ps5upload (payload/src/register.c): the return code     */
/* alone proves nothing, FW 13.60 returns 0 even for unknown titles.    */
/* ------------------------------------------------------------------ */
#define SHELLCORE_AUTHID 0x3800000000000010ULL

int platform_uninstall_title(const char *title_id) {
  int err;
  pthread_mutex_lock(&g_appinst_lock);
  if(!g_appinst_ready && (err = sceAppInstUtilInitialize())) {
    pthread_mutex_unlock(&g_appinst_lock);
    return err;
  }
  g_appinst_ready = 1;
  uint64_t saved = kernel_get_ucred_authid(-1);
  if(saved) kernel_set_ucred_authid(-1, SHELLCORE_AUTHID);
  err = sceAppInstUtilAppUnInstall(title_id, 0, 0);
  for(int i = 0; saved && i < 3; i++) {
    kernel_set_ucred_authid(-1, saved);
    if(kernel_get_ucred_authid(-1) == saved) break;
  }
  usleep(200000);   /* let the installer settle before the next call */
  pthread_mutex_unlock(&g_appinst_lock);
  printf("AppUnInstall(%s) = 0x%x\n", title_id, err);
  return err;
}

int platform_title_present(const char *title_id) {
  static const char *const fmts[] = {
    "/user/appmeta/%s", "/user/app/%s/app.pkg",
    "/mnt/ext0/user/app/%s/app.pkg", "/mnt/ext1/user/app/%s/app.pkg",
  };
  char path[256];
  struct stat st;
  for(size_t i = 0; i < sizeof fmts / sizeof fmts[0]; i++) {
    snprintf(path, sizeof path, fmts[i], title_id);
    if(!stat(path, &st)) return 1;
  }
  return 0;
}

int platform_title_mounted(const char *title_id) {
  char path[256];
  struct stat st;
  snprintf(path, sizeof path, "/user/app/%s/mount.lnk", title_id);
  return !stat(path, &st);
}

/* Layout measured by ps5upload (payload/include/app_info.h). */
typedef struct app_info {
  uint32_t app_id;
  uint64_t unknown1;
  char     title_id[14];
  char     unknown2[0x3c];
} app_info_t;
_Static_assert(__builtin_offsetof(app_info_t, title_id) == 16, "title_id offset");
int sceKernelGetAppInfo(pid_t, app_info_t*);

#define KINFO_MINSIZE    448
#define KINFO_PID_OFFSET 72

int platform_title_running(const char *title_id) {
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
  size_t size = 0;
  int found = 0;
  if(sysctl(mib, 4, 0, &size, 0, 0) || !size) return 0;
  size += 16384;    /* room for processes started since */
  char *buf = malloc(size);
  if(!buf) return 0;
  if(sysctl(mib, 4, buf, &size, 0, 0)) { free(buf); return 0; }
  for(size_t off = 0; off + KINFO_MINSIZE <= size && !found;) {
    int len;
    pid_t pid;
    union { app_info_t i; char pad[512]; } info;   /* slack in case it grew */
    memcpy(&len, buf + off, sizeof len);
    if(len < KINFO_MINSIZE || off + (size_t)len > size) break;
    memcpy(&pid, buf + off + KINFO_PID_OFFSET, sizeof pid);
    memset(&info, 0, sizeof info);
    if(!sceKernelGetAppInfo(pid, &info.i) && info.i.app_id &&
       !strncmp(info.i.title_id, title_id, 9)) found = 1;
    off += (size_t)len;
  }
  free(buf);
  return found;
}

const char *platform_installed_root(void) { return "/user/appmeta"; }
const char *platform_patch_root(void) { return "/user/patch"; }

const char *platform_data_dir(void) {
  return "/data/naspkg";
}

/* ------------------------------------------------------------------ */
/* Home screen launcher                                                */
/* A "web app" tile: a /user/app/<TITLE_ID> folder with a param.json   */
/* whose deeplinkUri points at our page, registered with the system    */
/* through sceAppInstUtilAppInstallTitleDir. Same approach as PS5      */
/* Payload Manager (src/app_installer.c), originally from ftpsrv.      */
/* ------------------------------------------------------------------ */
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <ps5/kernel.h>

#define HOME_APP_TITLE_ID PLATFORM_HOME_TITLE_ID
#define HOME_APP_DIR      "/user/app/" HOME_APP_TITLE_ID

extern const unsigned char icon0_png[];
extern const unsigned int  icon0_png_len;

int sceAppInstUtilAppInstallAll(void*);

static int file_matches(const char *path, const void *data, size_t len) {
  struct stat st;
  if(stat(path, &st) || (size_t)st.st_size != len) return 0;
  FILE *fp = fopen(path, "rb");
  if(!fp) return 0;
  char *buf = malloc(len ? len : 1);
  int same = buf && fread(buf, 1, len, fp) == len && !memcmp(buf, data, len);
  free(buf);
  fclose(fp);
  return same;
}

static int write_file(const char *path, const void *data, size_t len) {
  FILE *fp = fopen(path, "wb");
  if(!fp) return -1;
  int ok = fwrite(data, 1, len, fp) == len;
  fclose(fp);
  return ok ? 0 : -1;
}

static int install_title_dir(const char *title_id, const char *dir) {
  int (*install_dir)(const char*, const char*, void*) = 0;
  uint32_t handle;
  /* NID of sceAppInstUtilAppInstallTitleDir; not in the SDK stubs */
  if(!kernel_dynlib_handle(-1, "libSceAppInstUtil.sprx", &handle)) {
    install_dir = (void*)kernel_dynlib_resolve(-1, handle, "Wudg3Xe3heE");
  }
  if(install_dir) return install_dir(title_id, dir, 0);
  return sceAppInstUtilAppInstallAll(0);
}

int platform_install_home_app(int port) {
  char param[512];
  int len = snprintf(param, sizeof param,
    "{\n"
    "    \"titleId\": \"" HOME_APP_TITLE_ID "\",\n"
    "    \"applicationCategoryType\": 65536,\n"
    "    \"deeplinkUri\": \"http://127.0.0.1:%d/\",\n"
    "    \"localizedParameters\": {\n"
    "        \"defaultLanguage\": \"en-US\",\n"
    "        \"en-US\": {\n"
    "            \"titleName\": \"NASPkg\"\n"
    "        }\n"
    "    }\n"
    "}\n", port);

  if(file_matches(HOME_APP_DIR "/sce_sys/param.json", param, (size_t)len) &&
     file_matches(HOME_APP_DIR "/sce_sys/icon0.png", icon0_png, icon0_png_len)) {
    return 0;
  }

  int err;
  if(!g_appinst_ready && (err = sceAppInstUtilInitialize())) {
    printf("home app: sceAppInstUtilInitialize 0x%x\n", err);
    return -1;
  }
  g_appinst_ready = 1;

  mkdir(HOME_APP_DIR, 0755);
  if(mkdir(HOME_APP_DIR "/sce_sys", 0755) && errno != EEXIST) {
    printf("home app: mkdir failed (%d)\n", errno);
    return -2;
  }
  if(write_file(HOME_APP_DIR "/sce_sys/param.json", param, (size_t)len) ||
     write_file(HOME_APP_DIR "/sce_sys/icon0.png", icon0_png, icon0_png_len)) {
    printf("home app: writing files failed (%d)\n", errno);
    return -3;
  }
  if((err = install_title_dir(HOME_APP_TITLE_ID, "/user/app/"))) {
    printf("home app: install 0x%x\n", err);
    return -4;
  }
  return 1;
}

/* ------------------------------------------------------------------ */
/* Install status (sceAppInstUtilGetInstallStatus, resolved at run time; */
/* layout from the etaHEN pkg write-up).                               */
/* ------------------------------------------------------------------ */
typedef struct {
  int32_t error_code;
  int32_t version;
  char    description[512];
  char    type[9];
} inst_error_info_t;

typedef struct {
  char     status[16];
  char     src_type[8];
  uint32_t remain_time;
  uint64_t downloaded_size;
  uint64_t initial_chunk_size;
  uint64_t total_size;
  uint32_t promote_progress;
  inst_error_info_t error_info;
  int32_t  local_copy_percent;
  int8_t   is_copy_only;
} inst_status_raw_t;

int platform_install_status(const char *content_id, install_status_t *out) {
  static int (*get_status)(const char*, void*) = 0;
  static int resolved = 0;
  union { inst_status_raw_t s; char pad[4096]; } raw;   /* slack in case the struct grew */
  memset(out, 0, sizeof *out);
  if(!content_id || !*content_id) return -1;
  if(!resolved) {
    uint32_t handle;
    resolved = 1;
    if(!kernel_dynlib_handle(-1, "libSceAppInstUtil.sprx", &handle)) {
      get_status = (void*)kernel_dynlib_dlsym(-1, handle, "sceAppInstUtilGetInstallStatus");
    }
  }
  if(!get_status) return -1;
  memset(&raw, 0, sizeof raw);
  if(get_status(content_id, &raw)) return -1;
  out->known = 1;
  snprintf(out->status, sizeof out->status, "%.15s", raw.s.status);
  out->downloaded = raw.s.downloaded_size;
  out->total = raw.s.total_size;
  out->error_code = raw.s.error_info.error_code;
  snprintf(out->error_text, sizeof out->error_text, "%.159s", raw.s.error_info.description);
  return 0;
}
