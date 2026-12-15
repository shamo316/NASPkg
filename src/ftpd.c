/* NASPkg - small FTP server for the PS5's own files.
   Anonymous: any user name and password (or none) is accepted, so a client
   only needs the console's IP and the port (2121). Passive (PASV/EPSV) and
   active (PORT/EPRT) data connections, resume (REST), MLSD/MLST, SIZE, MDTM.
   NASPkg's own settings folder stays hidden, like in the web file manager.
   PS5 extras as in ftpsrv: SITE MTRW (remount /system etc. writable) and
   SELF mode (on by default, toggled with SITE SELF): SELF files are listed
   and downloaded as the decrypted ELF inside them.
   Written for NASPkg; command set modelled on ps5-payload-dev/ftpsrv.
   SPDX-License-Identifier: GPL-3.0-or-later */
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "ftpd.h"
#include "ftp_ps5.h"

#ifndef PATH_MAX
#define PATH_MAX 1024
#endif

#define FTP_IDLE_SEC     900          /* drop a silent control connection */
#define FTP_DATA_WAIT_MS 20000        /* wait this long for the data connection */
#define FTP_XFER_BUF     (1024 * 1024)
#define FTP_MAX_CLIENTS  16

static ftpd_hidden_fn g_hidden;
static int g_clients;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

typedef struct ftp_sess {
  int  ctrl;
  int  pasv_fd;                 /* listening socket after PASV/EPSV, else -1 */
  struct sockaddr_in port_addr; /* target after PORT/EPRT */
  int  have_port;
  char cwd[PATH_MAX];
  char rnfr[PATH_MAX];          /* source of a pending rename */
  long long rest;               /* offset from REST for the next transfer */
  int  self2elf;                /* serve SELF files as their ELF (ftpsrv's SELF mode) */
  char line[PATH_MAX + 64];
  char rbuf[4096];
  int  rlen, rpos;
} ftp_sess_t;

/* ------------------------------------------------------------------ */
/* control connection                                                  */
/* ------------------------------------------------------------------ */

static int write_all(int fd, const void *buf, size_t len) {
  const char *p = buf;
  while(len) {
    ssize_t n = send(fd, p, len, 0);
    if(n < 0) { if(errno == EINTR) continue; return -1; }
    if(n == 0) return -1;
    p += n; len -= (size_t)n;
  }
  return 0;
}

static int reply(ftp_sess_t *s, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static int reply(ftp_sess_t *s, const char *fmt, ...) {
  char buf[PATH_MAX + 256];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(buf, sizeof buf - 2, fmt, ap);
  va_end(ap);
  if(n < 0) return -1;
  if(n > (int)sizeof buf - 3) n = (int)sizeof buf - 3;
  buf[n++] = '\r'; buf[n++] = '\n';
  return write_all(s->ctrl, buf, (size_t)n);
}

/* Reads one command line (without CR LF). Returns length, -1 when closed. */
static int read_line(ftp_sess_t *s) {
  int n = 0;
  for(;;) {
    if(s->rpos >= s->rlen) {
      ssize_t r = recv(s->ctrl, s->rbuf, sizeof s->rbuf, 0);
      if(r < 0 && errno == EINTR) continue;
      if(r <= 0) return -1;
      s->rlen = (int)r; s->rpos = 0;
    }
    char c = s->rbuf[s->rpos++];
    if(c == '\n') break;
    if(c == '\r' || c == 0) continue;
    if(n < (int)sizeof s->line - 1) s->line[n++] = c;
  }
  s->line[n] = 0;
  return n;
}

/* ------------------------------------------------------------------ */
/* paths                                                               */
/* ------------------------------------------------------------------ */

/* Resolves arg against the current folder into a clean absolute path
   ("/" or "/a/b"); "." and ".." are handled here. */
static int resolve(ftp_sess_t *s, const char *arg, char *out, size_t cap) {
  char tmp[PATH_MAX * 2];
  if(!arg || !*arg) arg = ".";
  if(arg[0] == '/') snprintf(tmp, sizeof tmp, "%s", arg);
  else snprintf(tmp, sizeof tmp, "%s/%s", s->cwd, arg);

  size_t len = 0;
  out[0] = 0;
  char *save = 0;
  for(char *seg = strtok_r(tmp, "/", &save); seg; seg = strtok_r(0, "/", &save)) {
    if(!strcmp(seg, ".")) continue;
    if(!strcmp(seg, "..")) {
      while(len > 0 && out[len - 1] != '/') len--;
      if(len > 0) len--;              /* drop the slash too */
      out[len] = 0;
      continue;
    }
    size_t sl = strlen(seg);
    if(len + 1 + sl + 1 > cap) return -1;
    out[len++] = '/';
    memcpy(out + len, seg, sl);
    len += sl;
    out[len] = 0;
  }
  if(len == 0) { if(cap < 2) return -1; strcpy(out, "/"); }
  return 0;
}

static int hidden(const char *p, int contains) {
  return g_hidden ? g_hidden(p, contains) : 0;
}

static void join(char *out, size_t cap, const char *dir, const char *name) {
  snprintf(out, cap, "%s%s%s", dir, strcmp(dir, "/") ? "/" : "", name);
}

/* Resolve + refuse hidden paths. Sends the error reply itself. */
static int arg_path(ftp_sess_t *s, const char *arg, char *out, size_t cap, int contains) {
  if(resolve(s, arg, out, cap)) { reply(s, "553 Path too long"); return -1; }
  if(hidden(out, 0)) { reply(s, "550 No such file or directory"); return -1; }
  if(contains && hidden(out, 1)) {
    reply(s, "550 NASPkg keeps its settings in a folder inside this one, so it can't be renamed or deleted");
    return -1;
  }
  return 0;
}

/* "/data" itself and other top level folders can't be renamed/deleted. */
static int top_level(const char *p) {
  int depth = 0;
  for(const char *c = p; *c; c++) if(*c == '/' && c[1]) depth++;
  return depth < 2;
}

/* ------------------------------------------------------------------ */
/* data connection                                                     */
/* ------------------------------------------------------------------ */

static void close_pasv(ftp_sess_t *s) {
  if(s->pasv_fd >= 0) close(s->pasv_fd);
  s->pasv_fd = -1;
}

static void tune_data(int fd) {
  int sz = 1024 * 1024, one = 1;
  setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof sz);
  setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof sz);
  setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
#ifdef SO_NOSIGPIPE
  setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
  struct timeval tv = {120, 0};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}

/* Opens the data connection set up by PASV/EPSV or PORT/EPRT. */
static int data_open(ftp_sess_t *s) {
  int fd = -1;
  if(s->pasv_fd >= 0) {
    struct pollfd p = {s->pasv_fd, POLLIN, 0};
    if(poll(&p, 1, FTP_DATA_WAIT_MS) == 1) fd = accept(s->pasv_fd, 0, 0);
    close_pasv(s);
  } else if(s->have_port) {
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if(fd >= 0 && connect(fd, (struct sockaddr*)&s->port_addr, sizeof s->port_addr)) {
      close(fd);
      fd = -1;
    }
    s->have_port = 0;
  }
  if(fd >= 0) tune_data(fd);
  return fd;
}

/* Sends 150, opens the data connection; on failure replies 425. */
static int data_begin(ftp_sess_t *s, const char *what) {
  if(s->pasv_fd < 0 && !s->have_port) { reply(s, "425 Use PASV or PORT first"); return -1; }
  reply(s, "150 Opening data connection for %s", what);
  int fd = data_open(s);
  if(fd < 0) reply(s, "425 Can't open data connection");
  return fd;
}

static int pasv_listen(ftp_sess_t *s, struct sockaddr_in *out) {
  struct sockaddr_in a;
  socklen_t al = sizeof a;
  close_pasv(s);
  s->have_port = 0;
  struct in_addr ip;
  if(getsockname(s->ctrl, (struct sockaddr*)&a, &al)) return -1;
  ip = a.sin_addr;                           /* the IP the client reached us on */
  memset(&a, 0, sizeof a);                   /* listen on any IP, any free port (as ftpsrv) */
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_ANY);
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if(fd < 0) return -1;
  if(bind(fd, (struct sockaddr*)&a, sizeof a) || listen(fd, 1)) { close(fd); return -1; }
  al = sizeof a;
  if(getsockname(fd, (struct sockaddr*)&a, &al)) { close(fd); return -1; }
  s->pasv_fd = fd;
  a.sin_addr = ip;
  *out = a;
  return 0;
}

/* ------------------------------------------------------------------ */
/* listings                                                            */
/* ------------------------------------------------------------------ */

static void fmt_mode(mode_t m, char *o) {
  o[0] = S_ISDIR(m) ? 'd' : S_ISLNK(m) ? 'l' : '-';
  const char *rwx = "rwxrwxrwx";
  for(int i = 0; i < 9; i++) o[i + 1] = (m & (0400 >> i)) ? rwx[i] : '-';
  o[10] = 0;
}

static void fmt_list_line(char *buf, size_t cap, const char *name, const struct stat *st) {
  char mode[11], date[32];
  struct tm tm;
  time_t now = time(0), t = st->st_mtime;
  fmt_mode(st->st_mode, mode);
  localtime_r(&t, &tm);
  if(t > now - 180L * 24 * 3600 && t < now + 24 * 3600) strftime(date, sizeof date, "%b %d %H:%M", &tm);
  else strftime(date, sizeof date, "%b %d  %Y", &tm);
  snprintf(buf, cap, "%s 1 ps5 ps5 %13llu %s %s\r\n", mode,
           (unsigned long long)st->st_size, date, name);
}

static void fmt_mlsx(char *buf, size_t cap, const char *name, const struct stat *st, const char *type) {
  char date[32];
  struct tm tm;
  time_t t = st->st_mtime;
  gmtime_r(&t, &tm);
  strftime(date, sizeof date, "%Y%m%d%H%M%S", &tm);
  if(!type) type = S_ISDIR(st->st_mode) ? "dir" : "file";
  snprintf(buf, cap, "type=%s;size=%llu;modify=%s;UNIX.mode=0%o; %s\r\n", type,
           (unsigned long long)st->st_size, date, (unsigned)(st->st_mode & 07777), name);
}

enum { L_LIST, L_NLST, L_MLSD };

static void cmd_list(ftp_sess_t *s, const char *arg, int kind) {
  char path[PATH_MAX], full[PATH_MAX], line[PATH_MAX + 160];
  struct stat st;
  /* LIST -la / LIST -a path: skip ls style options */
  while(arg && arg[0] == '-') {
    while(*arg && *arg != ' ') arg++;
    while(*arg == ' ') arg++;
  }
  if(arg_path(s, arg, path, sizeof path, 0)) { close_pasv(s); return; }
  if(stat(path, &st)) { close_pasv(s); reply(s, "550 No such file or directory"); return; }

  DIR *d = 0;
  if(S_ISDIR(st.st_mode)) {
    d = opendir(path);
    if(!d) { close_pasv(s); reply(s, "550 Can't open folder: %s", strerror(errno)); return; }
  } else if(kind == L_MLSD) {
    close_pasv(s); reply(s, "501 Not a folder"); return;
  }

  int fd = data_begin(s, "folder listing");
  if(fd < 0) { if(d) closedir(d); return; }

  int err = 0;
  if(!d) {                                   /* LIST of a single file */
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    if(kind == L_NLST) snprintf(line, sizeof line, "%s\r\n", base);
    else {
      if(s->self2elf && self_is_valid(path) == 1) st.st_size = (off_t)self_get_elfsize(path);
      fmt_list_line(line, sizeof line, base, &st);
    }
    err = write_all(fd, line, strlen(line));
  } else {
    struct dirent *e;
    while(!err && (e = readdir(d))) {
      if(!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
      join(full, sizeof full, path, e->d_name);
      if(hidden(full, 0)) continue;           /* NASPkg's own folder stays hidden */
      if(kind == L_NLST) {
        snprintf(line, sizeof line, "%s\r\n", e->d_name);
      } else {
        if(stat(full, &st) && lstat(full, &st)) continue;
        if(s->self2elf && S_ISREG(st.st_mode) && self_is_valid(full) == 1) st.st_size = (off_t)self_get_elfsize(full);
        if(kind == L_MLSD) fmt_mlsx(line, sizeof line, e->d_name, &st, 0);
        else fmt_list_line(line, sizeof line, e->d_name, &st);
      }
      err = write_all(fd, line, strlen(line));
    }
    closedir(d);
  }
  close(fd);
  if(err) reply(s, "426 Connection closed; transfer aborted");
  else reply(s, "226 Transfer complete");
}

static void cmd_mlst(ftp_sess_t *s, const char *arg) {
  char path[PATH_MAX], line[PATH_MAX + 160];
  struct stat st;
  if(arg_path(s, arg, path, sizeof path, 0)) return;
  if(stat(path, &st)) { reply(s, "550 No such file or directory"); return; }
  fmt_mlsx(line, sizeof line, path, &st, 0);
  line[strlen(line) - 2] = 0;                /* reply() adds CR LF */
  reply(s, "250-Listing %s", path);
  reply(s, " %s", line);
  reply(s, "250 End");
}

/* ------------------------------------------------------------------ */
/* file transfers                                                      */
/* ------------------------------------------------------------------ */

static void cmd_retr(ftp_sess_t *s, const char *arg) {
  char path[PATH_MAX];
  struct stat st;
  long long rest = s->rest;
  s->rest = 0;
  if(arg_path(s, arg, path, sizeof path, 0)) { close_pasv(s); return; }
  int in = open(path, O_RDONLY);
  if(in < 0) { close_pasv(s); reply(s, "550 %s", strerror(errno)); return; }
  if(fstat(in, &st) || S_ISDIR(st.st_mode)) { close(in); close_pasv(s); reply(s, "550 Not a file"); return; }
  if(s->self2elf && self_is_valid(path) == 1) {
    /* SELF mode: send the decrypted ELF instead (as ftpsrv does) */
    FILE *tmp = tmpfile();
    if(!tmp) { close(in); close_pasv(s); reply(s, "550 %s", strerror(errno)); return; }
    reply(s, "150-Extracting ELF...");
    if(self_extract_elf(in, fileno(tmp))) {
      if(errno != EBADMSG) {
        int e = errno;
        fclose(tmp); close(in); close_pasv(s);
        reply(s, "550 %s", strerror(e));
        return;
      }
      reply(s, "150-Warning: ELF digest mismatch");
    }
    close(in);
    in = dup(fileno(tmp));
    fclose(tmp);
    if(in < 0 || lseek(in, 0, SEEK_SET) < 0) { if(in >= 0) close(in); close_pasv(s); reply(s, "550 %s", strerror(errno)); return; }
  }
  if(rest > 0 && lseek(in, (off_t)rest, SEEK_SET) < 0) { close(in); close_pasv(s); reply(s, "550 Bad REST offset"); return; }

  char *buf = malloc(FTP_XFER_BUF);
  if(!buf) { close(in); close_pasv(s); reply(s, "451 Out of memory"); return; }
  int fd = data_begin(s, path);
  if(fd < 0) { free(buf); close(in); return; }

  int err = 0;
  for(;;) {
    ssize_t n = read(in, buf, FTP_XFER_BUF);
    if(n < 0 && errno == EINTR) continue;
    if(n < 0) { err = 2; break; }
    if(n == 0) break;
    if(write_all(fd, buf, (size_t)n)) { err = 1; break; }
  }
  close(fd);
  close(in);
  free(buf);
  if(err == 1) reply(s, "426 Connection closed; transfer aborted");
  else if(err) reply(s, "451 Read error on the PS5");
  else reply(s, "226 Transfer complete");
}

static void cmd_stor(ftp_sess_t *s, const char *arg, int append) {
  char path[PATH_MAX];
  long long rest = s->rest;
  s->rest = 0;
  if(!arg || !*arg) { close_pasv(s); reply(s, "501 Missing file name"); return; }
  if(arg_path(s, arg, path, sizeof path, 0)) { close_pasv(s); return; }
  int flags = O_WRONLY | O_CREAT;
  if(append) flags |= O_APPEND;
  else if(rest <= 0) flags |= O_TRUNC;
  int out = open(path, flags, 0777);
  if(out < 0) { close_pasv(s); reply(s, "550 %s", strerror(errno)); return; }
  if(!append && rest > 0 && lseek(out, (off_t)rest, SEEK_SET) < 0) {
    close(out); close_pasv(s); reply(s, "550 Bad REST offset"); return;
  }

  char *buf = malloc(FTP_XFER_BUF);
  if(!buf) { close(out); close_pasv(s); reply(s, "451 Out of memory"); return; }
  int fd = data_begin(s, path);
  if(fd < 0) { free(buf); close(out); return; }

  int err = 0;
  off_t end = append ? 0 : (off_t)(rest > 0 ? rest : 0);
  for(;;) {
    ssize_t n = recv(fd, buf, FTP_XFER_BUF, 0);
    if(n < 0 && errno == EINTR) continue;
    if(n < 0) { err = 1; break; }
    if(n == 0) break;
    const char *p = buf;
    while(n > 0) {
      ssize_t w = write(out, p, (size_t)n);
      if(w < 0 && errno == EINTR) continue;
      if(w <= 0) { err = 2; break; }
      p += w; n -= w; end += w;
    }
    if(err) break;
  }
  close(fd);
  if(!err && !append && rest > 0 && ftruncate(out, end)) err = 2;
  if(close(out) && !err) err = 2;
  free(buf);
  if(err == 1) reply(s, "426 Connection closed; transfer aborted");
  else if(err) reply(s, "452 Write error on the PS5 (disk full?)");
  else reply(s, "226 Transfer complete");
}

/* ------------------------------------------------------------------ */
/* commands                                                            */
/* ------------------------------------------------------------------ */

static int parse_port(const char *arg, struct sockaddr_in *a) {
  unsigned h1, h2, h3, h4, p1, p2;
  if(sscanf(arg, "%u,%u,%u,%u,%u,%u", &h1, &h2, &h3, &h4, &p1, &p2) != 6) return -1;
  if(h1 > 255 || h2 > 255 || h3 > 255 || h4 > 255 || p1 > 255 || p2 > 255) return -1;
  memset(a, 0, sizeof *a);
  a->sin_family = AF_INET;
  a->sin_addr.s_addr = htonl((h1 << 24) | (h2 << 16) | (h3 << 8) | h4);
  a->sin_port = htons((uint16_t)((p1 << 8) | p2));
  return 0;
}

/* EPRT |1|192.168.1.2|5000| */
static int parse_eprt(const char *arg, struct sockaddr_in *a) {
  char d = arg[0], ip[64];
  unsigned proto, port;
  char fmt[32];
  if(!d) return -1;
  snprintf(fmt, sizeof fmt, "%c%%u%c%%63[^%c]%c%%u%c", d, d, d, d, d);
  if(sscanf(arg, fmt, &proto, ip, &port) != 3 || proto != 1 || port > 65535) return -1;
  memset(a, 0, sizeof *a);
  a->sin_family = AF_INET;
  a->sin_port = htons((uint16_t)port);
  return inet_pton(AF_INET, ip, &a->sin_addr) == 1 ? 0 : -1;
}

/* Returns 1 to end the session. */
static int execute(ftp_sess_t *s, char *line) {
  if(!strncasecmp(line, "SITE ", 5)) {
    line += 5;
    while(*line == ' ') line++;
  }
  char *arg = line;
  while(*arg && *arg != ' ') arg++;
  if(*arg) *arg++ = 0;
  const char *cmd = line;
  char path[PATH_MAX], path2[PATH_MAX];
  struct stat st;

  if(!strcasecmp(cmd, "USER") || !strcasecmp(cmd, "PASS")) {
    reply(s, "230 Logged in, no password needed");
  } else if(!strcasecmp(cmd, "QUIT")) {
    reply(s, "221 Goodbye");
    return 1;
  } else if(!strcasecmp(cmd, "SYST")) {
    reply(s, "215 UNIX Type: L8");
  } else if(!strcasecmp(cmd, "FEAT")) {
    reply(s, "211-Features:");
    reply(s, " EPSV");
    reply(s, " MDTM");
    reply(s, " MLST type*;size*;modify*;UNIX.mode*;");
    reply(s, " REST STREAM");
    reply(s, " SIZE");
    reply(s, " UTF8");
    reply(s, " MTRW");
    reply(s, " SELF");
    reply(s, "211 End");
  } else if(!strcasecmp(cmd, "OPTS")) {
    reply(s, "200 OK");
  } else if(!strcasecmp(cmd, "NOOP") || !strcasecmp(cmd, "ALLO")) {
    reply(s, "200 OK");
  } else if(!strcasecmp(cmd, "AUTH") || !strcasecmp(cmd, "PBSZ") || !strcasecmp(cmd, "PROT")) {
    reply(s, "502 TLS is not supported, use plain FTP");
  } else if(!strcasecmp(cmd, "TYPE")) {
    char t = (char)(*arg & ~0x20);
    if(t == 'A' || t == 'I' || t == 'L') reply(s, "200 Type set to %c", t);
    else reply(s, "504 Unknown type");
  } else if(!strcasecmp(cmd, "MODE")) {
    if((*arg & ~0x20) == 'S') reply(s, "200 Mode set to S"); else reply(s, "504 Only stream mode");
  } else if(!strcasecmp(cmd, "STRU")) {
    if((*arg & ~0x20) == 'F') reply(s, "200 Structure set to F"); else reply(s, "504 Only file structure");
  } else if(!strcasecmp(cmd, "PWD") || !strcasecmp(cmd, "XPWD")) {
    reply(s, "257 \"%s\" is the current folder", s->cwd);
  } else if(!strcasecmp(cmd, "CWD") || !strcasecmp(cmd, "XCWD") ||
            !strcasecmp(cmd, "CDUP") || !strcasecmp(cmd, "XCUP")) {
    const char *to = (!strcasecmp(cmd, "CDUP") || !strcasecmp(cmd, "XCUP")) ? ".." : arg;
    if(arg_path(s, to, path, sizeof path, 0)) return 0;
    if(stat(path, &st) || !S_ISDIR(st.st_mode)) { reply(s, "550 No such folder"); return 0; }
    snprintf(s->cwd, sizeof s->cwd, "%s", path);
    reply(s, "250 Folder changed to %s", s->cwd);
  } else if(!strcasecmp(cmd, "PASV")) {
    struct sockaddr_in a;
    if(pasv_listen(s, &a)) { reply(s, "425 Can't open passive port"); return 0; }
    uint32_t ip = ntohl(a.sin_addr.s_addr);
    uint16_t port = ntohs(a.sin_port);
    reply(s, "227 Entering Passive Mode (%u,%u,%u,%u,%u,%u)", (ip >> 24) & 255, (ip >> 16) & 255,
          (ip >> 8) & 255, ip & 255, port >> 8, port & 255);
  } else if(!strcasecmp(cmd, "EPSV")) {
    struct sockaddr_in a;
    if(!strcasecmp(arg, "ALL")) { reply(s, "200 OK"); return 0; }
    if(pasv_listen(s, &a)) { reply(s, "425 Can't open passive port"); return 0; }
    reply(s, "229 Entering Extended Passive Mode (|||%u|)", ntohs(a.sin_port));
  } else if(!strcasecmp(cmd, "PORT") || !strcasecmp(cmd, "EPRT")) {
    int bad = cmd[0] == 'P' || cmd[0] == 'p' ? parse_port(arg, &s->port_addr)
                                             : parse_eprt(arg, &s->port_addr);
    if(bad) { reply(s, "501 Bad address"); return 0; }
    close_pasv(s);
    s->have_port = 1;
    reply(s, "200 PORT command successful");
  } else if(!strcasecmp(cmd, "LIST")) {
    cmd_list(s, arg, L_LIST);
  } else if(!strcasecmp(cmd, "NLST")) {
    cmd_list(s, arg, L_NLST);
  } else if(!strcasecmp(cmd, "MLSD")) {
    cmd_list(s, arg, L_MLSD);
  } else if(!strcasecmp(cmd, "MLST")) {
    cmd_mlst(s, arg);
  } else if(!strcasecmp(cmd, "RETR")) {
    cmd_retr(s, arg);
  } else if(!strcasecmp(cmd, "STOR")) {
    cmd_stor(s, arg, 0);
  } else if(!strcasecmp(cmd, "APPE")) {
    cmd_stor(s, arg, 1);
  } else if(!strcasecmp(cmd, "REST")) {
    char *end;
    long long off = strtoll(arg, &end, 10);
    if(end == arg || off < 0) { reply(s, "501 Bad offset"); return 0; }
    s->rest = off;
    reply(s, "350 Restarting at %lld", off);
  } else if(!strcasecmp(cmd, "SIZE")) {
    if(arg_path(s, arg, path, sizeof path, 0)) return 0;
    if(stat(path, &st) || S_ISDIR(st.st_mode)) { reply(s, "550 Not a file"); return 0; }
    if(s->self2elf) { size_t es = self_get_elfsize(path); if(es && es != (size_t)-1) st.st_size = (off_t)es; }
    reply(s, "213 %llu", (unsigned long long)st.st_size);
  } else if(!strcasecmp(cmd, "MDTM")) {
    char date[32];
    struct tm tm;
    if(arg_path(s, arg, path, sizeof path, 0)) return 0;
    if(stat(path, &st)) { reply(s, "550 No such file"); return 0; }
    time_t t = st.st_mtime;
    gmtime_r(&t, &tm);
    strftime(date, sizeof date, "%Y%m%d%H%M%S", &tm);
    reply(s, "213 %s", date);
  } else if(!strcasecmp(cmd, "MKD") || !strcasecmp(cmd, "XMKD")) {
    if(!*arg) { reply(s, "501 Missing folder name"); return 0; }
    if(arg_path(s, arg, path, sizeof path, 0)) return 0;
    if(mkdir(path, 0777)) { reply(s, "550 %s", strerror(errno)); return 0; }
    reply(s, "257 \"%s\" created", path);
  } else if(!strcasecmp(cmd, "RMD") || !strcasecmp(cmd, "XRMD")) {
    if(!*arg) { reply(s, "501 Missing folder name"); return 0; }
    if(arg_path(s, arg, path, sizeof path, 1)) return 0;
    if(top_level(path)) { reply(s, "550 Top level folders can't be deleted"); return 0; }
    if(rmdir(path)) { reply(s, "550 %s", strerror(errno)); return 0; }
    reply(s, "250 Folder deleted");
  } else if(!strcasecmp(cmd, "DELE")) {
    if(!*arg) { reply(s, "501 Missing file name"); return 0; }
    if(arg_path(s, arg, path, sizeof path, 1)) return 0;
    if(lstat(path, &st)) { reply(s, "550 No such file"); return 0; }
    if(S_ISDIR(st.st_mode)) { reply(s, "550 That is a folder, use RMD"); return 0; }
    if(unlink(path)) { reply(s, "550 %s", strerror(errno)); return 0; }
    reply(s, "250 File deleted");
  } else if(!strcasecmp(cmd, "RNFR")) {
    if(!*arg) { reply(s, "501 Missing name"); return 0; }
    if(arg_path(s, arg, path, sizeof path, 1)) return 0;
    if(top_level(path)) { reply(s, "550 Top level folders can't be renamed"); return 0; }
    if(lstat(path, &st)) { reply(s, "550 No such file or folder"); return 0; }
    snprintf(s->rnfr, sizeof s->rnfr, "%s", path);
    reply(s, "350 Ready for the new name");
  } else if(!strcasecmp(cmd, "RNTO")) {
    if(!s->rnfr[0]) { reply(s, "503 Send RNFR first"); return 0; }
    snprintf(path, sizeof path, "%s", s->rnfr);
    s->rnfr[0] = 0;
    if(!*arg) { reply(s, "501 Missing name"); return 0; }
    if(arg_path(s, arg, path2, sizeof path2, 0)) return 0;
    if(rename(path, path2)) { reply(s, "550 %s", strerror(errno)); return 0; }
    reply(s, "250 Renamed");
  } else if(!strcasecmp(cmd, "CHMOD")) {
    /* SITE CHMOD 755 path */
    char *end;
    unsigned long mode = strtoul(arg, &end, 8);
    while(*end == ' ') end++;
    if(end == arg || !*end) { reply(s, "501 Usage: SITE CHMOD <mode> <path>"); return 0; }
    if(arg_path(s, end, path, sizeof path, 0)) return 0;
    if(chmod(path, (mode_t)(mode & 07777))) { reply(s, "550 %s", strerror(errno)); return 0; }
    reply(s, "200 Permissions changed");
  } else if(!strcasecmp(cmd, "MTRW")) {
    const char *failed = "";
    if(ftp_ps5_mtrw(&failed)) { reply(s, "550 Can't remount %s: %s", failed, strerror(errno)); return 0; }
    reply(s, "200-/preinst remounted");
    reply(s, "200-/system remounted");
    reply(s, "200 /system_ex remounted");
  } else if(!strcasecmp(cmd, "SELF")) {
    s->self2elf = !s->self2elf;
    reply(s, "226 SELF transfer mode %s", s->self2elf ? "enabled" : "disabled");
  } else if(!strcasecmp(cmd, "ABOR")) {
    close_pasv(s);
    reply(s, "226 Nothing to abort");
  } else if(!strcasecmp(cmd, "STAT") && !*arg) {
    reply(s, "211 NASPkg FTP server, current folder %s", s->cwd);
  } else if(!strcasecmp(cmd, "HELP")) {
    reply(s, "214 NASPkg FTP: no login needed. Commands: USER PASS CWD CDUP PWD LIST NLST MLSD MLST "
             "RETR STOR APPE REST SIZE MDTM MKD RMD DELE RNFR RNTO PASV EPSV PORT EPRT TYPE QUIT, "
             "SITE CHMOD <mode> <path>, SITE MTRW (remount /system writable), SITE SELF (toggle SELF to ELF)");
  } else {
    reply(s, "502 Command not implemented");
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* server                                                              */
/* ------------------------------------------------------------------ */

static void *client_thread(void *arg) {
  ftp_sess_t *s = arg;
  s->pasv_fd = -1;
  s->self2elf = 1;
  strcpy(s->cwd, "/");
  reply(s, "220 NASPkg FTP server ready, no login needed");
  while(read_line(s) >= 0) {
    if(!s->line[0]) continue;
    if(execute(s, s->line)) break;
  }
  close_pasv(s);
  close(s->ctrl);
  free(s);
  pthread_mutex_lock(&g_lock);
  g_clients--;
  pthread_mutex_unlock(&g_lock);
  return 0;
}

static uint16_t g_port;

static int open_listener(uint16_t port) {
  struct sockaddr_in a;
  int one = 1;
  int srv = socket(AF_INET, SOCK_STREAM, 0);
  if(srv < 0) return -1;
  setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  memset(&a, 0, sizeof a);
  a.sin_family = AF_INET;
  a.sin_port = htons(port);
  a.sin_addr.s_addr = htonl(INADDR_ANY);
  if(bind(srv, (struct sockaddr*)&a, sizeof a) || listen(srv, 16)) { close(srv); return -1; }
  return srv;
}

static void *accept_thread(void *arg) {
  int srv = (int)(intptr_t)arg, one = 1, fails = 0;
  for(;;) {
    int fd = accept(srv, 0, 0);
    if(fd < 0) {
      if(errno == EINTR || errno == ECONNABORTED) continue;
      /* The listening socket can stop working after rest mode or a network
         change. Like ftpsrv, start a new one (every 3 s until it works). */
      if(++fails < 5) { usleep(100000); continue; }
      close(srv);
      while((srv = open_listener(g_port)) < 0) sleep(3);
      fails = 0;
      continue;
    }
    fails = 0;
    struct timeval tv = {FTP_IDLE_SEC, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
#ifdef SO_NOSIGPIPE
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
    pthread_mutex_lock(&g_lock);
    int busy = g_clients >= FTP_MAX_CLIENTS;
    if(!busy) g_clients++;
    pthread_mutex_unlock(&g_lock);
    if(busy) {
      static const char msg[] = "421 Too many connections, try again later\r\n";
      write_all(fd, msg, sizeof msg - 1);
      close(fd);
      continue;
    }

    ftp_sess_t *s = calloc(1, sizeof *s);
    pthread_t th;
    pthread_attr_t attr;
    int ok = 0;
    if(s) {
      s->ctrl = fd;
      pthread_attr_init(&attr);
      pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
      pthread_attr_setstacksize(&attr, 256 * 1024);
      ok = !pthread_create(&th, &attr, client_thread, s);
      pthread_attr_destroy(&attr);
    }
    if(!ok) {
      free(s);
      close(fd);
      pthread_mutex_lock(&g_lock);
      g_clients--;
      pthread_mutex_unlock(&g_lock);
    }
  }
  return 0;
}

int ftpd_start(uint16_t port, ftpd_hidden_fn hidden_fn) {
  int srv = -1;
  g_hidden = hidden_fn;
  g_port = port;
  /* An older NASPkg may still be letting go of the port: retry a little. */
  for(int i = 0; i < 20 && srv < 0; i++) {
    if(i) usleep(250000);
    srv = open_listener(port);
  }
  if(srv < 0) return -1;

  pthread_t th;
  if(pthread_create(&th, 0, accept_thread, (void*)(intptr_t)srv)) { close(srv); return -1; }
  pthread_detach(th);
  return 0;
}

int ftpd_clients(void) {
  pthread_mutex_lock(&g_lock);
  int n = g_clients;
  pthread_mutex_unlock(&g_lock);
  return n;
}
