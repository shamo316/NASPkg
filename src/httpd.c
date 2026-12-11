/* NASPkg - small threaded HTTP/1.1 server.
   One thread per client connection, keep-alive supported so the PS5
   installer can reuse a connection (and its SMB session) for many
   Range requests.
   SPDX-License-Identifier: GPL-3.0-or-later */
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "httpd.h"
#include "util.h"

#define HDR_MAX   16384
#define BODY_FORM_MAX (64 * 1024)
#define IDLE_TIMEOUT_SEC 120

typedef struct conn {
  int fd;
  http_handler_fn handler;
  char buf[HDR_MAX + 1];
  size_t have;      /* bytes in buf */
  size_t pos;       /* start of unread data in buf */
} conn_t;

static __thread conn_t *t_conn;

static const char *status_text(int s) {
  switch(s) {
  case 200: return "OK";
  case 204: return "No Content";
  case 206: return "Partial Content";
  case 400: return "Bad Request";
  case 403: return "Forbidden";
  case 404: return "Not Found";
  case 405: return "Method Not Allowed";
  case 409: return "Conflict";
  case 413: return "Payload Too Large";
  case 416: return "Range Not Satisfiable";
  case 500: return "Internal Server Error";
  case 502: return "Bad Gateway";
  default:  return "OK";
  }
}

int http_write(http_req_t *req, const void *buf, size_t len) {
  const char *p = buf;
  while(len) {
    ssize_t n = send(req->fd, p, len, 0);
    if(n < 0) {
      if(errno == EINTR) continue;
      return -1;
    }
    p += n;
    len -= (size_t)n;
  }
  return 0;
}

/* Discard any unread request body so the next request on this
   connection parses correctly. */
static void drain_body(http_req_t *req) {
  char tmp[4096];
  if(req->body_read) return;
  while(http_read_body(req, tmp, sizeof tmp) > 0) {}
}

int http_send_head(http_req_t *req, int status, const char *ctype,
                   int64_t length, const char *extra) {
  char hdr[1024];
  int n;
  drain_body(req);
  n = snprintf(hdr, sizeof hdr,
               "HTTP/1.1 %d %s\r\n"
               "Server: NASPkg\r\n"
               "Content-Type: %s\r\n"
               "Connection: %s\r\n"
               "Cache-Control: no-store\r\n",
               status, status_text(status), ctype ? ctype : "application/octet-stream",
               req->keep_alive ? "keep-alive" : "close");
  if(length >= 0) {
    n += snprintf(hdr + n, sizeof hdr - (size_t)n, "Content-Length: %lld\r\n",
                  (long long)length);
  } else {
    req->keep_alive = 0;
  }
  if(extra) n += snprintf(hdr + n, sizeof hdr - (size_t)n, "%s", extra);
  n += snprintf(hdr + n, sizeof hdr - (size_t)n, "\r\n");
  return http_write(req, hdr, (size_t)n);
}

int http_send(http_req_t *req, int status, const char *ctype,
              const void *body, size_t len) {
  if(http_send_head(req, status, ctype, (int64_t)len, 0)) return -1;
  if(!strcmp(req->method, "HEAD")) return 0;
  return http_write(req, body, len);
}

int http_send_json(http_req_t *req, int status, const char *json) {
  return http_send(req, status, "application/json; charset=utf-8", json, strlen(json));
}

int http_send_error(http_req_t *req, int status, const char *msg) {
  strbuf_t sb;
  strbuf_init(&sb);
  strbuf_append(&sb, "{\"ok\":false,\"error\":");
  strbuf_json_str(&sb, msg);
  strbuf_append(&sb, "}");
  int r = http_send_json(req, status, sb.data ? sb.data : "{}");
  strbuf_free(&sb);
  return r;
}

const char *http_param(http_req_t *req, const char *key) {
  for(int i = 0; i < req->nparams; i++) {
    if(!strcmp(req->pkeys[i], key)) return req->pvals[i];
  }
  return 0;
}

int http_parse_range(const char *range, uint64_t size,
                     uint64_t *start, uint64_t *end) {
  unsigned long long a = 0, b = 0;
  if(!range || strncasecmp(range, "bytes=", 6)) return 0;
  const char *r = range + 6;
  while(*r == ' ') r++;
  if(*r == '-') {                       /* suffix: last N bytes */
    if(sscanf(r + 1, "%llu", &b) != 1 || b == 0) return -1;
    if(b > size) b = size;
    *start = size - b;
    *end = size - 1;
    return size ? 1 : -1;
  }
  int n = sscanf(r, "%llu-%llu", &a, &b);
  if(n < 1 || a >= size) return -1;
  if(n < 2 || b >= size) b = size - 1;
  if(b < a) return -1;
  *start = a;
  *end = b;
  return 1;
}

long http_read_body(http_req_t *req, void *buf, size_t len) {
  conn_t *c = t_conn;
  if(req->content_length == 0) {
    req->body_read = 1;
    return 0;
  }
  if(len > req->content_length) len = (size_t)req->content_length;
  size_t avail = c->have - c->pos;
  long n;
  if(avail) {
    n = (long)(avail < len ? avail : len);
    memcpy(buf, c->buf + c->pos, (size_t)n);
    c->pos += (size_t)n;
  } else {
    do { n = recv(req->fd, buf, len, 0); } while(n < 0 && errno == EINTR);
    if(n <= 0) {
      req->keep_alive = 0;
      req->content_length = 0;
      req->body_read = 1;
      return n < 0 ? -1 : 0;
    }
  }
  req->content_length -= (uint64_t)n;
  if(!req->content_length) req->body_read = 1;
  return n;
}

static void add_params(http_req_t *req, char *s) {
  while(s && *s && req->nparams < HTTP_MAX_PARAMS) {
    char *amp = strchr(s, '&');
    if(amp) *amp = 0;
    char *eq = strchr(s, '=');
    if(eq) *eq = 0;
    req->pkeys[req->nparams] = url_decode(s);
    req->pvals[req->nparams] = eq ? url_decode(eq + 1) : s + strlen(s);
    req->nparams++;
    s = amp ? amp + 1 : 0;
  }
}

/* Reads until a full header block is in c->buf. Returns header length
   (including the blank line), 0 on clean close, -1 on error. */
static long read_headers(conn_t *c) {
  /* shift unread data to the front */
  if(c->pos) {
    memmove(c->buf, c->buf + c->pos, c->have - c->pos);
    c->have -= c->pos;
    c->pos = 0;
  }
  for(;;) {
    c->buf[c->have] = 0;
    char *end = strstr(c->buf, "\r\n\r\n");
    if(end) return (long)(end - c->buf) + 4;
    if(c->have >= HDR_MAX) return -1;
    ssize_t n = recv(c->fd, c->buf + c->have, HDR_MAX - c->have, 0);
    if(n < 0 && errno == EINTR) continue;
    if(n <= 0) return c->have ? -1 : 0;
    c->have += (size_t)n;
  }
}

static void *conn_thread(void *arg) {
  conn_t *c = arg;
  smbconn_t smb;
  char *form = 0;

  memset(&smb, 0, sizeof smb);
  t_conn = c;

  for(;;) {
    long hlen = read_headers(c);
    if(hlen <= 0) break;

    http_req_t req;
    memset(&req, 0, sizeof req);
    req.fd = c->fd;
    req.smb = &smb;

    char *hdr = c->buf;
    hdr[hlen - 2] = 0;              /* terminate before final CRLF */
    c->pos = (size_t)hlen;

    /* request line */
    char *line_end = strstr(hdr, "\r\n");
    if(!line_end) break;
    *line_end = 0;
    char *sp1 = strchr(hdr, ' ');
    char *sp2 = sp1 ? strchr(sp1 + 1, ' ') : 0;
    if(!sp1 || !sp2) break;
    *sp1 = 0;
    *sp2 = 0;
    snprintf(req.method, sizeof req.method, "%s", hdr);
    req.keep_alive = strstr(sp2 + 1, "1.1") != 0;

    char *target = sp1 + 1;
    char *q = strchr(target, '?');
    if(q) *q++ = 0;
    req.raw_path = strdup(target);
    req.path = url_decode(target);

    /* headers */
    char *h = line_end + 2;
    while(h && *h) {
      char *next = strstr(h, "\r\n");
      if(next) { *next = 0; next += 2; }
      char *colon = strchr(h, ':');
      if(colon) {
        *colon = 0;
        char *v = colon + 1;
        while(*v == ' ' || *v == '\t') v++;
        if(!strcasecmp(h, "Content-Length")) req.content_length = strtoull(v, 0, 10);
        else if(!strcasecmp(h, "Range")) req.range = v;
        else if(!strcasecmp(h, "Connection")) {
          if(!strcasecmp(v, "close")) req.keep_alive = 0;
          else if(!strcasecmp(v, "keep-alive")) req.keep_alive = 1;
        }
      }
      h = next;
    }
    if(q) add_params(&req, q);

    /* application/x-www-form-urlencoded bodies on POST are parsed as
       parameters, except for uploads which stream the body. */
    if(!strcmp(req.method, "POST") && req.content_length &&
       req.content_length <= BODY_FORM_MAX && strncmp(req.path, "/api/local/upload", 17)) {
      form = malloc((size_t)req.content_length + 1);
      if(form) {
        size_t got = 0;
        long n;
        while(got < req.content_length &&
              (n = http_read_body(&req, form + got, (size_t)req.content_length - got)) > 0) {
          got += (size_t)n;
        }
        form[got] = 0;
        add_params(&req, form);
      }
    }

    c->handler(&req);
    drain_body(&req);

    free(req.raw_path);
    free(form);
    form = 0;
    if(!req.keep_alive) break;
  }

  smbconn_close(&smb);
  close(c->fd);
  free(c);
  return 0;
}

int httpd_listen(uint16_t port) {
  struct sockaddr_in addr;
  int one = 1;
  int srv = socket(AF_INET, SOCK_STREAM, 0);
  if(srv < 0) return -1;
  setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);

  memset(&addr, 0, sizeof addr);
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  if(bind(srv, (struct sockaddr*)&addr, sizeof addr) || listen(srv, 32)) {
    close(srv);
    return -1;
  }
  return srv;
}

void httpd_run(int srv, http_handler_fn handler) {
  int one = 1;
  for(;;) {
    int fd = accept(srv, 0, 0);
    if(fd < 0) {
      if(errno == EINTR) continue;
      usleep(100000);
      continue;
    }
    struct timeval tv = {IDLE_TIMEOUT_SEC, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
#ifdef SO_NOSIGPIPE
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif

    conn_t *c = calloc(1, sizeof *c);
    pthread_t th;
    pthread_attr_t attr;
    if(!c) { close(fd); continue; }
    c->fd = fd;
    c->handler = handler;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 512 * 1024);
    if(pthread_create(&th, &attr, conn_thread, c)) {
      close(fd);
      free(c);
    }
    pthread_attr_destroy(&attr);
  }
}
