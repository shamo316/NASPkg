/* NASPkg - small threaded HTTP/1.1 server.
   SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <stdint.h>
#include <stddef.h>

#include "smbconn.h"

#define HTTP_MAX_PARAMS 32

typedef struct http_req {
  int   fd;
  char  method[8];
  char *path;                    /* decoded path, no query string */
  char *raw_path;                /* path as received (still %-encoded) */
  char *range;                   /* value of Range header or NULL */
  uint64_t content_length;       /* request body size */
  int   body_read;               /* 1 once the body was consumed */
  int   keep_alive;
  int   nparams;
  char *pkeys[HTTP_MAX_PARAMS];  /* query + urlencoded form parameters */
  char *pvals[HTTP_MAX_PARAMS];
  smbconn_t *smb;                /* SMB connection cached per HTTP client */
} http_req_t;

typedef void (*http_handler_fn)(http_req_t *req);

/* Opens the listening socket. Returns the fd, or -1 if the port is busy. */
int httpd_listen(uint16_t port);
/* Serves requests on a socket from httpd_listen. Never returns. */
void httpd_run(int srv, http_handler_fn handler);

const char *http_param(http_req_t *req, const char *key);

/* Write all of buf to the socket. Returns 0 on success. */
int http_write(http_req_t *req, const void *buf, size_t len);

/* Sends status line + headers. extra may be NULL or "Name: value\r\n...". */
int http_send_head(http_req_t *req, int status, const char *ctype,
                   int64_t length, const char *extra);
int http_send(http_req_t *req, int status, const char *ctype,
              const void *body, size_t len);
int http_send_json(http_req_t *req, int status, const char *json);
/* {"ok":false,"error":msg} */
int http_send_error(http_req_t *req, int status, const char *msg);

/* Parse "bytes=a-b" against size. Returns 1 for a valid partial range,
   0 for no range, -1 for an unsatisfiable one. */
int http_parse_range(const char *range, uint64_t size,
                     uint64_t *start, uint64_t *end);

/* Read up to len bytes of the request body. Returns bytes read, 0 at end. */
long http_read_body(http_req_t *req, void *buf, size_t len);
