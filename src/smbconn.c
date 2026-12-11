/* NASPkg - SMB connections (libsmb2).
   Share enumeration follows ps5-payload-dev/websrv src/smb.c.
   SPDX-License-Identifier: GPL-3.0-or-later */
#include <poll.h>
#include <stdio.h>
#include <string.h>

#include <stdint.h>

#include "smbconn.h"

#include <smb2/libsmb2-raw.h>
#include <smb2/libsmb2-dcerpc.h>
#include <smb2/libsmb2-dcerpc-srvsvc.h>

#define NT_STATUS_LOGON_FAILURE 0xc000006du

static struct smb2_context *new_ctx(const nas_t *nas, int with_password) {
  struct smb2_context *smb2 = smb2_init_context();
  if(!smb2) return 0;
  smb2_set_security_mode(smb2, SMB2_NEGOTIATE_SIGNING_ENABLED);
  smb2_set_version(smb2, SMB2_VERSION_ANY);
  smb2_set_timeout(smb2, 15);
  if(nas->user[0]) smb2_set_user(smb2, nas->user);
  else smb2_set_user(smb2, "guest");
  if(with_password) smb2_set_password(smb2, nas->pass);
  if(nas->domain[0]) smb2_set_domain(smb2, nas->domain);
  return smb2;
}

static const char *user_of(const nas_t *nas) {
  return nas->user[0] ? nas->user : "guest";
}

int smbconn_open(smbconn_t *c, const nas_t *nas, const char *share,
                 char *err, size_t errlen) {
  memset(c, 0, sizeof *c);
  if(!(c->smb2 = new_ctx(nas, 1))) {
    snprintf(err, errlen, "out of memory");
    return -1;
  }
  if(smb2_connect_share(c->smb2, nas->host, share, user_of(nas)) < 0) {
    /* Guest shares sometimes reject an empty password but take none. */
    if(!nas->pass[0] && smb2_get_nterror(c->smb2) != NT_STATUS_LOGON_FAILURE) {
      smb2_destroy_context(c->smb2);
      if((c->smb2 = new_ctx(nas, 0)) &&
         smb2_connect_share(c->smb2, nas->host, share, user_of(nas)) >= 0) {
        goto ok;
      }
    }
    snprintf(err, errlen, "%s", c->smb2 ? smb2_get_error(c->smb2) : "connect failed");
    if(c->smb2) smb2_destroy_context(c->smb2);
    c->smb2 = 0;
    return -1;
  }
ok:
  snprintf(c->nas_id, sizeof c->nas_id, "%s", nas->id);
  snprintf(c->share, sizeof c->share, "%s", share);
  return 0;
}

void smbconn_close(smbconn_t *c) {
  if(c->smb2) {
    smb2_disconnect_share(c->smb2);
    smb2_destroy_context(c->smb2);
  }
  memset(c, 0, sizeof *c);
}

typedef struct enum_state {
  strbuf_t *sb;
  int done;
  int status;
} enum_state_t;

static void shares_cb(struct smb2_context *smb2, int status, void *data, void *priv) {
  enum_state_t *st = priv;
  struct srvsvc_NetrShareEnum_rep *rep = data;
  st->done = 1;
  st->status = status;
  if(status) return;

  int first = 1;
  strbuf_append(st->sb, "[");
  for(uint32_t i = 0; i < rep->ses.ShareInfo.Level1.EntriesRead; i++) {
    struct srvsvc_SHARE_INFO_1 *si = &rep->ses.ShareInfo.Level1.Buffer->share_info_1[i];
    const char *name = si->netname.utf8;
    /* Only disk shares; hide admin shares such as C$ and IPC$. */
    if((si->type & 3) != SHARE_TYPE_DISKTREE) continue;
    if(!name || !*name || name[strlen(name) - 1] == '$') continue;
    if(!first) strbuf_append(st->sb, ",");
    first = 0;
    strbuf_json_str(st->sb, name);
  }
  strbuf_append(st->sb, "]");
  smb2_free_data(smb2, rep);
}

int smb_list_shares(const nas_t *nas, strbuf_t *sb, char *err, size_t errlen) {
  smbconn_t c;
  enum_state_t st = {sb, 0, 0};

  if(smbconn_open(&c, nas, "IPC$", err, errlen)) return -1;
  if(smb2_share_enum_async(c.smb2, SHARE_INFO_1, shares_cb, &st)) {
    snprintf(err, errlen, "%s", smb2_get_error(c.smb2));
    smbconn_close(&c);
    return -1;
  }
  while(!st.done) {
    struct pollfd pfd = {smb2_get_fd(c.smb2), (short)smb2_which_events(c.smb2), 0};
    int r = poll(&pfd, 1, 1000);
    if(r < 0) { snprintf(err, errlen, "poll failed"); break; }
    if(smb2_service(c.smb2, pfd.revents) < 0) {
      snprintf(err, errlen, "%s", smb2_get_error(c.smb2));
      break;
    }
  }
  if(st.done && st.status) snprintf(err, errlen, "%s", smb2_get_error(c.smb2));
  smbconn_close(&c);
  return (st.done && !st.status) ? 0 : -1;
}

void smb_split_path(char *buf, char **share, char **inner) {
  char *slash = strchr(buf, '/');
  *share = buf;
  if(slash) {
    *slash = 0;
    *inner = slash + 1;
  } else {
    *inner = buf + strlen(buf);
  }
}
