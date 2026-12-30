/*
 * src/ogi_client.c
 * SPDX-License-Identifier: MIT
 *
 * Zero-dependency MIT-licensed client SDK for sud-attestd.
 */
#define _GNU_SOURCE
#include "../include/ogi_client.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

static void encode_cookie_nonce(uint8_t nonce[32], uint64_t cookie)
{
    memset(nonce, 0, 32);
    for (int i = 0; i < 8; i++) {
        nonce[i] = (uint8_t)((cookie >> (i * 8)) & 0xffU);
    }
}

static int ogi_connect_sock(const char *sock_path)
{
    bool using_default = (!sock_path || !sock_path[0] ||
                          strcmp(sock_path, SUD_ATTEST_DEFAULT_SOCK) == 0);
    const char *path = using_default ? SUD_ATTEST_DEFAULT_SOCK : sock_path;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }

    /* Verify daemon peer UID via SO_PEERCRED */
    struct ucred peer;
    socklen_t peer_len = sizeof(peer);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &peer_len) != 0 ||
        peer_len != sizeof(peer) ||
        (using_default ? (peer.uid != 0) : (peer.uid != 0 && peer.uid != geteuid()))) {
        close(fd);
        errno = EACCES;
        return -1;
    }
    return fd;
}

static bool send_full(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
    return true;
}

static bool recv_full(int fd, void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = recv(fd, p + off, len - off, 0);
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
    return true;
}

static int ogi_simple_rpc(const char *sock_path, uint16_t op, uint32_t target_pid,
                          uint32_t flags, const uint8_t nonce[32], int pass_fd,
                          struct sud_attest_resp *resp_out)
{
    int fd = ogi_connect_sock(sock_path);
    if (fd < 0) {
        return -1;
    }

    struct sud_attest_req req;
    memset(&req, 0, sizeof(req));
    req.magic   = SUD_ATTEST_IPC_MAGIC;
    req.version = SUD_ATTEST_IPC_VERSION;
    req.op      = op;
    req.flags   = flags;
    req.pid     = target_pid;
    if (nonce) {
        memcpy(req.nonce, nonce, 32);
    }

    bool sent = false;
    if (pass_fd >= 0) {
        struct iovec iov = { .iov_base = &req, .iov_len = sizeof(req) };
        union {
            char buf[CMSG_SPACE(sizeof(int))];
            struct cmsghdr align;
        } cbuf;
        memset(&cbuf, 0, sizeof(cbuf));

        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.buf;
        msg.msg_controllen = sizeof(cbuf.buf);

        struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
        cmsg->cmsg_level = SOL_SOCKET;
        cmsg->cmsg_type  = SCM_RIGHTS;
        cmsg->cmsg_len   = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cmsg), &pass_fd, sizeof(int));

        sent = (sendmsg(fd, &msg, MSG_NOSIGNAL) == (ssize_t)sizeof(req));
    } else {
        sent = send_full(fd, &req, sizeof(req));
    }

    struct sud_attest_resp resp;
    memset(&resp, 0, sizeof(resp));
    bool got = sent && recv_full(fd, &resp, sizeof(resp));
    close(fd);

    if (!got || resp.magic != SUD_ATTEST_IPC_MAGIC || resp.version != SUD_ATTEST_IPC_VERSION) {
        return -1;
    }
    if (resp_out) {
        *resp_out = resp;
    }
    return 0;
}

uint32_t ogi_abi_version(void)
{
    return SUD_ATTEST_IPC_VERSION;
}

int ogi_register(const char *sock_path, uint32_t target_pid, uint32_t flags,
                 const uint8_t nonce[32], struct sud_attest_resp *resp_out)
{
    return ogi_simple_rpc(sock_path, SUD_ATTEST_OP_REGISTER, target_pid, flags, nonce, -1, resp_out);
}

int ogi_register_pidfd(const char *sock_path, int target_pidfd, uint32_t flags,
                       const uint8_t nonce[32], struct sud_attest_resp *resp_out)
{
    if (target_pidfd < 0) {
        errno = EBADF;
        return -1;
    }
    return ogi_simple_rpc(sock_path, SUD_ATTEST_OP_REGISTER, 0,
                          flags | SUD_ATTEST_FLAG_PIDFD, nonce, target_pidfd, resp_out);
}

int ogi_unregister(const char *sock_path, uint32_t target_pid,
                   struct sud_attest_resp *resp_out)
{
    return ogi_simple_rpc(sock_path, SUD_ATTEST_OP_UNREGISTER, target_pid, 0, NULL, -1, resp_out);
}

int ogi_unregister_pidfd(const char *sock_path, int target_pidfd,
                         struct sud_attest_resp *resp_out)
{
    if (target_pidfd < 0) {
        errno = EBADF;
        return -1;
    }
    return ogi_simple_rpc(sock_path, SUD_ATTEST_OP_UNREGISTER, 0,
                          SUD_ATTEST_FLAG_PIDFD, NULL, target_pidfd, resp_out);
}

int ogi_unregister_cookie(const char *sock_path, uint64_t cookie,
                          struct sud_attest_resp *resp_out)
{
    if (cookie == 0) {
        errno = EINVAL;
        return -1;
    }
    uint8_t cbuf[32];
    encode_cookie_nonce(cbuf, cookie);
    return ogi_simple_rpc(sock_path, SUD_ATTEST_OP_UNREGISTER, 0,
                          SUD_ATTEST_FLAG_BY_COOKIE, cbuf, -1, resp_out);
}

int ogi_status(const char *sock_path, uint32_t target_pid,
               struct sud_attest_resp *resp_out)
{
    return ogi_simple_rpc(sock_path, SUD_ATTEST_OP_STATUS, target_pid, 0, NULL, -1, resp_out);
}

int ogi_status_cookie(const char *sock_path, uint64_t cookie,
                      struct sud_attest_resp *resp_out)
{
    if (cookie == 0) {
        errno = EINVAL;
        return -1;
    }
    uint8_t cbuf[32];
    encode_cookie_nonce(cbuf, cookie);
    return ogi_simple_rpc(sock_path, SUD_ATTEST_OP_STATUS, 0,
                          SUD_ATTEST_FLAG_BY_COOKIE, cbuf, -1, resp_out);
}

int ogi_lock_file_fd(const char *sock_path, uint32_t target_pid, int file_fd,
                     struct sud_attest_resp *resp_out)
{
    if (file_fd < 0) {
        errno = EBADF;
        return -1;
    }
    return ogi_simple_rpc(sock_path, SUD_ATTEST_OP_LOCK_FILE, target_pid, 0, NULL, file_fd, resp_out);
}

int ogi_lock_file_cookie(const char *sock_path, uint64_t cookie, int file_fd,
                         struct sud_attest_resp *resp_out)
{
    if (cookie == 0 || file_fd < 0) {
        errno = (file_fd < 0) ? EBADF : EINVAL;
        return -1;
    }
    uint8_t cbuf[32];
    encode_cookie_nonce(cbuf, cookie);
    return ogi_simple_rpc(sock_path, SUD_ATTEST_OP_LOCK_FILE, 0,
                          SUD_ATTEST_FLAG_BY_COOKIE, cbuf, file_fd, resp_out);
}

int ogi_request_quote(const char *sock_path, const uint8_t nonce[32], bool include_event_log,
                      uint8_t **bundle_out, size_t *bundle_len_out,
                      struct sud_attest_resp *resp_out)
{
    if (!bundle_out || !bundle_len_out) {
        errno = EINVAL;
        return -1;
    }
    *bundle_out = NULL;
    *bundle_len_out = 0;

    int fd = ogi_connect_sock(sock_path);
    if (fd < 0) {
        return -1;
    }

    struct sud_attest_req req;
    memset(&req, 0, sizeof(req));
    req.magic   = SUD_ATTEST_IPC_MAGIC;
    req.version = SUD_ATTEST_IPC_VERSION;
    req.op      = SUD_ATTEST_OP_QUOTE;
    req.flags   = SUD_ATTEST_FLAG_QUOTE | (include_event_log ? SUD_ATTEST_FLAG_INCLUDE_LOG : 0U);
    req.pid     = (uint32_t)getpid();
    if (nonce) {
        memcpy(req.nonce, nonce, 32);
    }

    struct sud_attest_resp resp;
    memset(&resp, 0, sizeof(resp));
    if (!send_full(fd, &req, sizeof(req)) || !recv_full(fd, &resp, sizeof(resp)) ||
        resp.magic != SUD_ATTEST_IPC_MAGIC || resp.version != SUD_ATTEST_IPC_VERSION) {
        close(fd);
        return -1;
    }
    if (resp_out) {
        *resp_out = resp;
    }
    if (resp.status != SUD_ATTEST_STATUS_OK ||
        resp.quote_len < sizeof(struct sud_tpm_quote_bundle) ||
        resp.quote_len > SUD_QUOTE_MAX_BUNDLE_BYTES) {
        close(fd);
        return -1;
    }

    uint8_t *buf = malloc(resp.quote_len);
    if (!buf) {
        close(fd);
        return -1;
    }
    if (!recv_full(fd, buf, resp.quote_len)) {
        free(buf);
        close(fd);
        return -1;
    }
    close(fd);
    *bundle_out = buf;
    *bundle_len_out = resp.quote_len;
    return 0;
}

int ogi_get_ek_ak(const char *sock_path, uint8_t **blob_out, size_t *blob_len_out,
                  struct sud_attest_resp *resp_out)
{
    if (!blob_out || !blob_len_out) {
        errno = EINVAL;
        return -1;
    }
    *blob_out = NULL;
    *blob_len_out = 0;

    int fd = ogi_connect_sock(sock_path);
    if (fd < 0) {
        return -1;
    }

    struct sud_attest_req req;
    memset(&req, 0, sizeof(req));
    req.magic   = SUD_ATTEST_IPC_MAGIC;
    req.version = SUD_ATTEST_IPC_VERSION;
    req.op      = SUD_ATTEST_OP_GET_EK_AK;
    req.pid     = (uint32_t)getpid();

    struct sud_attest_resp resp;
    memset(&resp, 0, sizeof(resp));
    if (!send_full(fd, &req, sizeof(req)) || !recv_full(fd, &resp, sizeof(resp)) ||
        resp.magic != SUD_ATTEST_IPC_MAGIC || resp.version != SUD_ATTEST_IPC_VERSION) {
        close(fd);
        return -1;
    }
    if (resp_out) {
        *resp_out = resp;
    }
    if (resp.status != SUD_ATTEST_STATUS_OK ||
        resp.quote_len < sizeof(struct sud_tpm_ek_ak_info) ||
        resp.quote_len > SUD_EK_AK_MAX_BYTES) {
        close(fd);
        return -1;
    }

    uint8_t *buf = malloc(resp.quote_len);
    if (!buf) {
        close(fd);
        return -1;
    }
    if (!recv_full(fd, buf, resp.quote_len)) {
        free(buf);
        close(fd);
        return -1;
    }
    close(fd);
    *blob_out = buf;
    *blob_len_out = resp.quote_len;
    return 0;
}

int ogi_activate_credential(const char *sock_path,
                            const uint8_t *cred_blob, size_t cred_blob_len,
                            const uint8_t *enc_secret, size_t enc_secret_len,
                            struct sud_attest_resp *resp_out)
{
    if (!cred_blob || !enc_secret || cred_blob_len == 0 || enc_secret_len == 0 ||
        cred_blob_len > SUD_ACTIVATE_MAX_BYTES || enc_secret_len > SUD_ACTIVATE_MAX_BYTES) {
        errno = EINVAL;
        return -1;
    }

    int fd = ogi_connect_sock(sock_path);
    if (fd < 0) {
        return -1;
    }

    struct sud_attest_req req;
    memset(&req, 0, sizeof(req));
    req.magic   = SUD_ATTEST_IPC_MAGIC;
    req.version = SUD_ATTEST_IPC_VERSION;
    req.op      = SUD_ATTEST_OP_ACTIVATE_CRED;
    req.pid     = (uint32_t)getpid();

    struct sud_tpm_activate_req areq;
    areq.cred_blob_len  = (uint32_t)cred_blob_len;
    areq.enc_secret_len = (uint32_t)enc_secret_len;

    struct sud_attest_resp resp;
    memset(&resp, 0, sizeof(resp));
    bool ok = send_full(fd, &req, sizeof(req)) &&
              send_full(fd, &areq, sizeof(areq)) &&
              send_full(fd, cred_blob, cred_blob_len) &&
              send_full(fd, enc_secret, enc_secret_len) &&
              recv_full(fd, &resp, sizeof(resp)) &&
              resp.magic == SUD_ATTEST_IPC_MAGIC &&
              resp.version == SUD_ATTEST_IPC_VERSION;
    close(fd);
    if (!ok) {
        return -1;
    }
    if (resp_out) {
        *resp_out = resp;
    }
    return 0;
}

static int ogi_subscribe_internal(const char *sock_path, uint32_t sub_flags,
                                  uint32_t filter_pid, uint64_t cookie,
                                  struct sud_attest_resp *resp_out)
{
    int fd = ogi_connect_sock(sock_path);
    if (fd < 0) {
        return -1;
    }

    struct sud_attest_req req;
    memset(&req, 0, sizeof(req));
    req.magic   = SUD_ATTEST_IPC_MAGIC;
    req.version = SUD_ATTEST_IPC_VERSION;
    req.op      = SUD_ATTEST_OP_SUBSCRIBE;
    req.flags   = sub_flags;
    if (cookie != 0) {
        req.flags |= SUD_ATTEST_FLAG_BY_COOKIE;
        encode_cookie_nonce(req.nonce, cookie);
    } else if (filter_pid != 0) {
        req.flags |= SUD_ATTEST_FLAG_SUB_FILTER_PID;
        req.pid = filter_pid;
    }

    struct sud_attest_resp resp;
    memset(&resp, 0, sizeof(resp));
    if (!send_full(fd, &req, sizeof(req)) || !recv_full(fd, &resp, sizeof(resp)) ||
        resp.magic != SUD_ATTEST_IPC_MAGIC || resp.version != SUD_ATTEST_IPC_VERSION) {
        close(fd);
        return -1;
    }
    if (resp_out) {
        *resp_out = resp;
    }
    if (resp.status != SUD_ATTEST_STATUS_OK) {
        close(fd);
        return -1;
    }
    return fd;
}

int ogi_subscribe_pid(const char *sock_path, uint32_t sub_flags, uint32_t filter_pid,
                      struct sud_attest_resp *resp_out)
{
    return ogi_subscribe_internal(sock_path, sub_flags, filter_pid, 0, resp_out);
}

int ogi_subscribe_cookie(const char *sock_path, uint32_t sub_flags, uint64_t cookie,
                         struct sud_attest_resp *resp_out)
{
    if (cookie == 0) {
        errno = EINVAL;
        return -1;
    }
    return ogi_subscribe_internal(sock_path, sub_flags, 0, cookie, resp_out);
}

int ogi_subscribe(const char *sock_path, uint32_t sub_flags,
                  struct sud_attest_resp *resp_out)
{
    return ogi_subscribe_internal(sock_path, sub_flags, 0, 0, resp_out);
}

int ogi_recv_event(int sub_fd, int timeout_ms, struct sud_event_hdr *hdr_out,
                   void *payload_buf, size_t payload_cap)
{
    if (sub_fd < 0 || !hdr_out) {
        return -1;
    }
    struct pollfd pfd = { .fd = sub_fd, .events = POLLIN, .revents = 0 };
    int pr = poll(&pfd, 1, timeout_ms);
    if (pr == 0) {
        return 0;
    }
    if (pr < 0) {
        return -1;
    }
    if (!(pfd.revents & POLLIN)) {
        return -1;
    }

    if (!recv_full(sub_fd, hdr_out, sizeof(*hdr_out)) ||
        hdr_out->magic != SUD_EVENT_MAGIC ||
        hdr_out->payload_len > payload_cap ||
        (hdr_out->payload_len > 0 && !payload_buf)) {
        return -1;
    }
    if (hdr_out->payload_len > 0) {
        if (!recv_full(sub_fd, payload_buf, hdr_out->payload_len)) {
            return -1;
        }
    }
    return 1;
}

void ogi_close(int fd)
{
    if (fd >= 0) {
        close(fd);
    }
}

/* =========================================================================
 * High-Level Vendor Session Handle (ogi_session_t)
 * ========================================================================= */
struct ogi_session {
    char     sock_path[108];
    uint64_t cookie;
    uint32_t posture_mask;
    bool     ebpf_active;
    int      sub_fd;
};

int ogi_session_open(const char *sock_path, uint32_t target_pid, int target_pidfd,
                     uint32_t sub_flags, ogi_session_t **sess_out)
{
    if (!sess_out) {
        errno = EINVAL;
        return -1;
    }
    *sess_out = NULL;

    const char *path = (sock_path && sock_path[0]) ? sock_path : SUD_ATTEST_DEFAULT_SOCK;
    if (strlen(path) >= sizeof(((struct ogi_session *)0)->sock_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }

    struct sud_attest_resp resp;
    int rc = (target_pidfd >= 0)
                 ? ogi_register_pidfd(path, target_pidfd, 0, NULL, &resp)
                 : ogi_register(path, target_pid, 0, NULL, &resp);
    if (rc != 0 || resp.status != SUD_ATTEST_STATUS_OK || resp.cookie == 0) {
        return -1;
    }

    struct ogi_session *s = calloc(1, sizeof(*s));
    if (!s) {
        (void)ogi_unregister_cookie(path, resp.cookie, NULL);
        return -1;
    }
    snprintf(s->sock_path, sizeof(s->sock_path), "%s", path);
    s->cookie       = resp.cookie;
    s->posture_mask = resp.posture_mask;
    s->ebpf_active  = (resp.ebpf_active != 0);
    s->sub_fd       = -1;

    if (sub_flags != 0) {
        s->sub_fd = ogi_subscribe_cookie(path, sub_flags, s->cookie, NULL);
        if (s->sub_fd < 0) {
            (void)ogi_unregister_cookie(path, s->cookie, NULL);
            free(s);
            return -1;
        }
    }

    *sess_out = s;
    return 0;
}

uint64_t ogi_session_cookie(const ogi_session_t *sess)
{
    return sess ? sess->cookie : 0;
}

uint32_t ogi_session_posture_mask(const ogi_session_t *sess)
{
    return sess ? sess->posture_mask : 0;
}

bool ogi_session_ebpf_active(const ogi_session_t *sess)
{
    return sess ? sess->ebpf_active : false;
}

int ogi_session_event_fd(const ogi_session_t *sess)
{
    return sess ? sess->sub_fd : -1;
}

int ogi_session_lock_fd(ogi_session_t *sess, int file_fd)
{
    if (!sess || file_fd < 0) {
        errno = EINVAL;
        return -1;
    }
    struct sud_attest_resp resp;
    if (ogi_lock_file_cookie(sess->sock_path, sess->cookie, file_fd, &resp) != 0 ||
        resp.status != SUD_ATTEST_STATUS_OK) {
        return -1;
    }
    return 0;
}

int ogi_session_lock_path(ogi_session_t *sess, const char *path)
{
    if (!sess || !path || !path[0]) {
        errno = EINVAL;
        return -1;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    int rc = ogi_session_lock_fd(sess, fd);
    close(fd);
    return rc;
}

int ogi_session_quote(ogi_session_t *sess, const uint8_t nonce[32], bool include_event_log,
                      uint8_t **bundle_out, size_t *bundle_len_out,
                      struct sud_attest_resp *resp_out)
{
    if (!sess) {
        errno = EINVAL;
        return -1;
    }
    return ogi_request_quote(sess->sock_path, nonce, include_event_log,
                             bundle_out, bundle_len_out, resp_out);
}

int ogi_session_poll_event(ogi_session_t *sess, int timeout_ms,
                           struct sud_event_hdr *hdr_out,
                           void *payload_buf, size_t payload_cap)
{
    if (!sess || sess->sub_fd < 0) {
        return -1;
    }
    return ogi_recv_event(sess->sub_fd, timeout_ms, hdr_out, payload_buf, payload_cap);
}

void ogi_session_close(ogi_session_t *sess)
{
    if (!sess) {
        return;
    }
    if (sess->sub_fd >= 0) {
        ogi_close(sess->sub_fd);
        sess->sub_fd = -1;
    }
    if (sess->cookie != 0) {
        (void)ogi_unregister_cookie(sess->sock_path, sess->cookie, NULL);
        sess->cookie = 0;
    }
    free(sess);
}
