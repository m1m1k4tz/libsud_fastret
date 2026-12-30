/*
 * tests/test_attest_security.c
 * SPDX-License-Identifier: MIT
 *
 * Dedicated C security audit suite for sud-attestd and libogi_client:
 *   1. Malformed IPC magic, version, unknown opcode, and truncated frames
 *   2. CSPRNG cookie entropy & uniqueness (non-zero, non-sequential)
 *   3. Per-UID slot-exhaustion DoS defense (--max-per-uid enforcement)
 *   4. Cross-UID / PID-1 unauthorized registration & unregister denial
 *   5. DenyTags SCM_RIGHTS FD validation (rejects missing FD, non-regular FD, unowned PID)
 *   6. Live eac-ebpf DenyTags -ETXTBSY write blocking + vendor event stream delivery (when eBPF active)
 *   7. Multi-subscriber limit + clean disconnect reaping
 *   8. sud_collect_posture() self-consistency check
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../include/ogi_client.h"
#include "../include/ogi_verify.h"
#include "../include/sud_posture.h"
#include "../third_party/eac-ebpf/Kernel/ProcessProtectionEvents.h"

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif

static int g_pass;
static int g_skip;
static int g_fail;

#define PASS(name, fmt, ...) do { \
    g_pass++; \
    printf("[PASS] %s" fmt "\n", (name), ##__VA_ARGS__); \
} while (0)

#define SKIP(name, fmt, ...) do { \
    g_skip++; \
    printf("[SKIP] %s: " fmt "\n", (name), ##__VA_ARGS__); \
} while (0)

#define FAIL(name, fmt, ...) do { \
    g_fail++; \
    fprintf(stderr, "[FAIL] %s: " fmt "\n", (name), ##__VA_ARGS__); \
} while (0)

static int raw_connect(const char *sock_path)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void test_malformed_ipc_fuzz(const char *sock_path)
{
    const char *name = "test_malformed_ipc_fuzz";
    bool ok = true;

    /* 1. Bad magic */
    struct sud_attest_req req;
    struct sud_attest_resp resp;
    memset(&req, 0, sizeof(req));
    req.magic = 0xDEADBEEFU;
    req.version = SUD_ATTEST_IPC_VERSION;
    req.op = SUD_ATTEST_OP_STATUS;
    int fd = raw_connect(sock_path);
    if (fd < 0 || send(fd, &req, sizeof(req), MSG_NOSIGNAL) != (ssize_t)sizeof(req) ||
        recv(fd, &resp, sizeof(resp), 0) != (ssize_t)sizeof(resp) ||
        resp.status != SUD_ATTEST_STATUS_BAD_REQ) {
        ok = false;
    }
    if (fd >= 0) close(fd);

    /* 2. Bad version */
    memset(&req, 0, sizeof(req));
    req.magic = SUD_ATTEST_IPC_MAGIC;
    req.version = 99U;
    req.op = SUD_ATTEST_OP_STATUS;
    fd = raw_connect(sock_path);
    if (fd < 0 || send(fd, &req, sizeof(req), MSG_NOSIGNAL) != (ssize_t)sizeof(req) ||
        recv(fd, &resp, sizeof(resp), 0) != (ssize_t)sizeof(resp) ||
        resp.status != SUD_ATTEST_STATUS_BAD_REQ) {
        ok = false;
    }
    if (fd >= 0) close(fd);

    /* 3. Unknown opcode */
    memset(&req, 0, sizeof(req));
    req.magic = SUD_ATTEST_IPC_MAGIC;
    req.version = SUD_ATTEST_IPC_VERSION;
    req.op = 0xFFFFU;
    fd = raw_connect(sock_path);
    if (fd < 0 || send(fd, &req, sizeof(req), MSG_NOSIGNAL) != (ssize_t)sizeof(req) ||
        recv(fd, &resp, sizeof(resp), 0) != (ssize_t)sizeof(resp) ||
        resp.status != SUD_ATTEST_STATUS_BAD_REQ) {
        ok = false;
    }
    if (fd >= 0) close(fd);

    /* 4. Truncated frame must not hang or crash daemon */
    fd = raw_connect(sock_path);
    if (fd >= 0) {
        uint8_t tiny[7] = { 1, 2, 3, 4, 5, 6, 7 };
        (void)send(fd, tiny, sizeof(tiny), MSG_NOSIGNAL);
        close(fd);
    }

    /* Verify daemon is still healthy after malformed traffic */
    if (ogi_status(sock_path, 0, &resp) != 0 || resp.status != SUD_ATTEST_STATUS_OK) {
        ok = false;
    }

    if (ok) PASS(name, " (bad magic, bad version, unknown op, & truncated frame rejected; daemon healthy)");
    else    FAIL(name, "malformed IPC fuzz failed");
}

static void test_csprng_cookies(const char *sock_path)
{
    const char *name = "test_csprng_cookies";
    uint64_t cookies[4] = { 0 };
    bool ok = true;

    for (int i = 0; i < 4; i++) {
        struct sud_attest_resp r;
        if (ogi_register(sock_path, 0, 0, NULL, &r) != 0 || r.status != SUD_ATTEST_STATUS_OK ||
            r.cookie == 0 || (uint32_t)r.cookie == 0) {
            ok = false;
            break;
        }
        cookies[i] = r.cookie;
        if (ogi_unregister(sock_path, 0, &r) != 0 || r.status != SUD_ATTEST_STATUS_OK) {
            ok = false;
            break;
        }
    }

    for (int i = 0; i < 4 && ok; i++) {
        for (int j = i + 1; j < 4; j++) {
            if (cookies[i] == cookies[j] ||
                (cookies[j] - cookies[i]) == 1ULL) {
                ok = false;
            }
        }
    }

    if (ok) PASS(name, " (4 CSPRNG cookies non-zero, unique, and non-sequential)");
    else    FAIL(name, "cookie entropy/uniqueness check failed");
}

static void test_per_uid_quota_and_cross_uid_denial(const char *sock_path, int max_per_uid)
{
    const char *name = "test_per_uid_quota_and_cross_uid_denial";
    if (geteuid() == 0) {
        SKIP(name, "running as root (uid 0 is exempt from non-root per-UID quota & PID-1 denial)");
        return;
    }

    bool ok = true;
    /* 1. Attempting to register or unregister PID 1 (root) must return DENIED */
    struct sud_attest_resp r;
    if (ogi_register(sock_path, 1U, 0, NULL, &r) != 0 || r.status != SUD_ATTEST_STATUS_DENIED) {
        FAIL(name, "register(pid=1) returned status=%u, expected DENIED", r.status);
        ok = false;
    }
    if (ogi_unregister(sock_path, 1U, &r) != 0 || r.status != SUD_ATTEST_STATUS_DENIED) {
        FAIL(name, "unregister(pid=1) returned status=%u, expected DENIED", r.status);
        ok = false;
    }

    /* 2. Spawn max_per_uid + 1 same-UID children; last registration must hit LIMIT */
    int total = max_per_uid + 1;
    pid_t kids[16] = {0};
    if (total > 16) total = 16;
    for (int i = 0; i < total; i++) {
        kids[i] = fork();
        if (kids[i] == 0) {
            for (;;) pause();
        }
    }

    for (int i = 0; i < max_per_uid; i++) {
        if (ogi_register(sock_path, (uint32_t)kids[i], 0, NULL, &r) != 0 ||
            r.status != SUD_ATTEST_STATUS_OK) {
            FAIL(name, "child %d registration failed (status=%u)", i, r.status);
            ok = false;
        }
    }
    if (ogi_register(sock_path, (uint32_t)kids[max_per_uid], 0, NULL, &r) != 0 ||
        r.status != SUD_ATTEST_STATUS_LIMIT) {
        FAIL(name, "quota overflow child returned status=%u, expected LIMIT", r.status);
        ok = false;
    }

    for (int i = 0; i < total; i++) {
        kill(kids[i], SIGKILL);
        waitpid(kids[i], NULL, 0);
    }
    usleep(150000); /* Let daemon reap pidfds */

    if (ok) PASS(name, " (PID-1 denied; non-root quota capped at %d slots cleanly)", max_per_uid);
}

static void test_lock_file_fd_validation(const char *sock_path)
{
    const char *name = "test_lock_file_fd_validation";
    struct sud_attest_resp r;
    bool ok = true;

    /* 1. LOCK_FILE without SCM_RIGHTS FD -> BAD_REQ */
    int fd = raw_connect(sock_path);
    struct sud_attest_req req;
    memset(&req, 0, sizeof(req));
    req.magic = SUD_ATTEST_IPC_MAGIC;
    req.version = SUD_ATTEST_IPC_VERSION;
    req.op = SUD_ATTEST_OP_LOCK_FILE;
    req.pid = (uint32_t)getpid();
    if (fd < 0 || send(fd, &req, sizeof(req), MSG_NOSIGNAL) != (ssize_t)sizeof(req) ||
        recv(fd, &r, sizeof(r), 0) != (ssize_t)sizeof(r) ||
        r.status != SUD_ATTEST_STATUS_BAD_REQ) {
        ok = false;
    }
    if (fd >= 0) close(fd);

    /* 2. Register self, then send a non-regular FD (pipe) -> BAD_REQ */
    if (ogi_register(sock_path, 0, 0, NULL, &r) != 0 || r.status != SUD_ATTEST_STATUS_OK) {
        FAIL(name, "ogi_register failed");
        return;
    }
    int pfd[2];
    if (pipe(pfd) == 0) {
        if (ogi_lock_file_fd(sock_path, 0, pfd[0], &r) != 0 ||
            r.status != SUD_ATTEST_STATUS_BAD_REQ) {
            ok = false;
        }
        close(pfd[0]);
        close(pfd[1]);
    }

    /* 3. Valid regular file FD -> OK */
    char tmp_path[] = "/tmp/ogi-lock-test.XXXXXX";
    int tfd = mkstemp(tmp_path);
    if (tfd >= 0) {
        if (write(tfd, "ogi-test", 8) != 8) ok = false;
        if (ogi_lock_file_fd(sock_path, 0, tfd, &r) != 0 ||
            r.status != SUD_ATTEST_STATUS_OK) {
            ok = false;
        }
        close(tfd);
        unlink(tmp_path);
    } else {
        ok = false;
    }

    (void)ogi_unregister(sock_path, 0, NULL);

    if (ok) PASS(name, " (missing FD & non-regular pipe rejected; regular file FD accepted)");
    else    FAIL(name, "LOCK_FILE FD validation failed");
}

static void test_subscriber_limit_and_cleanup(const char *sock_path)
{
    const char *name = "test_subscriber_limit_and_cleanup";
    int expected_limit = (geteuid() == 0) ? 16 : 8;
    int subs[20];
    int opened = 0;
    bool hit_limit = false;

    for (int i = 0; i < expected_limit + 2; i++) {
        struct sud_attest_resp r;
        int sfd = ogi_subscribe(sock_path, SUD_ATTEST_FLAG_SUB_DENIALS, &r);
        if (sfd >= 0) {
            subs[opened++] = sfd;
        } else {
            hit_limit = true;
            break;
        }
    }

    for (int i = 0; i < opened; i++) {
        ogi_close(subs[i]);
    }
    usleep(150000); /* Allow daemon poll() to reap closed subscribers */

    /* Re-subscribing after cleanup must succeed again */
    struct sud_attest_resp r2;
    int sfd2 = ogi_subscribe(sock_path, SUD_ATTEST_FLAG_SUB_DENIALS, &r2);
    bool recovered = (sfd2 >= 0);
    if (sfd2 >= 0) ogi_close(sfd2);

    if (opened == expected_limit && hit_limit && recovered) {
        PASS(name, " (%d concurrent subscribers accepted, %dth bounded, closed FDs reaped cleanly)",
             expected_limit, expected_limit + 1);
    } else {
        FAIL(name, "opened=%d expected=%d hit_limit=%d recovered=%d",
             opened, expected_limit, hit_limit, recovered);
    }
}

static void test_live_ebpf_deny_tags_and_stream(const char *sock_path)
{
    const char *name = "test_live_ebpf_deny_tags_and_stream";
    struct sud_attest_resp st;
    if (ogi_register(sock_path, 0, 0, NULL, &st) != 0 || st.status != SUD_ATTEST_STATUS_OK) {
        FAIL(name, "register failed");
        return;
    }
    if (!st.ebpf_active) {
        (void)ogi_unregister(sock_path, 0, NULL);
        SKIP(name, "sud-attestd running without live eBPF (--no-bpf)");
        return;
    }

    int sub_fd = ogi_subscribe(sock_path, SUD_ATTEST_FLAG_SUB_DENIALS, NULL);
    if (sub_fd < 0) {
        (void)ogi_unregister(sock_path, 0, NULL);
        FAIL(name, "ogi_subscribe failed");
        return;
    }

    char tmp_path[] = "/tmp/ogi-denytag.XXXXXX";
    int tfd = mkstemp(tmp_path);
    if (tfd < 0 || write(tfd, "protected-binary", 16) != 16) {
        if (tfd >= 0) close(tfd);
        unlink(tmp_path);
        ogi_close(sub_fd);
        (void)ogi_unregister(sock_path, 0, NULL);
        FAIL(name, "mkstemp failed");
        return;
    }

    struct sud_attest_resp lr;
    int lrc = ogi_lock_file_fd(sock_path, 0, tfd, &lr);
    close(tfd);
    if (lrc != 0 || lr.status != SUD_ATTEST_STATUS_OK) {
        unlink(tmp_path);
        ogi_close(sub_fd);
        (void)ogi_unregister(sock_path, 0, NULL);
        FAIL(name, "ogi_lock_file_fd failed (status=%u)", lr.status);
        return;
    }

    /* Attempt write open -> MUST fail with ETXTBSY and stream DENIAL type=FILE */
    errno = 0;
    int wfd = open(tmp_path, O_WRONLY | O_CLOEXEC);
    int werr = errno;
    if (wfd >= 0) close(wfd);

    /* Read streamed DenialRecord from subscriber socket */
    struct sud_event_hdr eh;
    uint8_t evbuf[512];
    bool got_file_denial = false;
    for (int tries = 0; tries < 5 && !got_file_denial; tries++) {
        int rrc = ogi_recv_event(sub_fd, 400, &eh, evbuf, sizeof(evbuf));
        if (rrc == 1 && eh.type == SUD_EVENT_TYPE_DENIAL &&
            eh.payload_len >= sizeof(struct DenialRecord)) {
            const struct DenialRecord *d = (const struct DenialRecord *)evbuf;
            if (d->Type == PROTECTION_DENIAL_TYPE_FILE && d->TargetPid == (uint32_t)getpid()) {
                got_file_denial = true;
            }
        }
    }

    ogi_close(sub_fd);
    (void)ogi_unregister(sock_path, 0, NULL);
    unlink(tmp_path);

    if (wfd < 0 && werr == ETXTBSY && got_file_denial) {
        PASS(name, " (DenyTags blocked O_WRONLY with ETXTBSY and streamed DENIAL type=FILE live)");
    } else {
        FAIL(name, "wfd=%d werr=%d got_file_denial=%d", wfd, werr, got_file_denial);
    }
}

static void test_posture_report_invariants(void)
{
    const char *name = "test_posture_report_invariants";
    struct sud_posture_report r;
    sud_collect_posture(&r);

    bool ok = (r.distro_name[0] != '\0');
    for (int i = 0; i < SUD_POSTURE_BASELINE_COUNT; i++) {
        if (!r.checks[i].id || !r.checks[i].name || !r.checks[i].detail[0]) {
            ok = false;
        }
        bool bit_set = (r.posture_mask & (1U << i)) != 0;
        if (r.checks[i].level == SUD_CHECK_PASS && !bit_set) {
            ok = false;
        }
        if (r.checks[i].level == SUD_CHECK_FAIL && bit_set) {
            ok = false;
        }
    }
    for (int i = 0; i < SUD_POSTURE_ADVISORY_COUNT; i++) {
        if (!r.advisory[i].id || !r.advisory[i].name || !r.advisory[i].detail[0]) {
            ok = false;
        }
        bool bit_set = (r.posture_mask & r.advisory[i].posture_bit) != 0;
        if (r.advisory[i].level == SUD_CHECK_PASS && !bit_set) {
            ok = false;
        }
        if (r.advisory[i].level != SUD_CHECK_PASS && bit_set) {
            ok = false;
        }
    }

    if (ok) PASS(name, " (8 baseline + 3 advisory posture checks consistent, posture_mask=0x%03x)", r.posture_mask);
    else    FAIL(name, "posture report invariants violated");
}

static void test_pidfd_register_and_rejection(const char *sock_path)
{
    const char *name = "test_pidfd_register_and_rejection";

    if (ogi_abi_version() != SUD_ATTEST_IPC_VERSION) {
        FAIL(name, "ogi_abi_version()=%u expected %u", ogi_abi_version(), SUD_ATTEST_IPC_VERSION);
        return;
    }

    int pfd = (int)syscall(SYS_pidfd_open, (pid_t)getpid(), 0U);
    if (pfd < 0) {
        SKIP(name, "pidfd_open unavailable");
        return;
    }

    struct sud_attest_resp resp;
    int rc = ogi_register_pidfd(sock_path, pfd, 0, NULL, &resp);
    if (rc != 0 || resp.status != SUD_ATTEST_STATUS_OK || resp.cookie == 0) {
        close(pfd);
        FAIL(name, "ogi_register_pidfd failed rc=%d status=%u", rc, resp.status);
        return;
    }

    /* Unregister via pidfd */
    struct sud_attest_resp uresp;
    rc = ogi_unregister_pidfd(sock_path, pfd, &uresp);
    close(pfd);
    if (rc != 0 || uresp.status != SUD_ATTEST_STATUS_OK) {
        FAIL(name, "ogi_unregister_pidfd failed rc=%d status=%u", rc, uresp.status);
        return;
    }

    /* Non-pidfd regular file passed to ogi_register_pidfd MUST be rejected with BAD_REQ */
    int bad_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (bad_fd >= 0) {
        struct sud_attest_resp bresp;
        rc = ogi_register_pidfd(sock_path, bad_fd, 0, NULL, &bresp);
        close(bad_fd);
        if (rc != 0 || bresp.status != SUD_ATTEST_STATUS_BAD_REQ) {
            FAIL(name, "non-pidfd FD was not rejected with BAD_REQ (rc=%d status=%u)", rc, bresp.status);
            return;
        }
    }

    PASS(name, " (SCM_RIGHTS pidfd register/unregister ok; non-pidfd FD rejected with BAD_REQ)");
}

static void put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
}

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static void put_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)((v >> 8) & 0xffU);
    p[1] = (uint8_t)(v & 0xffU);
}

static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 24) & 0xffU);
    p[1] = (uint8_t)((v >> 16) & 0xffU);
    p[2] = (uint8_t)((v >> 8) & 0xffU);
    p[3] = (uint8_t)(v & 0xffU);
}

static void put_be64(uint8_t *p, uint64_t v)
{
    put_be32(p, (uint32_t)(v >> 32));
    put_be32(p + 4, (uint32_t)(v & 0xffffffffU));
}

static void sha256_buf(const uint8_t *data, size_t len, uint8_t out[32])
{
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    unsigned int dlen = 0;
    EVP_DigestInit_ex(mctx, EVP_sha256(), NULL);
    if (len > 0) {
        EVP_DigestUpdate(mctx, data, len);
    }
    EVP_DigestFinal_ex(mctx, out, &dlen);
    EVP_MD_CTX_free(mctx);
}

static void extend_pcr_sha256(uint8_t pcr[32], const uint8_t dig[32])
{
    uint8_t cat[64];
    memcpy(cat, pcr, 32);
    memcpy(cat + 32, dig, 32);
    sha256_buf(cat, sizeof(cat), pcr);
}

/* EFI_GLOBAL_VARIABLE GUID: 8be4df61-93ca-11d2-aa0d-00e098032b8c */
static const uint8_t k_efi_global_guid[16] = {
    0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11,
    0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c
};

static size_t tcg_init_spec_id03(uint8_t *log)
{
    size_t off = 0;
    put_le32(log + off, 0); off += 4;
    put_le32(log + off, 3); off += 4;
    memset(log + off, 0, 20); off += 20;
    put_le32(log + off, 16); off += 4;
    memcpy(log + off, "Spec ID Event03", 16); off += 16;
    return off;
}

static size_t tcg_append_event(uint8_t *log, size_t off, uint32_t pcr_idx,
                               uint32_t ev_type, const uint8_t *sha256_dig,
                               const uint8_t *ev_data, uint32_t ev_sz)
{
    put_le32(log + off, pcr_idx); off += 4;
    put_le32(log + off, ev_type); off += 4;
    if (sha256_dig) {
        put_le32(log + off, 1); off += 4;
        put_le16(log + off, 0x000bU); off += 2;
        memcpy(log + off, sha256_dig, 32); off += 32;
    } else {
        put_le32(log + off, 0); off += 4;
    }
    put_le32(log + off, ev_sz); off += 4;
    if (ev_sz > 0) {
        memcpy(log + off, ev_data, ev_sz); off += ev_sz;
    }
    return off;
}

static uint32_t build_uefi_var_event(uint8_t *out, const uint8_t guid[16],
                                     const char *ascii_name,
                                     const uint8_t *val, uint32_t val_len)
{
    size_t nlen = strlen(ascii_name);
    memset(out, 0, 32 + nlen * 2 + val_len);
    memcpy(out, guid, 16);
    put_le32(out + 16, (uint32_t)nlen);
    put_le32(out + 24, val_len);
    for (size_t i = 0; i < nlen; i++) {
        out[32 + i * 2] = (uint8_t)ascii_name[i];
        out[32 + i * 2 + 1] = 0;
    }
    if (val_len > 0) {
        memcpy(out + 32 + nlen * 2, val, val_len);
    }
    return (uint32_t)(32 + nlen * 2 + val_len);
}

static void test_tcg_event_log_replay(void)
{
    const char *name = "test_tcg_event_log_replay";

    /* Build a valid TCG Crypto Agile log with Spec ID Event03 + PCR7 SecureBoot=1 + PCR4 cmdline */
    uint8_t log[512];
    memset(log, 0, sizeof(log));
    size_t off = tcg_init_spec_id03(log);

    uint8_t sb_val = 1;
    uint8_t sb_ev[64];
    uint32_t sb_ev_sz = build_uefi_var_event(sb_ev, k_efi_global_guid, "SecureBoot", &sb_val, 1);
    uint8_t sb_dig[32];
    sha256_buf(sb_ev, sb_ev_sz, sb_dig);
    off = tcg_append_event(log, off, 7, 0x80000001U, sb_dig, sb_ev, sb_ev_sz);

    /* Quoted PCR 4 (EV_IPL) carrying Linux kernel cmdline */
    const char *cmdline = "grub_kernel_cmdline root=/dev/nvme0n1 lockdown=integrity lsm=lockdown,bpf iommu.passthrough=0 module.sig_enforce=1";
    uint32_t cmd_sz = (uint32_t)strlen(cmdline);
    uint8_t cmd_dig[32];
    sha256_buf((const uint8_t *)cmdline, cmd_sz, cmd_dig);
    off = tcg_append_event(log, off, 4, 0x0000000dU, cmd_dig, (const uint8_t *)cmdline, cmd_sz);

    uint8_t expected_pcrs[SUD_QUOTE_MAX_PCRS][32];
    memset(expected_pcrs, 0, sizeof(expected_pcrs));
    extend_pcr_sha256(expected_pcrs[7], sb_dig);
    extend_pcr_sha256(expected_pcrs[4], cmd_dig);

    uint8_t replayed[SUD_QUOTE_MAX_PCRS][32];
    uint32_t entries = 0;
    bool matches = false;
    struct ogi_tcg_boot_claims claims;
    int rc = ogi_replay_tcg_event_log_ex(log, off, expected_pcrs, replayed, &entries, &matches, &claims);
    if (rc != 0 || entries != 2 || !matches ||
        !claims.secure_boot_seen || !claims.secure_boot_enabled ||
        !claims.cmdline_seen || !claims.cmdline_lockdown ||
        !claims.cmdline_lsm_bpf || !claims.cmdline_iommu_strict || !claims.cmdline_sig_enforce) {
        FAIL(name, "TCG log replay/claims failed (rc=%d entries=%u matches=%d sb=%d/%d cmd=%d/%d/%d/%d)",
             rc, entries, matches, claims.secure_boot_seen, claims.secure_boot_enabled,
             claims.cmdline_lockdown, claims.cmdline_lsm_bpf,
             claims.cmdline_iommu_strict, claims.cmdline_sig_enforce);
        return;
    }

    /* Tamper PCR7 and assert mismatch is detected AND boot claims are wiped */
    expected_pcrs[7][0] ^= 0xffU;
    memset(&claims, 0xff, sizeof(claims));
    rc = ogi_replay_tcg_event_log_ex(log, off, expected_pcrs, replayed, &entries, &matches, &claims);
    if (rc != 0 || matches || claims.secure_boot_seen || claims.cmdline_seen) {
        FAIL(name, "tampered PCR7 was not rejected or claims were not wiped (matches=%d sb=%d cmd=%d)",
             matches, claims.secure_boot_seen, claims.cmdline_seen);
        return;
    }

    PASS(name, " (Spec ID Event03 + hash-bound PCR7 SecureBoot=1 + PCR4 cmdline verified; tampered PCR7 wipes claims)");
}

static void test_tcg_event_log_forgery_defenses(void)
{
    const char *name = "test_tcg_event_log_forgery_defenses";
    uint8_t sb_val = 1;
    uint8_t sb_ev[64];
    uint32_t sb_ev_sz = build_uefi_var_event(sb_ev, k_efi_global_guid, "SecureBoot", &sb_val, 1);
    uint8_t sb_dig[32];
    sha256_buf(sb_ev, sb_ev_sz, sb_dig);

    uint8_t log[512], replayed[SUD_QUOTE_MAX_PCRS][32], expected[SUD_QUOTE_MAX_PCRS][32];
    uint32_t entries = 0;
    bool matches = false;
    struct ogi_tcg_boot_claims claims;

    /* 1. Forged ev_data whose SHA-256 != event digest (digest still matches PCR7!) */
    uint8_t fake_dig[32];
    memset(fake_dig, 0x42, sizeof(fake_dig));
    size_t off = tcg_init_spec_id03(log);
    off = tcg_append_event(log, off, 7, 0x80000001U, fake_dig, sb_ev, sb_ev_sz);
    memset(expected, 0, sizeof(expected));
    extend_pcr_sha256(expected[7], fake_dig);
    if (ogi_replay_tcg_event_log_ex(log, off, expected, replayed, &entries, &matches, &claims) != 0 ||
        !matches || claims.secure_boot_seen) {
        FAIL(name, "unhashed forged ev_data was accepted as SecureBoot claim");
        return;
    }

    /* 2. Zero-digest (dig_count == 0) injected SecureBoot=1 event */
    off = tcg_init_spec_id03(log);
    off = tcg_append_event(log, off, 7, 0x80000001U, NULL, sb_ev, sb_ev_sz);
    memset(expected, 0, sizeof(expected));
    if (ogi_replay_tcg_event_log_ex(log, off, expected, replayed, &entries, &matches, &claims) != 0 ||
        claims.secure_boot_seen) {
        FAIL(name, "dig_count=0 injected SecureBoot event was accepted");
        return;
    }

    /* 3. Unquoted PCR 8 cmdline injection must be ignored */
    const char *good_cmd = "grub_kernel_cmdline lockdown=integrity lsm=lockdown,bpf iommu.passthrough=0 module.sig_enforce=1";
    uint8_t cmd_dig[32];
    sha256_buf((const uint8_t *)good_cmd, strlen(good_cmd), cmd_dig);
    off = tcg_init_spec_id03(log);
    off = tcg_append_event(log, off, 8, 0x0000000dU, cmd_dig, (const uint8_t *)good_cmd, (uint32_t)strlen(good_cmd));
    memset(expected, 0, sizeof(expected));
    if (ogi_replay_tcg_event_log_ex(log, off, expected, replayed, &entries, &matches, &claims) != 0 ||
        claims.cmdline_seen) {
        FAIL(name, "unquoted PCR 8 cmdline event was accepted");
        return;
    }

    /* 4. Post-EV_SEPARATOR (0x4) PCR 7 SecureBoot=1 event must be ignored */
    uint8_t sep[4] = {0, 0, 0, 0};
    uint8_t sep_dig[32];
    sha256_buf(sep, sizeof(sep), sep_dig);
    off = tcg_init_spec_id03(log);
    off = tcg_append_event(log, off, 7, 0x00000004U, sep_dig, sep, sizeof(sep));
    off = tcg_append_event(log, off, 7, 0x80000001U, sb_dig, sb_ev, sb_ev_sz);
    memset(expected, 0, sizeof(expected));
    extend_pcr_sha256(expected[7], sep_dig);
    extend_pcr_sha256(expected[7], sb_dig);
    if (ogi_replay_tcg_event_log_ex(log, off, expected, replayed, &entries, &matches, &claims) != 0 ||
        !matches || claims.secure_boot_seen) {
        FAIL(name, "post-EV_SEPARATOR PCR7 SecureBoot event was accepted");
        return;
    }

    /* 5. Wrong UEFI variable GUID on PCR 7 must be ignored */
    uint8_t zero_guid[16] = {0};
    uint8_t bad_guid_ev[64];
    uint32_t bad_guid_sz = build_uefi_var_event(bad_guid_ev, zero_guid, "SecureBoot", &sb_val, 1);
    uint8_t bad_guid_dig[32];
    sha256_buf(bad_guid_ev, bad_guid_sz, bad_guid_dig);
    off = tcg_init_spec_id03(log);
    off = tcg_append_event(log, off, 7, 0x80000001U, bad_guid_dig, bad_guid_ev, bad_guid_sz);
    memset(expected, 0, sizeof(expected));
    extend_pcr_sha256(expected[7], bad_guid_dig);
    if (ogi_replay_tcg_event_log_ex(log, off, expected, replayed, &entries, &matches, &claims) != 0 ||
        !matches || claims.secure_boot_seen) {
        FAIL(name, "wrong UEFI GUID on PCR7 was accepted");
        return;
    }

    /* 6. Last-token-wins & substring spoofing on quoted PCR 4 cmdline */
    const char *spoof_cmd =
        "grub_kernel_cmdline lockdown=integrity lockdown=none "
        "iommu.passthrough=0 iommu.passthrough=1 "
        "lsm=notbpf,apparmor module.sig_enforce=1 module.sig_enforce=0";
    sha256_buf((const uint8_t *)spoof_cmd, strlen(spoof_cmd), cmd_dig);
    off = tcg_init_spec_id03(log);
    off = tcg_append_event(log, off, 4, 0x0000000dU, cmd_dig, (const uint8_t *)spoof_cmd, (uint32_t)strlen(spoof_cmd));
    memset(expected, 0, sizeof(expected));
    extend_pcr_sha256(expected[4], cmd_dig);
    if (ogi_replay_tcg_event_log_ex(log, off, expected, replayed, &entries, &matches, &claims) != 0 ||
        !matches || !claims.cmdline_seen ||
        claims.cmdline_lockdown || claims.cmdline_lsm_bpf ||
        claims.cmdline_iommu_strict || claims.cmdline_sig_enforce) {
        FAIL(name, "cmdline spoofing/override failed (lockdown=%d lsm=%d iommu=%d sig=%d)",
             claims.cmdline_lockdown, claims.cmdline_lsm_bpf,
             claims.cmdline_iommu_strict, claims.cmdline_sig_enforce);
        return;
    }

    PASS(name, " (6 TCG forgery attacks blocked: unhashed ev_data, dig_count=0, PCR8, post-separator, bad GUID, cmdline override)");
}

static void test_ek_ak_query(const char *sock_path)
{
    const char *name = "test_ek_ak_query";
    uint8_t *blob = NULL;
    size_t blob_len = 0;
    struct sud_attest_resp resp;
    int rc = ogi_get_ek_ak(sock_path, &blob, &blob_len, &resp);
    if (rc != 0 && resp.status == SUD_ATTEST_STATUS_TPM_ERR) {
        SKIP(name, "no TPM/swtpm attached to daemon");
        return;
    }
    struct ogi_ek_ak_parsed ekak;
    if (rc != 0 || !blob || ogi_parse_ek_ak_blob(blob, blob_len, &ekak) != 0) {
        free(blob);
        FAIL(name, "ogi_get_ek_ak / parse failed rc=%d status=%u len=%zu", rc, resp.status, blob_len);
        return;
    }

    /* Live cryptographic round-trip: OpenSSL ogi_make_credential -> TPM2_ActivateCredential */
    uint8_t secret[32];
    for (int i = 0; i < 32; i++) secret[i] = (uint8_t)(0x5A ^ (i * 7));
    uint8_t cred_blob[128];
    size_t cred_blob_len = sizeof(cred_blob);
    uint8_t enc_secret[256];
    size_t enc_secret_len = sizeof(enc_secret);
    char mk_err[192] = {0};

    if (ogi_make_credential(ekak.ek_pub, ekak.ek_pub_len,
                            ekak.ak_name, ekak.ak_name_len,
                            secret, sizeof(secret),
                            cred_blob, &cred_blob_len,
                            enc_secret, &enc_secret_len,
                            mk_err, sizeof(mk_err)) != 0) {
        free(blob);
        FAIL(name, "ogi_make_credential failed: %s", mk_err);
        return;
    }

    struct sud_attest_resp act_resp;
    int arc = ogi_activate_credential(sock_path, cred_blob, cred_blob_len,
                                      enc_secret, enc_secret_len, &act_resp);
    free(blob);
    if (arc != 0 || act_resp.status != SUD_ATTEST_STATUS_OK ||
        act_resp.quote_len != sizeof(secret) ||
        memcmp(act_resp.quote_digest, secret, sizeof(secret)) != 0) {
        FAIL(name, "live ActivateCredential mismatch (arc=%d status=%u len=%u)",
             arc, act_resp.status, act_resp.quote_len);
        return;
    }

    PASS(name, " (EK=%zuB, AK_name=%zuB; live OpenSSL MakeCredential -> TPM2 ActivateCredential 32B secret verified!)",
         ekak.ek_pub_len, ekak.ak_name_len);
}

static void test_cookie_session_lifecycle(const char *sock_path)
{
    const char *name = "test_cookie_session_lifecycle";
    int pfd = (int)syscall(SYS_pidfd_open, (pid_t)getpid(), 0U);
    ogi_session_t *sess = NULL;
    int rc = ogi_session_open(sock_path, 0, pfd,
                              SUD_ATTEST_FLAG_SUB_DENIALS | SUD_ATTEST_FLAG_SUB_DROPS,
                              &sess);
    if (pfd >= 0) close(pfd);
    if (rc != 0 || !sess || ogi_session_cookie(sess) == 0 || ogi_session_event_fd(sess) < 0) {
        ogi_session_close(sess);
        FAIL(name, "ogi_session_open failed");
        return;
    }

    struct sud_attest_resp sresp;
    rc = ogi_status_cookie(sock_path, ogi_session_cookie(sess), &sresp);
    if (rc != 0 || sresp.status != SUD_ATTEST_STATUS_OK ||
        sresp.cookie != ogi_session_cookie(sess)) {
        ogi_session_close(sess);
        FAIL(name, "ogi_status_cookie failed rc=%d status=%u", rc, sresp.status);
        return;
    }

    char tmp_path[] = "/tmp/ogi-sess-XXXXXX";
    int tfd = mkstemp(tmp_path);
    if (tfd >= 0) {
        close(tfd);
        rc = ogi_session_lock_path(sess, tmp_path);
        unlink(tmp_path);
        if (rc != 0) {
            ogi_session_close(sess);
            FAIL(name, "ogi_session_lock_path (BY_COOKIE) failed");
            return;
        }
    }

    uint64_t saved_cookie = ogi_session_cookie(sess);
    ogi_session_close(sess);

    /* Confirm session was unregistered by cookie */
    struct sud_attest_resp after;
    if (ogi_status_cookie(sock_path, saved_cookie, &after) == 0 && after.cookie != 0) {
        FAIL(name, "session cookie still active after ogi_session_close()");
        return;
    }

    PASS(name, " (ogi_session_t pidfd open + BY_COOKIE status/lock_path/subscribe/close verified)");
}

static void test_ek_cert_verification(void)
{
    const char *name = "test_ek_cert_verification";
    EVP_PKEY *ca_key = EVP_RSA_gen(2048);
    EVP_PKEY *ek_key = EVP_RSA_gen(2048);
    EVP_PKEY *bad_ca_key = EVP_RSA_gen(2048);
    X509 *ca_cert = X509_new();
    X509 *ek_cert = X509_new();
    X509 *bad_ca = X509_new();
    BIO *ca_bio = BIO_new(BIO_s_mem());
    BIO *bad_bio = BIO_new(BIO_s_mem());
    unsigned char *ek_der = NULL;

    if (!ca_key || !ek_key || !bad_ca_key || !ca_cert || !ek_cert || !bad_ca || !ca_bio || !bad_bio) {
        FAIL(name, "OpenSSL allocation failed");
        goto out;
    }

    /* Self-signed test TPM Manufacturer CA (X.509v3 CA:TRUE) */
    X509_set_version(ca_cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(ca_cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(ca_cert), -3600);
    X509_gmtime_adj(X509_getm_notAfter(ca_cert), 86400);
    X509_set_pubkey(ca_cert, ca_key);
    {
        X509_NAME *cn = X509_NAME_new();
        X509_NAME_add_entry_by_txt(cn, "CN", MBSTRING_ASC,
                                   (const unsigned char *)"Test-TPM-Root-CA", -1, -1, 0);
        X509_set_subject_name(ca_cert, cn);
        X509_set_issuer_name(ca_cert, cn);
        X509_NAME_free(cn);
    }
    {
        X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, NULL, NID_basic_constraints, "critical,CA:TRUE");
        if (ext) {
            X509_add_ext(ca_cert, ext, -1);
            X509_EXTENSION_free(ext);
        }
    }
    X509_sign(ca_cert, ca_key, EVP_sha256());

    /* Unrelated untrusted CA (X.509v3 CA:TRUE) */
    X509_set_version(bad_ca, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(bad_ca), 2);
    X509_gmtime_adj(X509_getm_notBefore(bad_ca), -3600);
    X509_gmtime_adj(X509_getm_notAfter(bad_ca), 86400);
    X509_set_pubkey(bad_ca, bad_ca_key);
    {
        X509_NAME *cn = X509_NAME_new();
        X509_NAME_add_entry_by_txt(cn, "CN", MBSTRING_ASC,
                                   (const unsigned char *)"Untrusted-CA", -1, -1, 0);
        X509_set_subject_name(bad_ca, cn);
        X509_set_issuer_name(bad_ca, cn);
        X509_NAME_free(cn);
    }
    {
        X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, NULL, NID_basic_constraints, "critical,CA:TRUE");
        if (ext) {
            X509_add_ext(bad_ca, ext, -1);
            X509_EXTENSION_free(ext);
        }
    }
    X509_sign(bad_ca, bad_ca_key, EVP_sha256());

    /* Leaf EK certificate signed by Test-TPM-Root-CA */
    X509_set_version(ek_cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(ek_cert), 42);
    X509_gmtime_adj(X509_getm_notBefore(ek_cert), -3600);
    X509_gmtime_adj(X509_getm_notAfter(ek_cert), 86400);
    X509_set_pubkey(ek_cert, ek_key);
    {
        X509_NAME *cn = X509_NAME_new();
        X509_NAME_add_entry_by_txt(cn, "CN", MBSTRING_ASC,
                                   (const unsigned char *)"Test-TPM-EK", -1, -1, 0);
        X509_set_subject_name(ek_cert, cn);
        X509_NAME_free(cn);
    }
    X509_set_issuer_name(ek_cert, X509_get_subject_name(ca_cert));
    X509_sign(ek_cert, ca_key, EVP_sha256());

    int der_len = i2d_X509(ek_cert, &ek_der);
    PEM_write_bio_X509(ca_bio, ca_cert);
    PEM_write_bio_X509(bad_bio, bad_ca);
    char *ca_pem = NULL, *bad_pem = NULL;
    long ca_pem_len = BIO_get_mem_data(ca_bio, &ca_pem);
    long bad_pem_len = BIO_get_mem_data(bad_bio, &bad_pem);

    char err[192] = {0};
    int ok_rc = ogi_verify_ek_cert(ek_der, (size_t)der_len, NULL, 0,
                                   NULL, ca_pem, (size_t)ca_pem_len, err, sizeof(err));
    int bad_rc = ogi_verify_ek_cert(ek_der, (size_t)der_len, NULL, 0,
                                    NULL, bad_pem, (size_t)bad_pem_len, err, sizeof(err));

    /* Trailing DER garbage bytes MUST be rejected */
    unsigned char *trailing_der = malloc((size_t)der_len + 4);
    int trail_rc = 0;
    if (trailing_der) {
        memcpy(trailing_der, ek_der, (size_t)der_len);
        memset(trailing_der + der_len, 0xAA, 4);
        trail_rc = ogi_verify_ek_cert(trailing_der, (size_t)der_len + 4, NULL, 0,
                                      NULL, ca_pem, (size_t)ca_pem_len, err, sizeof(err));
        free(trailing_der);
    }

    /* CA:TRUE certificate passed as leaf EK cert MUST be rejected */
    unsigned char *ca_der = NULL;
    int ca_der_len = i2d_X509(ca_cert, &ca_der);
    int ca_leaf_rc = ogi_verify_ek_cert(ca_der, (size_t)ca_der_len, NULL, 0,
                                        NULL, ca_pem, (size_t)ca_pem_len, err, sizeof(err));
    OPENSSL_free(ca_der);

    if (ok_rc == 0 && bad_rc != 0 && trail_rc != 0 && ca_leaf_rc != 0) {
        PASS(name, " (X.509 EK cert trusted CA verified; untrusted CA, CA:TRUE leaf, & trailing DER rejected)");
    } else {
        FAIL(name, "ok_rc=%d bad_rc=%d trail_rc=%d ca_leaf_rc=%d err=%s",
             ok_rc, bad_rc, trail_rc, ca_leaf_rc, err);
    }

out:
    OPENSSL_free(ek_der);
    BIO_free(ca_bio);
    BIO_free(bad_bio);
    X509_free(ca_cert);
    X509_free(ek_cert);
    X509_free(bad_ca);
    EVP_PKEY_free(ca_key);
    EVP_PKEY_free(ek_key);
    EVP_PKEY_free(bad_ca_key);
}

static size_t build_signed_quote_bundle(EVP_PKEY *ak_key,
                                        const uint8_t nonce[32],
                                        uint8_t att_pcr_mask,
                                        uint32_t att_sel_count,
                                        uint8_t att_upper_pcr_byte,
                                        uint32_t hdr_pcr_mask,
                                        uint16_t hdr_pcr_count,
                                        const uint8_t pcrs[SUD_QUOTE_MAX_PCRS][32],
                                        const uint8_t *evlog, size_t evlog_len,
                                        uint8_t *out, size_t out_cap)
{
    uint8_t ak_pub[65];
    size_t ak_pub_len = sizeof(ak_pub);
    if (EVP_PKEY_get_octet_string_param(ak_key, OSSL_PKEY_PARAM_PUB_KEY,
                                        ak_pub, sizeof(ak_pub), &ak_pub_len) != 1 ||
        ak_pub_len != 65) {
        return 0;
    }

    uint8_t pcr_dig[32];
    {
        EVP_MD_CTX *mctx = EVP_MD_CTX_new();
        unsigned int dlen = 0;
        EVP_DigestInit_ex(mctx, EVP_sha256(), NULL);
        for (int p = 0; p < (int)SUD_QUOTE_MAX_PCRS; p++) {
            if (att_pcr_mask & (1U << p)) {
                EVP_DigestUpdate(mctx, pcrs[p], 32);
            }
        }
        EVP_DigestFinal_ex(mctx, pcr_dig, &dlen);
        EVP_MD_CTX_free(mctx);
    }

    /* Construct TPMS_ATTEST */
    uint8_t quoted[256];
    size_t qoff = 0;
    put_be32(quoted + qoff, 0xff544347U); qoff += 4; /* TPM2_GENERATED_VALUE */
    put_be16(quoted + qoff, 0x8018U);     qoff += 2; /* TPM2_ST_ATTEST_QUOTE */
    put_be16(quoted + qoff, 2);           qoff += 2; /* qualifiedSigner len */
    quoted[qoff++] = 0x00; quoted[qoff++] = 0x0b;
    put_be16(quoted + qoff, 32);          qoff += 2; /* extraData len */
    memcpy(quoted + qoff, nonce, 32);     qoff += 32;
    put_be64(quoted + qoff, 1000ULL);     qoff += 8; /* clock */
    put_be32(quoted + qoff, 1U);          qoff += 4; /* resetCount */
    put_be32(quoted + qoff, 2U);          qoff += 4; /* restartCount */
    quoted[qoff++] = 1;                              /* safe */
    put_be64(quoted + qoff, 0x00010002ULL); qoff += 8; /* firmwareVersion */
    put_be32(quoted + qoff, att_sel_count); qoff += 4;
    for (uint32_t i = 0; i < att_sel_count; i++) {
        put_be16(quoted + qoff, SUD_TPM_ALG_SHA256); qoff += 2;
        quoted[qoff++] = 3; /* sizeOfSelect */
        quoted[qoff++] = (i == 0) ? att_pcr_mask : 0x00;
        quoted[qoff++] = (i == 0) ? att_upper_pcr_byte : 0x00;
        quoted[qoff++] = 0x00;
    }
    put_be16(quoted + qoff, 32);          qoff += 2;
    memcpy(quoted + qoff, pcr_dig, 32);   qoff += 32;

    /* Sign quoted with ECDSA-P256-SHA256 */
    uint8_t der_sig[128];
    size_t der_sig_len = sizeof(der_sig);
    EVP_MD_CTX *sctx = EVP_MD_CTX_new();
    if (!sctx ||
        EVP_DigestSignInit(sctx, NULL, EVP_sha256(), NULL, ak_key) != 1 ||
        EVP_DigestSignUpdate(sctx, quoted, qoff) != 1 ||
        EVP_DigestSignFinal(sctx, der_sig, &der_sig_len) != 1) {
        EVP_MD_CTX_free(sctx);
        return 0;
    }
    EVP_MD_CTX_free(sctx);

    const unsigned char *sp = der_sig;
    ECDSA_SIG *esig = d2i_ECDSA_SIG(NULL, &sp, (long)der_sig_len);
    if (!esig) return 0;
    const BIGNUM *r = NULL, *s = NULL;
    ECDSA_SIG_get0(esig, &r, &s);
    uint8_t sig_r[32], sig_s[32];
    BN_bn2binpad(r, sig_r, 32);
    BN_bn2binpad(s, sig_s, 32);
    ECDSA_SIG_free(esig);

    struct sud_tpm_quote_bundle hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = SUD_QUOTE_BUNDLE_MAGIC;
    hdr.version = SUD_QUOTE_BUNDLE_VERSION;
    hdr.flags = SUD_QUOTE_FLAG_TPM2_SIGNED;
    hdr.hash_alg = SUD_TPM_ALG_SHA256;
    hdr.sig_alg = SUD_TPM_ALG_ECDSA;
    hdr.curve_id = SUD_TPM_ECC_NIST_P256;
    hdr.pcr_count = hdr_pcr_count;
    hdr.pcr_mask = hdr_pcr_mask;
    memcpy(hdr.nonce, nonce, 32);
    memcpy(hdr.pcr_values, pcrs, sizeof(hdr.pcr_values));
    hdr.ak_pub_len = 65;
    hdr.quoted_len = (uint16_t)qoff;
    hdr.sig_r_len = 32;
    hdr.sig_s_len = 32;
    hdr.event_log_len = (uint32_t)evlog_len;

    size_t total = sizeof(hdr) + 65 + qoff + 32 + 32 + evlog_len;
    if (total > out_cap) return 0;
    size_t off = 0;
    memcpy(out + off, &hdr, sizeof(hdr)); off += sizeof(hdr);
    memcpy(out + off, ak_pub, 65);        off += 65;
    memcpy(out + off, quoted, qoff);      off += qoff;
    memcpy(out + off, sig_r, 32);         off += 32;
    memcpy(out + off, sig_s, 32);         off += 32;
    if (evlog_len > 0 && evlog) {
        memcpy(out + off, evlog, evlog_len); off += evlog_len;
    }
    return off;
}

static size_t build_rsa_ek_tpm2b_public(EVP_PKEY *rsa_key, uint32_t obj_attrs,
                                        uint32_t exponent, uint8_t *out, size_t cap)
{
    BIGNUM *n = NULL;
    if (EVP_PKEY_get_bn_param(rsa_key, OSSL_PKEY_PARAM_RSA_N, &n) != 1 || !n) {
        return 0;
    }
    uint8_t mod[256];
    int mlen = BN_bn2binpad(n, mod, sizeof(mod));
    BN_free(n);
    if (mlen != 256) return 0;

    /* TPM2B_PUBLIC: size(2) + TPMT_PUBLIC */
    uint8_t pub[320];
    size_t off = 2;
    put_be16(pub + off, 0x0001U);     off += 2; /* TPM2_ALG_RSA */
    put_be16(pub + off, 0x000bU);     off += 2; /* TPM2_ALG_SHA256 */
    put_be32(pub + off, obj_attrs);   off += 4;
    put_be16(pub + off, 0);           off += 2; /* authPolicy size */
    put_be16(pub + off, 0x0006U);     off += 2; /* symmetric AES */
    put_be16(pub + off, 128);         off += 2; /* keyBits */
    put_be16(pub + off, 0x0043U);     off += 2; /* CFB */
    put_be16(pub + off, 0x0010U);     off += 2; /* scheme NULL */
    put_be16(pub + off, 2048);        off += 2; /* rsa keyBits */
    put_be32(pub + off, exponent);    off += 4; /* exponent (0 => 65537) */
    put_be16(pub + off, 256);         off += 2; /* modulus size */
    memcpy(pub + off, mod, 256);      off += 256;
    put_be16(pub, (uint16_t)(off - 2));
    if (off > cap) return 0;
    memcpy(out, pub, off);
    return off;
}

static void test_quote_pcr_mask_downgrade_and_ek_hardening(void)
{
    const char *name = "test_quote_pcr_mask_downgrade_and_ek_hardening";
    EVP_PKEY *ak_key = EVP_EC_gen("prime256v1");
    EVP_PKEY *ek_key = EVP_RSA_gen(2048);
    if (!ak_key || !ek_key) {
        EVP_PKEY_free(ak_key);
        EVP_PKEY_free(ek_key);
        FAIL(name, "OpenSSL keygen failed");
        return;
    }

    uint8_t nonce[32];
    memset(nonce, 0x33, sizeof(nonce));
    uint8_t pcrs[SUD_QUOTE_MAX_PCRS][32];
    memset(pcrs, 0, sizeof(pcrs));
    for (int i = 0; i < (int)SUD_QUOTE_MAX_PCRS; i++) {
        pcrs[i][0] = (uint8_t)(0xA0 + i);
    }

    uint8_t bundle[2048];
    struct ogi_verify_result res;

    /* 1. Valid 8-PCR quote passes */
    size_t blen = build_signed_quote_bundle(ak_key, nonce, 0xffU, 1, 0x00,
                                            0xffU, 8, pcrs, NULL, 0, bundle, sizeof(bundle));
    if (blen == 0 || ogi_verify_quote_bundle(bundle, blen, nonce, true, &res) != 0 ||
        !res.valid || !res.tpm2_signed || res.pcr_mask != 0xffU || res.pcr_count != 8) {
        FAIL(name, "baseline valid ECDSA-P256 quote failed (%s)", res.error);
        goto out;
    }

    /* 2. Header claims 0xFF (8 PCRs) while signed TPMS_ATTEST only quotes PCR 0 (0x01) -> MUST REJECT */
    blen = build_signed_quote_bundle(ak_key, nonce, 0x01U, 1, 0x00,
                                     0xffU, 8, pcrs, NULL, 0, bundle, sizeof(bundle));
    if (blen == 0 || ogi_verify_quote_bundle(bundle, blen, nonce, true, &res) == 0) {
        FAIL(name, "PCR selection downgrade (att=0x01 vs hdr=0xff) was accepted!");
        goto out;
    }

    /* 3. Partial quote (0x01) with forged unsigned PCR 7 + event log MUST zero PCR 7 & skip claims */
    {
        uint8_t sb_val = 1;
        uint8_t sb_ev[64];
        uint32_t sb_ev_sz = build_uefi_var_event(sb_ev, k_efi_global_guid, "SecureBoot", &sb_val, 1);
        uint8_t sb_dig[32];
        sha256_buf(sb_ev, sb_ev_sz, sb_dig);
        uint8_t evlog[256];
        size_t evlen = tcg_init_spec_id03(evlog);
        evlen = tcg_append_event(evlog, evlen, 7, 0x80000001U, sb_dig, sb_ev, sb_ev_sz);

        uint8_t partial_pcrs[SUD_QUOTE_MAX_PCRS][32];
        memset(partial_pcrs, 0, sizeof(partial_pcrs));
        extend_pcr_sha256(partial_pcrs[7], sb_dig);
        blen = build_signed_quote_bundle(ak_key, nonce, 0x01U, 1, 0x00,
                                         0x01U, 1, partial_pcrs, evlog, evlen, bundle, sizeof(bundle));
        uint8_t zero32[32] = {0};
        if (blen == 0 || ogi_verify_quote_bundle(bundle, blen, nonce, true, &res) != 0 ||
            memcmp(res.pcr_values[7], zero32, 32) != 0 ||
            res.event_log_matches_pcrs || res.boot_claims.secure_boot_seen) {
            FAIL(name, "partial quote exposed unsigned PCR 7 or trusted forged event log!");
            goto out;
        }
    }

    /* 4. Multi-bank sel_count=2 or upper PCR select byte != 0 -> MUST REJECT */
    blen = build_signed_quote_bundle(ak_key, nonce, 0xffU, 2, 0x00,
                                     0xffU, 8, pcrs, NULL, 0, bundle, sizeof(bundle));
    if (blen == 0 || ogi_verify_quote_bundle(bundle, blen, nonce, true, &res) == 0) {
        FAIL(name, "multi-selection TPMS_ATTEST (sel_count=2) was accepted!");
        goto out;
    }
    blen = build_signed_quote_bundle(ak_key, nonce, 0xffU, 1, 0x01,
                                     0xffU, 8, pcrs, NULL, 0, bundle, sizeof(bundle));
    if (blen == 0 || ogi_verify_quote_bundle(bundle, blen, nonce, true, &res) == 0) {
        FAIL(name, "upper PCR select byte != 0 in TPMS_ATTEST was accepted!");
        goto out;
    }

    /* 5. TPM2B_PUBLIC EK attribute, exponent, and trailing-byte hardening */
    {
        uint8_t ek_pub[350], ak_name[34], secret[32], cred[128], enc[256];
        memset(ak_name, 0x55, sizeof(ak_name));
        memset(secret, 0x77, sizeof(secret));
        char err[192] = {0};
        size_t clen = sizeof(cred), elen = sizeof(enc);

        /* Valid TCG EK attributes: fixedTPM|fixedParent|sensitiveDataOrigin|adminWithPolicy|restricted|decrypt */
        size_t pub_len = build_rsa_ek_tpm2b_public(ek_key, 0x000300B2U, 0, ek_pub, sizeof(ek_pub));
        if (pub_len == 0 ||
            ogi_make_credential(ek_pub, pub_len, ak_name, sizeof(ak_name),
                                secret, sizeof(secret), cred, &clen, enc, &elen,
                                err, sizeof(err)) != 0) {
            FAIL(name, "valid synthetic RSA EK MakeCredential failed: %s", err);
            goto out;
        }

        /* Missing TPMA_OBJECT_RESTRICTED -> MUST REJECT */
        pub_len = build_rsa_ek_tpm2b_public(ek_key, 0x000200B2U, 0, ek_pub, sizeof(ek_pub));
        clen = sizeof(cred); elen = sizeof(enc);
        if (ogi_make_credential(ek_pub, pub_len, ak_name, sizeof(ak_name),
                                secret, sizeof(secret), cred, &clen, enc, &elen,
                                err, sizeof(err)) == 0) {
            FAIL(name, "EK missing TPMA_OBJECT_RESTRICTED was accepted!");
            goto out;
        }

        /* Forbidden TPMA_OBJECT_SIGN_ENCRYPT set -> MUST REJECT */
        pub_len = build_rsa_ek_tpm2b_public(ek_key, 0x000700B2U, 0, ek_pub, sizeof(ek_pub));
        clen = sizeof(cred); elen = sizeof(enc);
        if (ogi_make_credential(ek_pub, pub_len, ak_name, sizeof(ak_name),
                                secret, sizeof(secret), cred, &clen, enc, &elen,
                                err, sizeof(err)) == 0) {
            FAIL(name, "EK with TPMA_OBJECT_SIGN_ENCRYPT was accepted!");
            goto out;
        }

        /* Even RSA exponent (2) -> MUST REJECT */
        pub_len = build_rsa_ek_tpm2b_public(ek_key, 0x000300B2U, 2, ek_pub, sizeof(ek_pub));
        clen = sizeof(cred); elen = sizeof(enc);
        if (ogi_make_credential(ek_pub, pub_len, ak_name, sizeof(ak_name),
                                secret, sizeof(secret), cred, &clen, enc, &elen,
                                err, sizeof(err)) == 0) {
            FAIL(name, "EK with even RSA exponent=2 was accepted!");
            goto out;
        }

        /* Trailing bytes appended to TPM2B_PUBLIC -> MUST REJECT */
        pub_len = build_rsa_ek_tpm2b_public(ek_key, 0x000300B2U, 0, ek_pub, sizeof(ek_pub));
        memset(ek_pub + pub_len, 0xEE, 4);
        clen = sizeof(cred); elen = sizeof(enc);
        if (ogi_make_credential(ek_pub, pub_len + 4, ak_name, sizeof(ak_name),
                                secret, sizeof(secret), cred, &clen, enc, &elen,
                                err, sizeof(err)) == 0) {
            FAIL(name, "TPM2B_PUBLIC with trailing bytes was accepted!");
            goto out;
        }
    }

    PASS(name, " (PCR mask downgrade, unsigned PCR7 log, sel_count=2, upper PCRs, & bad EK attrs/exp/trailing rejected)");

out:
    EVP_PKEY_free(ak_key);
    EVP_PKEY_free(ek_key);
}

static void test_daemon_slowloris_lock_auth_and_sub_filter(const char *sock_path)
{
    const char *name = "test_daemon_slowloris_lock_auth_and_sub_filter";
    struct sud_attest_resp r;

    /* 1. Slowloris DoS defense: connect and send 0 bytes (would hang forever without SO_RCVTIMEO);
     * another client MUST complete in <4.5s */
    int slow_fd = raw_connect(sock_path);
    if (slow_fd < 0) {
        FAIL(name, "raw_connect failed for Slowloris probe");
        return;
    }
    usleep(50000); /* Ensure daemon accepts slow_fd and enters recvmsg() */
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int st_rc = ogi_status(sock_path, 0, &r);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    close(slow_fd);
    double elapsed = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
    if (st_rc != 0 || r.status != SUD_ATTEST_STATUS_OK || elapsed > 4.5) {
        FAIL(name, "Slowloris stalled daemon (rc=%d status=%u elapsed=%.2fs)", st_rc, r.status, elapsed);
        return;
    }

    /* 2. Non-root OP_LOCK_FILE on unowned non-mapped system file (/etc/passwd) -> DENIED */
    if (ogi_register(sock_path, 0, 0, NULL, &r) != 0 || r.status != SUD_ATTEST_STATUS_OK) {
        FAIL(name, "ogi_register failed");
        return;
    }
    if (geteuid() != 0) {
        int etc_fd = open("/etc/passwd", O_RDONLY | O_CLOEXEC);
        if (etc_fd >= 0) {
            int lrc = ogi_lock_file_fd(sock_path, 0, etc_fd, &r);
            close(etc_fd);
            if (lrc != 0 || r.status != SUD_ATTEST_STATUS_DENIED) {
                (void)ogi_unregister(sock_path, 0, NULL);
                FAIL(name, "non-root LOCK_FILE(/etc/passwd) was not DENIED (lrc=%d status=%u)",
                     lrc, r.status);
                return;
            }
        }
    }

    /* 3. Per-target locked file quota: 64 owned files succeed, 65th returns LIMIT */
    char paths[65][64];
    int fds[65];
    for (int i = 0; i < 65; i++) {
        fds[i] = -1;
        paths[i][0] = '\0';
    }
    bool quota_ok = true;
    for (int i = 0; i < 65; i++) {
        snprintf(paths[i], sizeof(paths[i]), "/tmp/ogi-lquota-%d-XXXXXX", i);
        fds[i] = mkstemp(paths[i]);
        if (fds[i] < 0) {
            quota_ok = false;
            break;
        }
        int lrc = ogi_lock_file_fd(sock_path, 0, fds[i], &r);
        if (i < 64) {
            if (lrc != 0 || r.status != SUD_ATTEST_STATUS_OK) {
                FAIL(name, "lock #%d failed (lrc=%d status=%u)", i, lrc, r.status);
                quota_ok = false;
                break;
            }
        } else {
            if (lrc != 0 || r.status != SUD_ATTEST_STATUS_LIMIT) {
                FAIL(name, "65th lock returned status=%u, expected LIMIT", r.status);
                quota_ok = false;
                break;
            }
        }
    }
    for (int i = 0; i < 65; i++) {
        if (fds[i] >= 0) close(fds[i]);
        if (paths[i][0]) unlink(paths[i]);
    }
    (void)ogi_unregister(sock_path, 0, NULL);
    if (!quota_ok) return;

    /* 4. Non-root SUB_FILTER_PID targeting PID 1 -> DENIED */
    if (geteuid() != 0) {
        struct sud_attest_resp sresp;
        int sfd = ogi_subscribe_pid(sock_path, SUD_ATTEST_FLAG_SUB_DENIALS, 1U, &sresp);
        if (sfd >= 0 || sresp.status != SUD_ATTEST_STATUS_DENIED) {
            if (sfd >= 0) ogi_close(sfd);
            FAIL(name, "non-root SUB_FILTER_PID(1) was not DENIED (sfd=%d status=%u)",
                 sfd, sresp.status);
            return;
        }
    }

    PASS(name, " (Slowloris timed out in %.2fs; 64-file lock quota bounded; %s)",
         elapsed, geteuid() == 0 ? "root mode" : "/etc/passwd lock & PID-1 sub-filter DENIED");
}

int main(int argc, char **argv)
{
    const char *sock_path = SUD_ATTEST_DEFAULT_SOCK;
    int max_per_uid = 8;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--max-per-uid") == 0 && i + 1 < argc) {
            max_per_uid = atoi(argv[++i]);
        }
    }

    printf("=== OGI Attestation & Broker Security Audit Suite (sock=%s) ===\n", sock_path);
    test_posture_report_invariants();
    test_tcg_event_log_replay();
    test_tcg_event_log_forgery_defenses();
    test_ek_cert_verification();
    test_quote_pcr_mask_downgrade_and_ek_hardening();
    test_malformed_ipc_fuzz(sock_path);
    test_csprng_cookies(sock_path);
    test_pidfd_register_and_rejection(sock_path);
    test_cookie_session_lifecycle(sock_path);
    test_per_uid_quota_and_cross_uid_denial(sock_path, max_per_uid);
    test_lock_file_fd_validation(sock_path);
    test_subscriber_limit_and_cleanup(sock_path);
    test_daemon_slowloris_lock_auth_and_sub_filter(sock_path);
    test_ek_ak_query(sock_path);
    test_live_ebpf_deny_tags_and_stream(sock_path);

    printf("\nAttest Security Summary: pass=%d skip=%d fail=%d\n", g_pass, g_skip, g_fail);
    return g_fail > 0 ? 1 : 0;
}
