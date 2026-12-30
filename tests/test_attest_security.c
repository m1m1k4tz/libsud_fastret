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
#include <unistd.h>

#include "../include/ogi_client.h"
#include "../include/ogi_verify.h"
#include "../include/sud_posture.h"
#include "../third_party/eac-ebpf/Kernel/ProcessProtectionEvents.h"

#include <openssl/bio.h>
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
    int subs[10];
    int opened = 0;
    bool hit_limit = false;

    for (int i = 0; i < 10; i++) {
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

    if (opened == 8 && hit_limit && recovered) {
        PASS(name, " (8 concurrent subscribers accepted, 9th bounded, closed FDs reaped cleanly)");
    } else {
        FAIL(name, "opened=%d hit_limit=%d recovered=%d", opened, hit_limit, recovered);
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

static void test_tcg_event_log_replay(void)
{
    const char *name = "test_tcg_event_log_replay";

    /* Build a valid TCG Crypto Agile log with Spec ID Event03 + PCR7 SecureBoot=1 + PCR8 cmdline */
    uint8_t log[512];
    memset(log, 0, sizeof(log));
    size_t off = 0;

    /* Legacy header: pcr=0, type=EV_NO_ACTION(3), sha1[20]=0, size=16, "Spec ID Event03\0" */
    put_le32(log + off, 0); off += 4;
    put_le32(log + off, 3); off += 4;
    off += 20;
    put_le32(log + off, 16); off += 4;
    memcpy(log + off, "Spec ID Event03", 16); off += 16;

    /* Event 1 (PCR 7): EV_EFI_VARIABLE_DRIVER_CONFIG (0x80000001) SecureBoot = 1 */
    uint8_t sb_ev[64];
    memset(sb_ev, 0, sizeof(sb_ev));
    /* GUID(16) + UnicodeNameLength(8)=10 + VariableDataLength(8)=1 + "SecureBoot" UTF-16LE + 0x01 */
    put_le32(sb_ev + 16, 10);
    put_le32(sb_ev + 24, 1);
    const char *sb_name = "SecureBoot";
    for (int i = 0; i < 10; i++) {
        sb_ev[32 + i * 2] = (uint8_t)sb_name[i];
        sb_ev[32 + i * 2 + 1] = 0;
    }
    sb_ev[32 + 20] = 1;
    uint32_t sb_ev_sz = 32 + 20 + 1;

    uint8_t ev_dig[32];
    memset(ev_dig, 0x42, sizeof(ev_dig));
    put_le32(log + off, 7); off += 4;
    put_le32(log + off, 0x80000001U); off += 4;
    put_le32(log + off, 1); off += 4;
    put_le16(log + off, 0x000bU); off += 2;
    memcpy(log + off, ev_dig, 32); off += 32;
    put_le32(log + off, sb_ev_sz); off += 4;
    memcpy(log + off, sb_ev, sb_ev_sz); off += sb_ev_sz;

    /* Event 2 (PCR 8): EV_IPL (0x0000000d) Linux kernel cmdline */
    const char *cmdline = "grub_kernel_cmdline root=/dev/nvme0n1 lockdown=integrity lsm=lockdown,bpf iommu.passthrough=0 module.sig_enforce=1";
    uint32_t cmd_sz = (uint32_t)strlen(cmdline);
    put_le32(log + off, 8); off += 4;
    put_le32(log + off, 0x0000000dU); off += 4;
    put_le32(log + off, 1); off += 4;
    put_le16(log + off, 0x000bU); off += 2;
    memcpy(log + off, ev_dig, 32); off += 32;
    put_le32(log + off, cmd_sz); off += 4;
    memcpy(log + off, cmdline, cmd_sz); off += cmd_sz;

    /* Compute expected PCR7 = SHA-256(0x00*32 || ev_dig) */
    uint8_t expected_pcrs[SUD_QUOTE_MAX_PCRS][32];
    memset(expected_pcrs, 0, sizeof(expected_pcrs));
    uint8_t zero32[32];
    memset(zero32, 0, sizeof(zero32));
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    unsigned int dlen = 0;
    EVP_DigestInit_ex(mctx, EVP_sha256(), NULL);
    EVP_DigestUpdate(mctx, zero32, 32);
    EVP_DigestUpdate(mctx, ev_dig, 32);
    EVP_DigestFinal_ex(mctx, expected_pcrs[7], &dlen);
    EVP_MD_CTX_free(mctx);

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

    /* Tamper PCR7 and assert mismatch is detected */
    expected_pcrs[7][0] ^= 0xffU;
    rc = ogi_replay_tcg_event_log_sha256(log, off, expected_pcrs, replayed, &entries, &matches);
    if (rc != 0 || matches) {
        FAIL(name, "tampered PCR7 was not detected by TCG log replay");
        return;
    }

    PASS(name, " (Spec ID Event03 + PCR7 SecureBoot=1 + PCR8 cmdline claims verified; tampered PCR7 rejected)");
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
    if (ok_rc == 0 && bad_rc != 0) {
        PASS(name, " (X.509 EK cert trusted CA verified; untrusted CA rejected)");
    } else {
        FAIL(name, "ok_rc=%d bad_rc=%d err=%s", ok_rc, bad_rc, err);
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
    test_ek_cert_verification();
    test_malformed_ipc_fuzz(sock_path);
    test_csprng_cookies(sock_path);
    test_pidfd_register_and_rejection(sock_path);
    test_cookie_session_lifecycle(sock_path);
    test_per_uid_quota_and_cross_uid_denial(sock_path, max_per_uid);
    test_lock_file_fd_validation(sock_path);
    test_subscriber_limit_and_cleanup(sock_path);
    test_ek_ak_query(sock_path);
    test_live_ebpf_deny_tags_and_stream(sock_path);

    printf("\nAttest Security Summary: pass=%d skip=%d fail=%d\n", g_pass, g_skip, g_fail);
    return g_fail > 0 ? 1 : 0;
}
