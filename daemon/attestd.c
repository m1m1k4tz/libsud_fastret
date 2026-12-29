#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "../include/sud_attest_ipc.h"
#include "../include/sud_posture.h"

/* Included under the MIT license option (SPDX: GPL-2.0-only OR MIT) */
#include "../third_party/eac-ebpf/Kernel/ProcessProtectionEvents.h"

#ifdef HAVE_EAC_EBPF
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/bpf.h>
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wsign-compare"
#pragma GCC diagnostic ignored "-Wunused-function"
#include "../build/ProcessProtection.skel.h"
#pragma GCC diagnostic pop
#endif

#ifdef HAVE_TPM2_TSS
#include <tss2/tss2_esys.h>
#include <tss2/tss2_tctildr.h>
#endif

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif

/* =========================================================================
 * Minimal FIPS 180-4 SHA-256 (zero OpenSSL dependency)
 * ========================================================================= */
struct sha256_ctx {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  data[64];
    size_t   datalen;
};

static const uint32_t sha256_k[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static inline uint32_t rotr32(uint32_t x, unsigned int n)
{
    return (x >> n) | (x << (32U - n));
}

static void sha256_transform(struct sha256_ctx *ctx, const uint8_t data[64])
{
    uint32_t m[64];
    for (int i = 0, j = 0; i < 16; i++, j += 4) {
        m[i] = ((uint32_t)data[j] << 24) | ((uint32_t)data[j + 1] << 16) |
               ((uint32_t)data[j + 2] << 8) | (uint32_t)data[j + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(m[i - 15], 7) ^ rotr32(m[i - 15], 18) ^ (m[i - 15] >> 3);
        uint32_t s1 = rotr32(m[i - 2], 17) ^ rotr32(m[i - 2], 19) ^ (m[i - 2] >> 10);
        m[i] = m[i - 16] + s0 + m[i - 7] + s1;
    }

    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];

    for (int i = 0; i < 64; i++) {
        uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + s1 + ch + sha256_k[i] + m[i];
        uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + maj;

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(struct sha256_ctx *ctx)
{
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667U; ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U; ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU; ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU; ctx->state[7] = 0x5be0cd19U;
}

static void sha256_update(struct sha256_ctx *ctx, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    for (size_t i = 0; i < len; i++) {
        ctx->data[ctx->datalen++] = p[i];
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

static void sha256_final(struct sha256_ctx *ctx, uint8_t hash[32])
{
    size_t i = ctx->datalen;
    ctx->bitlen += ctx->datalen * 8ULL;

    ctx->data[i++] = 0x80;
    if (i > 56) {
        while (i < 64) ctx->data[i++] = 0;
        sha256_transform(ctx, ctx->data);
        i = 0;
    }
    while (i < 56) ctx->data[i++] = 0;

    for (int j = 0; j < 8; j++) {
        ctx->data[63 - j] = (uint8_t)((ctx->bitlen >> (j * 8)) & 0xffU);
    }
    sha256_transform(ctx, ctx->data);

    for (int j = 0; j < 8; j++) {
        hash[j * 4 + 0] = (uint8_t)((ctx->state[j] >> 24) & 0xffU);
        hash[j * 4 + 1] = (uint8_t)((ctx->state[j] >> 16) & 0xffU);
        hash[j * 4 + 2] = (uint8_t)((ctx->state[j] >> 8) & 0xffU);
        hash[j * 4 + 3] = (uint8_t)(ctx->state[j] & 0xffU);
    }
}

/* =========================================================================
 * Daemon State
 * ========================================================================= */
struct tracked_target {
    bool     active;
    uint32_t pid;
    uint64_t cookie;
    int      pidfd;
};

static volatile sig_atomic_t g_stop = 0;
static bool g_no_bpf = false;
static bool g_log_exec = false;
static struct tracked_target g_targets[PROTECTION_MAX_PROTECTED];
static int g_active_count = 0;
static uint32_t g_denial_count = 0;
static uint64_t g_cookie_seq = 1;

#ifdef HAVE_EAC_EBPF
static uint32_t g_mapped_file_count = 0;
static struct ProcessProtection_bpf *g_skel = NULL;
static struct ring_buffer *g_rb_denial = NULL;
static struct ring_buffer *g_rb_mapped = NULL;
static struct ring_buffer *g_rb_exec = NULL;
#endif

static void handle_term_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

static uint64_t next_cookie(void)
{
    uint64_t c = ((uint64_t)getpid() << 32) | (g_cookie_seq++ & 0xffffffffULL);
    if ((uint32_t)c == 0) {
        c |= 1ULL;
    }
    return c;
}

/* =========================================================================
 * TPM2_Quote + TCG Event Log Attestation (with graceful non-TPM fallback)
 * ========================================================================= */
static uint32_t compute_attestation_quote(uint32_t posture_mask,
                                          const uint8_t nonce[32],
                                          uint8_t out_digest[32])
{
    struct sha256_ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, &posture_mask, sizeof(posture_mask));
    sha256_update(&ctx, nonce, 32);

    /* Mix TCG binary event log if present */
    int log_fd = open("/sys/kernel/security/tpm0/binary_bios_measurements", O_RDONLY | O_CLOEXEC);
    if (log_fd >= 0) {
        uint8_t buf[1024];
        ssize_t n;
        while ((n = read(log_fd, buf, sizeof(buf))) > 0) {
            sha256_update(&ctx, buf, (size_t)n);
        }
        close(log_fd);
    }

#ifdef HAVE_TPM2_TSS
    if (access("/dev/tpmrm0", R_OK | W_OK) == 0) {
        TSS2_TCTI_CONTEXT *tcti = NULL;
        ESYS_CONTEXT *esys = NULL;
        TSS2_RC rc = Tss2_TctiLdr_Initialize("device:/dev/tpmrm0", &tcti);
        if (rc == TSS2_RC_SUCCESS && tcti) {
            rc = Esys_Initialize(&esys, tcti, NULL);
        }
        if (rc == TSS2_RC_SUCCESS && esys) {
            TPML_PCR_SELECTION pcr_sel;
            memset(&pcr_sel, 0, sizeof(pcr_sel));
            pcr_sel.count = 1;
            pcr_sel.pcrSelections[0].hash = TPM2_ALG_SHA256;
            pcr_sel.pcrSelections[0].sizeofSelect = 3;
            pcr_sel.pcrSelections[0].pcrSelect[0] = 0xff; /* PCR 0..7 */

            UINT32 pcr_upd = 0;
            TPML_PCR_SELECTION *pcr_out = NULL;
            TPML_DIGEST *pcr_vals = NULL;
            rc = Esys_PCR_Read(esys, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                               &pcr_sel, &pcr_upd, &pcr_out, &pcr_vals);
            if (rc == TSS2_RC_SUCCESS && pcr_vals) {
                for (UINT32 i = 0; i < pcr_vals->count; i++) {
                    sha256_update(&ctx, pcr_vals->digests[i].buffer,
                                  pcr_vals->digests[i].size);
                }
                Esys_Free(pcr_out);
                Esys_Free(pcr_vals);
                Esys_Finalize(&esys);
                Tss2_TctiLdr_Finalize(&tcti);
                sha256_final(&ctx, out_digest);
                return 32U;
            }
            Esys_Finalize(&esys);
        }
        if (tcti) {
            Tss2_TctiLdr_Finalize(&tcti);
        }
    }
#endif

    /* Graceful software posture+nonce digest fallback in non-TPM VMs */
    sha256_final(&ctx, out_digest);
    return 32U;
}

/* =========================================================================
 * EpicGames/eac-ebpf Loader & Ring-Buffer Consumers
 * ========================================================================= */
#ifdef HAVE_EAC_EBPF
static const char *denial_type_str(unsigned int type)
{
    switch (type) {
    case PROTECTION_DENIAL_TYPE_GAME:    return "GAME";
    case PROTECTION_DENIAL_TYPE_SERVICE: return "SERVICE";
    case PROTECTION_DENIAL_TYPE_BPF_MAP: return "BPF_MAP";
    case PROTECTION_DENIAL_TYPE_FILE:    return "FILE";
    default:                             return "UNKNOWN";
    }
}

static int on_denial_event(void *ctx, void *data, size_t data_sz)
{
    (void)ctx;
    if (data_sz < sizeof(struct DenialRecord)) {
        return 0;
    }
    const struct DenialRecord *ev = (const struct DenialRecord *)data;
    g_denial_count++;
    fprintf(stderr,
            "[sud-attestd] DENIAL type=%s target_pid=%u source_pid=%u source_tid=%u "
            "uid=%u mode=0x%x comm=%.*s map_id=%u inode=%llu\n",
            denial_type_str(ev->Type), ev->TargetPid, ev->SourcePid, ev->SourceTid,
            ev->SourceUid, ev->Mode, PROTECTION_COMM_LEN, ev->SourceComm,
            ev->TargetMapId, ev->TargetInode);
    fflush(stderr);
    return 0;
}

static int on_mapped_file_event(void *ctx, void *data, size_t data_sz)
{
    (void)ctx;
    if (data_sz < sizeof(struct MappedFileRecord)) {
        return 0;
    }
    const struct MappedFileRecord *ev = (const struct MappedFileRecord *)data;
    g_mapped_file_count++;
    if (g_log_exec && ev->PathLength > 0 &&
        sizeof(*ev) + ev->PathOffset + ev->PathLength <= data_sz) {
        fprintf(stderr,
                "[sud-attestd] MAPPED_EXEC pid=%u inode=%llu flags=0x%x path=%.*s\n",
                ev->Pid, ev->Inode, ev->Flags,
                (int)ev->PathLength, ev->Path + ev->PathOffset);
        fflush(stderr);
    }
    return 0;
}

static int on_exec_event(void *ctx, void *data, size_t data_sz)
{
    (void)ctx;
    if (data_sz < sizeof(struct ExecRecord)) {
        return 0;
    }
    const struct ExecRecord *ev = (const struct ExecRecord *)data;
    if (g_log_exec) {
        fprintf(stderr, "[sud-attestd] EXEC pid=%u uid=%u comm=%.*s file=%.*s\n",
                ev->Pid, ev->Uid, PROTECTION_COMM_LEN, ev->Comm,
                PROTECTION_EXEC_PATH_MAX, ev->Filename);
        fflush(stderr);
    }
    return 0;
}

static void register_protected_map_fd(int protected_ids_fd, int map_fd)
{
    if (protected_ids_fd < 0 || map_fd < 0) {
        return;
    }
    struct bpf_map_info info;
    memset(&info, 0, sizeof(info));
    uint32_t info_len = sizeof(info);
    if (bpf_obj_get_info_by_fd(map_fd, &info, &info_len) == 0 && info.id != 0) {
        uint8_t one = 1;
        bpf_map_update_elem(protected_ids_fd, &info.id, &one, BPF_ANY);
    }
}

static void ebpf_detach_and_unload(void)
{
    if (g_rb_denial) {
        ring_buffer__poll(g_rb_denial, 0);
        ring_buffer__free(g_rb_denial);
        g_rb_denial = NULL;
    }
    if (g_rb_mapped) {
        ring_buffer__poll(g_rb_mapped, 0);
        ring_buffer__free(g_rb_mapped);
        g_rb_mapped = NULL;
    }
    if (g_rb_exec) {
        ring_buffer__poll(g_rb_exec, 0);
        ring_buffer__free(g_rb_exec);
        g_rb_exec = NULL;
    }
    if (g_skel) {
        ProcessProtection_bpf__destroy(g_skel);
        g_skel = NULL;
        fprintf(stderr,
                "[sud-attestd] eBPF ProcessProtection detached and unloaded "
                "(denials=%u mapped_exec=%u)\n",
                g_denial_count, g_mapped_file_count);
        fflush(stderr);
    }
}

static int ebpf_ensure_loaded(void)
{
    if (g_no_bpf) {
        return 0;
    }
    if (g_skel) {
        return 0;
    }

    g_skel = ProcessProtection_bpf__open();
    if (!g_skel) {
        fprintf(stderr, "[sud-attestd] ProcessProtection_bpf__open failed: %s\n",
                strerror(errno));
        return -1;
    }

    g_skel->rodata->ServiceTgid = (uint32_t)getpid();

    int err = ProcessProtection_bpf__load(g_skel);
    if (err) {
        fprintf(stderr, "[sud-attestd] ProcessProtection_bpf__load failed: %d (%s)\n",
                err, strerror(-err));
        ebpf_detach_and_unload();
        return -1;
    }

    /* Protect all eBPF maps against tampering from non-service processes */
    int pmap_fd = bpf_map__fd(g_skel->maps.ProtectedMapIds);
    register_protected_map_fd(pmap_fd, bpf_map__fd(g_skel->maps.ProtectedTgids));
    register_protected_map_fd(pmap_fd, bpf_map__fd(g_skel->maps.ProtectedMapIds));
    register_protected_map_fd(pmap_fd, bpf_map__fd(g_skel->maps.DenialEvents));
    register_protected_map_fd(pmap_fd, bpf_map__fd(g_skel->maps.ExecEvents));
    register_protected_map_fd(pmap_fd, bpf_map__fd(g_skel->maps.MappedFileEvents));
    register_protected_map_fd(pmap_fd, bpf_map__fd(g_skel->maps.MappedFileSeen));
    register_protected_map_fd(pmap_fd, bpf_map__fd(g_skel->maps.FileTags));
    register_protected_map_fd(pmap_fd, bpf_map__fd(g_skel->maps.DenyTags));

    err = ProcessProtection_bpf__attach(g_skel);
    if (err) {
        fprintf(stderr, "[sud-attestd] ProcessProtection_bpf__attach failed: %d (%s)\n",
                err, strerror(-err));
        ebpf_detach_and_unload();
        return -1;
    }

    g_rb_denial = ring_buffer__new(bpf_map__fd(g_skel->maps.DenialEvents),
                                   on_denial_event, NULL, NULL);
    g_rb_mapped = ring_buffer__new(bpf_map__fd(g_skel->maps.MappedFileEvents),
                                   on_mapped_file_event, NULL, NULL);
    g_rb_exec   = ring_buffer__new(bpf_map__fd(g_skel->maps.ExecEvents),
                                   on_exec_event, NULL, NULL);

    fprintf(stderr,
            "[sud-attestd] eBPF ProcessProtection attached (ServiceTgid=%d)\n",
            (int)getpid());
    fflush(stderr);
    return 0;
}

static void ebpf_poll_ringbufs(void)
{
    if (g_rb_denial) ring_buffer__poll(g_rb_denial, 0);
    if (g_rb_mapped) ring_buffer__poll(g_rb_mapped, 0);
    if (g_rb_exec)   ring_buffer__poll(g_rb_exec, 0);
}
#else
static void ebpf_detach_and_unload(void) {}
static int ebpf_ensure_loaded(void) { return g_no_bpf ? 0 : -1; }
static void ebpf_poll_ringbufs(void) {}
#endif /* HAVE_EAC_EBPF */

/* =========================================================================
 * Target Registration & Lifecycle Tracking
 * ========================================================================= */
static void untrack_slot(int idx)
{
    if (idx < 0 || idx >= PROTECTION_MAX_PROTECTED || !g_targets[idx].active) {
        return;
    }
    uint32_t pid = g_targets[idx].pid;
#ifdef HAVE_EAC_EBPF
    if (g_skel) {
        bpf_map_delete_elem(bpf_map__fd(g_skel->maps.ProtectedTgids), &pid);
    }
#endif
    if (g_targets[idx].pidfd >= 0) {
        close(g_targets[idx].pidfd);
    }
    g_targets[idx].active = false;
    g_targets[idx].pid = 0;
    g_targets[idx].cookie = 0;
    g_targets[idx].pidfd = -1;
    g_active_count--;

    fprintf(stderr, "[sud-attestd] Unregistered pid=%u (active=%d)\n",
            pid, g_active_count);
    fflush(stderr);

    if (g_active_count <= 0) {
        g_active_count = 0;
        ebpf_detach_and_unload();
    }
}

static int find_slot_by_pid(uint32_t pid)
{
    for (int i = 0; i < PROTECTION_MAX_PROTECTED; i++) {
        if (g_targets[i].active && g_targets[i].pid == pid) {
            return i;
        }
    }
    return -1;
}

static int register_target_pid(uint32_t pid, uint64_t *out_cookie, uint32_t *out_ebpf)
{
    *out_cookie = 0;
    *out_ebpf = 0;

    int existing = find_slot_by_pid(pid);
    if (existing >= 0) {
        *out_cookie = g_targets[existing].cookie;
#ifdef HAVE_EAC_EBPF
        *out_ebpf = (g_skel != NULL) ? 1U : 0U;
#endif
        return SUD_ATTEST_STATUS_OK;
    }

    int free_idx = -1;
    for (int i = 0; i < PROTECTION_MAX_PROTECTED; i++) {
        if (!g_targets[i].active) {
            free_idx = i;
            break;
        }
    }
    if (free_idx < 0) {
        return SUD_ATTEST_STATUS_LIMIT;
    }

    if (!g_no_bpf) {
        if (ebpf_ensure_loaded() != 0) {
            return SUD_ATTEST_STATUS_BPF_ERR;
        }
    }

    uint64_t cookie = next_cookie();
#ifdef HAVE_EAC_EBPF
    if (g_skel) {
        if (bpf_map_update_elem(bpf_map__fd(g_skel->maps.ProtectedTgids),
                                &pid, &cookie, BPF_ANY) != 0) {
            fprintf(stderr, "[sud-attestd] Failed to add pid=%u to ProtectedTgids: %s\n",
                    pid, strerror(errno));
            if (g_active_count == 0) {
                ebpf_detach_and_unload();
            }
            return SUD_ATTEST_STATUS_BPF_ERR;
        }
        *out_ebpf = 1U;
    }
#endif

    int pfd = (int)syscall(SYS_pidfd_open, (pid_t)pid, 0U);
    g_targets[free_idx].active = true;
    g_targets[free_idx].pid = pid;
    g_targets[free_idx].cookie = cookie;
    g_targets[free_idx].pidfd = pfd;
    g_active_count++;

    *out_cookie = cookie;
    fprintf(stderr, "[sud-attestd] Registered pid=%u cookie=0x%016lx ebpf=%u (active=%d)\n",
            pid, (unsigned long)cookie, *out_ebpf, g_active_count);
    fflush(stderr);
    return SUD_ATTEST_STATUS_OK;
}

static void reap_exited_targets(void)
{
    for (int i = 0; i < PROTECTION_MAX_PROTECTED; i++) {
        if (!g_targets[i].active) {
            continue;
        }
        if (kill((pid_t)g_targets[i].pid, 0) < 0 && errno == ESRCH) {
            untrack_slot(i);
        }
    }
}

/* =========================================================================
 * Unix Socket Handling (systemd socket activation + standalone mode)
 * ========================================================================= */
static int setup_listen_socket(const char *sock_path, bool use_systemd, bool *created_path)
{
    *created_path = false;

    if (use_systemd) {
        const char *lf = getenv("LISTEN_FDS");
        if (lf && atoi(lf) >= 1) {
            return 3; /* SD_LISTEN_FDS_START */
        }
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        perror("[sud-attestd] socket");
        return -1;
    }

    /* Ensure parent directory exists if possible */
    char dirbuf[256];
    snprintf(dirbuf, sizeof(dirbuf), "%s", sock_path);
    char *slash = strrchr(dirbuf, '/');
    if (slash && slash != dirbuf) {
        *slash = '\0';
        mkdir(dirbuf, 0755);
    }
    unlink(sock_path);

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        fprintf(stderr, "[sud-attestd] Socket path too long: %s\n", sock_path);
        close(fd);
        return -1;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("[sud-attestd] bind");
        close(fd);
        return -1;
    }
    chmod(sock_path, 0666);

    if (listen(fd, 16) != 0) {
        perror("[sud-attestd] listen");
        unlink(sock_path);
        close(fd);
        return -1;
    }

    *created_path = true;
    return fd;
}

static void handle_client(int cfd, const struct sud_posture_report *posture)
{
    struct ucred cred;
    socklen_t cred_len = sizeof(cred);
    memset(&cred, 0, sizeof(cred));
    bool has_cred = (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) == 0);

    struct sud_attest_req req;
    ssize_t n = recv(cfd, &req, sizeof(req), 0);
    if (n != (ssize_t)sizeof(req)) {
        return;
    }

    struct sud_attest_resp resp;
    memset(&resp, 0, sizeof(resp));
    resp.magic = SUD_ATTEST_IPC_MAGIC;
    resp.version = SUD_ATTEST_IPC_VERSION;
    resp.posture_mask = posture->posture_mask;

    if (req.magic != SUD_ATTEST_IPC_MAGIC || req.version != SUD_ATTEST_IPC_VERSION) {
        resp.status = SUD_ATTEST_STATUS_BAD_REQ;
        (void)send(cfd, &resp, sizeof(resp), MSG_NOSIGNAL);
        return;
    }

    uint32_t target_pid = (has_cred && cred.pid > 0) ? (uint32_t)cred.pid : req.pid;

    if (req.op == SUD_ATTEST_OP_REGISTER) {
        if (target_pid == 0) {
            resp.status = SUD_ATTEST_STATUS_BAD_REQ;
        } else {
            uint64_t cookie = 0;
            uint32_t ebpf = 0;
            resp.status = (uint16_t)register_target_pid(target_pid, &cookie, &ebpf);
            resp.cookie = cookie;
            resp.ebpf_active = ebpf;
            if (req.flags & SUD_ATTEST_FLAG_QUOTE) {
                resp.quote_len = compute_attestation_quote(posture->posture_mask,
                                                           req.nonce,
                                                           resp.quote_digest);
            }
        }
    } else if (req.op == SUD_ATTEST_OP_UNREGISTER) {
        int slot = find_slot_by_pid(target_pid);
        if (slot >= 0) {
            untrack_slot(slot);
        }
        resp.status = SUD_ATTEST_STATUS_OK;
    } else if (req.op == SUD_ATTEST_OP_STATUS) {
        ebpf_poll_ringbufs();
        resp.status = SUD_ATTEST_STATUS_OK;
#ifdef HAVE_EAC_EBPF
        resp.ebpf_active = (g_skel != NULL) ? 1U : 0U;
#endif
        int slot = find_slot_by_pid(target_pid);
        if (slot >= 0) {
            resp.cookie = g_targets[slot].cookie;
        }
    } else {
        resp.status = SUD_ATTEST_STATUS_BAD_REQ;
    }

    resp.denial_count = g_denial_count;
    (void)send(cfd, &resp, sizeof(resp), MSG_NOSIGNAL);
}

int main(int argc, char **argv)
{
    const char *sock_path = getenv("SUD_ATTEST_SOCK");
    if (!sock_path || !sock_path[0]) {
        sock_path = SUD_ATTEST_DEFAULT_SOCK;
    }
    bool use_systemd = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--systemd") == 0) {
            use_systemd = true;
        } else if (strcmp(argv[i], "--no-bpf") == 0) {
            g_no_bpf = true;
        } else if (strcmp(argv[i], "--log-exec") == 0) {
            g_log_exec = true;
        } else if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("Usage: %s [--systemd] [--socket <path>] [--no-bpf] [--log-exec]\n",
                   argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return 2;
        }
    }

    for (int i = 0; i < PROTECTION_MAX_PROTECTED; i++) {
        g_targets[i].active = false;
        g_targets[i].pidfd = -1;
    }

    signal(SIGINT, handle_term_signal);
    signal(SIGTERM, handle_term_signal);
    signal(SIGPIPE, SIG_IGN);

    struct sud_posture_report posture;
    sud_collect_posture(&posture);

    bool created_path = false;
    int listen_fd = setup_listen_socket(sock_path, use_systemd, &created_path);
    if (listen_fd < 0) {
        return 1;
    }

    fprintf(stderr,
            "[sud-attestd] Listening on %s (pid=%d, posture=0x%02x, ebpf=%s)\n",
            sock_path, (int)getpid(), posture.posture_mask,
#ifdef HAVE_EAC_EBPF
            g_no_bpf ? "disabled(--no-bpf)" : "EpicGames/eac-ebpf"
#else
            "compiled-without-bpf"
#endif
    );
    fflush(stderr);

    while (!g_stop) {
        struct pollfd fds[1 + PROTECTION_MAX_PROTECTED + 3];
        int slot_map[1 + PROTECTION_MAX_PROTECTED + 3];
        nfds_t nfds = 0;

        fds[nfds].fd = listen_fd;
        fds[nfds].events = POLLIN;
        slot_map[nfds] = -1;
        nfds++;

        for (int i = 0; i < PROTECTION_MAX_PROTECTED; i++) {
            if (g_targets[i].active && g_targets[i].pidfd >= 0) {
                fds[nfds].fd = g_targets[i].pidfd;
                fds[nfds].events = POLLIN;
                slot_map[nfds] = i;
                nfds++;
            }
        }

#ifdef HAVE_EAC_EBPF
        if (g_rb_denial) {
            fds[nfds].fd = ring_buffer__epoll_fd(g_rb_denial);
            fds[nfds].events = POLLIN;
            slot_map[nfds] = -2;
            nfds++;
        }
        if (g_rb_mapped) {
            fds[nfds].fd = ring_buffer__epoll_fd(g_rb_mapped);
            fds[nfds].events = POLLIN;
            slot_map[nfds] = -2;
            nfds++;
        }
        if (g_rb_exec) {
            fds[nfds].fd = ring_buffer__epoll_fd(g_rb_exec);
            fds[nfds].events = POLLIN;
            slot_map[nfds] = -2;
            nfds++;
        }
#endif

        int pr = poll(fds, nfds, 100);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        if (pr > 0) {
            if (fds[0].revents & POLLIN) {
                for (;;) {
                    int cfd = accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC);
                    if (cfd < 0) {
                        break;
                    }
                    handle_client(cfd, &posture);
                    close(cfd);
                }
            }

            for (nfds_t k = 1; k < nfds; k++) {
                if (fds[k].revents == 0) {
                    continue;
                }
                if (slot_map[k] >= 0) {
                    /* Protected process exited -> immediately untrack & unload if last */
                    ebpf_poll_ringbufs();
                    untrack_slot(slot_map[k]);
                } else if (slot_map[k] == -2) {
                    ebpf_poll_ringbufs();
                }
            }
        }

        ebpf_poll_ringbufs();
        reap_exited_targets();
    }

    for (int i = 0; i < PROTECTION_MAX_PROTECTED; i++) {
        if (g_targets[i].active) {
            untrack_slot(i);
        }
    }
    ebpf_detach_and_unload();
    close(listen_fd);
    if (created_path) {
        unlink(sock_path);
    }
    return 0;
}
