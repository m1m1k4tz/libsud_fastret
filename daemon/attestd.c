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
#include <sys/sysmacros.h>
#include <sys/time.h>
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
#include <tss2/tss2_mu.h>
#include <tss2/tss2_tctildr.h>
#endif

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_getrandom
#define SYS_getrandom 318
#endif
#ifndef SO_PEERPIDFD
#define SO_PEERPIDFD 77
#endif

#define MAX_SUBSCRIBERS             16
#define MAX_SUBSCRIBERS_PER_UID     8
#define MAX_LOCKED_FILES_PER_TARGET 64
#define MAX_ACCEPT_PER_POLL         32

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
    uid_t    owner_uid;
    uint64_t cookie;
    int      pidfd;
    uint32_t locked_files;
};

struct event_subscriber {
    bool     active;
    int      fd;
    uint32_t mask;
    uid_t    uid;
    uint32_t filter_pid;
};

static volatile sig_atomic_t g_stop = 0;
static bool g_no_bpf = false;
static bool g_log_exec = false;
static bool g_json_logs = false;
static const char *g_tpm_tcti = NULL;
static int g_max_per_uid = 8;
static mode_t g_socket_mode = 0666;
static struct tracked_target g_targets[PROTECTION_MAX_PROTECTED];
static struct event_subscriber g_subs[MAX_SUBSCRIBERS];
static int g_active_count = 0;
static uint32_t g_denial_count = 0;
static uint64_t g_cookie_seq = 1;

#ifdef HAVE_EAC_EBPF
static uint32_t g_event_seq = 1;
static uint32_t g_mapped_file_count = 0;
static uint64_t g_last_exec_drops = 0;
static uint64_t g_last_mapped_drops = 0;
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
    uint64_t c = 0;
    long r = syscall(SYS_getrandom, &c, sizeof(c), 0);
    if (r != (long)sizeof(c)) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        c = ((uint64_t)getpid() << 32) ^ ((uint64_t)ts.tv_nsec << 13) ^ (g_cookie_seq++);
    }
    if ((uint32_t)c == 0) {
        c |= 1ULL;
    }
    return c;
}

static void drop_subscriber(int idx)
{
    if (idx < 0 || idx >= MAX_SUBSCRIBERS || !g_subs[idx].active) {
        return;
    }
    if (g_subs[idx].fd >= 0) {
        close(g_subs[idx].fd);
    }
    g_subs[idx].active = false;
    g_subs[idx].fd = -1;
    g_subs[idx].mask = 0;
    g_subs[idx].uid = 0;
    g_subs[idx].filter_pid = 0;
}

#ifdef HAVE_EAC_EBPF
static bool uid_owns_target_pid(uid_t uid, uint32_t pid)
{
    if (pid == 0) {
        return false;
    }
    for (int i = 0; i < PROTECTION_MAX_PROTECTED; i++) {
        if (g_targets[i].active && g_targets[i].pid == pid && g_targets[i].owner_uid == uid) {
            return true;
        }
    }
    return false;
}

static bool uid_has_any_target(uid_t uid)
{
    for (int i = 0; i < PROTECTION_MAX_PROTECTED; i++) {
        if (g_targets[i].active && g_targets[i].owner_uid == uid) {
            return true;
        }
    }
    return false;
}

static void broadcast_event(uint16_t ev_type, uint32_t required_flag,
                            uint32_t ev_target_pid, uid_t ev_uid,
                            const void *payload, size_t payload_len)
{
    struct sud_event_hdr hdr;
    hdr.magic = SUD_EVENT_MAGIC;
    hdr.type = ev_type;
    hdr.reserved = 0;
    hdr.payload_len = (uint32_t)payload_len;
    hdr.seq = g_event_seq++;

    struct iovec iov[2];
    iov[0].iov_base = &hdr;
    iov[0].iov_len = sizeof(hdr);
    iov[1].iov_base = (void *)payload;
    iov[1].iov_len = payload_len;

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = iov;
    msg.msg_iovlen = 2;

    for (int i = 0; i < MAX_SUBSCRIBERS; i++) {
        if (!g_subs[i].active || g_subs[i].fd < 0) {
            continue;
        }
        if ((g_subs[i].mask & required_flag) == 0) {
            continue;
        }
        /* Optional per-PID subscriber filter (always allow DROPS telemetry) */
        if (g_subs[i].filter_pid != 0 && ev_type != SUD_EVENT_TYPE_DROPS &&
            ev_target_pid != g_subs[i].filter_pid) {
            continue;
        }
        /* Enforce strict UID/session isolation for non-root subscribers */
        if (g_subs[i].uid != 0) {
            if (ev_type == SUD_EVENT_TYPE_DENIAL || ev_type == SUD_EVENT_TYPE_MAPPED) {
                if (!uid_owns_target_pid(g_subs[i].uid, ev_target_pid)) {
                    continue;
                }
            } else if (ev_type == SUD_EVENT_TYPE_EXEC) {
                if (ev_uid != g_subs[i].uid) {
                    continue;
                }
            } else if (ev_type == SUD_EVENT_TYPE_DROPS) {
                if (!uid_has_any_target(g_subs[i].uid)) {
                    continue;
                }
            }
        }
        ssize_t n = sendmsg(g_subs[i].fd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT);
        if ((n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) ||
            (n >= 0 && (size_t)n != sizeof(hdr) + payload_len)) {
            drop_subscriber(i);
        }
    }
}
#endif /* HAVE_EAC_EBPF */

/* =========================================================================
 * Hardware TPM2_Quote (ECDSA P-256 AK) + TCG Event Log Attestation
 * ========================================================================= */
#ifdef HAVE_TPM2_TSS
static TSS2_TCTI_CONTEXT *g_tpm_tcti_ctx = NULL;
static ESYS_CONTEXT *g_tpm_esys = NULL;
static ESYS_TR g_tpm_primary = ESYS_TR_NONE;
static ESYS_TR g_tpm_ak = ESYS_TR_NONE;
static ESYS_TR g_tpm_ek = ESYS_TR_NONE;
static bool    g_tpm_ek_persistent = false;
static uint8_t g_tpm_ak_pub[65];
static uint8_t g_tpm_ak_name[68];
static size_t  g_tpm_ak_name_len = 0;
static uint8_t g_tpm_ek_pub[1024];
static size_t  g_tpm_ek_pub_len = 0;
static bool g_tpm_ready = false;

static void copy_be_pad32(uint8_t dst[32], const uint8_t *src, uint16_t len)
{
    memset(dst, 0, 32);
    if (len >= 32) {
        memcpy(dst, src + (len - 32), 32);
    } else if (len > 0) {
        memcpy(dst + (32 - len), src, len);
    }
}

static void tpm2_shutdown(void)
{
    if (g_tpm_esys) {
        if (g_tpm_ek != ESYS_TR_NONE) {
            if (g_tpm_ek_persistent) {
                Esys_TR_Close(g_tpm_esys, &g_tpm_ek);
            } else {
                Esys_FlushContext(g_tpm_esys, g_tpm_ek);
            }
            g_tpm_ek = ESYS_TR_NONE;
            g_tpm_ek_persistent = false;
        }
        if (g_tpm_ak != ESYS_TR_NONE) {
            Esys_FlushContext(g_tpm_esys, g_tpm_ak);
            g_tpm_ak = ESYS_TR_NONE;
        }
        if (g_tpm_primary != ESYS_TR_NONE) {
            Esys_FlushContext(g_tpm_esys, g_tpm_primary);
            g_tpm_primary = ESYS_TR_NONE;
        }
        Esys_Finalize(&g_tpm_esys);
        g_tpm_esys = NULL;
    }
    if (g_tpm_tcti_ctx) {
        Tss2_TctiLdr_Finalize(&g_tpm_tcti_ctx);
        g_tpm_tcti_ctx = NULL;
    }
    g_tpm_ak_name_len = 0;
    g_tpm_ek_pub_len = 0;
    g_tpm_ready = false;
}

static bool tpm2_ensure_ak(void)
{
    if (g_tpm_ready && g_tpm_esys && g_tpm_ak != ESYS_TR_NONE) {
        return true;
    }

    const char *tcti_conf = g_tpm_tcti;
    if (!tcti_conf || !tcti_conf[0]) {
        if (access("/dev/tpmrm0", R_OK | W_OK) == 0) {
            tcti_conf = "device:/dev/tpmrm0";
        } else {
            return false;
        }
    }

    TSS2_RC rc = Tss2_TctiLdr_Initialize(tcti_conf, &g_tpm_tcti_ctx);
    if (rc != TSS2_RC_SUCCESS || !g_tpm_tcti_ctx) {
        tpm2_shutdown();
        return false;
    }

    rc = Esys_Initialize(&g_tpm_esys, g_tpm_tcti_ctx, NULL);
    if (rc != TSS2_RC_SUCCESS || !g_tpm_esys) {
        tpm2_shutdown();
        return false;
    }

    /* Fresh swtpm without UEFI firmware needs Startup(CLEAR); ignore RC_INITIALIZE */
    rc = Esys_Startup(g_tpm_esys, TPM2_SU_CLEAR);
    if (rc != TSS2_RC_SUCCESS && rc != TPM2_RC_INITIALIZE) {
        fprintf(stderr, "[sud-attestd] Esys_Startup failed: 0x%x\n", rc);
        tpm2_shutdown();
        return false;
    }

    /* Create ECC P-256 Storage Primary Key under OWNER hierarchy */
    TPM2B_SENSITIVE_CREATE prim_sens;
    memset(&prim_sens, 0, sizeof(prim_sens));

    TPM2B_PUBLIC prim_pub;
    memset(&prim_pub, 0, sizeof(prim_pub));
    prim_pub.publicArea.type = TPM2_ALG_ECC;
    prim_pub.publicArea.nameAlg = TPM2_ALG_SHA256;
    prim_pub.publicArea.objectAttributes =
        TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT |
        TPMA_OBJECT_SENSITIVEDATAORIGIN | TPMA_OBJECT_USERWITHAUTH |
        TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_DECRYPT;
    prim_pub.publicArea.parameters.eccDetail.symmetric.algorithm = TPM2_ALG_AES;
    prim_pub.publicArea.parameters.eccDetail.symmetric.keyBits.aes = 128;
    prim_pub.publicArea.parameters.eccDetail.symmetric.mode.aes = TPM2_ALG_CFB;
    prim_pub.publicArea.parameters.eccDetail.scheme.scheme = TPM2_ALG_NULL;
    prim_pub.publicArea.parameters.eccDetail.curveID = TPM2_ECC_NIST_P256;
    prim_pub.publicArea.parameters.eccDetail.kdf.scheme = TPM2_ALG_NULL;

    TPM2B_DATA outside_info;
    memset(&outside_info, 0, sizeof(outside_info));
    TPML_PCR_SELECTION creation_pcr;
    memset(&creation_pcr, 0, sizeof(creation_pcr));

    rc = Esys_CreatePrimary(g_tpm_esys, ESYS_TR_RH_OWNER,
                            ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
                            &prim_sens, &prim_pub, &outside_info, &creation_pcr,
                            &g_tpm_primary, NULL, NULL, NULL, NULL);
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "[sud-attestd] Esys_CreatePrimary failed: 0x%x\n", rc);
        tpm2_shutdown();
        return false;
    }

    /* Create restricted signing Attestation Key (AK): ECDSA NIST P-256 + SHA-256 */
    TPM2B_SENSITIVE_CREATE ak_sens;
    memset(&ak_sens, 0, sizeof(ak_sens));

    TPM2B_PUBLIC ak_tmpl;
    memset(&ak_tmpl, 0, sizeof(ak_tmpl));
    ak_tmpl.publicArea.type = TPM2_ALG_ECC;
    ak_tmpl.publicArea.nameAlg = TPM2_ALG_SHA256;
    ak_tmpl.publicArea.objectAttributes =
        TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT |
        TPMA_OBJECT_SENSITIVEDATAORIGIN | TPMA_OBJECT_USERWITHAUTH |
        TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_SIGN_ENCRYPT;
    ak_tmpl.publicArea.parameters.eccDetail.symmetric.algorithm = TPM2_ALG_NULL;
    ak_tmpl.publicArea.parameters.eccDetail.scheme.scheme = TPM2_ALG_ECDSA;
    ak_tmpl.publicArea.parameters.eccDetail.scheme.details.ecdsa.hashAlg = TPM2_ALG_SHA256;
    ak_tmpl.publicArea.parameters.eccDetail.curveID = TPM2_ECC_NIST_P256;
    ak_tmpl.publicArea.parameters.eccDetail.kdf.scheme = TPM2_ALG_NULL;

    TPM2B_PRIVATE *ak_priv = NULL;
    TPM2B_PUBLIC *ak_pub = NULL;
    rc = Esys_Create(g_tpm_esys, g_tpm_primary,
                     ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
                     &ak_sens, &ak_tmpl, &outside_info, &creation_pcr,
                     &ak_priv, &ak_pub, NULL, NULL, NULL);
    if (rc != TSS2_RC_SUCCESS || !ak_priv || !ak_pub) {
        fprintf(stderr, "[sud-attestd] Esys_Create(AK) failed: 0x%x\n", rc);
        Esys_Free(ak_priv);
        Esys_Free(ak_pub);
        tpm2_shutdown();
        return false;
    }

    rc = Esys_Load(g_tpm_esys, g_tpm_primary,
                   ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
                   ak_priv, ak_pub, &g_tpm_ak);
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "[sud-attestd] Esys_Load(AK) failed: 0x%x\n", rc);
        Esys_Free(ak_priv);
        Esys_Free(ak_pub);
        tpm2_shutdown();
        return false;
    }

    /* Export uncompressed SEC1 ECDSA P-256 public point: 0x04 || X(32) || Y(32) */
    g_tpm_ak_pub[0] = 0x04;
    copy_be_pad32(g_tpm_ak_pub + 1,
                  ak_pub->publicArea.unique.ecc.x.buffer,
                  ak_pub->publicArea.unique.ecc.x.size);
    copy_be_pad32(g_tpm_ak_pub + 33,
                  ak_pub->publicArea.unique.ecc.y.buffer,
                  ak_pub->publicArea.unique.ecc.y.size);

    TPM2B_NAME *ak_name = NULL;
    if (Esys_TR_GetName(g_tpm_esys, g_tpm_ak, &ak_name) == TSS2_RC_SUCCESS &&
        ak_name && ak_name->size > 0 && ak_name->size <= sizeof(g_tpm_ak_name)) {
        memcpy(g_tpm_ak_name, ak_name->name, ak_name->size);
        g_tpm_ak_name_len = ak_name->size;
    }
    Esys_Free(ak_name);

    Esys_Free(ak_priv);
    Esys_Free(ak_pub);
    g_tpm_ready = true;
    fprintf(stderr, "[sud-attestd] TPM 2.0 ECDSA-P256 Attestation Key ready (tcti=%s)\n", tcti_conf);
    fflush(stderr);
    return true;
}

static bool tpm2_ensure_ek(void)
{
    if (!tpm2_ensure_ak()) {
        return false;
    }
    if (g_tpm_ek != ESYS_TR_NONE && g_tpm_ek_pub_len > 0) {
        return true;
    }

    /* Fast path on bare-metal Intel PTT / AMD fTPM: reuse TCG persistent RSA EK 0x81010001 */
    {
        ESYS_TR persist_ek = ESYS_TR_NONE;
        TSS2_RC prc = Esys_TR_FromTPMPublic(g_tpm_esys, 0x81010001U,
                                            ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                                            &persist_ek);
        if (prc == TSS2_RC_SUCCESS && persist_ek != ESYS_TR_NONE) {
            TPM2B_PUBLIC *pub = NULL;
            prc = Esys_ReadPublic(g_tpm_esys, persist_ek,
                                  ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                                  &pub, NULL, NULL);
            if (prc == TSS2_RC_SUCCESS && pub &&
                pub->publicArea.type == TPM2_ALG_RSA &&
                pub->publicArea.nameAlg == TPM2_ALG_SHA256) {
                size_t off = 0;
                if (Tss2_MU_TPM2B_PUBLIC_Marshal(pub, g_tpm_ek_pub, sizeof(g_tpm_ek_pub), &off) == TSS2_RC_SUCCESS &&
                    off > 0) {
                    Esys_Free(pub);
                    g_tpm_ek = persist_ek;
                    g_tpm_ek_persistent = true;
                    g_tpm_ek_pub_len = off;
                    return true;
                }
            }
            Esys_Free(pub);
            Esys_TR_Close(g_tpm_esys, &persist_ek);
        }
    }

    /* Fallback: Standard TCG EK Credential Profile RSA-2048 template (L-1) */
    static const uint8_t tcg_ek_policy_sha256[32] = {
        0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xb3, 0xf8,
        0x1a, 0x90, 0xcc, 0x8d, 0x46, 0xa5, 0xd7, 0x24,
        0xfd, 0x52, 0xd7, 0x6e, 0x06, 0x52, 0x0b, 0x64,
        0xf2, 0xa1, 0xda, 0x1b, 0x33, 0x14, 0x69, 0xaa
    };

    TPM2B_SENSITIVE_CREATE ek_sens;
    memset(&ek_sens, 0, sizeof(ek_sens));

    TPM2B_PUBLIC ek_tmpl;
    memset(&ek_tmpl, 0, sizeof(ek_tmpl));
    ek_tmpl.publicArea.type = TPM2_ALG_RSA;
    ek_tmpl.publicArea.nameAlg = TPM2_ALG_SHA256;
    ek_tmpl.publicArea.objectAttributes =
        TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT |
        TPMA_OBJECT_SENSITIVEDATAORIGIN | TPMA_OBJECT_ADMINWITHPOLICY |
        TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_DECRYPT;
    ek_tmpl.publicArea.authPolicy.size = 32;
    memcpy(ek_tmpl.publicArea.authPolicy.buffer, tcg_ek_policy_sha256, 32);
    ek_tmpl.publicArea.parameters.rsaDetail.symmetric.algorithm = TPM2_ALG_AES;
    ek_tmpl.publicArea.parameters.rsaDetail.symmetric.keyBits.aes = 128;
    ek_tmpl.publicArea.parameters.rsaDetail.symmetric.mode.aes = TPM2_ALG_CFB;
    ek_tmpl.publicArea.parameters.rsaDetail.scheme.scheme = TPM2_ALG_NULL;
    ek_tmpl.publicArea.parameters.rsaDetail.keyBits = 2048;
    ek_tmpl.publicArea.parameters.rsaDetail.exponent = 0;
    ek_tmpl.publicArea.unique.rsa.size = 256; /* 256 zero bytes per TCG EK profile */

    TPM2B_DATA outside_info;
    memset(&outside_info, 0, sizeof(outside_info));
    TPML_PCR_SELECTION creation_pcr;
    memset(&creation_pcr, 0, sizeof(creation_pcr));

    TPM2B_PUBLIC *ek_pub = NULL;
    TSS2_RC rc = Esys_CreatePrimary(g_tpm_esys, ESYS_TR_RH_ENDORSEMENT,
                                    ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
                                    &ek_sens, &ek_tmpl, &outside_info, &creation_pcr,
                                    &g_tpm_ek, &ek_pub, NULL, NULL, NULL);
    if (rc != TSS2_RC_SUCCESS || !ek_pub) {
        fprintf(stderr, "[sud-attestd] Esys_CreatePrimary(EK) failed: 0x%x\n", rc);
        Esys_Free(ek_pub);
        return false;
    }

    size_t off = 0;
    rc = Tss2_MU_TPM2B_PUBLIC_Marshal(ek_pub, g_tpm_ek_pub, sizeof(g_tpm_ek_pub), &off);
    Esys_Free(ek_pub);
    if (rc != TSS2_RC_SUCCESS || off == 0) {
        Esys_FlushContext(g_tpm_esys, g_tpm_ek);
        g_tpm_ek = ESYS_TR_NONE;
        return false;
    }
    g_tpm_ek_persistent = false;
    g_tpm_ek_pub_len = off;
    return true;
}

static uint8_t *tpm2_read_nv_blob(uint32_t nv_index, size_t *out_len)
{
    *out_len = 0;
    if (!g_tpm_esys) {
        return NULL;
    }
    ESYS_TR nv_handle = ESYS_TR_NONE;
    TSS2_RC rc = Esys_TR_FromTPMPublic(g_tpm_esys, nv_index,
                                       ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                                       &nv_handle);
    if (rc != TSS2_RC_SUCCESS || nv_handle == ESYS_TR_NONE) {
        return NULL;
    }
    TPM2B_NV_PUBLIC *nv_pub = NULL;
    rc = Esys_NV_ReadPublic(g_tpm_esys, nv_handle,
                            ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                            &nv_pub, NULL);
    if (rc != TSS2_RC_SUCCESS || !nv_pub || nv_pub->nvPublic.dataSize == 0 ||
        nv_pub->nvPublic.dataSize > 8192U) {
        Esys_Free(nv_pub);
        Esys_TR_Close(g_tpm_esys, &nv_handle);
        return NULL;
    }
    size_t total = nv_pub->nvPublic.dataSize;
    Esys_Free(nv_pub);

    uint8_t *buf = malloc(total);
    if (!buf) {
        Esys_TR_Close(g_tpm_esys, &nv_handle);
        return NULL;
    }
    size_t off = 0;
    while (off < total) {
        UINT16 chunk = (total - off > 512U) ? 512U : (UINT16)(total - off);
        TPM2B_MAX_NV_BUFFER *data = NULL;
        rc = Esys_NV_Read(g_tpm_esys, ESYS_TR_RH_OWNER, nv_handle,
                          ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
                          chunk, (UINT16)off, &data);
        if (rc != TSS2_RC_SUCCESS || !data || data->size == 0 || data->size > chunk) {
            Esys_Free(data);
            free(buf);
            Esys_TR_Close(g_tpm_esys, &nv_handle);
            return NULL;
        }
        memcpy(buf + off, data->buffer, data->size);
        off += data->size;
        Esys_Free(data);
    }
    Esys_TR_Close(g_tpm_esys, &nv_handle);
    *out_len = total;
    return buf;
}

static uint8_t *tpm2_read_ek_cert(size_t *out_len)
{
    /* Try standard RSA-2048 EK cert (0x01c00002), then ECC P-256 EK cert (0x01c0000a) */
    uint8_t *cert = tpm2_read_nv_blob(0x01c00002U, out_len);
    if (!cert) {
        cert = tpm2_read_nv_blob(0x01c0000aU, out_len);
    }
    return cert;
}

static bool tpm2_build_ek_ak_blob(uint8_t **out_buf, size_t *out_len)
{
    *out_buf = NULL;
    *out_len = 0;
    if (!tpm2_ensure_ek() || g_tpm_ak_name_len == 0) {
        return false;
    }
    size_t cert_len = 0;
    uint8_t *cert = tpm2_read_ek_cert(&cert_len);

    struct sud_tpm_ek_ak_info info;
    memset(&info, 0, sizeof(info));
    info.magic       = SUD_EK_AK_MAGIC;
    info.version     = SUD_EK_AK_VERSION;
    info.flags       = (cert && cert_len > 0) ? SUD_EK_AK_FLAG_HAS_CERT : 0U;
    info.ek_pub_len  = (uint32_t)g_tpm_ek_pub_len;
    info.ek_cert_len = (uint32_t)cert_len;
    info.ak_pub_len  = (uint32_t)sizeof(g_tpm_ak_pub);
    info.ak_name_len = (uint32_t)g_tpm_ak_name_len;

    size_t total = sizeof(info) + info.ek_pub_len + info.ek_cert_len +
                   info.ak_pub_len + info.ak_name_len;
    if (total > SUD_EK_AK_MAX_BYTES) {
        free(cert);
        return false;
    }
    uint8_t *buf = malloc(total);
    if (!buf) {
        free(cert);
        return false;
    }
    size_t off = 0;
    memcpy(buf + off, &info, sizeof(info));                 off += sizeof(info);
    memcpy(buf + off, g_tpm_ek_pub, info.ek_pub_len);       off += info.ek_pub_len;
    if (cert && cert_len > 0) {
        memcpy(buf + off, cert, cert_len);                  off += cert_len;
    }
    memcpy(buf + off, g_tpm_ak_pub, info.ak_pub_len);       off += info.ak_pub_len;
    memcpy(buf + off, g_tpm_ak_name, info.ak_name_len);
    free(cert);
    *out_buf = buf;
    *out_len = total;
    return true;
}

static bool tpm2_activate_credential(const uint8_t *cred_blob, size_t cred_blob_len,
                                     const uint8_t *enc_secret, size_t enc_secret_len,
                                     uint8_t out_secret[32], uint32_t *out_secret_len)
{
    *out_secret_len = 0;
    if (!tpm2_ensure_ek() ||
        cred_blob_len > sizeof(((TPM2B_ID_OBJECT *)0)->credential) ||
        enc_secret_len > sizeof(((TPM2B_ENCRYPTED_SECRET *)0)->secret)) {
        return false;
    }

    TPMT_SYM_DEF sym;
    memset(&sym, 0, sizeof(sym));
    sym.algorithm = TPM2_ALG_NULL;

    ESYS_TR policy_sess = ESYS_TR_NONE;
    TSS2_RC rc = Esys_StartAuthSession(g_tpm_esys, ESYS_TR_NONE, ESYS_TR_NONE,
                                       ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                                       NULL, TPM2_SE_POLICY, &sym, TPM2_ALG_SHA256,
                                       &policy_sess);
    if (rc != TSS2_RC_SUCCESS || policy_sess == ESYS_TR_NONE) {
        return false;
    }

    rc = Esys_PolicySecret(g_tpm_esys, ESYS_TR_RH_ENDORSEMENT, policy_sess,
                           ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
                           NULL, NULL, NULL, 0, NULL, NULL);
    if (rc != TSS2_RC_SUCCESS) {
        Esys_FlushContext(g_tpm_esys, policy_sess);
        return false;
    }

    TPM2B_ID_OBJECT id_obj;
    memset(&id_obj, 0, sizeof(id_obj));
    id_obj.size = (UINT16)cred_blob_len;
    memcpy(id_obj.credential, cred_blob, cred_blob_len);

    TPM2B_ENCRYPTED_SECRET enc_sec;
    memset(&enc_sec, 0, sizeof(enc_sec));
    enc_sec.size = (UINT16)enc_secret_len;
    memcpy(enc_sec.secret, enc_secret, enc_secret_len);

    TPM2B_DIGEST *cert_info = NULL;
    rc = Esys_ActivateCredential(g_tpm_esys, g_tpm_ak, g_tpm_ek,
                                 ESYS_TR_PASSWORD, policy_sess, ESYS_TR_NONE,
                                 &id_obj, &enc_sec, &cert_info);
    Esys_FlushContext(g_tpm_esys, policy_sess);
    if (rc != TSS2_RC_SUCCESS || !cert_info || cert_info->size == 0 || cert_info->size > 32) {
        Esys_Free(cert_info);
        return false;
    }

    memset(out_secret, 0, 32);
    memcpy(out_secret, cert_info->buffer, cert_info->size);
    *out_secret_len = cert_info->size;
    Esys_Free(cert_info);
    return true;
}

static bool tpm2_read_pcrs_0_7(uint8_t pcr_values[8][32], uint16_t *out_count)
{
    memset(pcr_values, 0, 8 * 32);
    uint8_t remaining = 0xff;
    uint16_t count = 0;

    while (remaining != 0) {
        TPML_PCR_SELECTION sel;
        memset(&sel, 0, sizeof(sel));
        sel.count = 1;
        sel.pcrSelections[0].hash = TPM2_ALG_SHA256;
        sel.pcrSelections[0].sizeofSelect = 3;
        sel.pcrSelections[0].pcrSelect[0] = remaining;

        UINT32 upd = 0;
        TPML_PCR_SELECTION *pcr_out = NULL;
        TPML_DIGEST *pcr_vals = NULL;
        TSS2_RC rc = Esys_PCR_Read(g_tpm_esys, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                                   &sel, &upd, &pcr_out, &pcr_vals);
        if (rc != TSS2_RC_SUCCESS || !pcr_out || !pcr_vals || pcr_vals->count == 0) {
            Esys_Free(pcr_out);
            Esys_Free(pcr_vals);
            return false;
        }

        uint8_t got_mask = (pcr_out->count > 0 && pcr_out->pcrSelections[0].sizeofSelect > 0)
                               ? pcr_out->pcrSelections[0].pcrSelect[0] : 0;
        UINT32 di = 0;
        for (int p = 0; p < 8 && di < pcr_vals->count; p++) {
            if (got_mask & (1U << p)) {
                if (pcr_vals->digests[di].size != 32) {
                    Esys_Free(pcr_out);
                    Esys_Free(pcr_vals);
                    return false;
                }
                memcpy(pcr_values[p], pcr_vals->digests[di].buffer, 32);
                remaining &= (uint8_t)~(1U << p);
                di++;
                count++;
            }
        }
        Esys_Free(pcr_out);
        Esys_Free(pcr_vals);
        if (di == 0) {
            return false;
        }
    }

    *out_count = count;
    return (count == 8);
}
#else
static void tpm2_shutdown(void) {}
static bool tpm2_build_ek_ak_blob(uint8_t **out_buf, size_t *out_len)
{
    *out_buf = NULL;
    *out_len = 0;
    return false;
}
static bool tpm2_activate_credential(const uint8_t *cred_blob, size_t cred_blob_len,
                                     const uint8_t *enc_secret, size_t enc_secret_len,
                                     uint8_t out_secret[32], uint32_t *out_secret_len)
{
    (void)cred_blob; (void)cred_blob_len; (void)enc_secret; (void)enc_secret_len;
    (void)out_secret; *out_secret_len = 0;
    return false;
}
#endif /* HAVE_TPM2_TSS */

static uint8_t *read_tcg_event_log(size_t *out_len)
{
    *out_len = 0;
    int fd = open("/sys/kernel/security/tpm0/binary_bios_measurements", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return NULL;
    }
    uint8_t *buf = malloc(SUD_QUOTE_MAX_EVENT_LOG);
    if (!buf) {
        close(fd);
        return NULL;
    }
    size_t total = 0;
    while (total < SUD_QUOTE_MAX_EVENT_LOG) {
        ssize_t n = read(fd, buf + total, SUD_QUOTE_MAX_EVENT_LOG - total);
        if (n > 0) {
            total += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        break;
    }
    close(fd);
    if (total == 0) {
        free(buf);
        return NULL;
    }
    *out_len = total;
    return buf;
}

#ifdef HAVE_TPM2_TSS
static void compute_bound_quote_qualifying_data(const uint8_t nonce[32],
                                                uint32_t posture_mask,
                                                uint32_t ebpf_active,
                                                uint8_t out[32])
{
    static const char domain[] = "OGI-QUOTE-V1";
    uint8_t le_posture[4] = {
        (uint8_t)(posture_mask & 0xffU),
        (uint8_t)((posture_mask >> 8) & 0xffU),
        (uint8_t)((posture_mask >> 16) & 0xffU),
        (uint8_t)((posture_mask >> 24) & 0xffU),
    };
    uint8_t le_ebpf[4] = {
        (uint8_t)(ebpf_active & 0xffU),
        (uint8_t)((ebpf_active >> 8) & 0xffU),
        (uint8_t)((ebpf_active >> 16) & 0xffU),
        (uint8_t)((ebpf_active >> 24) & 0xffU),
    };
    struct sha256_ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, domain, 12);
    sha256_update(&ctx, nonce, 32);
    sha256_update(&ctx, le_posture, 4);
    sha256_update(&ctx, le_ebpf, 4);
    sha256_final(&ctx, out);
}
#endif

static bool build_tpm2_quote_bundle(uint32_t posture_mask,
                                    uint32_t ebpf_active,
                                    const uint8_t nonce[32],
                                    bool include_event_log,
                                    uint8_t **out_buf,
                                    size_t *out_len,
                                    uint8_t out_digest[32])
{
    *out_buf = NULL;
    *out_len = 0;

    size_t event_log_len = 0;
    uint8_t *event_log = include_event_log ? read_tcg_event_log(&event_log_len) : NULL;

    struct sud_tpm_quote_bundle hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = SUD_QUOTE_BUNDLE_MAGIC;
    hdr.version = SUD_QUOTE_BUNDLE_VERSION;
    hdr.flags = SUD_QUOTE_FLAG_BOUND_CLAIMS;
    hdr.posture_mask = posture_mask;
    hdr.ebpf_active = ebpf_active;
    memcpy(hdr.nonce, nonce, 32);
    if (event_log && event_log_len > 0) {
        hdr.flags |= SUD_QUOTE_FLAG_EVENT_LOG;
        hdr.event_log_len = (uint32_t)event_log_len;
    }

#ifdef HAVE_TPM2_TSS
    if (tpm2_ensure_ak()) {
        uint16_t pcr_count = 0;
        if (tpm2_read_pcrs_0_7(hdr.pcr_values, &pcr_count)) {
            TPM2B_DATA qual;
            qual.size = 32;
            compute_bound_quote_qualifying_data(nonce, posture_mask, ebpf_active, qual.buffer);

            TPMT_SIG_SCHEME in_scheme;
            memset(&in_scheme, 0, sizeof(in_scheme));
            in_scheme.scheme = TPM2_ALG_NULL; /* Use AK's restricted ECDSA-SHA256 scheme */

            TPML_PCR_SELECTION pcr_sel;
            memset(&pcr_sel, 0, sizeof(pcr_sel));
            pcr_sel.count = 1;
            pcr_sel.pcrSelections[0].hash = TPM2_ALG_SHA256;
            pcr_sel.pcrSelections[0].sizeofSelect = 3;
            pcr_sel.pcrSelections[0].pcrSelect[0] = 0xff; /* PCR 0..7 */

            TPM2B_ATTEST *quoted = NULL;
            TPMT_SIGNATURE *sig = NULL;
            TSS2_RC rc = Esys_Quote(g_tpm_esys, g_tpm_ak,
                                    ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
                                    &qual, &in_scheme, &pcr_sel, &quoted, &sig);
            if (rc == TSS2_RC_SUCCESS && quoted && sig &&
                sig->sigAlg == TPM2_ALG_ECDSA && quoted->size > 0 && quoted->size <= 2048) {
                uint8_t sig_r[32], sig_s[32];
                copy_be_pad32(sig_r, sig->signature.ecdsa.signatureR.buffer,
                              sig->signature.ecdsa.signatureR.size);
                copy_be_pad32(sig_s, sig->signature.ecdsa.signatureS.buffer,
                              sig->signature.ecdsa.signatureS.size);

                hdr.flags |= SUD_QUOTE_FLAG_TPM2_SIGNED;
                hdr.pcr_mask = 0x00ffU;
                hdr.hash_alg = SUD_TPM_ALG_SHA256;
                hdr.sig_alg  = SUD_TPM_ALG_ECDSA;
                hdr.curve_id = SUD_TPM_ECC_NIST_P256;
                hdr.pcr_count = pcr_count;
                hdr.ak_pub_len = sizeof(g_tpm_ak_pub);
                hdr.quoted_len = quoted->size;
                hdr.sig_r_len = sizeof(sig_r);
                hdr.sig_s_len = sizeof(sig_s);

                size_t total = sizeof(hdr) + hdr.ak_pub_len + hdr.quoted_len +
                               hdr.sig_r_len + hdr.sig_s_len + hdr.event_log_len;
                uint8_t *buf = malloc(total);
                if (buf) {
                    size_t off = 0;
                    memcpy(buf + off, &hdr, sizeof(hdr));               off += sizeof(hdr);
                    memcpy(buf + off, g_tpm_ak_pub, hdr.ak_pub_len);    off += hdr.ak_pub_len;
                    memcpy(buf + off, quoted->attestationData, quoted->size); off += quoted->size;
                    memcpy(buf + off, sig_r, sizeof(sig_r));            off += sizeof(sig_r);
                    memcpy(buf + off, sig_s, sizeof(sig_s));            off += sizeof(sig_s);
                    if (event_log && event_log_len > 0) {
                        memcpy(buf + off, event_log, event_log_len);
                    }

                    struct sha256_ctx ctx;
                    sha256_init(&ctx);
                    sha256_update(&ctx, quoted->attestationData, quoted->size);
                    sha256_final(&ctx, out_digest);

                    Esys_Free(quoted);
                    Esys_Free(sig);
                    free(event_log);
                    *out_buf = buf;
                    *out_len = total;
                    return true;
                }
            } else {
                fprintf(stderr, "[sud-attestd] Esys_Quote failed: 0x%x\n", rc);
            }
            Esys_Free(quoted);
            Esys_Free(sig);
        }
    }
#endif

    /* Graceful software posture+nonce digest fallback in non-TPM VMs */
    struct sha256_ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, &posture_mask, sizeof(posture_mask));
    sha256_update(&ctx, nonce, 32);
    if (event_log && event_log_len > 0) {
        sha256_update(&ctx, event_log, event_log_len);
    }
    sha256_final(&ctx, out_digest);

    size_t total = sizeof(hdr) + event_log_len;
    uint8_t *buf = malloc(total);
    if (!buf) {
        free(event_log);
        return false;
    }
    memcpy(buf, &hdr, sizeof(hdr));
    if (event_log && event_log_len > 0) {
        memcpy(buf + sizeof(hdr), event_log, event_log_len);
    }
    free(event_log);
    *out_buf = buf;
    *out_len = total;
    return true;
}

static uint32_t compute_attestation_quote(uint32_t posture_mask,
                                          uint32_t ebpf_active,
                                          const uint8_t nonce[32],
                                          uint8_t out_digest[32])
{
    uint8_t *bundle = NULL;
    size_t blen = 0;
    if (build_tpm2_quote_bundle(posture_mask, ebpf_active, nonce, true, &bundle, &blen, out_digest)) {
        free(bundle);
        return 32U;
    }
    memset(out_digest, 0, 32);
    return 0;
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

static void fprint_json_escaped(FILE *fp, const char *s, size_t max_len)
{
    for (size_t i = 0; i < max_len && s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\') {
            fputc('\\', fp);
            fputc((int)c, fp);
        } else if (c < 0x20U || c == 0x7fU) {
            fprintf(fp, "\\u%04x", (unsigned)c);
        } else {
            fputc((int)c, fp);
        }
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
    if (g_json_logs) {
        fprintf(stderr,
                "{\"event\":\"denial\",\"type\":\"%s\",\"target_pid\":%u,\"source_pid\":%u,"
                "\"source_tid\":%u,\"uid\":%u,\"mode\":%u,\"comm\":\"",
                denial_type_str(ev->Type), ev->TargetPid, ev->SourcePid, ev->SourceTid,
                ev->SourceUid, ev->Mode);
        fprint_json_escaped(stderr, ev->SourceComm, PROTECTION_COMM_LEN);
        fprintf(stderr, "\",\"map_id\":%u,\"inode\":%llu}\n",
                ev->TargetMapId, ev->TargetInode);
    } else {
        fprintf(stderr,
                "[sud-attestd] DENIAL type=%s target_pid=%u source_pid=%u source_tid=%u "
                "uid=%u mode=0x%x comm=%.*s map_id=%u inode=%llu\n",
                denial_type_str(ev->Type), ev->TargetPid, ev->SourcePid, ev->SourceTid,
                ev->SourceUid, ev->Mode, PROTECTION_COMM_LEN, ev->SourceComm,
                ev->TargetMapId, ev->TargetInode);
    }
    fflush(stderr);
    broadcast_event(SUD_EVENT_TYPE_DENIAL, SUD_ATTEST_FLAG_SUB_DENIALS,
                    ev->TargetPid, (uid_t)ev->SourceUid, data, data_sz);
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
    broadcast_event(SUD_EVENT_TYPE_MAPPED, SUD_ATTEST_FLAG_SUB_MAPPED,
                    ev->Pid, (uid_t)-1, data, data_sz);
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
    broadcast_event(SUD_EVENT_TYPE_EXEC, SUD_ATTEST_FLAG_SUB_EXEC,
                    ev->Pid, (uid_t)ev->Uid, data, data_sz);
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
        uint64_t exec_drops = g_skel->bss ? g_skel->bss->ExecDropCount : 0;
        uint64_t mapped_drops = g_skel->bss ? g_skel->bss->MappedFileDropCount : 0;
        ProcessProtection_bpf__destroy(g_skel);
        g_skel = NULL;
        g_last_exec_drops = 0;
        g_last_mapped_drops = 0;
        fprintf(stderr,
                "[sud-attestd] eBPF ProcessProtection detached and unloaded "
                "(denials=%u mapped_exec=%u exec_drops=%lu mapped_drops=%lu)\n",
                g_denial_count, g_mapped_file_count,
                (unsigned long)exec_drops, (unsigned long)mapped_drops);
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

    if (g_skel && g_skel->bss) {
        uint64_t exec_drops = g_skel->bss->ExecDropCount;
        uint64_t mapped_drops = g_skel->bss->MappedFileDropCount;
        if (exec_drops > g_last_exec_drops || mapped_drops > g_last_mapped_drops) {
            g_last_exec_drops = exec_drops;
            g_last_mapped_drops = mapped_drops;
            struct sud_drop_stats ds;
            memset(&ds, 0, sizeof(ds));
            ds.exec_drops = exec_drops;
            ds.mapped_file_drops = mapped_drops;
            ds.denial_count = g_denial_count;
            ds.mapped_file_count = g_mapped_file_count;
            broadcast_event(SUD_EVENT_TYPE_DROPS, SUD_ATTEST_FLAG_SUB_DROPS,
                            0, 0, &ds, sizeof(ds));
        }
    }
}

static bool ebpf_tag_inode_map(int map_fd, int file_fd, union ProcessSlot want)
{
    struct ProcessSlots slots;
    memset(&slots, 0, sizeof(slots));
    (void)bpf_map_lookup_elem(map_fd, &file_fd, &slots);

    for (int i = 0; i < PROTECTION_MAX_PROTECTED; i++) {
        if (slots.Slots[i].Value == want.Value) {
            return true;
        }
    }
    for (int i = 0; i < PROTECTION_MAX_PROTECTED; i++) {
        if (slots.Slots[i].Value == 0) {
            slots.Slots[i] = want;
            return bpf_map_update_elem(map_fd, &file_fd, &slots, BPF_ANY) == 0;
        }
    }
    /* Reclaim first inactive slot if all 16 entries were previously used */
    for (int i = 0; i < PROTECTION_MAX_PROTECTED; i++) {
        bool still_live = false;
        for (int j = 0; j < PROTECTION_MAX_PROTECTED; j++) {
            if (g_targets[j].active && g_targets[j].pid == slots.Slots[i].Tgid &&
                (uint32_t)g_targets[j].cookie == slots.Slots[i].Cookie) {
                still_live = true;
                break;
            }
        }
        if (!still_live) {
            slots.Slots[i] = want;
            return bpf_map_update_elem(map_fd, &file_fd, &slots, BPF_ANY) == 0;
        }
    }
    return false;
}

static int ebpf_lock_file_fd(int slot_idx, int file_fd)
{
    struct stat st;
    if (file_fd < 0 || fstat(file_fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        return SUD_ATTEST_STATUS_BAD_REQ;
    }
    if (g_no_bpf) {
        return SUD_ATTEST_STATUS_OK;
    }
    if (!g_skel) {
        return SUD_ATTEST_STATUS_BPF_ERR;
    }

    union ProcessSlot ps;
    ps.Cookie = (uint32_t)g_targets[slot_idx].cookie;
    ps.Tgid   = g_targets[slot_idx].pid;

    int ftags_fd = bpf_map__fd(g_skel->maps.FileTags);
    int dtags_fd = bpf_map__fd(g_skel->maps.DenyTags);
    if (!ebpf_tag_inode_map(ftags_fd, file_fd, ps) ||
        !ebpf_tag_inode_map(dtags_fd, file_fd, ps)) {
        fprintf(stderr, "[sud-attestd] Failed to lock inode=%llu for pid=%u in DenyTags: %s\n",
                (unsigned long long)st.st_ino, ps.Tgid, strerror(errno));
        return SUD_ATTEST_STATUS_BPF_ERR;
    }

    fprintf(stderr, "[sud-attestd] Locked inode=%llu in DenyTags for pid=%u (cookie=0x%08x)\n",
            (unsigned long long)st.st_ino, ps.Tgid, ps.Cookie);
    fflush(stderr);
    return SUD_ATTEST_STATUS_OK;
}
#else
static void ebpf_detach_and_unload(void) {}
static int ebpf_ensure_loaded(void) { return g_no_bpf ? 0 : -1; }
static void ebpf_poll_ringbufs(void) {}
static int ebpf_lock_file_fd(int slot_idx, int file_fd)
{
    (void)slot_idx;
    struct stat st;
    if (file_fd < 0 || fstat(file_fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        return SUD_ATTEST_STATUS_BAD_REQ;
    }
    return g_no_bpf ? SUD_ATTEST_STATUS_OK : SUD_ATTEST_STATUS_UNSUPPORTED;
}
#endif /* HAVE_EAC_EBPF */

static bool inode_mapped_in_target(uint32_t pid, dev_t dev, ino_t ino)
{
    char path[64];
    snprintf(path, sizeof(path), "/proc/%u/maps", pid);
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return false;
    }
    unsigned int want_maj = major(dev);
    unsigned int want_min = minor(dev);
    char line[512];
    bool found = false;
    while (fgets(line, sizeof(line), fp)) {
        unsigned long long s = 0, e = 0, off = 0, mino = 0;
        unsigned int dmaj = 0, dmin = 0;
        char perms[8] = {0};
        if (sscanf(line, "%llx-%llx %7s %llx %x:%x %llu",
                   &s, &e, perms, &off, &dmaj, &dmin, &mino) == 7) {
            if (dmaj == want_maj && dmin == want_min && (ino_t)mino == ino) {
                found = true;
                break;
            }
        }
    }
    fclose(fp);
    return found;
}

static int lock_file_fd_checked(int slot_idx, uid_t caller_uid, int file_fd)
{
    struct stat st;
    if (file_fd < 0 || fstat(file_fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        return SUD_ATTEST_STATUS_BAD_REQ;
    }
    if (caller_uid != 0 && st.st_uid != caller_uid) {
        /*
         * Prevent non-root callers from write-locking arbitrary system data files
         * (e.g., /etc/passwd, package DBs) via DenyTags -ETXTBSY DoS: non-owned files
         * may only be locked if they are executable binaries/libraries actively
         * mapped into the protected target process.
         */
        if ((st.st_mode & 0111U) == 0 ||
            !inode_mapped_in_target(g_targets[slot_idx].pid, st.st_dev, st.st_ino)) {
            return SUD_ATTEST_STATUS_DENIED;
        }
    }
    if (g_targets[slot_idx].locked_files >= MAX_LOCKED_FILES_PER_TARGET) {
        return SUD_ATTEST_STATUS_LIMIT;
    }
    int rc = ebpf_lock_file_fd(slot_idx, file_fd);
    if (rc == SUD_ATTEST_STATUS_OK) {
        g_targets[slot_idx].locked_files++;
    }
    return rc;
}

/* =========================================================================
 * Target Registration, Ownership & Lifecycle Tracking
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
    g_targets[idx].owner_uid = 0;
    g_targets[idx].cookie = 0;
    g_targets[idx].pidfd = -1;
    g_targets[idx].locked_files = 0;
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

static int find_slot_by_cookie(uint64_t cookie)
{
    if (cookie == 0) {
        return -1;
    }
    for (int i = 0; i < PROTECTION_MAX_PROTECTED; i++) {
        if (g_targets[i].active && g_targets[i].cookie == cookie) {
            return i;
        }
    }
    return -1;
}

static uint64_t decode_cookie_nonce(const uint8_t nonce[32])
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) {
        v |= ((uint64_t)nonce[i]) << (i * 8);
    }
    return v;
}

static int count_slots_for_uid(uid_t uid)
{
    int n = 0;
    for (int i = 0; i < PROTECTION_MAX_PROTECTED; i++) {
        if (g_targets[i].active && g_targets[i].owner_uid == uid) {
            n++;
        }
    }
    return n;
}

static bool caller_can_manage_pid(uid_t caller_uid, uint32_t caller_pid, uint32_t target_pid)
{
    if (target_pid == 0) {
        return false;
    }
    if (target_pid == caller_pid || caller_uid == 0) {
        return true;
    }
    /* Non-root callers may only manage same-UID processes (e.g., Wine prefix children) */
    char path[64];
    snprintf(path, sizeof(path), "/proc/%u/status", target_pid);
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return false;
    }
    char line[256];
    bool ok = false;
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "Uid:", 4) == 0) {
            unsigned long ruid = 0, euid = 0;
            if (sscanf(line + 4, "%lu %lu", &ruid, &euid) == 2 &&
                ruid == (unsigned long)caller_uid && euid == (unsigned long)caller_uid) {
                ok = true;
            }
            break;
        }
    }
    fclose(fp);
    return ok;
}

static int register_target_pid(uint32_t pid, uid_t owner_uid, int peer_pidfd,
                               uint64_t *out_cookie, uint32_t *out_ebpf)
{
    *out_cookie = 0;
    *out_ebpf = 0;

    int existing = find_slot_by_pid(pid);
    if (existing >= 0) {
        if (peer_pidfd >= 0) {
            close(peer_pidfd);
        }
        if (owner_uid != 0 && g_targets[existing].owner_uid != owner_uid) {
            return SUD_ATTEST_STATUS_DENIED;
        }
        *out_cookie = g_targets[existing].cookie;
#ifdef HAVE_EAC_EBPF
        *out_ebpf = (g_skel != NULL) ? 1U : 0U;
#endif
        return SUD_ATTEST_STATUS_OK;
    }

    if (owner_uid != 0 && g_max_per_uid > 0 && count_slots_for_uid(owner_uid) >= g_max_per_uid) {
        if (peer_pidfd >= 0) {
            close(peer_pidfd);
        }
        return SUD_ATTEST_STATUS_LIMIT;
    }

    int free_idx = -1;
    for (int i = 0; i < PROTECTION_MAX_PROTECTED; i++) {
        if (!g_targets[i].active) {
            free_idx = i;
            break;
        }
    }
    if (free_idx < 0) {
        if (peer_pidfd >= 0) {
            close(peer_pidfd);
        }
        return SUD_ATTEST_STATUS_LIMIT;
    }

    if (!g_no_bpf) {
        if (ebpf_ensure_loaded() != 0) {
            if (peer_pidfd >= 0) {
                close(peer_pidfd);
            }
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
            if (peer_pidfd >= 0) {
                close(peer_pidfd);
            }
            if (g_active_count == 0) {
                ebpf_detach_and_unload();
            }
            return SUD_ATTEST_STATUS_BPF_ERR;
        }
        *out_ebpf = 1U;
    }
#endif

    int pfd = (peer_pidfd >= 0) ? peer_pidfd : (int)syscall(SYS_pidfd_open, (pid_t)pid, 0U);
    g_targets[free_idx].active = true;
    g_targets[free_idx].pid = pid;
    g_targets[free_idx].owner_uid = owner_uid;
    g_targets[free_idx].cookie = cookie;
    g_targets[free_idx].pidfd = pfd;
    g_targets[free_idx].locked_files = 0;
    g_active_count++;

    *out_cookie = cookie;
    fprintf(stderr, "[sud-attestd] Registered pid=%u uid=%u cookie=0x%016lx ebpf=%u (active=%d)\n",
            pid, (unsigned)owner_uid, (unsigned long)cookie, *out_ebpf, g_active_count);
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
    chmod(sock_path, g_socket_mode);

    if (listen(fd, 16) != 0) {
        perror("[sud-attestd] listen");
        unlink(sock_path);
        close(fd);
        return -1;
    }

    *created_path = true;
    return fd;
}

static bool send_all(int fd, const void *buf, size_t len)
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

static bool recv_all(int fd, void *buf, size_t len)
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

/* Receive sud_attest_req and optional single SCM_RIGHTS file descriptor */
static bool recv_req_with_fd(int cfd, struct sud_attest_req *req, int *out_fd)
{
    *out_fd = -1;
    struct iovec iov = { .iov_base = req, .iov_len = sizeof(*req) };
    union {
        char buf[CMSG_SPACE(sizeof(int) * 4)];
        struct cmsghdr align;
    } cbuf;
    memset(&cbuf, 0, sizeof(cbuf));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.buf;
    msg.msg_controllen = sizeof(cbuf.buf);

    ssize_t n = recvmsg(cfd, &msg, MSG_CMSG_CLOEXEC);
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
            size_t nfds = (cmsg->cmsg_len - CMSG_LEN(0)) / sizeof(int);
            const int *fds = (const int *)CMSG_DATA(cmsg);
            for (size_t i = 0; i < nfds; i++) {
                if (*out_fd < 0 && fds[i] >= 0) {
                    *out_fd = fds[i];
                } else if (fds[i] >= 0) {
                    close(fds[i]);
                }
            }
        }
    }

    if (n != (ssize_t)sizeof(*req)) {
        if (*out_fd >= 0) {
            close(*out_fd);
            *out_fd = -1;
        }
        return false;
    }
    return true;
}

/* Resolve root-namespace TGID from a pidfd via /proc/self/fdinfo/<fd> (container-safe). */
static bool resolve_pidfd_tgid(int pidfd, uint32_t *out_pid)
{
    if (pidfd < 0 || !out_pid) {
        return false;
    }
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", pidfd);
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return false;
    }
    char line[256];
    bool found = false;
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "Pid:", 4) == 0) {
            long v = strtol(line + 4, NULL, 10);
            if (v > 0) {
                *out_pid = (uint32_t)v;
                found = true;
            }
            break;
        }
    }
    fclose(fp);
    return found;
}

/* Returns true if cfd must stay open (active event subscriber), false to close */
static bool handle_client(int cfd)
{
    struct ucred cred;
    socklen_t cred_len = sizeof(cred);
    memset(&cred, 0, sizeof(cred));
    bool has_cred = (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) == 0 &&
                     cred_len == sizeof(cred));

    int peer_pidfd = -1;
    socklen_t pfd_len = sizeof(peer_pidfd);
    if (getsockopt(cfd, SOL_SOCKET, SO_PEERPIDFD, &peer_pidfd, &pfd_len) != 0) {
        peer_pidfd = -1;
    }

    struct sud_attest_req req;
    int passed_fd = -1;
    if (!recv_req_with_fd(cfd, &req, &passed_fd)) {
        if (peer_pidfd >= 0) close(peer_pidfd);
        return false;
    }

    /* Refresh posture dynamically so runtime sysctl/LSM changes are never stale */
    struct sud_posture_report posture_now;
    sud_collect_posture(&posture_now);
    const struct sud_posture_report *posture = &posture_now;

    struct sud_attest_resp resp;
    memset(&resp, 0, sizeof(resp));
    resp.magic = SUD_ATTEST_IPC_MAGIC;
    resp.version = SUD_ATTEST_IPC_VERSION;
    resp.posture_mask = posture->posture_mask;

    if (req.magic != SUD_ATTEST_IPC_MAGIC || req.version != SUD_ATTEST_IPC_VERSION) {
        resp.status = SUD_ATTEST_STATUS_BAD_REQ;
        (void)send_all(cfd, &resp, sizeof(resp));
        if (passed_fd >= 0) close(passed_fd);
        if (peer_pidfd >= 0) close(peer_pidfd);
        return false;
    }

    uint32_t caller_pid = (has_cred && cred.pid > 0) ? (uint32_t)cred.pid : 0U;
    uid_t caller_uid = has_cred ? cred.uid : (uid_t)-1;
    uint32_t target_pid = (req.pid != 0) ? req.pid : caller_pid;

    if (req.op == SUD_ATTEST_OP_REGISTER) {
        bool pidfd_mode = ((req.flags & SUD_ATTEST_FLAG_PIDFD) != 0) || (passed_fd >= 0);
        if (pidfd_mode) {
            uint32_t resolved = 0;
            if (passed_fd < 0 || !resolve_pidfd_tgid(passed_fd, &resolved)) {
                target_pid = 0;
            } else {
                target_pid = resolved;
            }
        }
        if (target_pid == 0 || !has_cred) {
            resp.status = SUD_ATTEST_STATUS_BAD_REQ;
        } else if (!caller_can_manage_pid(caller_uid, caller_pid, target_pid)) {
            resp.status = SUD_ATTEST_STATUS_DENIED;
        } else {
            int use_pidfd = -1;
            if (pidfd_mode && passed_fd >= 0) {
                use_pidfd = passed_fd;
                passed_fd = -1; /* Ownership transferred */
            } else if (target_pid == caller_pid && peer_pidfd >= 0) {
                use_pidfd = peer_pidfd;
                peer_pidfd = -1; /* Ownership transferred */
            }
            uint64_t cookie = 0;
            uint32_t ebpf = 0;
            resp.status = (uint16_t)register_target_pid(target_pid, caller_uid,
                                                        use_pidfd, &cookie, &ebpf);
            resp.cookie = cookie;
            resp.ebpf_active = ebpf;
            if (resp.status == SUD_ATTEST_STATUS_OK && (req.flags & SUD_ATTEST_FLAG_QUOTE)) {
                resp.quote_len = compute_attestation_quote(posture->posture_mask,
                                                           ebpf,
                                                           req.nonce,
                                                           resp.quote_digest);
            }
        }
    } else if (req.op == SUD_ATTEST_OP_UNREGISTER) {
        if ((req.flags & SUD_ATTEST_FLAG_BY_COOKIE) != 0) {
            uint64_t c = decode_cookie_nonce(req.nonce);
            int slot = find_slot_by_cookie(c);
            if (!has_cred || c == 0) {
                resp.status = SUD_ATTEST_STATUS_BAD_REQ;
            } else if (slot < 0) {
                resp.status = SUD_ATTEST_STATUS_OK;
            } else if (caller_uid != 0 && g_targets[slot].owner_uid != caller_uid) {
                resp.status = SUD_ATTEST_STATUS_DENIED;
            } else {
                untrack_slot(slot);
                resp.status = SUD_ATTEST_STATUS_OK;
            }
        } else {
            bool pidfd_mode = ((req.flags & SUD_ATTEST_FLAG_PIDFD) != 0) || (passed_fd >= 0);
            if (pidfd_mode) {
                uint32_t resolved = 0;
                if (passed_fd < 0 || !resolve_pidfd_tgid(passed_fd, &resolved)) {
                    target_pid = 0;
                } else {
                    target_pid = resolved;
                }
            }
            if (target_pid == 0 || !has_cred) {
                resp.status = SUD_ATTEST_STATUS_BAD_REQ;
            } else if (!caller_can_manage_pid(caller_uid, caller_pid, target_pid)) {
                resp.status = SUD_ATTEST_STATUS_DENIED;
            } else {
                int slot = find_slot_by_pid(target_pid);
                if (slot >= 0) {
                    if (caller_uid != 0 && g_targets[slot].owner_uid != caller_uid) {
                        resp.status = SUD_ATTEST_STATUS_DENIED;
                    } else {
                        untrack_slot(slot);
                        resp.status = SUD_ATTEST_STATUS_OK;
                    }
                } else {
                    resp.status = SUD_ATTEST_STATUS_OK;
                }
            }
        }
    } else if (req.op == SUD_ATTEST_OP_STATUS) {
        ebpf_poll_ringbufs();
        resp.status = SUD_ATTEST_STATUS_OK;
#ifdef HAVE_EAC_EBPF
        resp.ebpf_active = (g_skel != NULL) ? 1U : 0U;
#endif
        int slot = ((req.flags & SUD_ATTEST_FLAG_BY_COOKIE) != 0)
                       ? find_slot_by_cookie(decode_cookie_nonce(req.nonce))
                       : find_slot_by_pid(target_pid);
        if (slot >= 0 && (caller_uid == 0 || g_targets[slot].owner_uid == caller_uid)) {
            resp.cookie = g_targets[slot].cookie;
        }
    } else if (req.op == SUD_ATTEST_OP_QUOTE) {
        uint8_t *bundle = NULL;
        size_t bundle_len = 0;
        bool inc_log = (req.flags & SUD_ATTEST_FLAG_INCLUDE_LOG) != 0;
        uint32_t cur_ebpf = 0U;
#ifdef HAVE_EAC_EBPF
        cur_ebpf = (g_skel != NULL) ? 1U : 0U;
#endif
        if (!build_tpm2_quote_bundle(posture->posture_mask, cur_ebpf, req.nonce, inc_log,
                                     &bundle, &bundle_len, resp.quote_digest) ||
            !bundle || bundle_len == 0) {
            resp.status = SUD_ATTEST_STATUS_TPM_ERR;
            resp.denial_count = g_denial_count;
            (void)send_all(cfd, &resp, sizeof(resp));
            free(bundle);
            if (passed_fd >= 0) close(passed_fd);
            if (peer_pidfd >= 0) close(peer_pidfd);
            return false;
        }
        resp.status = SUD_ATTEST_STATUS_OK;
        resp.quote_len = (uint32_t)bundle_len;
        resp.ebpf_active = cur_ebpf;
        resp.denial_count = g_denial_count;
        if (send_all(cfd, &resp, sizeof(resp))) {
            (void)send_all(cfd, bundle, bundle_len);
        }
        free(bundle);
        if (passed_fd >= 0) close(passed_fd);
        if (peer_pidfd >= 0) close(peer_pidfd);
        return false;
    } else if (req.op == SUD_ATTEST_OP_GET_EK_AK) {
        uint8_t *blob = NULL;
        size_t blob_len = 0;
        if (!tpm2_build_ek_ak_blob(&blob, &blob_len) || !blob || blob_len == 0) {
            resp.status = SUD_ATTEST_STATUS_TPM_ERR;
            resp.denial_count = g_denial_count;
            (void)send_all(cfd, &resp, sizeof(resp));
            free(blob);
            if (passed_fd >= 0) close(passed_fd);
            if (peer_pidfd >= 0) close(peer_pidfd);
            return false;
        }
        resp.status = SUD_ATTEST_STATUS_OK;
        resp.quote_len = (uint32_t)blob_len;
#ifdef HAVE_EAC_EBPF
        resp.ebpf_active = (g_skel != NULL) ? 1U : 0U;
#endif
        resp.denial_count = g_denial_count;
        if (send_all(cfd, &resp, sizeof(resp))) {
            (void)send_all(cfd, blob, blob_len);
        }
        free(blob);
        if (passed_fd >= 0) close(passed_fd);
        if (peer_pidfd >= 0) close(peer_pidfd);
        return false;
    } else if (req.op == SUD_ATTEST_OP_ACTIVATE_CRED) {
        struct sud_tpm_activate_req areq;
        memset(&areq, 0, sizeof(areq));
        if (!recv_all(cfd, &areq, sizeof(areq)) ||
            areq.cred_blob_len == 0 || areq.enc_secret_len == 0 ||
            areq.cred_blob_len > SUD_ACTIVATE_MAX_BYTES ||
            areq.enc_secret_len > SUD_ACTIVATE_MAX_BYTES) {
            resp.status = SUD_ATTEST_STATUS_BAD_REQ;
        } else {
            uint8_t *cbuf = malloc(areq.cred_blob_len);
            uint8_t *sbuf = malloc(areq.enc_secret_len);
            if (!cbuf || !sbuf ||
                !recv_all(cfd, cbuf, areq.cred_blob_len) ||
                !recv_all(cfd, sbuf, areq.enc_secret_len)) {
                resp.status = SUD_ATTEST_STATUS_BAD_REQ;
            } else {
                uint32_t slen = 0;
                if (tpm2_activate_credential(cbuf, areq.cred_blob_len,
                                             sbuf, areq.enc_secret_len,
                                             resp.quote_digest, &slen)) {
                    resp.status = SUD_ATTEST_STATUS_OK;
                    resp.quote_len = slen;
                } else {
                    resp.status = SUD_ATTEST_STATUS_TPM_ERR;
                }
            }
            free(cbuf);
            free(sbuf);
        }
    } else if (req.op == SUD_ATTEST_OP_LOCK_FILE) {
        bool by_cookie = (req.flags & SUD_ATTEST_FLAG_BY_COOKIE) != 0;
        int slot = by_cookie
                       ? find_slot_by_cookie(decode_cookie_nonce(req.nonce))
                       : find_slot_by_pid(target_pid);
        if (passed_fd < 0 || (!by_cookie && target_pid == 0) || !has_cred) {
            resp.status = SUD_ATTEST_STATUS_BAD_REQ;
        } else if (slot < 0) {
            resp.status = SUD_ATTEST_STATUS_BAD_REQ;
        } else if (caller_uid != 0 && g_targets[slot].owner_uid != caller_uid) {
            resp.status = SUD_ATTEST_STATUS_DENIED;
        } else {
            resp.status = (uint16_t)lock_file_fd_checked(slot, caller_uid, passed_fd);
            resp.cookie = g_targets[slot].cookie;
#ifdef HAVE_EAC_EBPF
            resp.ebpf_active = (g_skel != NULL) ? 1U : 0U;
#endif
        }
    } else if (req.op == SUD_ATTEST_OP_SUBSCRIBE) {
        uint32_t mask = req.flags & (SUD_ATTEST_FLAG_SUB_DENIALS |
                                     SUD_ATTEST_FLAG_SUB_MAPPED |
                                     SUD_ATTEST_FLAG_SUB_EXEC |
                                     SUD_ATTEST_FLAG_SUB_DROPS);
        if (mask == 0) {
            mask = SUD_ATTEST_FLAG_SUB_DENIALS | SUD_ATTEST_FLAG_SUB_MAPPED |
                   SUD_ATTEST_FLAG_SUB_DROPS;
        }
        uint32_t sub_filter_pid = 0;
        bool filter_ok = has_cred;
        if (!has_cred) {
            resp.status = SUD_ATTEST_STATUS_BAD_REQ;
        } else if ((req.flags & SUD_ATTEST_FLAG_BY_COOKIE) != 0) {
            int slot = find_slot_by_cookie(decode_cookie_nonce(req.nonce));
            if (slot < 0) {
                filter_ok = false;
                resp.status = SUD_ATTEST_STATUS_BAD_REQ;
            } else if (caller_uid != 0 && g_targets[slot].owner_uid != caller_uid) {
                filter_ok = false;
                resp.status = SUD_ATTEST_STATUS_DENIED;
            } else {
                sub_filter_pid = g_targets[slot].pid;
            }
        } else if ((req.flags & SUD_ATTEST_FLAG_SUB_FILTER_PID) != 0) {
            if (!caller_can_manage_pid(caller_uid, caller_pid, req.pid)) {
                filter_ok = false;
                resp.status = SUD_ATTEST_STATUS_DENIED;
            } else {
                sub_filter_pid = req.pid;
            }
        }

        int sub_idx = -1;
        if (filter_ok) {
            int uid_subs = 0;
            for (int i = 0; i < MAX_SUBSCRIBERS; i++) {
                if (g_subs[i].active && g_subs[i].uid == caller_uid) {
                    uid_subs++;
                } else if (!g_subs[i].active && sub_idx < 0) {
                    sub_idx = i;
                }
            }
            if (sub_idx < 0 || (caller_uid != 0 && uid_subs >= MAX_SUBSCRIBERS_PER_UID)) {
                resp.status = SUD_ATTEST_STATUS_LIMIT;
            } else {
                resp.status = SUD_ATTEST_STATUS_OK;
#ifdef HAVE_EAC_EBPF
                resp.ebpf_active = (g_skel != NULL) ? 1U : 0U;
#endif
                resp.denial_count = g_denial_count;
                if (send_all(cfd, &resp, sizeof(resp))) {
                    int fl = fcntl(cfd, F_GETFL, 0);
                    if (fl >= 0) {
                        (void)fcntl(cfd, F_SETFL, fl | O_NONBLOCK);
                    }
                    g_subs[sub_idx].active = true;
                    g_subs[sub_idx].fd = cfd;
                    g_subs[sub_idx].mask = mask;
                    g_subs[sub_idx].uid = caller_uid;
                    g_subs[sub_idx].filter_pid = sub_filter_pid;
                    if (passed_fd >= 0) close(passed_fd);
                    if (peer_pidfd >= 0) close(peer_pidfd);
                    return true; /* Keep cfd open for streaming */
                }
                if (passed_fd >= 0) close(passed_fd);
                if (peer_pidfd >= 0) close(peer_pidfd);
                return false;
            }
        }
    } else {
        resp.status = SUD_ATTEST_STATUS_BAD_REQ;
    }

    resp.denial_count = g_denial_count;
    (void)send_all(cfd, &resp, sizeof(resp));
    if (passed_fd >= 0) close(passed_fd);
    if (peer_pidfd >= 0) close(peer_pidfd);
    return false;
}

/* Zero-dependency systemd Type=notify readiness signal over NOTIFY_SOCKET */
static void sd_notify_state(const char *state)
{
    const char *nsock = getenv("NOTIFY_SOCKET");
    if (!nsock || !nsock[0] || !state) {
        return;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t nlen = strlen(nsock);
    if (nlen >= sizeof(addr.sun_path)) {
        return;
    }
    socklen_t addr_len;
    if (nsock[0] == '@') {
        addr.sun_path[0] = '\0';
        memcpy(addr.sun_path + 1, nsock + 1, nlen - 1);
        addr_len = (socklen_t)(__builtin_offsetof(struct sockaddr_un, sun_path) + nlen);
    } else {
        memcpy(addr.sun_path, nsock, nlen + 1);
        addr_len = (socklen_t)(__builtin_offsetof(struct sockaddr_un, sun_path) + nlen + 1);
    }
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd >= 0) {
        (void)sendto(fd, state, strlen(state), MSG_NOSIGNAL,
                     (const struct sockaddr *)&addr, addr_len);
        close(fd);
    }
}

int main(int argc, char **argv)
{
    const char *sock_path = getenv("SUD_ATTEST_SOCK");
    if (!sock_path || !sock_path[0]) {
        sock_path = SUD_ATTEST_DEFAULT_SOCK;
    }
    g_tpm_tcti = getenv("SUD_TPM_TCTI");
    bool use_systemd = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--systemd") == 0) {
            use_systemd = true;
        } else if (strcmp(argv[i], "--no-bpf") == 0) {
            g_no_bpf = true;
        } else if (strcmp(argv[i], "--log-exec") == 0) {
            g_log_exec = true;
        } else if (strcmp(argv[i], "--json-logs") == 0) {
            g_json_logs = true;
        } else if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--tpm-tcti") == 0 && i + 1 < argc) {
            g_tpm_tcti = argv[++i];
        } else if (strcmp(argv[i], "--max-per-uid") == 0 && i + 1 < argc) {
            g_max_per_uid = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--socket-mode") == 0 && i + 1 < argc) {
            g_socket_mode = (mode_t)strtoul(argv[++i], NULL, 8);
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("Usage: %s [--systemd] [--socket <path>] [--tpm-tcti <conf>] "
                   "[--max-per-uid <N>] [--socket-mode <octal>] [--no-bpf] [--log-exec] [--json-logs]\n",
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
    for (int i = 0; i < MAX_SUBSCRIBERS; i++) {
        g_subs[i].active = false;
        g_subs[i].fd = -1;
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

    sd_notify_state("READY=1\n");

    if (g_json_logs) {
        fprintf(stderr,
                "{\"event\":\"startup\",\"socket\":\"%s\",\"pid\":%d,\"posture\":\"0x%03x\","
                "\"max_per_uid\":%d}\n",
                sock_path, (int)getpid(), posture.posture_mask, g_max_per_uid);
    } else {
        fprintf(stderr,
                "[sud-attestd] Listening on %s (pid=%d, posture=0x%03x, max_per_uid=%d, ebpf=%s, tpm=%s)\n",
                sock_path, (int)getpid(), posture.posture_mask, g_max_per_uid,
#ifdef HAVE_EAC_EBPF
                g_no_bpf ? "disabled(--no-bpf)" : "EpicGames/eac-ebpf"
#else
                "compiled-without-bpf"
#endif
                ,
#ifdef HAVE_TPM2_TSS
                (g_tpm_tcti && g_tpm_tcti[0]) ? g_tpm_tcti :
                    (access("/dev/tpmrm0", R_OK | W_OK) == 0 ? "device:/dev/tpmrm0" : "none(software-fallback)")
#else
                "compiled-without-tss2"
#endif
        );
    }
    fflush(stderr);

    while (!g_stop) {
        struct pollfd fds[1 + PROTECTION_MAX_PROTECTED + MAX_SUBSCRIBERS + 3];
        int slot_map[1 + PROTECTION_MAX_PROTECTED + MAX_SUBSCRIBERS + 3];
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

        for (int i = 0; i < MAX_SUBSCRIBERS; i++) {
            if (g_subs[i].active && g_subs[i].fd >= 0) {
                fds[nfds].fd = g_subs[i].fd;
                fds[nfds].events = POLLIN | POLLHUP | POLLERR;
                slot_map[nfds] = 1000 + i;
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
                for (int accepted = 0; accepted < MAX_ACCEPT_PER_POLL; accepted++) {
                    int cfd = accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC);
                    if (cfd < 0) {
                        break;
                    }
                    struct timeval ctv = { .tv_sec = 2, .tv_usec = 0 };
                    (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &ctv, sizeof(ctv));
                    (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &ctv, sizeof(ctv));
                    if (!handle_client(cfd)) {
                        close(cfd);
                    }
                }
            }

            for (nfds_t k = 1; k < nfds; k++) {
                if (fds[k].revents == 0) {
                    continue;
                }
                if (slot_map[k] >= 1000) {
                    int sub_idx = slot_map[k] - 1000;
                    char drain[16];
                    ssize_t dn = recv(g_subs[sub_idx].fd, drain, sizeof(drain), MSG_DONTWAIT);
                    if (dn <= 0 || (fds[k].revents & (POLLHUP | POLLERR | POLLNVAL))) {
                        drop_subscriber(sub_idx);
                    }
                } else if (slot_map[k] >= 0) {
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

    for (int i = 0; i < MAX_SUBSCRIBERS; i++) {
        drop_subscriber(i);
    }
    for (int i = 0; i < PROTECTION_MAX_PROTECTED; i++) {
        if (g_targets[i].active) {
            untrack_slot(i);
        }
    }
    ebpf_detach_and_unload();
    tpm2_shutdown();
    close(listen_fd);
    if (created_path) {
        unlink(sock_path);
    }
    return 0;
}
