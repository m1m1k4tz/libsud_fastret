/*
 * tools/sud-attest-verify.c
 *
 * Standalone remote-style TPM 2.0 Quote verifier for open-gaming-integrity.
 * Links ONLY OpenSSL libcrypto (zero libtss2 dependency), demonstrating how
 * a game/anti-cheat backend verifies a hardware-signed TPM2_Quote bundle
 * produced by sud-attestd:
 *   1. Validates bundle framing and TPMS_ATTEST magic/type (TPM2_ST_ATTEST_QUOTE)
 *   2. Verifies exact 32-byte server nonce match in TPMS_ATTEST.extraData
 *   3. Recomputes SHA-256 over quoted PCRs and asserts exact pcrDigest match
 *   4. Verifies hardware ECDSA-P256-SHA256 signature over TPMS_ATTEST
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>

#include "../include/sud_attest_ipc.h"

#ifndef SYS_getrandom
#define SYS_getrandom 318
#endif

#define TPM2_GENERATED_VALUE  0xFF544347U
#define TPM2_ST_ATTEST_QUOTE  0x8018U

static uint16_t rd_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t rd_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static uint64_t rd_be64(const uint8_t *p)
{
    return ((uint64_t)rd_be32(p) << 32) | (uint64_t)rd_be32(p + 4);
}

static bool parse_hex32(const char *hex, uint8_t out[32])
{
    if (!hex || strlen(hex) != 64) {
        return false;
    }
    for (int i = 0; i < 32; i++) {
        unsigned int byte = 0;
        for (int j = 0; j < 2; j++) {
            char c = hex[i * 2 + j];
            unsigned int v;
            if (c >= '0' && c <= '9')      v = (unsigned int)(c - '0');
            else if (c >= 'a' && c <= 'f') v = (unsigned int)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v = (unsigned int)(c - 'A' + 10);
            else return false;
            byte = (byte << 4) | v;
        }
        out[i] = (uint8_t)byte;
    }
    return true;
}

static void print_hex(FILE *fp, const uint8_t *buf, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        fprintf(fp, "%02x", buf[i]);
    }
}

static bool fill_random32(uint8_t out[32])
{
    size_t off = 0;
    while (off < 32) {
        long r = syscall(SYS_getrandom, out + off, 32 - off, 0);
        if (r > 0) {
            off += (size_t)r;
            continue;
        }
        if (r < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
    return true;
}

static ssize_t read_full_fd(int fd, void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, p + got, len - got);
        if (n > 0) {
            got += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        break;
    }
    return (ssize_t)got;
}

struct parsed_tpms_attest {
    uint32_t magic;
    uint16_t type;
    uint8_t  extra_data[32];
    uint16_t extra_data_len;
    uint64_t clock_ms;
    uint32_t reset_count;
    uint32_t restart_count;
    uint8_t  safe;
    uint64_t firmware_version;
    uint16_t pcr_hash_alg;
    uint32_t pcr_mask;
    uint8_t  pcr_digest[32];
    uint16_t pcr_digest_len;
};

/* Parse TPM 2.0 Part 2 §10.12.8 TPMS_ATTEST (TPMS_QUOTE_INFO) */
static bool parse_tpms_attest(const uint8_t *buf, size_t len, struct parsed_tpms_attest *out)
{
    memset(out, 0, sizeof(*out));
    size_t pos = 0;

    if (len < 6) {
        return false;
    }
    out->magic = rd_be32(buf + pos); pos += 4;
    out->type  = rd_be16(buf + pos); pos += 2;
    if (out->magic != TPM2_GENERATED_VALUE || out->type != TPM2_ST_ATTEST_QUOTE) {
        return false;
    }

    /* qualifiedSigner: TPM2B_NAME */
    if (pos + 2 > len) return false;
    uint16_t qsigner_len = rd_be16(buf + pos); pos += 2;
    if (pos + qsigner_len > len) return false;
    pos += qsigner_len;

    /* extraData: TPM2B_DATA (qualifyingData / server nonce) */
    if (pos + 2 > len) return false;
    uint16_t extra_len = rd_be16(buf + pos); pos += 2;
    if (pos + extra_len > len) return false;
    out->extra_data_len = extra_len;
    if (extra_len == 32) {
        memcpy(out->extra_data, buf + pos, 32);
    }
    pos += extra_len;

    /* clockInfo (8 + 4 + 4 + 1 = 17 bytes) + firmwareVersion (8 bytes) */
    if (pos + 25 > len) return false;
    out->clock_ms         = rd_be64(buf + pos); pos += 8;
    out->reset_count      = rd_be32(buf + pos); pos += 4;
    out->restart_count    = rd_be32(buf + pos); pos += 4;
    out->safe             = buf[pos++];
    out->firmware_version = rd_be64(buf + pos); pos += 8;

    /* attested.quote: TPML_PCR_SELECTION */
    if (pos + 4 > len) return false;
    uint32_t sel_count = rd_be32(buf + pos); pos += 4;
    if (sel_count == 0 || sel_count > 16) return false;
    for (uint32_t i = 0; i < sel_count; i++) {
        if (pos + 3 > len) return false;
        uint16_t halg = rd_be16(buf + pos); pos += 2;
        uint8_t sz = buf[pos++];
        if (sz == 0 || sz > 4 || pos + sz > len) return false;
        if (i == 0) {
            out->pcr_hash_alg = halg;
            uint32_t mask = 0;
            for (uint8_t b = 0; b < sz; b++) {
                mask |= ((uint32_t)buf[pos + b] << (b * 8U));
            }
            out->pcr_mask = mask;
        }
        pos += sz;
    }

    /* attested.quote.pcrDigest: TPM2B_DIGEST */
    if (pos + 2 > len) return false;
    uint16_t pd_len = rd_be16(buf + pos); pos += 2;
    if (pos + pd_len > len || pd_len != 32) return false;
    out->pcr_digest_len = pd_len;
    memcpy(out->pcr_digest, buf + pos, 32);
    pos += pd_len;

    return (pos == len);
}

static bool verify_ecdsa_p256_sha256(const uint8_t *ak_pub, size_t ak_pub_len,
                                     const uint8_t *msg, size_t msg_len,
                                     const uint8_t *sig_r, size_t sig_r_len,
                                     const uint8_t *sig_s, size_t sig_s_len)
{
    if (ak_pub_len != 65 || ak_pub[0] != 0x04 || sig_r_len == 0 || sig_s_len == 0) {
        return false;
    }

    bool ok = false;
    OSSL_PARAM_BLD *bld = NULL;
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    EVP_PKEY *pkey = NULL;
    ECDSA_SIG *ecsig = NULL;
    BIGNUM *bn_r = NULL, *bn_s = NULL;
    unsigned char *der_sig = NULL;
    EVP_MD_CTX *mctx = NULL;

    bld = OSSL_PARAM_BLD_new();
    if (!bld) goto out;
    if (!OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0)) goto out;
    if (!OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, ak_pub, ak_pub_len)) goto out;
    params = OSSL_PARAM_BLD_to_param(bld);
    if (!params) goto out;

    pctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (!pctx || EVP_PKEY_fromdata_init(pctx) <= 0 ||
        EVP_PKEY_fromdata(pctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) <= 0 || !pkey) {
        goto out;
    }

    bn_r = BN_bin2bn(sig_r, (int)sig_r_len, NULL);
    bn_s = BN_bin2bn(sig_s, (int)sig_s_len, NULL);
    ecsig = ECDSA_SIG_new();
    if (!bn_r || !bn_s || !ecsig || ECDSA_SIG_set0(ecsig, bn_r, bn_s) != 1) {
        goto out;
    }
    bn_r = NULL;
    bn_s = NULL;

    int der_len = i2d_ECDSA_SIG(ecsig, &der_sig);
    if (der_len <= 0 || !der_sig) goto out;

    mctx = EVP_MD_CTX_new();
    if (!mctx) goto out;
    if (EVP_DigestVerifyInit(mctx, NULL, EVP_sha256(), NULL, pkey) != 1) goto out;
    if (EVP_DigestVerify(mctx, der_sig, (size_t)der_len, msg, msg_len) == 1) {
        ok = true;
    }

out:
    EVP_MD_CTX_free(mctx);
    OPENSSL_free(der_sig);
    ECDSA_SIG_free(ecsig);
    BN_free(bn_r);
    BN_free(bn_s);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(pctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    return ok;
}

static bool verify_bundle(const uint8_t *raw, size_t raw_len,
                          const uint8_t *expected_nonce,
                          bool require_tpm,
                          bool json_out,
                          char *errbuf, size_t errbuf_sz)
{
    if (raw_len < sizeof(struct sud_tpm_quote_bundle)) {
        snprintf(errbuf, errbuf_sz, "bundle truncated (%zu < %zu bytes)",
                 raw_len, sizeof(struct sud_tpm_quote_bundle));
        return false;
    }

    struct sud_tpm_quote_bundle b;
    memcpy(&b, raw, sizeof(b));

    if (b.magic != SUD_QUOTE_BUNDLE_MAGIC || b.version != SUD_QUOTE_BUNDLE_VERSION) {
        snprintf(errbuf, errbuf_sz, "invalid bundle magic/version (0x%08x v%u)", b.magic, b.version);
        return false;
    }
    if (b.pcr_count > SUD_QUOTE_MAX_PCRS || b.event_log_len > SUD_QUOTE_MAX_EVENT_LOG) {
        snprintf(errbuf, errbuf_sz, "invalid pcr_count=%u or event_log_len=%u",
                 b.pcr_count, b.event_log_len);
        return false;
    }

    uint64_t need = (uint64_t)sizeof(b) + b.ak_pub_len + b.quoted_len +
                    b.sig_r_len + b.sig_s_len + b.event_log_len;
    if (need != raw_len) {
        snprintf(errbuf, errbuf_sz, "bundle length mismatch (expected %lu, got %zu)",
                 (unsigned long)need, raw_len);
        return false;
    }

    if (expected_nonce && memcmp(b.nonce, expected_nonce, 32) != 0) {
        snprintf(errbuf, errbuf_sz, "bundle header nonce mismatch");
        return false;
    }

    bool tpm_signed = (b.flags & SUD_QUOTE_FLAG_TPM2_SIGNED) != 0;
    if (!tpm_signed) {
        if (require_tpm) {
            snprintf(errbuf, errbuf_sz, "bundle is software fallback (not hardware TPM2_Quote signed)");
            return false;
        }
        if (json_out) {
            printf("{\"verified\":true,\"mode\":\"software_fallback\",\"posture_mask\":\"0x%02x\",\"event_log_bytes\":%u}\n",
                   b.posture_mask, b.event_log_len);
        } else {
            printf("[WARN] Software fallback bundle (no hardware TPM2_Quote signature; posture=0x%02x)\n",
                   b.posture_mask);
        }
        return true;
    }

    if (b.hash_alg != SUD_TPM_ALG_SHA256 || b.sig_alg != SUD_TPM_ALG_ECDSA ||
        b.curve_id != SUD_TPM_ECC_NIST_P256) {
        snprintf(errbuf, errbuf_sz, "unsupported TPM algorithms (hash=0x%x sig=0x%x curve=0x%x)",
                 b.hash_alg, b.sig_alg, b.curve_id);
        return false;
    }

    size_t off = sizeof(b);
    const uint8_t *ak_pub = raw + off; off += b.ak_pub_len;
    const uint8_t *quoted = raw + off; off += b.quoted_len;
    const uint8_t *sig_r  = raw + off; off += b.sig_r_len;
    const uint8_t *sig_s  = raw + off; off += b.sig_s_len;

    struct parsed_tpms_attest att;
    if (!parse_tpms_attest(quoted, b.quoted_len, &att)) {
        snprintf(errbuf, errbuf_sz, "malformed TPMS_ATTEST blob");
        return false;
    }

    const uint8_t *nonce_ref = expected_nonce ? expected_nonce : b.nonce;
    if (att.extra_data_len != 32 || memcmp(att.extra_data, nonce_ref, 32) != 0) {
        snprintf(errbuf, errbuf_sz, "TPMS_ATTEST.extraData nonce mismatch (possible replay)");
        return false;
    }

    if (att.pcr_hash_alg != SUD_TPM_ALG_SHA256 || att.pcr_mask != b.pcr_mask) {
        snprintf(errbuf, errbuf_sz, "PCR selection mismatch (attest mask=0x%x vs bundle 0x%x)",
                 att.pcr_mask, b.pcr_mask);
        return false;
    }

    /* Count selected PCR bits and recompute SHA-256(PCRs...) */
    uint16_t bit_count = 0;
    for (uint32_t i = 0; i < 32; i++) {
        if (att.pcr_mask & (1U << i)) {
            bit_count++;
        }
    }
    if (bit_count == 0 || bit_count != b.pcr_count) {
        snprintf(errbuf, errbuf_sz, "PCR count mismatch (mask bits=%u vs bundle pcr_count=%u)",
                 bit_count, b.pcr_count);
        return false;
    }

    uint8_t calc_pcr_digest[32];
    unsigned int dlen = 0;
    if (EVP_Digest(b.pcr_values, (size_t)b.pcr_count * 32U, calc_pcr_digest, &dlen,
                   EVP_sha256(), NULL) != 1 || dlen != 32) {
        snprintf(errbuf, errbuf_sz, "OpenSSL SHA-256 computation failed");
        return false;
    }
    if (memcmp(calc_pcr_digest, att.pcr_digest, 32) != 0) {
        snprintf(errbuf, errbuf_sz, "TPMS_ATTEST.pcrDigest does not match quoted PCR values");
        return false;
    }

    if (!verify_ecdsa_p256_sha256(ak_pub, b.ak_pub_len, quoted, b.quoted_len,
                                  sig_r, b.sig_r_len, sig_s, b.sig_s_len)) {
        snprintf(errbuf, errbuf_sz, "ECDSA-P256-SHA256 hardware signature verification FAILED");
        return false;
    }

    uint8_t ak_fp[32];
    unsigned int ak_dlen = 0;
    (void)EVP_Digest(ak_pub, b.ak_pub_len, ak_fp, &ak_dlen, EVP_sha256(), NULL);

    if (json_out) {
        printf("{\"verified\":true,\"mode\":\"tpm2_ecdsa_p256\",\"posture_mask\":\"0x%02x\","
               "\"pcr_mask\":\"0x%02x\",\"pcr_count\":%u,\"reset_count\":%u,\"restart_count\":%u,"
               "\"firmware_version\":\"0x%016lx\",\"event_log_bytes\":%u,\"ak_sha256\":\"",
               b.posture_mask, b.pcr_mask, b.pcr_count, att.reset_count, att.restart_count,
               (unsigned long)att.firmware_version, b.event_log_len);
        print_hex(stdout, ak_fp, 32);
        printf("\",\"pcr_digest\":\"");
        print_hex(stdout, att.pcr_digest, 32);
        printf("\"}\n");
    } else {
        printf("[PASS] TPM2_Quote ECDSA-P256-SHA256 VERIFIED (posture=0x%02x pcrs=0x%02x "
               "resets=%u fw=0x%016lx event_log=%uB)\n",
               b.posture_mask, b.pcr_mask, att.reset_count,
               (unsigned long)att.firmware_version, b.event_log_len);
        printf("  AK SHA-256 : ");
        print_hex(stdout, ak_fp, 32);
        printf("\n  PCR Digest : ");
        print_hex(stdout, att.pcr_digest, 32);
        printf("\n  Nonce      : ");
        print_hex(stdout, att.extra_data, 32);
        printf("\n");
    }
    return true;
}

static uint8_t *fetch_quote_from_socket(const char *sock_path, const uint8_t nonce[32],
                                        size_t *out_len)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        perror("socket");
        return NULL;
    }
    struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        fprintf(stderr, "Socket path too long: %s\n", sock_path);
        close(fd);
        return NULL;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("connect");
        close(fd);
        return NULL;
    }

    struct sud_attest_req req;
    memset(&req, 0, sizeof(req));
    req.magic   = SUD_ATTEST_IPC_MAGIC;
    req.version = SUD_ATTEST_IPC_VERSION;
    req.op      = SUD_ATTEST_OP_QUOTE;
    req.flags   = SUD_ATTEST_FLAG_QUOTE | SUD_ATTEST_FLAG_INCLUDE_LOG;
    req.pid     = (uint32_t)getpid();
    memcpy(req.nonce, nonce, 32);

    if (send(fd, &req, sizeof(req), MSG_NOSIGNAL) != (ssize_t)sizeof(req)) {
        perror("send");
        close(fd);
        return NULL;
    }

    struct sud_attest_resp resp;
    if (read_full_fd(fd, &resp, sizeof(resp)) != (ssize_t)sizeof(resp)) {
        fprintf(stderr, "Short read on sud_attest_resp\n");
        close(fd);
        return NULL;
    }
    if (resp.magic != SUD_ATTEST_IPC_MAGIC || resp.version != SUD_ATTEST_IPC_VERSION ||
        resp.status != SUD_ATTEST_STATUS_OK) {
        fprintf(stderr, "Daemon returned error status=%u\n", resp.status);
        close(fd);
        return NULL;
    }
    if (resp.quote_len < sizeof(struct sud_tpm_quote_bundle) ||
        resp.quote_len > SUD_QUOTE_MAX_BUNDLE_BYTES) {
        fprintf(stderr, "Invalid quote_len=%u\n", resp.quote_len);
        close(fd);
        return NULL;
    }

    uint8_t *buf = malloc(resp.quote_len);
    if (!buf) {
        close(fd);
        return NULL;
    }
    if (read_full_fd(fd, buf, resp.quote_len) != (ssize_t)resp.quote_len) {
        fprintf(stderr, "Short read on quote bundle (%u bytes)\n", resp.quote_len);
        free(buf);
        close(fd);
        return NULL;
    }
    close(fd);
    *out_len = resp.quote_len;
    return buf;
}

static uint8_t *load_file(const char *path, size_t *out_len)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        perror("open");
        return NULL;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0 || (size_t)st.st_size > SUD_QUOTE_MAX_BUNDLE_BYTES) {
        fprintf(stderr, "Invalid bundle file size: %s\n", path);
        close(fd);
        return NULL;
    }
    uint8_t *buf = malloc((size_t)st.st_size);
    if (!buf) {
        close(fd);
        return NULL;
    }
    if (read_full_fd(fd, buf, (size_t)st.st_size) != st.st_size) {
        free(buf);
        close(fd);
        return NULL;
    }
    close(fd);
    *out_len = (size_t)st.st_size;
    return buf;
}

int main(int argc, char **argv)
{
    const char *sock_path = NULL;
    const char *bundle_path = NULL;
    const char *out_path = NULL;
    const char *nonce_hex = NULL;
    bool require_tpm = false;
    bool json_out = false;
    bool self_test_tamper = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--bundle") == 0 && i + 1 < argc) {
            bundle_path = argv[++i];
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--nonce") == 0 && i + 1 < argc) {
            nonce_hex = argv[++i];
        } else if (strcmp(argv[i], "--require-tpm") == 0) {
            require_tpm = true;
        } else if (strcmp(argv[i], "--json") == 0) {
            json_out = true;
        } else if (strcmp(argv[i], "--self-test-tamper") == 0) {
            self_test_tamper = true;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("Usage: %s [--socket <path> | --bundle <file>] [--nonce <64hex>] "
                   "[--out <file>] [--require-tpm] [--json] [--self-test-tamper]\n", argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return 2;
        }
    }

    if (!sock_path && !bundle_path) {
        sock_path = SUD_ATTEST_DEFAULT_SOCK;
    }

    uint8_t nonce[32];
    bool have_nonce = false;
    if (nonce_hex) {
        if (!parse_hex32(nonce_hex, nonce)) {
            fprintf(stderr, "Invalid --nonce (expected 64 hex chars)\n");
            return 2;
        }
        have_nonce = true;
    } else if (sock_path) {
        if (!fill_random32(nonce)) {
            perror("getrandom");
            return 1;
        }
        have_nonce = true;
    }

    size_t raw_len = 0;
    uint8_t *raw = bundle_path ? load_file(bundle_path, &raw_len)
                               : fetch_quote_from_socket(sock_path, nonce, &raw_len);
    if (!raw) {
        return 1;
    }

    if (out_path) {
        int ofd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (ofd < 0 || write(ofd, raw, raw_len) != (ssize_t)raw_len) {
            perror("write --out");
            if (ofd >= 0) close(ofd);
            free(raw);
            return 1;
        }
        close(ofd);
    }

    char errbuf[256];
    bool ok = verify_bundle(raw, raw_len, have_nonce ? nonce : NULL,
                            require_tpm, json_out, errbuf, sizeof(errbuf));
    if (!ok) {
        if (json_out) {
            printf("{\"verified\":false,\"error\":\"%s\"}\n", errbuf);
        } else {
            fprintf(stderr, "[FAIL] Quote verification failed: %s\n", errbuf);
        }
        free(raw);
        return 1;
    }

    /* Optional negative cryptographic audit: verify single-bit tampering is rejected */
    if (self_test_tamper && raw_len > sizeof(struct sud_tpm_quote_bundle) + 80) {
        struct sud_tpm_quote_bundle hdr;
        memcpy(&hdr, raw, sizeof(hdr));
        if (hdr.flags & SUD_QUOTE_FLAG_TPM2_SIGNED) {
            uint8_t *mut = malloc(raw_len);
            if (!mut) {
                free(raw);
                return 1;
            }
            /* 1. Wrong nonce must be rejected */
            uint8_t bad_nonce[32];
            memcpy(bad_nonce, have_nonce ? nonce : hdr.nonce, 32);
            bad_nonce[0] ^= 0x01;
            if (verify_bundle(raw, raw_len, bad_nonce, true, false, errbuf, sizeof(errbuf))) {
                fprintf(stderr, "[FAIL] Tamper self-test: bad nonce unexpectedly passed!\n");
                free(mut);
                free(raw);
                return 1;
            }
            /* 2. Flipped PCR byte must be rejected */
            memcpy(mut, raw, raw_len);
            mut[offsetof(struct sud_tpm_quote_bundle, pcr_values)] ^= 0x80;
            if (verify_bundle(mut, raw_len, have_nonce ? nonce : NULL, true, false, errbuf, sizeof(errbuf))) {
                fprintf(stderr, "[FAIL] Tamper self-test: mutated PCR unexpectedly passed!\n");
                free(mut);
                free(raw);
                return 1;
            }
            /* 3. Flipped signature byte must be rejected */
            memcpy(mut, raw, raw_len);
            size_t sig_off = sizeof(hdr) + hdr.ak_pub_len + hdr.quoted_len;
            mut[sig_off] ^= 0x01;
            if (verify_bundle(mut, raw_len, have_nonce ? nonce : NULL, true, false, errbuf, sizeof(errbuf))) {
                fprintf(stderr, "[FAIL] Tamper self-test: mutated ECDSA signature unexpectedly passed!\n");
                free(mut);
                free(raw);
                return 1;
            }
            free(mut);
            if (!json_out) {
                printf("[PASS] Tamper self-test: bad nonce, mutated PCR, and mutated ECDSA signature all rejected\n");
            }
        }
    }

    free(raw);
    return 0;
}
