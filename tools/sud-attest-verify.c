/*
 * tools/sud-attest-verify.c
 * SPDX-License-Identifier: MIT
 *
 * Standalone remote-style TPM 2.0 Quote verifier CLI for open-gaming-integrity.
 * Links ONLY libogi_verify.a + libogi_client.a + OpenSSL libcrypto (zero libtss2).
 *
 * Usage:
 *   sud-attest-verify --socket <path> [--nonce <64-hex>] [--save <file.ogiq>]
 *                     [--json] [--allow-software] [--tamper-test]
 *   sud-attest-verify --file <file.ogiq> [--nonce <64-hex>] [--json] [--allow-software]
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "../include/ogi_client.h"
#include "../include/ogi_verify.h"

#ifndef SYS_getrandom
#define SYS_getrandom 318
#endif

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

static bool load_file(const char *path, uint8_t **out_buf, size_t *out_len)
{
    *out_buf = NULL;
    *out_len = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < (off_t)sizeof(struct sud_tpm_quote_bundle) ||
        (size_t)st.st_size > SUD_QUOTE_MAX_BUNDLE_BYTES) {
        close(fd);
        return false;
    }
    size_t sz = (size_t)st.st_size;
    uint8_t *buf = malloc(sz);
    if (!buf) {
        close(fd);
        return false;
    }
    size_t got = 0;
    while (got < sz) {
        ssize_t n = read(fd, buf + got, sz - got);
        if (n > 0) {
            got += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        break;
    }
    close(fd);
    if (got != sz) {
        free(buf);
        return false;
    }
    *out_buf = buf;
    *out_len = sz;
    return true;
}

static void print_json_result(const struct ogi_verify_result *res)
{
    printf("{\n");
    printf("  \"verified\": %s,\n", res->valid ? "true" : "false");
    printf("  \"mode\": \"%s\",\n", res->tpm2_signed ? "tpm2_ecdsa_p256" : "software_fallback");
    printf("  \"claims_bound\": %s,\n", res->claims_bound ? "true" : "false");
    printf("  \"posture_mask\": \"0x%03x\",\n", res->posture_mask);
    printf("  \"ebpf_active\": %u,\n", res->ebpf_active);
    printf("  \"pcr_mask\": \"0x%02x\",\n", res->pcr_mask);
    printf("  \"pcr_count\": %u,\n", res->pcr_count);
    printf("  \"tpm_clock\": %llu,\n", (unsigned long long)res->tpm_clock);
    printf("  \"reset_count\": %u,\n", res->reset_count);
    printf("  \"restart_count\": %u,\n", res->restart_count);
    printf("  \"event_log\": { \"present\": %s, \"replayed\": %s, \"matches_pcrs\": %s, \"entries\": %u, "
           "\"secure_boot_seen\": %s, \"secure_boot_enabled\": %s, \"has_db\": %s, "
           "\"cmdline_lockdown\": %s, \"cmdline_lsm_bpf\": %s, \"cmdline_iommu_strict\": %s },\n",
           res->event_log_present ? "true" : "false",
           res->event_log_replayed ? "true" : "false",
           res->event_log_matches_pcrs ? "true" : "false",
           res->event_log_entries,
           res->boot_claims.secure_boot_seen ? "true" : "false",
           res->boot_claims.secure_boot_enabled ? "true" : "false",
           res->boot_claims.has_db ? "true" : "false",
           res->boot_claims.cmdline_lockdown ? "true" : "false",
           res->boot_claims.cmdline_lsm_bpf ? "true" : "false",
           res->boot_claims.cmdline_iommu_strict ? "true" : "false");
    printf("  \"ak_sha256\": \"");
    if (res->tpm2_signed) {
        print_hex(stdout, res->ak_sha256, 32);
    }
    printf("\",\n");
    printf("  \"pcr_digest\": \"");
    if (res->tpm2_signed) {
        print_hex(stdout, res->pcr_digest, 32);
    }
    printf("\",\n");
    printf("  \"ak_pub\": \"");
    if (res->tpm2_signed) {
        print_hex(stdout, res->ak_pub, 65);
    }
    printf("\",\n");
    printf("  \"error\": \"%s\"\n", res->error);
    printf("}\n");
}

int main(int argc, char **argv)
{
    const char *sock_path = NULL;
    const char *in_file = NULL;
    const char *save_file = NULL;
    const char *nonce_hex = NULL;
    bool allow_software = false;
    bool tamper_test = false;
    bool json_out = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if ((strcmp(argv[i], "--file") == 0 || strcmp(argv[i], "--bundle") == 0) &&
                   i + 1 < argc) {
            in_file = argv[++i];
        } else if ((strcmp(argv[i], "--save") == 0 || strcmp(argv[i], "--out") == 0) &&
                   i + 1 < argc) {
            save_file = argv[++i];
        } else if (strcmp(argv[i], "--nonce") == 0 && i + 1 < argc) {
            nonce_hex = argv[++i];
        } else if (strcmp(argv[i], "--allow-software") == 0) {
            allow_software = true;
        } else if (strcmp(argv[i], "--require-tpm") == 0) {
            allow_software = false;
        } else if (strcmp(argv[i], "--tamper-test") == 0 ||
                   strcmp(argv[i], "--self-test-tamper") == 0) {
            tamper_test = true;
        } else if (strcmp(argv[i], "--json") == 0) {
            json_out = true;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("Usage: %s (--socket <path> | --bundle <file.ogiq>) [--nonce <64-hex>] "
                   "[--out <file.ogiq>] [--json] [--require-tpm] [--allow-software] [--self-test-tamper]\n", argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return 2;
        }
    }

    if (!sock_path && !in_file) {
        sock_path = SUD_ATTEST_DEFAULT_SOCK;
    }

    uint8_t nonce[32];
    bool have_nonce = false;
    if (nonce_hex) {
        if (!parse_hex32(nonce_hex, nonce)) {
            fprintf(stderr, "[FAIL] --nonce must be 64 hex characters (32 bytes)\n");
            return 2;
        }
        have_nonce = true;
    } else if (sock_path) {
        if (!fill_random32(nonce)) {
            fprintf(stderr, "[FAIL] getrandom() failed\n");
            return 1;
        }
        have_nonce = true;
    }

    uint8_t *bundle = NULL;
    size_t bundle_len = 0;
    if (in_file) {
        if (!load_file(in_file, &bundle, &bundle_len)) {
            fprintf(stderr, "[FAIL] Could not load quote bundle %s\n", in_file);
            return 1;
        }
    } else {
        struct sud_attest_resp resp;
        if (ogi_request_quote(sock_path, nonce, true, &bundle, &bundle_len, &resp) != 0) {
            fprintf(stderr, "[FAIL] Could not fetch quote bundle from %s (status=%u)\n",
                    sock_path, resp.status);
            return 1;
        }
        if (save_file) {
            int sfd = open(save_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            if (sfd >= 0) {
                size_t woff = 0;
                while (woff < bundle_len) {
                    ssize_t wn = write(sfd, bundle + woff, bundle_len - woff);
                    if (wn > 0) {
                        woff += (size_t)wn;
                    } else if (wn < 0 && errno == EINTR) {
                        continue;
                    } else {
                        break;
                    }
                }
                close(sfd);
            }
        }
    }

    struct ogi_verify_result res;
    int vrc = ogi_verify_quote_bundle(bundle, bundle_len,
                                      have_nonce ? nonce : NULL,
                                      !allow_software, &res);
    if (json_out) {
        print_json_result(&res);
        free(bundle);
        return vrc == 0 ? 0 : 1;
    }

    if (vrc != 0) {
        fprintf(stderr, "[FAIL] %s\n", res.error);
        free(bundle);
        return 1;
    }

    if (!res.tpm2_signed) {
        printf("[PASS] Software fallback quote bundle parsed (posture=0x%03x, ebpf=%u, no TPM2 signature)\n",
               res.posture_mask, res.ebpf_active);
    } else {
        printf("[PASS] Hardware TPM2_Quote ECDSA-P256-SHA256 verified (OpenSSL libcrypto, zero libtss2)\n");
        printf("       posture=0x%03x ebpf=%u claims_bound=%s pcr_mask=0x%02x pcr_count=%u "
               "clock=%llu resets=%u\n",
               res.posture_mask, res.ebpf_active, res.claims_bound ? "yes" : "no",
               res.pcr_mask, res.pcr_count,
               (unsigned long long)res.tpm_clock, res.reset_count);
        printf("       ak_pub=");
        print_hex(stdout, res.ak_pub, 16);
        printf("... (65B SEC1 P-256)\n");
        if (res.event_log_present) {
            printf("       event_log: replayed=%s entries=%u matches_pcrs=%s\n",
                   res.event_log_replayed ? "yes" : "no",
                   res.event_log_entries,
                   res.event_log_matches_pcrs ? "yes" : "no");
        }
    }

    if (tamper_test && res.tpm2_signed) {
        /* 1. Flip a bit in the ECDSA signature */
        uint8_t *tampered = malloc(bundle_len);
        if (!tampered) {
            free(bundle);
            return 1;
        }
        memcpy(tampered, bundle, bundle_len);
        struct sud_tpm_quote_bundle hdr;
        memcpy(&hdr, tampered, sizeof(hdr));
        size_t sig_off = sizeof(hdr) + hdr.ak_pub_len + hdr.quoted_len;
        tampered[sig_off] ^= 0x01;

        struct ogi_verify_result bad;
        if (ogi_verify_quote_bundle(tampered, bundle_len,
                                    have_nonce ? nonce : NULL, true, &bad) == 0) {
            fprintf(stderr, "[FAIL] Tamper self-test FAILED: verifier accepted corrupted signature!\n");
            free(tampered);
            free(bundle);
            return 1;
        }

        /* 2. Flip posture_mask in header to verify BOUND_CLAIMS rejects unsigned header forgery */
        memcpy(tampered, bundle, bundle_len);
        hdr.posture_mask ^= 0x00ffU;
        memcpy(tampered, &hdr, sizeof(hdr));
        if (ogi_verify_quote_bundle(tampered, bundle_len,
                                    have_nonce ? nonce : NULL, true, &bad) == 0) {
            fprintf(stderr, "[FAIL] Tamper self-test FAILED: verifier accepted forged posture_mask!\n");
            free(tampered);
            free(bundle);
            return 1;
        }

        free(tampered);
        printf("[PASS] Tamper self-test passed (corrupted signature + forged posture_mask rejected)\n");
    }

    free(bundle);
    return 0;
}
