/*
 * src/ogi_verify.c
 * SPDX-License-Identifier: MIT
 *
 * Zero-libtss2 (OpenSSL libcrypto-only) TPM 2.0 Quote & TCG Event Log verifier.
 */
#define _GNU_SOURCE
#include "../include/ogi_verify.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>

#define TPM2_GENERATED_VALUE  0xFF544347U
#define TPM2_ST_ATTEST_QUOTE  0x8018U
#define EV_NO_ACTION          0x00000003U
#define TCG_ALG_SHA1          0x0004U
#define TCG_ALG_SHA256        0x000BU
#define TCG_ALG_SHA384        0x000CU
#define TCG_ALG_SHA512        0x000DU
#define TCG_ALG_SM3_256       0x0012U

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

static uint16_t rd_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static size_t tcg_digest_size(uint16_t alg)
{
    switch (alg) {
    case TCG_ALG_SHA1:    return 20;
    case TCG_ALG_SHA256:  return 32;
    case TCG_ALG_SHA384:  return 48;
    case TCG_ALG_SHA512:  return 64;
    case TCG_ALG_SM3_256: return 32;
    default:              return 0;
    }
}

bool ogi_compute_bound_qualifying_data(const uint8_t nonce[32],
                                       uint32_t posture_mask,
                                       uint32_t ebpf_active,
                                       uint8_t out_digest[32])
{
    if (!nonce || !out_digest) {
        return false;
    }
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

    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    if (!mctx) {
        return false;
    }
    unsigned int dlen = 0;
    bool ok = (EVP_DigestInit_ex(mctx, EVP_sha256(), NULL) == 1 &&
               EVP_DigestUpdate(mctx, domain, 12) == 1 &&
               EVP_DigestUpdate(mctx, nonce, 32) == 1 &&
               EVP_DigestUpdate(mctx, le_posture, 4) == 1 &&
               EVP_DigestUpdate(mctx, le_ebpf, 4) == 1 &&
               EVP_DigestFinal_ex(mctx, out_digest, &dlen) == 1 &&
               dlen == 32);
    EVP_MD_CTX_free(mctx);
    return ok;
}

struct parsed_tpms_attest {
    uint32_t magic;
    uint16_t type;
    uint16_t extra_data_len;
    const uint8_t *extra_data;
    uint64_t clock_val;
    uint32_t reset_count;
    uint32_t restart_count;
    uint8_t  safe;
    uint64_t firmware_version;
    uint16_t pcr_hash_alg;
    uint8_t  pcr_select_mask;
    uint16_t pcr_digest_len;
    const uint8_t *pcr_digest;
};

static bool parse_tpms_attest(const uint8_t *buf, size_t len, struct parsed_tpms_attest *out)
{
    memset(out, 0, sizeof(*out));
    size_t off = 0;

    if (len < 6) return false;
    out->magic = rd_be32(buf + off); off += 4;
    out->type  = rd_be16(buf + off); off += 2;
    if (out->magic != TPM2_GENERATED_VALUE || out->type != TPM2_ST_ATTEST_QUOTE) {
        return false;
    }

    if (off + 2 > len) return false;
    uint16_t qname_len = rd_be16(buf + off); off += 2;
    if (off + qname_len > len) return false;
    off += qname_len;

    if (off + 2 > len) return false;
    out->extra_data_len = rd_be16(buf + off); off += 2;
    if (off + out->extra_data_len > len) return false;
    out->extra_data = buf + off;
    off += out->extra_data_len;

    if (off + 17 + 8 > len) return false;
    out->clock_val     = rd_be64(buf + off); off += 8;
    out->reset_count   = rd_be32(buf + off); off += 4;
    out->restart_count = rd_be32(buf + off); off += 4;
    out->safe          = buf[off++];
    out->firmware_version = rd_be64(buf + off); off += 8;

    if (off + 4 > len) return false;
    uint32_t sel_count = rd_be32(buf + off); off += 4;
    if (sel_count == 0 || sel_count > 16) return false;

    for (uint32_t i = 0; i < sel_count; i++) {
        if (off + 3 > len) return false;
        uint16_t halg = rd_be16(buf + off); off += 2;
        uint8_t sz = buf[off++];
        if (sz == 0 || sz > 4 || off + sz > len) return false;
        if (i == 0) {
            out->pcr_hash_alg = halg;
            out->pcr_select_mask = buf[off];
        }
        off += sz;
    }

    if (off + 2 > len) return false;
    out->pcr_digest_len = rd_be16(buf + off); off += 2;
    if (off + out->pcr_digest_len != len) return false;
    out->pcr_digest = buf + off;
    return true;
}

static bool verify_ecdsa_p256_sha256(const uint8_t ak_pub[65],
                                     const uint8_t *msg, size_t msg_len,
                                     const uint8_t sig_r[32], const uint8_t sig_s[32])
{
    if (ak_pub[0] != 0x04) {
        return false;
    }

    bool ok = false;
    OSSL_PARAM_BLD *bld = NULL;
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    EVP_PKEY *pkey = NULL;
    ECDSA_SIG *ecdsa = NULL;
    BIGNUM *r = NULL, *s = NULL;
    unsigned char *der_sig = NULL;
    EVP_MD_CTX *mctx = NULL;

    bld = OSSL_PARAM_BLD_new();
    if (!bld ||
        !OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0) ||
        !OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, ak_pub, 65)) {
        goto done;
    }
    params = OSSL_PARAM_BLD_to_param(bld);
    pctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (!params || !pctx ||
        EVP_PKEY_fromdata_init(pctx) <= 0 ||
        EVP_PKEY_fromdata(pctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) <= 0 || !pkey) {
        goto done;
    }

    r = BN_bin2bn(sig_r, 32, NULL);
    s = BN_bin2bn(sig_s, 32, NULL);
    ecdsa = ECDSA_SIG_new();
    if (!r || !s || !ecdsa || ECDSA_SIG_set0(ecdsa, r, s) != 1) {
        BN_free(r);
        BN_free(s);
        goto done;
    }
    r = s = NULL; /* Owned by ecdsa */

    int der_len = i2d_ECDSA_SIG(ecdsa, &der_sig);
    if (der_len <= 0 || !der_sig) {
        goto done;
    }

    mctx = EVP_MD_CTX_new();
    if (!mctx ||
        EVP_DigestVerifyInit(mctx, NULL, EVP_sha256(), NULL, pkey) != 1 ||
        EVP_DigestVerifyUpdate(mctx, msg, msg_len) != 1 ||
        EVP_DigestVerifyFinal(mctx, der_sig, (size_t)der_len) != 1) {
        goto done;
    }
    ok = true;

done:
    EVP_MD_CTX_free(mctx);
    OPENSSL_free(der_sig);
    ECDSA_SIG_free(ecdsa);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(pctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    return ok;
}

int ogi_replay_tcg_event_log_sha256(const uint8_t *log, size_t log_len,
                                    const uint8_t quoted_pcrs[SUD_QUOTE_MAX_PCRS][32],
                                    uint8_t replayed_pcrs_out[SUD_QUOTE_MAX_PCRS][32],
                                    uint32_t *entries_out,
                                    bool *matches_out)
{
    if (!log || log_len < 32 || !replayed_pcrs_out || !entries_out || !matches_out) {
        return -1;
    }
    memset(replayed_pcrs_out, 0, SUD_QUOTE_MAX_PCRS * 32);
    *entries_out = 0;
    *matches_out = false;

    /*
     * First record is the legacy TCG_PCClientPCREvent header:
     *   uint32_t pcr_index (0)
     *   uint32_t event_type (EV_NO_ACTION = 3)
     *   uint8_t  digest[20]
     *   uint32_t event_size
     *   uint8_t  event[event_size] ("Spec ID Event03\0" ...)
     */
    uint32_t first_type = rd_le32(log + 4);
    uint32_t first_sz   = rd_le32(log + 28);
    if (first_type != EV_NO_ACTION || 32U + (size_t)first_sz > log_len) {
        return -1;
    }
    if (first_sz < 16 || memcmp(log + 32, "Spec ID Event03", 15) != 0) {
        return -1;
    }

    size_t off = 32U + (size_t)first_sz;
    uint32_t entries = 0;

    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    if (!mctx) {
        return -1;
    }

    while (off < log_len) {
        if (off + 12 > log_len) {
            EVP_MD_CTX_free(mctx);
            return -1;
        }
        uint32_t pcr_idx   = rd_le32(log + off);     off += 4;
        uint32_t ev_type   = rd_le32(log + off);     off += 4;
        uint32_t dig_count = rd_le32(log + off);     off += 4;
        if (dig_count > 16) {
            EVP_MD_CTX_free(mctx);
            return -1;
        }

        const uint8_t *sha256_dig = NULL;
        for (uint32_t i = 0; i < dig_count; i++) {
            if (off + 2 > log_len) {
                EVP_MD_CTX_free(mctx);
                return -1;
            }
            uint16_t alg = rd_le16(log + off); off += 2;
            size_t dsz = tcg_digest_size(alg);
            if (dsz == 0 || off + dsz > log_len) {
                EVP_MD_CTX_free(mctx);
                return -1;
            }
            if (alg == TCG_ALG_SHA256) {
                sha256_dig = log + off;
            }
            off += dsz;
        }

        if (off + 4 > log_len) {
            EVP_MD_CTX_free(mctx);
            return -1;
        }
        uint32_t ev_sz = rd_le32(log + off); off += 4;
        if (off + ev_sz > log_len) {
            EVP_MD_CTX_free(mctx);
            return -1;
        }
        off += ev_sz;

        if (ev_type != EV_NO_ACTION && sha256_dig && pcr_idx < SUD_QUOTE_MAX_PCRS) {
            uint8_t next_pcr[32];
            unsigned int dlen = 0;
            if (EVP_DigestInit_ex(mctx, EVP_sha256(), NULL) != 1 ||
                EVP_DigestUpdate(mctx, replayed_pcrs_out[pcr_idx], 32) != 1 ||
                EVP_DigestUpdate(mctx, sha256_dig, 32) != 1 ||
                EVP_DigestFinal_ex(mctx, next_pcr, &dlen) != 1 ||
                dlen != 32) {
                EVP_MD_CTX_free(mctx);
                return -1;
            }
            memcpy(replayed_pcrs_out[pcr_idx], next_pcr, 32);
        }
        entries++;
    }

    EVP_MD_CTX_free(mctx);
    *entries_out = entries;
    if (quoted_pcrs) {
        *matches_out = (memcmp(replayed_pcrs_out, quoted_pcrs, SUD_QUOTE_MAX_PCRS * 32) == 0);
    }
    return 0;
}

int ogi_verify_quote_bundle(const uint8_t *buf, size_t len,
                            const uint8_t *expected_nonce,
                            bool require_tpm2,
                            struct ogi_verify_result *out)
{
    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    if (!buf || len < sizeof(struct sud_tpm_quote_bundle)) {
        snprintf(out->error, sizeof(out->error), "Quote bundle too small (%zu bytes)", len);
        return -1;
    }

    struct sud_tpm_quote_bundle hdr;
    memcpy(&hdr, buf, sizeof(hdr));
    if (hdr.magic != SUD_QUOTE_BUNDLE_MAGIC || hdr.version != SUD_QUOTE_BUNDLE_VERSION) {
        snprintf(out->error, sizeof(out->error), "Invalid quote bundle magic/version (0x%08x v%u)",
                 hdr.magic, hdr.version);
        return -1;
    }

    size_t expected_total = sizeof(hdr) + (size_t)hdr.ak_pub_len + (size_t)hdr.quoted_len +
                            (size_t)hdr.sig_r_len + (size_t)hdr.sig_s_len + (size_t)hdr.event_log_len;
    if (expected_total != len) {
        snprintf(out->error, sizeof(out->error), "Truncated/malformed bundle (len=%zu expected=%zu)",
                 len, expected_total);
        return -1;
    }

    if (expected_nonce && memcmp(hdr.nonce, expected_nonce, 32) != 0) {
        snprintf(out->error, sizeof(out->error), "Bundle header nonce does not match expected server nonce");
        return -1;
    }

    out->posture_mask = hdr.posture_mask;
    out->ebpf_active  = hdr.ebpf_active;
    out->pcr_mask     = hdr.pcr_mask;
    out->pcr_count    = hdr.pcr_count;
    out->claims_bound = (hdr.flags & SUD_QUOTE_FLAG_BOUND_CLAIMS) != 0;
    out->event_log_present = (hdr.event_log_len > 0);
    memcpy(out->pcr_values, hdr.pcr_values, sizeof(out->pcr_values));

    if ((hdr.flags & SUD_QUOTE_FLAG_TPM2_SIGNED) == 0) {
        if (require_tpm2) {
            snprintf(out->error, sizeof(out->error), "Bundle is unsigned software fallback (no TPM2_Quote)");
            return -1;
        }
        out->valid = true;
        return 0;
    }

    if (hdr.ak_pub_len != 65 || hdr.sig_r_len != 32 || hdr.sig_s_len != 32 ||
        hdr.quoted_len < 32 || hdr.hash_alg != SUD_TPM_ALG_SHA256 ||
        hdr.sig_alg != SUD_TPM_ALG_ECDSA || hdr.curve_id != SUD_TPM_ECC_NIST_P256 ||
        hdr.pcr_count == 0 || hdr.pcr_count > SUD_QUOTE_MAX_PCRS) {
        snprintf(out->error, sizeof(out->error), "Unsupported or malformed TPM2_Quote algorithms/sizes");
        return -1;
    }

    size_t off = sizeof(hdr);
    const uint8_t *ak_pub    = buf + off; off += hdr.ak_pub_len;
    const uint8_t *quoted    = buf + off; off += hdr.quoted_len;
    const uint8_t *sig_r     = buf + off; off += hdr.sig_r_len;
    const uint8_t *sig_s     = buf + off; off += hdr.sig_s_len;
    const uint8_t *event_log = buf + off;

    memcpy(out->ak_pub, ak_pub, 65);

    struct parsed_tpms_attest att;
    if (!parse_tpms_attest(quoted, hdr.quoted_len, &att)) {
        snprintf(out->error, sizeof(out->error), "Failed to parse TPM 2.0 TPMS_ATTEST structure");
        return -1;
    }

    const uint8_t *want_nonce = expected_nonce ? expected_nonce : hdr.nonce;
    uint8_t expected_extra[32];
    if (out->claims_bound) {
        if (!ogi_compute_bound_qualifying_data(want_nonce, hdr.posture_mask,
                                               hdr.ebpf_active, expected_extra)) {
            snprintf(out->error, sizeof(out->error), "SHA-256 bound qualifyingData computation failed");
            return -1;
        }
    } else {
        memcpy(expected_extra, want_nonce, 32);
    }

    if (att.extra_data_len != 32 || memcmp(att.extra_data, expected_extra, 32) != 0) {
        snprintf(out->error, sizeof(out->error),
                 out->claims_bound
                     ? "TPMS_ATTEST.extraData bound claims mismatch (tampered nonce/posture/ebpf)"
                     : "TPMS_ATTEST.extraData does not match server nonce");
        return -1;
    }

    if (att.pcr_hash_alg != SUD_TPM_ALG_SHA256 || att.pcr_digest_len != 32) {
        snprintf(out->error, sizeof(out->error), "Unexpected TPMS_ATTEST PCR hash algorithm");
        return -1;
    }

    /* Recompute SHA-256(concat(selected PCRs)) */
    uint8_t calc_pcr_digest[32];
    unsigned int dlen = 0;
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    if (!mctx || EVP_DigestInit_ex(mctx, EVP_sha256(), NULL) != 1) {
        EVP_MD_CTX_free(mctx);
        snprintf(out->error, sizeof(out->error), "OpenSSL SHA-256 init failed");
        return -1;
    }
    int matched_pcrs = 0;
    for (int p = 0; p < (int)SUD_QUOTE_MAX_PCRS; p++) {
        if (att.pcr_select_mask & (1U << p)) {
            EVP_DigestUpdate(mctx, hdr.pcr_values[p], 32);
            matched_pcrs++;
        }
    }
    bool dig_ok = (EVP_DigestFinal_ex(mctx, calc_pcr_digest, &dlen) == 1 && dlen == 32);
    EVP_MD_CTX_free(mctx);
    if (!dig_ok || matched_pcrs == 0 || memcmp(calc_pcr_digest, att.pcr_digest, 32) != 0) {
        snprintf(out->error, sizeof(out->error), "Recomputed PCR digest does not match TPMS_ATTEST.pcrDigest");
        return -1;
    }

    if (!verify_ecdsa_p256_sha256(ak_pub, quoted, hdr.quoted_len, sig_r, sig_s)) {
        snprintf(out->error, sizeof(out->error), "ECDSA-P256-SHA256 signature verification FAILED");
        return -1;
    }

    out->tpm2_signed      = true;
    out->tpm_clock        = att.clock_val;
    out->reset_count      = att.reset_count;
    out->restart_count    = att.restart_count;
    out->safe             = att.safe;
    out->firmware_version = (uint32_t)att.firmware_version;
    memcpy(out->pcr_digest, calc_pcr_digest, 32);

    {
        unsigned int alen = 0;
        EVP_MD_CTX *actx = EVP_MD_CTX_new();
        if (actx) {
            if (EVP_DigestInit_ex(actx, EVP_sha256(), NULL) == 1 &&
                EVP_DigestUpdate(actx, ak_pub, 65) == 1) {
                (void)EVP_DigestFinal_ex(actx, out->ak_sha256, &alen);
            }
            EVP_MD_CTX_free(actx);
        }
    }

    if (hdr.event_log_len > 0) {
        uint8_t replayed[SUD_QUOTE_MAX_PCRS][32];
        uint32_t entries = 0;
        bool matches = false;
        if (ogi_replay_tcg_event_log_sha256(event_log, hdr.event_log_len,
                                            hdr.pcr_values, replayed,
                                            &entries, &matches) == 0) {
            out->event_log_replayed = true;
            out->event_log_entries = entries;
            out->event_log_matches_pcrs = matches;
        }
    }

    out->valid = true;
    return 0;
}
