/*
 * include/ogi_verify.h
 * SPDX-License-Identifier: MIT
 *
 * Zero-libtss2 (OpenSSL libcrypto-only) TPM 2.0 Quote, MakeCredential,
 * EK X.509 Certificate, and TCG Event Log verifier library for
 * open-gaming-integrity game/anti-cheat backends.
 */
#ifndef OGI_VERIFY_H
#define OGI_VERIFY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "sud_attest_ipc.h"

#ifdef __cplusplus
extern "C" {
#endif

struct ogi_tcg_boot_claims {
    bool     secure_boot_seen;
    bool     secure_boot_enabled;
    bool     has_pk;
    bool     has_db;
    bool     has_dbx;
    bool     cmdline_seen;
    bool     cmdline_lockdown;
    bool     cmdline_iommu_strict;
    bool     cmdline_lsm_bpf;
    bool     cmdline_sig_enforce;
    char     cmdline[256];
};

struct ogi_verify_result {
    bool     valid;
    bool     tpm2_signed;
    bool     claims_bound;
    bool     event_log_present;
    bool     event_log_replayed;
    bool     event_log_matches_pcrs;
    uint32_t event_log_entries;
    uint32_t posture_mask;
    uint32_t ebpf_active;
    uint32_t pcr_mask;
    uint16_t pcr_count;
    uint32_t firmware_version;
    uint32_t reset_count;
    uint32_t restart_count;
    uint8_t  safe;
    uint64_t tpm_clock;
    uint8_t  ak_pub[65];
    uint8_t  ak_sha256[32];
    uint8_t  pcr_digest[32];
    uint8_t  pcr_values[SUD_QUOTE_MAX_PCRS][32];
    struct ogi_tcg_boot_claims boot_claims;
    char     error[192];
};

struct ogi_ek_ak_parsed {
    uint16_t       flags;
    const uint8_t *ek_pub;
    size_t         ek_pub_len;
    const uint8_t *ek_cert;
    size_t         ek_cert_len;
    const uint8_t *ak_pub;
    size_t         ak_pub_len;
    const uint8_t *ak_name;
    size_t         ak_name_len;
};

/*
 * Compute the bound qualifyingData digest:
 *   SHA-256("OGI-QUOTE-V1" || nonce[32] || le32(posture_mask) || le32(ebpf_active))
 */
bool ogi_compute_bound_qualifying_data(const uint8_t nonce[32],
                                       uint32_t posture_mask,
                                       uint32_t ebpf_active,
                                       uint8_t out_digest[32]);

/*
 * Parse a raw SUD_ATTEST_OP_GET_EK_AK response blob into zero-copy slice pointers.
 * Returns 0 on success, -1 if malformed.
 */
int ogi_parse_ek_ak_blob(const uint8_t *blob, size_t blob_len,
                         struct ogi_ek_ak_parsed *out);

/*
 * Pure OpenSSL TPM 2.0 MakeCredential (TCG TPM 2.0 Part 1 & 3) for standard
 * RSA-2048 SHA-256 AES-128-CFB TCG EK + arbitrary AK TPM2B_NAME.
 *
 * Encrypts secret[secret_len] (1..32 bytes) so ONLY the hardware TPM holding
 * both ek_pub and the resident AK matching ak_name can recover it via
 * TPM2_ActivateCredential (ogi_activate_credential()).
 *
 * cred_blob_out must have capacity >= 36 + secret_len (use >= 128).
 * enc_secret_out must have capacity >= 256 (RSA-2048 OAEP block size).
 * Returns 0 on success, -1 on failure (err_out populated if non-NULL).
 */
int ogi_make_credential(const uint8_t *ek_pub, size_t ek_pub_len,
                        const uint8_t *ak_name, size_t ak_name_len,
                        const uint8_t *secret, size_t secret_len,
                        uint8_t *cred_blob_out, size_t *cred_blob_len_io,
                        uint8_t *enc_secret_out, size_t *enc_secret_len_io,
                        char *err_out, size_t err_cap);

/*
 * Verify an X.509 DER TPM Endorsement Key certificate against a PEM CA bundle
 * file (ca_pem_path) or in-memory PEM buffer (ca_pem_buf/ca_pem_len).
 * If ek_pub != NULL, also verifies that the certificate's public key matches
 * the RSA public modulus/exponent in ek_pub (marshaled TPM2B_PUBLIC).
 * Returns 0 on success, -1 on failure (err_out populated if non-NULL).
 */
int ogi_verify_ek_cert(const uint8_t *ek_cert_der, size_t ek_cert_len,
                       const uint8_t *ek_pub, size_t ek_pub_len,
                       const char *ca_pem_path,
                       const char *ca_pem_buf, size_t ca_pem_len,
                       char *err_out, size_t err_cap);

/*
 * Verify a binary .ogiq bundle produced by sud-attestd (SUD_ATTEST_OP_QUOTE):
 *   1. Validates framing, magic/version, and exact trailing slice bounds
 *   2. Parses TPM 2.0 TPMS_ATTEST (TPM2_GENERATED_VALUE + TPM2_ST_ATTEST_QUOTE)
 *   3. Verifies server nonce (and posture_mask + ebpf_active when BOUND_CLAIMS is set)
 *   4. Recomputes SHA-256 over quoted PCRs and asserts exact pcrDigest match
 *   5. Verifies ECDSA-P256-SHA256 hardware signature via OpenSSL EVP_DigestVerify
 *   6. If an optional TCG Crypto Agile (TCG_PCR_EVENT2) event log is attached,
 *      replays SHA-256 digests for PCRs 0..7, compares against quoted PCR values,
 *      and extracts semantic Secure Boot + Linux kernel cmdline boot claims.
 *
 * expected_nonce may be NULL to validate against hdr.nonce (offline inspection only).
 * Returns 0 if valid, -1 on any verification failure (out->error explains why).
 */
int ogi_verify_quote_bundle(const uint8_t *buf, size_t len,
                            const uint8_t *expected_nonce,
                            bool require_tpm2,
                            struct ogi_verify_result *out);

/*
 * Replay a raw TCG Crypto Agile (Spec ID Event03 / TCG_PCR_EVENT2) binary event
 * log for SHA-256 PCRs 0..7 and compare against quoted_pcrs[0..7].
 * Returns 0 if parsed cleanly (matches_out indicates whether replayed PCRs match),
 * or -1 if the event log is malformed/truncated.
 */
int ogi_replay_tcg_event_log_sha256(const uint8_t *log, size_t log_len,
                                    const uint8_t quoted_pcrs[SUD_QUOTE_MAX_PCRS][32],
                                    uint8_t replayed_pcrs_out[SUD_QUOTE_MAX_PCRS][32],
                                    uint32_t *entries_out,
                                    bool *matches_out);

/*
 * Replay a TCG Crypto Agile event log AND extract semantic Secure Boot /
 * UEFI variable / Linux kernel command-line boot claims.
 */
int ogi_replay_tcg_event_log_ex(const uint8_t *log, size_t log_len,
                                const uint8_t quoted_pcrs[SUD_QUOTE_MAX_PCRS][32],
                                uint8_t replayed_pcrs_out[SUD_QUOTE_MAX_PCRS][32],
                                uint32_t *entries_out,
                                bool *matches_out,
                                struct ogi_tcg_boot_claims *claims_out);

#ifdef __cplusplus
}
#endif

#endif /* OGI_VERIFY_H */
