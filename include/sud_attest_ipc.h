#ifndef SUD_ATTEST_IPC_H
#define SUD_ATTEST_IPC_H

#include <stdint.h>

#define SUD_ATTEST_DEFAULT_SOCK "/run/sud-attestd/attest.sock"
#define SUD_ATTEST_IPC_MAGIC    0x53554441U /* "SUDA" */
#define SUD_ATTEST_IPC_VERSION  1U

/* Request opcodes */
#define SUD_ATTEST_OP_REGISTER      1U
#define SUD_ATTEST_OP_UNREGISTER    2U
#define SUD_ATTEST_OP_STATUS        3U
#define SUD_ATTEST_OP_QUOTE         4U /* Returns sud_attest_resp + sud_tpm_quote_bundle */
#define SUD_ATTEST_OP_LOCK_FILE     5U /* SCM_RIGHTS FD -> add target to eac-ebpf DenyTags */
#define SUD_ATTEST_OP_SUBSCRIBE     6U /* Persistent stream of sud_event_hdr + event payload */
#define SUD_ATTEST_OP_GET_EK_AK     7U /* Returns sud_attest_resp + sud_tpm_ek_ak_info + blobs */
#define SUD_ATTEST_OP_ACTIVATE_CRED 8U /* Sends sud_tpm_activate_req + blobs -> returns secret */

/* Request flags */
#define SUD_ATTEST_FLAG_STAGE2         (1U << 0)
#define SUD_ATTEST_FLAG_QUOTE          (1U << 1)
#define SUD_ATTEST_FLAG_INCLUDE_LOG    (1U << 2) /* Attach TCG binary event log to quote */
#define SUD_ATTEST_FLAG_SUB_DENIALS    (1U << 3) /* Stream DenialRecord events */
#define SUD_ATTEST_FLAG_SUB_MAPPED     (1U << 4) /* Stream MappedFileRecord events */
#define SUD_ATTEST_FLAG_SUB_EXEC       (1U << 5) /* Stream ExecRecord events */
#define SUD_ATTEST_FLAG_SUB_DROPS      (1U << 6) /* Stream sud_drop_stats on ringbuf drops */
#define SUD_ATTEST_FLAG_PIDFD          (1U << 7) /* Target PID passed via SCM_RIGHTS pidfd */
#define SUD_ATTEST_FLAG_SUB_FILTER_PID (1U << 8) /* Filter subscribed events to req.pid */
#define SUD_ATTEST_FLAG_BY_COOKIE      (1U << 9) /* Lookup target slot by LE64 cookie in nonce[0..7] */

/* Response status codes */
#define SUD_ATTEST_STATUS_OK          0U
#define SUD_ATTEST_STATUS_BAD_REQ     1U
#define SUD_ATTEST_STATUS_BPF_ERR     2U
#define SUD_ATTEST_STATUS_LIMIT       3U
#define SUD_ATTEST_STATUS_UNSUPPORTED 4U
#define SUD_ATTEST_STATUS_DENIED      5U
#define SUD_ATTEST_STATUS_TPM_ERR     6U

/* Host posture bitmask bits (8 baseline EAC Linux v2 checks) */
#define SUD_POSTURE_SECURE_BOOT    (1U << 0)
#define SUD_POSTURE_TPM2           (1U << 1)
#define SUD_POSTURE_LOCKDOWN       (1U << 2)
#define SUD_POSTURE_LSM_BPF        (1U << 3)
#define SUD_POSTURE_SIG_ENFORCE    (1U << 4)
#define SUD_POSTURE_NO_KEXEC       (1U << 5)
#define SUD_POSTURE_IOMMU_STRICT   (1U << 6)
#define SUD_POSTURE_SUD_STAGE2     (1U << 7)

/* Advisory kernel hardening posture bits (bits 8..10) */
#define SUD_POSTURE_PERF_HARDENED  (1U << 8)
#define SUD_POSTURE_YAMA_PTRACE    (1U << 9)
#define SUD_POSTURE_UNPRIV_BPF_OFF (1U << 10)
#define SUD_POSTURE_BASELINE_MASK  0x00ffU

struct sud_attest_req {
    uint32_t magic;
    uint16_t version;
    uint16_t op;
    uint32_t flags;
    uint32_t pid;
    uint8_t  nonce[32];
};

struct sud_attest_resp {
    uint32_t magic;
    uint16_t version;
    uint16_t status;
    uint32_t posture_mask;
    uint32_t ebpf_active;
    uint64_t cookie;
    uint32_t quote_len;
    uint32_t denial_count;
    uint8_t  quote_digest[32];
};

#ifdef __cplusplus
#define SUD_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#else
#define SUD_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#endif

SUD_STATIC_ASSERT(sizeof(struct sud_attest_req) == 48, "sud_attest_req ABI size");
SUD_STATIC_ASSERT(sizeof(struct sud_attest_resp) == 64, "sud_attest_resp ABI size");

/*
 * Self-contained remote-verifiable TPM 2.0 Quote Bundle returned after
 * struct sud_attest_resp for SUD_ATTEST_OP_QUOTE.
 *
 * Trailing variable-length byte slices in exact wire order:
 *   1. ak_pub    [ak_pub_len]    : 65-byte uncompressed SEC1 ECDSA P-256 point (0x04||X||Y)
 *   2. quoted    [quoted_len]    : Raw TPMS_ATTEST signed by TPM2_Quote
 *   3. sig_r     [sig_r_len]     : Big-endian ECDSA P-256 signature R (32 bytes)
 *   4. sig_s     [sig_s_len]     : Big-endian ECDSA P-256 signature S (32 bytes)
 *   5. event_log [event_log_len] : Optional TCG binary_bios_measurements bytes
 */
#define SUD_QUOTE_BUNDLE_MAGIC     0x5149474FU /* "OGIQ" */
#define SUD_QUOTE_BUNDLE_VERSION   1U
#define SUD_QUOTE_FLAG_TPM2_SIGNED  (1U << 0)
#define SUD_QUOTE_FLAG_EVENT_LOG    (1U << 1)
#define SUD_QUOTE_FLAG_BOUND_CLAIMS (1U << 2) /* extraData = SHA256("OGI-QUOTE-V1"||nonce||posture||ebpf) */
#define SUD_QUOTE_MAX_PCRS          8U
#define SUD_QUOTE_MAX_EVENT_LOG     (64U * 1024U)
#define SUD_QUOTE_MAX_BUNDLE_BYTES  (sizeof(struct sud_tpm_quote_bundle) + 65U + 2048U + 64U + SUD_QUOTE_MAX_EVENT_LOG)

#define SUD_TPM_ALG_SHA256         0x000BU
#define SUD_TPM_ALG_ECDSA          0x0018U
#define SUD_TPM_ECC_NIST_P256      0x0003U

struct sud_tpm_quote_bundle {
    uint32_t magic;
    uint16_t version;
    uint16_t flags;
    uint32_t posture_mask;
    uint32_t pcr_mask;
    uint16_t hash_alg;
    uint16_t sig_alg;
    uint16_t curve_id;
    uint16_t pcr_count;
    uint8_t  nonce[32];
    uint8_t  pcr_values[SUD_QUOTE_MAX_PCRS][32];
    uint32_t ak_pub_len;
    uint32_t quoted_len;
    uint32_t sig_r_len;
    uint32_t sig_s_len;
    uint32_t event_log_len;
    uint32_t ebpf_active;
};

SUD_STATIC_ASSERT(sizeof(struct sud_tpm_quote_bundle) == 336, "sud_tpm_quote_bundle ABI size");

/*
 * TPM 2.0 Endorsement Key (EK) + Attestation Key (AK) identity payload returned
 * after struct sud_attest_resp for SUD_ATTEST_OP_GET_EK_AK.
 *
 * Trailing slices in exact wire order:
 *   1. ek_pub   [ek_pub_len]   : Marshaled TPM2B_PUBLIC of RSA-2048 TCG EK
 *   2. ek_cert  [ek_cert_len]  : X.509 DER EK cert from NV 0x01c00002 (0 if absent)
 *   3. ak_pub   [ak_pub_len]   : 65-byte SEC1 uncompressed ECDSA-P256 point
 *   4. ak_name  [ak_name_len]  : TPM2B_NAME buffer (34 bytes: 0x000B || SHA-256)
 */
#define SUD_EK_AK_MAGIC         0x4B414B45U /* "EKAK" */
#define SUD_EK_AK_VERSION       1U
#define SUD_EK_AK_FLAG_HAS_CERT (1U << 0)
#define SUD_EK_AK_MAX_BYTES     16384U
#define SUD_ACTIVATE_MAX_BYTES  1024U

struct sud_tpm_ek_ak_info {
    uint32_t magic;
    uint16_t version;
    uint16_t flags;
    uint32_t ek_pub_len;
    uint32_t ek_cert_len;
    uint32_t ak_pub_len;
    uint32_t ak_name_len;
    uint32_t reserved[2];
};

struct sud_tpm_activate_req {
    uint32_t cred_blob_len;
    uint32_t enc_secret_len;
};

SUD_STATIC_ASSERT(sizeof(struct sud_tpm_ek_ak_info) == 32, "sud_tpm_ek_ak_info ABI size");
SUD_STATIC_ASSERT(sizeof(struct sud_tpm_activate_req) == 8, "sud_tpm_activate_req ABI size");

/*
 * Framed vendor event stream header sent on SUD_ATTEST_OP_SUBSCRIBE connections.
 * Payload is verbatim struct DenialRecord / MappedFileRecord / ExecRecord from
 * EpicGames/eac-ebpf ProcessProtectionEvents.h (MIT option), or sud_drop_stats.
 */
#define SUD_EVENT_MAGIC        0x4549474FU /* "OGIE" */
#define SUD_EVENT_TYPE_DENIAL  1U
#define SUD_EVENT_TYPE_MAPPED  2U
#define SUD_EVENT_TYPE_EXEC    3U
#define SUD_EVENT_TYPE_DROPS   4U

struct sud_event_hdr {
    uint32_t magic;
    uint16_t type;
    uint16_t reserved;
    uint32_t payload_len;
    uint32_t seq;
};

struct sud_drop_stats {
    uint64_t exec_drops;
    uint64_t mapped_file_drops;
    uint32_t denial_count;
    uint32_t mapped_file_count;
};

SUD_STATIC_ASSERT(sizeof(struct sud_event_hdr) == 16, "sud_event_hdr ABI size");
SUD_STATIC_ASSERT(sizeof(struct sud_drop_stats) == 24, "sud_drop_stats ABI size");

#endif /* SUD_ATTEST_IPC_H */
