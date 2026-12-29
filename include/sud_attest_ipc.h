#ifndef SUD_ATTEST_IPC_H
#define SUD_ATTEST_IPC_H

#include <stdint.h>

#define SUD_ATTEST_DEFAULT_SOCK "/run/sud-attestd/attest.sock"
#define SUD_ATTEST_IPC_MAGIC    0x53554441U /* "SUDA" */
#define SUD_ATTEST_IPC_VERSION  1U

/* Request opcodes */
#define SUD_ATTEST_OP_REGISTER   1U
#define SUD_ATTEST_OP_UNREGISTER 2U
#define SUD_ATTEST_OP_STATUS     3U
#define SUD_ATTEST_OP_QUOTE      4U /* Returns sud_attest_resp + sud_tpm_quote_bundle */
#define SUD_ATTEST_OP_LOCK_FILE  5U /* SCM_RIGHTS FD -> add target to eac-ebpf DenyTags */
#define SUD_ATTEST_OP_SUBSCRIBE  6U /* Persistent stream of sud_event_hdr + event payload */

/* Request flags */
#define SUD_ATTEST_FLAG_STAGE2         (1U << 0)
#define SUD_ATTEST_FLAG_QUOTE          (1U << 1)
#define SUD_ATTEST_FLAG_INCLUDE_LOG    (1U << 2) /* Attach TCG binary event log to quote */
#define SUD_ATTEST_FLAG_SUB_DENIALS    (1U << 3) /* Stream DenialRecord events */
#define SUD_ATTEST_FLAG_SUB_MAPPED     (1U << 4) /* Stream MappedFileRecord events */
#define SUD_ATTEST_FLAG_SUB_EXEC       (1U << 5) /* Stream ExecRecord events */

/* Response status codes */
#define SUD_ATTEST_STATUS_OK          0U
#define SUD_ATTEST_STATUS_BAD_REQ     1U
#define SUD_ATTEST_STATUS_BPF_ERR     2U
#define SUD_ATTEST_STATUS_LIMIT       3U
#define SUD_ATTEST_STATUS_UNSUPPORTED 4U
#define SUD_ATTEST_STATUS_DENIED      5U
#define SUD_ATTEST_STATUS_TPM_ERR     6U

/* Host posture bitmask bits (8 baseline EAC Linux v2 checks) */
#define SUD_POSTURE_SECURE_BOOT   (1U << 0)
#define SUD_POSTURE_TPM2          (1U << 1)
#define SUD_POSTURE_LOCKDOWN      (1U << 2)
#define SUD_POSTURE_LSM_BPF       (1U << 3)
#define SUD_POSTURE_SIG_ENFORCE   (1U << 4)
#define SUD_POSTURE_NO_KEXEC      (1U << 5)
#define SUD_POSTURE_IOMMU_STRICT  (1U << 6)
#define SUD_POSTURE_SUD_STAGE2    (1U << 7)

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

_Static_assert(sizeof(struct sud_attest_req) == 48, "sud_attest_req ABI size");
_Static_assert(sizeof(struct sud_attest_resp) == 64, "sud_attest_resp ABI size");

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
#define SUD_QUOTE_FLAG_TPM2_SIGNED (1U << 0)
#define SUD_QUOTE_FLAG_EVENT_LOG   (1U << 1)
#define SUD_QUOTE_MAX_PCRS         8U
#define SUD_QUOTE_MAX_EVENT_LOG    (64U * 1024U)
#define SUD_QUOTE_MAX_BUNDLE_BYTES (sizeof(struct sud_tpm_quote_bundle) + 65U + 2048U + 64U + SUD_QUOTE_MAX_EVENT_LOG)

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
    uint32_t reserved;
};

_Static_assert(sizeof(struct sud_tpm_quote_bundle) == 336, "sud_tpm_quote_bundle ABI size");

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

_Static_assert(sizeof(struct sud_event_hdr) == 16, "sud_event_hdr ABI size");
_Static_assert(sizeof(struct sud_drop_stats) == 24, "sud_drop_stats ABI size");

#endif /* SUD_ATTEST_IPC_H */
