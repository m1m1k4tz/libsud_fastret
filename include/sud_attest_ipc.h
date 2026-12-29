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

/* Request flags */
#define SUD_ATTEST_FLAG_STAGE2 (1U << 0)
#define SUD_ATTEST_FLAG_QUOTE  (1U << 1)

/* Response status codes */
#define SUD_ATTEST_STATUS_OK          0U
#define SUD_ATTEST_STATUS_BAD_REQ     1U
#define SUD_ATTEST_STATUS_BPF_ERR     2U
#define SUD_ATTEST_STATUS_LIMIT       3U
#define SUD_ATTEST_STATUS_UNSUPPORTED 4U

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

#endif /* SUD_ATTEST_IPC_H */
