/*
 * include/ogi_client.h
 * SPDX-License-Identifier: MIT
 *
 * Vendor-neutral MIT-licensed C client SDK for open-gaming-integrity (sud-attestd).
 * Allows third-party Linux anti-cheat runtimes to register protected game PIDs,
 * lock verified executable/asset files into EpicGames/eac-ebpf DenyTags (-ETXTBSY),
 * request hardware-signed TPM2_Quote bundles, perform EK/AK ActivateCredential,
 * and stream live Denial/MappedFile/Exec/Drop events without linking libbpf or
 * embedding GPL-2.0 kernel BPF bytecode.
 */
#ifndef OGI_CLIENT_H
#define OGI_CLIENT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "sud_attest_ipc.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Return compiled IPC ABI version (SUD_ATTEST_IPC_VERSION). */
uint32_t ogi_abi_version(void);

/* Register target_pid (0 = caller's own PID) with sud-attestd. Returns 0 on transport ok. */
int ogi_register(const char *sock_path, uint32_t target_pid, uint32_t flags,
                 const uint8_t nonce[32], struct sud_attest_resp *resp_out);

/*
 * Namespace-safe registration via SCM_RIGHTS pidfd (for Steam pressure-vessel / Flatpak).
 * sud-attestd resolves the true host-namespace TGID from /proc/self/fdinfo/<pidfd>.
 */
int ogi_register_pidfd(const char *sock_path, int target_pidfd, uint32_t flags,
                       const uint8_t nonce[32], struct sud_attest_resp *resp_out);

/* Unregister target_pid (0 = caller's own PID). */
int ogi_unregister(const char *sock_path, uint32_t target_pid,
                   struct sud_attest_resp *resp_out);

/* Namespace-safe unregistration via SCM_RIGHTS pidfd. */
int ogi_unregister_pidfd(const char *sock_path, int target_pidfd,
                         struct sud_attest_resp *resp_out);

/* Namespace-safe unregistration via session cookie returned by ogi_register*(). */
int ogi_unregister_cookie(const char *sock_path, uint64_t cookie,
                          struct sud_attest_resp *resp_out);

/* Query daemon status, posture mask, eBPF state, and denial count. */
int ogi_status(const char *sock_path, uint32_t target_pid,
               struct sud_attest_resp *resp_out);

/* Namespace-safe status query keyed by session cookie. */
int ogi_status_cookie(const char *sock_path, uint64_t cookie,
                      struct sud_attest_resp *resp_out);

/*
 * Lock an open regular-file descriptor (O_RDONLY / O_PATH) into eac-ebpf DenyTags
 * for target_pid via SCM_RIGHTS so external write/truncate opens fail with -ETXTBSY.
 */
int ogi_lock_file_fd(const char *sock_path, uint32_t target_pid, int file_fd,
                     struct sud_attest_resp *resp_out);

/*
 * Namespace-safe DenyTags file locking keyed by session cookie (works seamlessly
 * inside Steam pressure-vessel / Flatpak PID namespaces after ogi_register_pidfd()).
 */
int ogi_lock_file_cookie(const char *sock_path, uint64_t cookie, int file_fd,
                         struct sud_attest_resp *resp_out);

/*
 * Request a remote-verifiable TPM 2.0 Quote bundle (sud_tpm_quote_bundle + trailing blobs).
 * Caller must free(*bundle_out) on success.
 */
int ogi_request_quote(const char *sock_path, const uint8_t nonce[32], bool include_event_log,
                      uint8_t **bundle_out, size_t *bundle_len_out,
                      struct sud_attest_resp *resp_out);

/*
 * Fetch TPM 2.0 EK public key, optional EK X.509 certificate, AK public point, and AK name
 * (sud_tpm_ek_ak_info + trailing slices). Caller must free(*blob_out) on success.
 */
int ogi_get_ek_ak(const char *sock_path, uint8_t **blob_out, size_t *blob_len_out,
                  struct sud_attest_resp *resp_out);

/*
 * Run TPM2_ActivateCredential on sud-attestd using (cred_blob, enc_secret) produced by a
 * remote backend's MakeCredential against EK+AK. Decrypted secret is returned in
 * resp_out->quote_digest[0..resp_out->quote_len-1].
 */
int ogi_activate_credential(const char *sock_path,
                            const uint8_t *cred_blob, size_t cred_blob_len,
                            const uint8_t *enc_secret, size_t enc_secret_len,
                            struct sud_attest_resp *resp_out);

/*
 * Open a persistent vendor event stream (sub_flags: SUD_ATTEST_FLAG_SUB_*).
 * Returns connected socket FD >= 0 on success (close via ogi_close()), or -1 on error.
 */
int ogi_subscribe(const char *sock_path, uint32_t sub_flags,
                  struct sud_attest_resp *resp_out);

/* Open a persistent vendor event stream filtered to a single target PID. */
int ogi_subscribe_pid(const char *sock_path, uint32_t sub_flags, uint32_t filter_pid,
                      struct sud_attest_resp *resp_out);

/* Namespace-safe event subscription filtered to the host TGID of session cookie. */
int ogi_subscribe_cookie(const char *sock_path, uint32_t sub_flags, uint64_t cookie,
                         struct sud_attest_resp *resp_out);

/*
 * Poll and read the next framed event from a subscriber FD.
 * Returns:
 *   1  if an event was received (hdr_out + payload_buf populated)
 *   0  on timeout
 *  -1  on EOF / error / oversized payload
 */
int ogi_recv_event(int sub_fd, int timeout_ms, struct sud_event_hdr *hdr_out,
                   void *payload_buf, size_t payload_cap);

void ogi_close(int fd);

/* =========================================================================
 * High-Level Ergonomic Vendor Session Handle (ogi_session_t)
 * ========================================================================= */
typedef struct ogi_session ogi_session_t;

/*
 * Open a protected session with sud-attestd:
 *   - If target_pidfd >= 0: registers via SCM_RIGHTS pidfd (container-safe)
 *   - Else: registers target_pid (0 = caller's own PID)
 *   - If sub_flags != 0: opens a cookie-filtered live event stream automatically
 * Returns 0 on success (caller must call ogi_session_close()), -1 on failure.
 */
int ogi_session_open(const char *sock_path, uint32_t target_pid, int target_pidfd,
                     uint32_t sub_flags, ogi_session_t **sess_out);

uint64_t ogi_session_cookie(const ogi_session_t *sess);
uint32_t ogi_session_posture_mask(const ogi_session_t *sess);
bool     ogi_session_ebpf_active(const ogi_session_t *sess);
int      ogi_session_event_fd(const ogi_session_t *sess);

/* Open path O_RDONLY|O_CLOEXEC and lock it into DenyTags for this session. */
int ogi_session_lock_path(ogi_session_t *sess, const char *path);

/* Lock an already-open regular-file descriptor into DenyTags for this session. */
int ogi_session_lock_fd(ogi_session_t *sess, int file_fd);

/* Request a bound-claims TPM 2.0 Quote bundle via this session's socket. */
int ogi_session_quote(ogi_session_t *sess, const uint8_t nonce[32], bool include_event_log,
                      uint8_t **bundle_out, size_t *bundle_len_out,
                      struct sud_attest_resp *resp_out);

/* Poll next event on this session's subscriber stream (returns 1 event, 0 timeout, -1 error). */
int ogi_session_poll_event(ogi_session_t *sess, int timeout_ms,
                           struct sud_event_hdr *hdr_out,
                           void *payload_buf, size_t payload_cap);

/* Unregister session (by cookie), close event stream, and free handle. */
void ogi_session_close(ogi_session_t *sess);

#ifdef __cplusplus
}
#endif

#endif /* OGI_CLIENT_H */
