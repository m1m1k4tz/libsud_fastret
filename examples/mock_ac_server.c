/*
 * examples/mock_ac_server.c
 * SPDX-License-Identifier: MIT
 *
 * End-to-end Client <-> Backend Anti-Cheat Attestation Reference Demo.
 *
 * Demonstrates the complete zero-libtss2 backend trust chain:
 *   1. Client opens an ogi_session_t (container-safe pidfd + cookie-keyed stream)
 *      and optionally locks a game binary into eac-ebpf DenyTags (-ETXTBSY).
 *   2. Client fetches EK + AK identity (ogi_get_ek_ak) and sends it to backend.
 *   3. Backend (libogi_verify.a, OpenSSL only) optionally verifies the X.509 EK
 *      certificate against a CA PEM (--ca-pem), then generates a random 32-byte
 *      challenge secret and runs ogi_make_credential(ek_pub, ak_name, secret).
 *   4. Client runs ogi_activate_credential() on sud-attestd (hardware TPM2).
 *   5. Backend verifies the returned secret matches byte-for-byte — proving the
 *      AK is genuinely resident inside the hardware TPM that owns EK.
 *   6. Backend issues a fresh 32-byte quote nonce; client requests a bound-claims
 *      TPM2_Quote bundle; backend verifies the quote via ogi_verify_quote_bundle()
 *      and asserts the quote's AK public key matches the activated AK.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <openssl/rand.h>

#include "../include/ogi_client.h"
#include "../include/ogi_verify.h"

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif

int main(int argc, char **argv)
{
    const char *sock_path = SUD_ATTEST_DEFAULT_SOCK;
    const char *lock_path = NULL;
    const char *ca_pem    = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--lock-file") == 0 && i + 1 < argc) {
            lock_path = argv[++i];
        } else if (strcmp(argv[i], "--ca-pem") == 0 && i + 1 < argc) {
            ca_pem = argv[++i];
        } else {
            fprintf(stderr, "Usage: %s [--socket <path>] [--lock-file <path>] [--ca-pem <ca.pem>]\n",
                    argv[0]);
            return 2;
        }
    }

    /* 1. Client side: open container-safe ogi_session_t via pidfd + cookie-keyed stream */
    int self_pidfd = (int)syscall(SYS_pidfd_open, (pid_t)getpid(), 0U);
    ogi_session_t *sess = NULL;
    if (ogi_session_open(sock_path, 0, self_pidfd,
                         SUD_ATTEST_FLAG_SUB_DENIALS | SUD_ATTEST_FLAG_SUB_DROPS,
                         &sess) != 0) {
        if (self_pidfd >= 0) close(self_pidfd);
        fprintf(stderr, "[FAIL] ogi_session_open failed on %s\n", sock_path);
        return 1;
    }
    if (self_pidfd >= 0) close(self_pidfd);

    printf("[mock-ac-server] Session opened: cookie=0x%016lx posture=0x%03x ebpf=%d\n",
           (unsigned long)ogi_session_cookie(sess),
           ogi_session_posture_mask(sess),
           ogi_session_ebpf_active(sess) ? 1 : 0);

    if (lock_path) {
        if (ogi_session_lock_path(sess, lock_path) != 0) {
            fprintf(stderr, "[FAIL] ogi_session_lock_path(%s) failed\n", lock_path);
            ogi_session_close(sess);
            return 1;
        }
        printf("[mock-ac-server] Locked %s via cookie-keyed DenyTags\n", lock_path);
    }

    /* 2. Client -> Backend: fetch EK + AK identity */
    uint8_t *ek_ak_blob = NULL;
    size_t ek_ak_len = 0;
    struct sud_attest_resp ek_resp;
    if (ogi_get_ek_ak(sock_path, &ek_ak_blob, &ek_ak_len, &ek_resp) != 0) {
        fprintf(stderr, "[FAIL] ogi_get_ek_ak failed (status=%u)\n", ek_resp.status);
        ogi_session_close(sess);
        return 1;
    }

    struct ogi_ek_ak_parsed ekak;
    if (ogi_parse_ek_ak_blob(ek_ak_blob, ek_ak_len, &ekak) != 0) {
        fprintf(stderr, "[FAIL] ogi_parse_ek_ak_blob failed\n");
        free(ek_ak_blob);
        ogi_session_close(sess);
        return 1;
    }

    /* 3. Backend: optional X.509 EK certificate chain verification */
    if (ca_pem && ekak.ek_cert_len > 0) {
        char err[192] = {0};
        if (ogi_verify_ek_cert(ekak.ek_cert, ekak.ek_cert_len,
                               ekak.ek_pub, ekak.ek_pub_len,
                               ca_pem, NULL, 0, err, sizeof(err)) != 0) {
            fprintf(stderr, "[FAIL] ogi_verify_ek_cert failed: %s\n", err);
            free(ek_ak_blob);
            ogi_session_close(sess);
            return 1;
        }
        printf("[mock-ac-server] Verified X.509 EK cert against CA %s\n", ca_pem);
    }

    /* 4. Backend -> Client: TPM2 MakeCredential challenge (OpenSSL only, zero libtss2) */
    uint8_t challenge_secret[32];
    if (RAND_bytes(challenge_secret, sizeof(challenge_secret)) != 1) {
        free(ek_ak_blob);
        ogi_session_close(sess);
        return 1;
    }
    uint8_t cred_blob[128];
    size_t cred_blob_len = sizeof(cred_blob);
    uint8_t enc_secret[256];
    size_t enc_secret_len = sizeof(enc_secret);
    char mk_err[192] = {0};

    if (ogi_make_credential(ekak.ek_pub, ekak.ek_pub_len,
                            ekak.ak_name, ekak.ak_name_len,
                            challenge_secret, sizeof(challenge_secret),
                            cred_blob, &cred_blob_len,
                            enc_secret, &enc_secret_len,
                            mk_err, sizeof(mk_err)) != 0) {
        fprintf(stderr, "[FAIL] ogi_make_credential failed: %s\n", mk_err);
        free(ek_ak_blob);
        ogi_session_close(sess);
        return 1;
    }

    /* 5. Client -> TPM2 -> Backend: ActivateCredential proves AK residency in hardware TPM */
    struct sud_attest_resp act_resp;
    if (ogi_activate_credential(sock_path, cred_blob, cred_blob_len,
                                enc_secret, enc_secret_len, &act_resp) != 0 ||
        act_resp.status != SUD_ATTEST_STATUS_OK ||
        act_resp.quote_len != sizeof(challenge_secret) ||
        memcmp(act_resp.quote_digest, challenge_secret, sizeof(challenge_secret)) != 0) {
        fprintf(stderr, "[FAIL] ActivateCredential secret mismatch (status=%u len=%u)\n",
                act_resp.status, act_resp.quote_len);
        free(ek_ak_blob);
        ogi_session_close(sess);
        return 1;
    }
    printf("[mock-ac-server] MakeCredential -> TPM2_ActivateCredential PASSED (32B secret verified!)\n");

    /* 6. Backend -> Client -> Backend: Bound-Claims TPM2_Quote bound to activated AK */
    uint8_t quote_nonce[32];
    if (RAND_bytes(quote_nonce, sizeof(quote_nonce)) != 1) {
        free(ek_ak_blob);
        ogi_session_close(sess);
        return 1;
    }
    uint8_t *qbundle = NULL;
    size_t qbundle_len = 0;
    if (ogi_session_quote(sess, quote_nonce, true, &qbundle, &qbundle_len, NULL) != 0) {
        fprintf(stderr, "[FAIL] ogi_session_quote failed\n");
        free(ek_ak_blob);
        ogi_session_close(sess);
        return 1;
    }

    struct ogi_verify_result vres;
    if (ogi_verify_quote_bundle(qbundle, qbundle_len, quote_nonce, true, &vres) != 0 ||
        !vres.valid || !vres.claims_bound ||
        memcmp(vres.ak_pub, ekak.ak_pub, 65) != 0) {
        fprintf(stderr, "[FAIL] Quote verification or AK binding failed: %s\n", vres.error);
        free(qbundle);
        free(ek_ak_blob);
        ogi_session_close(sess);
        return 1;
    }

    printf("[PASS] mock_ac_server completed full EK->MakeCredential->ActivateCredential->BoundQuote chain "
           "(posture=0x%03x ebpf=%u pcrs=%u)\n",
           vres.posture_mask, vres.ebpf_active, vres.pcr_count);

    free(qbundle);
    free(ek_ak_blob);
    ogi_session_close(sess);
    return 0;
}
