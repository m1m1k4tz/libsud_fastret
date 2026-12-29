/*
 * examples/mock_vendor_ac.c
 * SPDX-License-Identifier: MIT
 *
 * Minimal reference example showing how a third-party Linux anti-cheat vendor
 * (e.g., BattlEye, Riot, EA, or an indie title) integrates with sud-attestd
 * using ONLY the MIT-licensed libogi_client SDK and ProcessProtectionEvents.h
 * (MIT option) — zero libbpf dependency, zero kernel driver code, zero Wine patches.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "../include/ogi_client.h"
#include "../third_party/eac-ebpf/Kernel/ProcessProtectionEvents.h"

#ifndef SYS_getrandom
#define SYS_getrandom 318
#endif

static const char *denial_kind_name(unsigned int kind)
{
    switch (kind) {
    case PROTECTION_DENIAL_TYPE_GAME:    return "GAME";
    case PROTECTION_DENIAL_TYPE_SERVICE: return "SERVICE";
    case PROTECTION_DENIAL_TYPE_BPF_MAP: return "BPF_MAP";
    case PROTECTION_DENIAL_TYPE_FILE:    return "FILE";
    default:                             return "UNKNOWN";
    }
}

int main(int argc, char **argv)
{
    const char *sock_path = SUD_ATTEST_DEFAULT_SOCK;
    const char *lock_path = NULL;
    uint32_t target_pid = 0;
    int listen_ms = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--pid") == 0 && i + 1 < argc) {
            target_pid = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--lock-file") == 0 && i + 1 < argc) {
            lock_path = argv[++i];
        } else if (strcmp(argv[i], "--listen-ms") == 0 && i + 1 < argc) {
            listen_ms = atoi(argv[++i]);
        } else {
            fprintf(stderr,
                    "Usage: %s [--socket <path>] [--pid <pid>] [--lock-file <path>] [--listen-ms <ms>]\n",
                    argv[0]);
            return 2;
        }
    }

    if (target_pid == 0) {
        target_pid = (uint32_t)getpid();
    }

    /* 1. Subscribe to live eac-ebpf Denial + MappedFile events */
    struct sud_attest_resp sub_resp;
    int sub_fd = ogi_subscribe(sock_path,
                               SUD_ATTEST_FLAG_SUB_DENIALS | SUD_ATTEST_FLAG_SUB_MAPPED,
                               &sub_resp);
    if (sub_fd < 0) {
        perror("[mock-vendor-ac] ogi_subscribe");
        return 1;
    }
    printf("[mock-vendor-ac] Subscribed to live event stream (posture=0x%02x)\n",
           sub_resp.posture_mask);

    /* 2. Register game target PID under EpicGames/eac-ebpf protection */
    uint8_t nonce[32];
    memset(nonce, 0xA5, sizeof(nonce));
    (void)syscall(SYS_getrandom, nonce, sizeof(nonce), 0);

    struct sud_attest_resp reg_resp;
    if (ogi_register(sock_path, target_pid, SUD_ATTEST_FLAG_QUOTE, nonce, &reg_resp) != 0 ||
        reg_resp.status != SUD_ATTEST_STATUS_OK) {
        fprintf(stderr, "[mock-vendor-ac] ogi_register failed (status=%u)\n", reg_resp.status);
        ogi_close(sub_fd);
        return 1;
    }
    printf("[mock-vendor-ac] Protected pid=%u cookie=0x%016lx ebpf=%u posture=0x%02x\n",
           target_pid, (unsigned long)reg_resp.cookie, reg_resp.ebpf_active, reg_resp.posture_mask);

    /* 3. Optionally lock a verified game binary/asset into DenyTags (-ETXTBSY on external write) */
    if (lock_path) {
        int ffd = open(lock_path, O_RDONLY | O_CLOEXEC);
        if (ffd < 0) {
            perror("[mock-vendor-ac] open --lock-file");
            ogi_unregister(sock_path, target_pid, NULL);
            ogi_close(sub_fd);
            return 1;
        }
        struct sud_attest_resp lock_resp;
        int lrc = ogi_lock_file_fd(sock_path, target_pid, ffd, &lock_resp);
        close(ffd);
        if (lrc != 0 || lock_resp.status != SUD_ATTEST_STATUS_OK) {
            fprintf(stderr, "[mock-vendor-ac] ogi_lock_file_fd failed (status=%u)\n",
                    lock_resp.status);
            ogi_unregister(sock_path, target_pid, NULL);
            ogi_close(sub_fd);
            return 1;
        }
        printf("[mock-vendor-ac] Locked %s into DenyTags (external write -> ETXTBSY)\n", lock_path);
    }

    /* 4. Request a remote-verifiable TPM 2.0 Quote bundle bound to our server nonce */
    uint8_t *bundle = NULL;
    size_t bundle_len = 0;
    struct sud_attest_resp qresp;
    if (ogi_request_quote(sock_path, nonce, true, &bundle, &bundle_len, &qresp) != 0) {
        fprintf(stderr, "[mock-vendor-ac] ogi_request_quote failed\n");
        ogi_unregister(sock_path, target_pid, NULL);
        ogi_close(sub_fd);
        return 1;
    }
    struct sud_tpm_quote_bundle hdr;
    memcpy(&hdr, bundle, sizeof(hdr));
    printf("[mock-vendor-ac] Received quote bundle (%zu bytes, tpm2_signed=%s, pcrs=%u)\n",
           bundle_len, (hdr.flags & SUD_QUOTE_FLAG_TPM2_SIGNED) ? "yes" : "no", hdr.pcr_count);
    free(bundle);

    /* 5. Drain any live events during the optional listen window */
    if (listen_ms > 0) {
        uint8_t ev_buf[8192];
        struct sud_event_hdr eh;
        int rc;
        while ((rc = ogi_recv_event(sub_fd, listen_ms, &eh, ev_buf, sizeof(ev_buf))) == 1) {
            if (eh.type == SUD_EVENT_TYPE_DENIAL && eh.payload_len >= sizeof(struct DenialRecord)) {
                const struct DenialRecord *d = (const struct DenialRecord *)ev_buf;
                printf("[mock-vendor-ac] STREAM EVENT #%u: DENIAL type=%s target=%u src=%u (%.*s)\n",
                       eh.seq, denial_kind_name(d->Type), d->TargetPid, d->SourcePid,
                       PROTECTION_COMM_LEN, d->SourceComm);
            } else if (eh.type == SUD_EVENT_TYPE_MAPPED &&
                       eh.payload_len >= sizeof(struct MappedFileRecord)) {
                const struct MappedFileRecord *m = (const struct MappedFileRecord *)ev_buf;
                printf("[mock-vendor-ac] STREAM EVENT #%u: MAPPED_FILE pid=%u inode=%llu\n",
                       eh.seq, m->Pid, m->Inode);
            }
            listen_ms = 50; /* Drain remaining queued events quickly */
        }
    }

    ogi_unregister(sock_path, target_pid, NULL);
    ogi_close(sub_fd);
    printf("[PASS] mock_vendor_ac completed full registration + DenyTags + quote + stream lifecycle\n");
    return 0;
}
