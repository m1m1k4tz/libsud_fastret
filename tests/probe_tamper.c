#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

/*
 * External tamper probe for live QEMU EpicGames/eac-ebpf verification.
 * Exercises all 4 eac-ebpf denial types:
 *   1. GAME    : PTRACE_ATTACH + open("/proc/<pid>/mem") against protected game PID
 *   2. SERVICE : (--service-pid <pid>) PTRACE_ATTACH against sud-attestd ServiceTgid
 *   3. FILE    : (--locked-file <path>) open(O_WRONLY) against DenyTags-locked file (-ETXTBSY)
 *   4. BPF_MAP : (--probe-bpf-maps) bpf(BPF_MAP_GET_FD_BY_ID) against ProtectedMapIds (-EPERM)
 */
static int probe_bpf_maps(void)
{
    uint32_t id = 0;
    int blocked = 0;
    for (;;) {
        union bpf_attr attr;
        memset(&attr, 0, sizeof(attr));
        attr.start_id = id;
        if (syscall(SYS_bpf, BPF_MAP_GET_NEXT_ID, &attr, sizeof(attr)) != 0) {
            break;
        }
        id = attr.next_id;

        union bpf_attr fd_attr;
        memset(&fd_attr, 0, sizeof(fd_attr));
        fd_attr.map_id = id;
        errno = 0;
        long mfd = syscall(SYS_bpf, BPF_MAP_GET_FD_BY_ID, &fd_attr, sizeof(fd_attr));
        if (mfd >= 0) {
            close((int)mfd);
        } else if (errno == EPERM) {
            blocked++;
        }
    }
    if (blocked == 0) {
        fprintf(stderr, "[FAIL] Expected at least 1 protected BPF map to deny BPF_MAP_GET_FD_BY_ID with EPERM\n");
        return 1;
    }
    printf("[PASS] External BPF_MAP_GET_FD_BY_ID blocked with EPERM on %d protected eac-ebpf maps\n",
           blocked);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <target_pid> [--service-pid <pid>] [--locked-file <path>] [--probe-bpf-maps]\n",
                argv[0]);
        return 2;
    }

    pid_t target = (pid_t)atoi(argv[1]);
    pid_t service_pid = 0;
    const char *locked_file = NULL;
    bool check_maps = false;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--service-pid") == 0 && i + 1 < argc) {
            service_pid = (pid_t)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--locked-file") == 0 && i + 1 < argc) {
            locked_file = argv[++i];
        } else if (strcmp(argv[i], "--probe-bpf-maps") == 0) {
            check_maps = true;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return 2;
        }
    }

    if (target <= 1) {
        fprintf(stderr, "[FAIL] Invalid target PID: %s\n", argv[1]);
        return 2;
    }

    /* 1. GAME denial: PTRACE_ATTACH + /proc/<pid>/mem */
    errno = 0;
    long pt = ptrace(PTRACE_ATTACH, target, NULL, NULL);
    int pt_err = errno;
    if (pt == 0) {
        ptrace(PTRACE_DETACH, target, NULL, NULL);
        fprintf(stderr, "[FAIL] PTRACE_ATTACH to protected pid=%d unexpectedly SUCCEEDED!\n",
                (int)target);
        return 1;
    }
    if (pt_err != EPERM) {
        fprintf(stderr, "[FAIL] PTRACE_ATTACH failed with errno=%d (%s), expected EPERM\n",
                pt_err, strerror(pt_err));
        return 1;
    }
    printf("[PASS] External PTRACE_ATTACH to pid=%d blocked with EPERM by eac-ebpf\n",
           (int)target);

    char mem_path[64];
    snprintf(mem_path, sizeof(mem_path), "/proc/%d/mem", (int)target);
    errno = 0;
    int fd = open(mem_path, O_RDONLY | O_CLOEXEC);
    int mem_err = errno;
    if (fd >= 0) {
        close(fd);
        fprintf(stderr, "[FAIL] open(%s) unexpectedly SUCCEEDED!\n", mem_path);
        return 1;
    }
    if (mem_err != EPERM && mem_err != EACCES) {
        fprintf(stderr, "[FAIL] open(%s) failed with errno=%d (%s), expected EPERM/EACCES\n",
                mem_path, mem_err, strerror(mem_err));
        return 1;
    }
    printf("[PASS] External open(%s) blocked with errno=%d (%s) by eac-ebpf\n",
           mem_path, mem_err, strerror(mem_err));

    /* 1b. GAME denial: process_vm_readv + process_vm_writev (cross-process memory R/W) */
    {
        uint64_t scratch = 0;
        struct iovec local_iov = { .iov_base = &scratch, .iov_len = sizeof(scratch) };
        struct iovec remote_iov = { .iov_base = (void *)0x400000UL, .iov_len = sizeof(scratch) };

        errno = 0;
        ssize_t rrc = syscall(SYS_process_vm_readv, target, &local_iov, 1UL, &remote_iov, 1UL, 0UL);
        int rerr = errno;
        if (rrc >= 0) {
            fprintf(stderr, "[FAIL] process_vm_readv to protected pid=%d unexpectedly SUCCEEDED!\n",
                    (int)target);
            return 1;
        }
        if (rerr != EPERM) {
            fprintf(stderr, "[FAIL] process_vm_readv to pid=%d failed with errno=%d (%s), expected EPERM\n",
                    (int)target, rerr, strerror(rerr));
            return 1;
        }
        printf("[PASS] External process_vm_readv to pid=%d blocked with EPERM by eac-ebpf\n",
               (int)target);

        errno = 0;
        ssize_t wrc = syscall(SYS_process_vm_writev, target, &local_iov, 1UL, &remote_iov, 1UL, 0UL);
        int werr = errno;
        if (wrc >= 0) {
            fprintf(stderr, "[FAIL] process_vm_writev to protected pid=%d unexpectedly SUCCEEDED!\n",
                    (int)target);
            return 1;
        }
        if (werr != EPERM) {
            fprintf(stderr, "[FAIL] process_vm_writev to pid=%d failed with errno=%d (%s), expected EPERM\n",
                    (int)target, werr, strerror(werr));
            return 1;
        }
        printf("[PASS] External process_vm_writev to pid=%d blocked with EPERM by eac-ebpf\n",
               (int)target);
    }

    /* 2. SERVICE denial: PTRACE_ATTACH + process_vm_readv against sud-attestd ServiceTgid */
    if (service_pid > 1) {
        errno = 0;
        long spt = ptrace(PTRACE_ATTACH, service_pid, NULL, NULL);
        int spt_err = errno;
        if (spt == 0) {
            ptrace(PTRACE_DETACH, service_pid, NULL, NULL);
            fprintf(stderr, "[FAIL] PTRACE_ATTACH to ServiceTgid=%d unexpectedly SUCCEEDED!\n",
                    (int)service_pid);
            return 1;
        }
        if (spt_err != EPERM) {
            fprintf(stderr, "[FAIL] PTRACE_ATTACH to ServiceTgid=%d failed with errno=%d, expected EPERM\n",
                    (int)service_pid, spt_err);
            return 1;
        }
        printf("[PASS] External PTRACE_ATTACH to ServiceTgid=%d blocked with EPERM by eac-ebpf\n",
               (int)service_pid);

        uint64_t scratch = 0;
        struct iovec local_iov = { .iov_base = &scratch, .iov_len = sizeof(scratch) };
        struct iovec remote_iov = { .iov_base = (void *)0x400000UL, .iov_len = sizeof(scratch) };
        errno = 0;
        ssize_t srrc = syscall(SYS_process_vm_readv, service_pid, &local_iov, 1UL, &remote_iov, 1UL, 0UL);
        int srerr = errno;
        if (srrc >= 0 || srerr != EPERM) {
            fprintf(stderr, "[FAIL] process_vm_readv to ServiceTgid=%d returned %zd errno=%d, expected EPERM\n",
                    (int)service_pid, srrc, srerr);
            return 1;
        }
        printf("[PASS] External process_vm_readv to ServiceTgid=%d blocked with EPERM by eac-ebpf\n",
               (int)service_pid);
    }

    /* 3. FILE denial: open(O_WRONLY) against DenyTags-locked file -> ETXTBSY */
    if (locked_file) {
        errno = 0;
        int wfd = open(locked_file, O_WRONLY | O_CLOEXEC);
        int werr = errno;
        if (wfd >= 0) {
            close(wfd);
            fprintf(stderr, "[FAIL] External open(%s, O_WRONLY) unexpectedly SUCCEEDED!\n",
                    locked_file);
            return 1;
        }
        if (werr != ETXTBSY) {
            fprintf(stderr, "[FAIL] External open(%s, O_WRONLY) failed with errno=%d (%s), expected ETXTBSY\n",
                    locked_file, werr, strerror(werr));
            return 1;
        }
        printf("[PASS] External write open(%s) blocked with ETXTBSY by eac-ebpf DenyTags\n",
               locked_file);
    }

    /* 4. BPF_MAP denial: BPF_MAP_GET_FD_BY_ID against ProtectedMapIds -> EPERM */
    if (check_maps) {
        if (probe_bpf_maps() != 0) {
            return 1;
        }
    }

    return 0;
}
