#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <unistd.h>

/*
 * External tamper probe for live QEMU eac-ebpf verification:
 * Attempts PTRACE_ATTACH and open("/proc/<pid>/mem", O_RDONLY) against a
 * protected target PID and asserts both are denied with EPERM by Epic's
 * ProcessProtection.bpf.c lsm/ptrace_access_check hook.
 */
int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <target_pid>\n", argv[0]);
        return 2;
    }

    pid_t target = (pid_t)atoi(argv[1]);
    if (target <= 1) {
        fprintf(stderr, "[FAIL] Invalid target PID: %s\n", argv[1]);
        return 2;
    }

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

    return 0;
}
