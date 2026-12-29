#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int run_cmd(const char *label, char *const argv[], char *const envp[])
{
    printf("\n=== [QEMU-E2E] %s ===\n", label);
    fflush(stdout);

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    }
    if (pid == 0) {
        execve(argv[0], argv, envp);
        fprintf(stderr, "execve(%s) failed: %s\n", argv[0], strerror(errno));
        _exit(127);
    }

    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        perror("waitpid");
        return 1;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        printf("[FAIL] %s (status=0x%x)\n", label, status);
        fflush(stdout);
        return 1;
    }
    printf("[PASS] %s\n", label);
    fflush(stdout);
    return 0;
}

int main(void)
{
    mkdir("/proc", 0755);
    mkdir("/sys", 0755);
    mkdir("/tmp", 0777);
    mount("proc", "/proc", "proc", 0, NULL);
    mount("sysfs", "/sys", "sysfs", 0, NULL);

    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

    printf("\n=== [QEMU-E2E] Patched Linux kernel booted cleanly ===\n");
    FILE *f = fopen("/proc/version", "r");
    if (f) {
        char buf[256];
        if (fgets(buf, sizeof(buf), f)) {
            printf("[INFO] %s", buf);
        }
        fclose(f);
    }

    int fails = 0;

    /* 1. Upstream Linux kselftest sud_test (all 13 tests, 0 SKIP) */
    char *sud_argv[] = { "/sud_test", NULL };
    char *base_env[] = { "PATH=/bin:/usr/bin", NULL };
    fails += run_cmd("Linux kselftest sud_test (live PR_SYS_DISPATCH_TRAMPOLINE_ON)",
                     sud_argv, base_env);

    /* 1b. Kernel security audit suite (28 tests, live PR_SYS_DISPATCH_TRAMPOLINE_ON) */
    char *sec_argv[] = { "/test_kernel_security", "--require-trampoline", NULL };
    fails += run_cmd("Kernel security audit suite (28 tests, live trampoline)",
                     sec_argv, base_env);

    /* 1c. Userspace security audit suite (Stage 1 LD_PRELOAD) */
    char *usec_argv[] = { "/test_userspace_security", NULL };
    char *s1_env[]  = { "LD_PRELOAD=/libsud_fastret.so", "PATH=/bin:/usr/bin", NULL };
    fails += run_cmd("Userspace security audit suite (Stage 1 LD_PRELOAD)",
                     usec_argv, s1_env);

    /* 1d. Userspace security audit suite (LIVE Stage 2 Kernel SYSRETQ) */
    char *s2_sec_env[] = {
        "LD_PRELOAD=/libsud_fastret.so",
        "SUD_FASTRET_STAGE2=1",
        "PATH=/bin:/usr/bin",
        NULL
    };
    fails += run_cmd("Userspace security audit suite (LIVE Stage 2 Kernel SYSRETQ)",
                     usec_argv, s2_sec_env);

    /* 2. libsud_fastret Stage 1 correctness suite on patched kernel */
    char *tc_argv[] = { "/test_correctness", "--expect-fastret", NULL };
    fails += run_cmd("libsud_fastret Stage 1 test_correctness (13 suites)",
                     tc_argv, s1_env);

    /* 3. LIVE Stage 2 Kernel SYSRETQ full correctness suite (12 suites live!) */
    char *tc_s2_argv[] = { "/test_correctness", "--stage2-live", NULL };
    char *s2_stats_env[] = {
        "LD_PRELOAD=/libsud_fastret.so",
        "SUD_FASTRET_STAGE2=1",
        "SUD_FASTRET_STATS=1",
        "PATH=/bin:/usr/bin",
        NULL
    };
    fails += run_cmd("LIVE Stage 2 Kernel SYSRETQ test_correctness (12 suites live)",
                     tc_s2_argv, s2_stats_env);

    /* 4. Baseline vs Stage 1 vs LIVE Stage 2 kernel-SYSRETQ benchmark */
    char *bench_argv[] = { "/bench_sud", "20000", NULL };
    fails += run_cmd("Baseline SIGSYS+rt_sigreturn benchmark (20,000 QPC calls)",
                     bench_argv, base_env);

    char *s1_stats_env[] = {
        "LD_PRELOAD=/libsud_fastret.so",
        "SUD_FASTRET_STATS=1",
        "PATH=/bin:/usr/bin",
        NULL
    };
    fails += run_cmd("Stage 1 LD_PRELOAD fast-return benchmark (20,000 QPC calls)",
                     bench_argv, s1_stats_env);

    fails += run_cmd("LIVE Stage 2 Kernel SYSRETQ Trampoline benchmark (20,000 QPC calls)",
                     bench_argv, s2_stats_env);

    /* 5. Live Stage 2 multi-syscall fastpath-only check (QPC + Delay + Yield) */
    char *fp_argv[] = { "/test_correctness", "--expect-fastret", "--fastpath-only", NULL };
    fails += run_cmd("LIVE Stage 2 Kernel SYSRETQ fastpath-only (1,150 mixed Nt* traps)",
                     fp_argv, s2_stats_env);

    if (fails == 0) {
        printf("\n=== QEMU_KERNEL_E2E_ALL_PASSED ===\n");
    } else {
        printf("\n=== QEMU_KERNEL_E2E_FAILED (failures=%d) ===\n", fails);
    }
    fflush(stdout);
    sync();

    /* Trigger clean immediate exit under qemu-system-x86_64 -no-reboot */
    reboot(RB_AUTOBOOT);
    return fails ? 1 : 0;
}
