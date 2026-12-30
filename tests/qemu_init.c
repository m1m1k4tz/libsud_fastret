#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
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

static int run_eac_ebpf_live_test(void)
{
    printf("\n=== [QEMU-E2E] LIVE EpicGames/eac-ebpf + sud-attestd + DT_NEEDED + Tamper Block ===\n");
    fflush(stdout);

    mkdir("/run", 0755);
    mkdir("/run/sud-attestd", 0755);

    /* Start sud-attestd daemon in background */
    pid_t dpid = fork();
    if (dpid < 0) {
        perror("fork sud-attestd");
        return 1;
    }
    if (dpid == 0) {
        char *dargv[] = { "/sud-attestd", "--socket", "/run/sud-attestd/attest.sock", NULL };
        char *denvp[] = { "PATH=/bin:/usr/bin", NULL };
        execve(dargv[0], dargv, denvp);
        perror("execve /sud-attestd");
        _exit(127);
    }

    /* Wait up to 3s for daemon Unix socket */
    struct stat st;
    int ready = 0;
    for (int i = 0; i < 60; i++) {
        if (stat("/run/sud-attestd/attest.sock", &st) == 0) {
            ready = 1;
            break;
        }
        usleep(50000);
    }
    if (!ready) {
        printf("[FAIL] sud-attestd socket did not appear\n");
        kill(dpid, SIGTERM);
        waitpid(dpid, NULL, 0);
        return 1;
    }

    int fails = 0;

    /* Live TPM 2.0 Quote + OpenSSL ECDSA-P256 verification (via /dev/tpmrm0 if present) */
    {
        int has_tpm = (access("/dev/tpmrm0", R_OK | W_OK) == 0);
        char *vargv_tpm[] = {
            "/sud-attest-verify", "--socket", "/run/sud-attestd/attest.sock",
            "--require-tpm", "--self-test-tamper", NULL
        };
        char *vargv_sw[] = {
            "/sud-attest-verify", "--socket", "/run/sud-attestd/attest.sock",
            "--self-test-tamper", NULL
        };
        char *venvp[] = { "PATH=/bin:/usr/bin", NULL };
        fails += run_cmd(has_tpm
                             ? "LIVE /dev/tpmrm0 TPM2_Quote ECDSA-P256 + OpenSSL verifier + tamper test"
                             : "Software fallback quote bundle verification (no /dev/tpmrm0)",
                         has_tpm ? vargv_tpm : vargv_sw, venvp);
    }

    /* Live C Attestation Broker Security Audit (incl. DenyTags -ETXTBSY & live event streaming) */
    {
        char *asec_argv[] = {
            "/test_attest_security", "--socket", "/run/sud-attestd/attest.sock", NULL
        };
        char *asec_env[] = { "PATH=/bin:/usr/bin", NULL };
        fails += run_cmd("LIVE Attestation Broker Security Audit (DenyTags -ETXTBSY + event stream)",
                         asec_argv, asec_env);
    }

    /* Third-party vendor integration demo (libogi_client.a + DenyTags + TPM2_Quote + stream) */
    {
        char *mv_argv[] = {
            "/mock_vendor_ac", "--socket", "/run/sud-attestd/attest.sock",
            "--lock-file", "/libsud_fastret.so", NULL
        };
        char *mv_env[] = { "PATH=/bin:/usr/bin", NULL };
        fails += run_cmd("LIVE mock_vendor_ac (libogi_client SDK + eac-ebpf + TPM2_Quote)",
                         mv_argv, mv_env);
    }

    /* Full Client<->Backend E2E demo (ogi_session + MakeCredential/ActivateCredential + BoundQuote) */
    {
        char *srv_argv[] = {
            "/mock_ac_server", "--socket", "/run/sud-attestd/attest.sock",
            "--lock-file", "/libsud_fastret.so", NULL
        };
        char *srv_env[] = { "PATH=/bin:/usr/bin", NULL };
        fails += run_cmd("LIVE mock_ac_server (ogi_session + MakeCredential/ActivateCredential + BoundQuote)",
                         srv_argv, srv_env);
    }

    /* Run DT_NEEDED target (ZERO LD_PRELOAD!) in Stage 1 + eac-ebpf protected mode */
    {
        unlink("/tmp/sud_ready_1");
        unlink("/tmp/sud_done_1");
        pid_t tpid = fork();
        if (tpid == 0) {
            char *targv[] = {
                "/test_correctness_dt", "--expect-fastret", "--fastpath-only",
                "--ready-file", "/tmp/sud_ready_1",
                "--wait-file", "/tmp/sud_done_1", NULL
            };
            char *tenvp[] = {
                "SUD_FASTRET_ATTEST=1",
                "SUD_FASTRET_STATS=1",
                "PATH=/bin:/usr/bin",
                NULL
            };
            execve(targv[0], targv, tenvp);
            perror("execve /test_correctness_dt (Stage 1)");
            _exit(127);
        }

        /* Wait until constructor handshake completes (eBPF attached & PID registered) */
        for (int i = 0; i < 200; i++) {
            if (access("/tmp/sud_ready_1", F_OK) == 0) break;
            usleep(50000);
        }

        char pidbuf[32];
        snprintf(pidbuf, sizeof(pidbuf), "%d", (int)tpid);
        char *pargv[] = { "/probe_tamper", pidbuf, NULL };
        char *penvp[] = { "PATH=/bin:/usr/bin", NULL };
        fails += run_cmd("External tamper probe (ptrace + /proc/pid/mem) against eac-ebpf protected Stage 1 target",
                         pargv, penvp);

        FILE *df = fopen("/tmp/sud_done_1", "w");
        if (df) fclose(df);

        int tstatus = 0;
        waitpid(tpid, &tstatus, 0);
        if (!WIFEXITED(tstatus) || WEXITSTATUS(tstatus) != 0) {
            printf("[FAIL] DT_NEEDED Stage 1 protected target exited status=0x%x\n", tstatus);
            fails++;
        } else {
            printf("[PASS] DT_NEEDED Stage 1 protected target completed 1,150 traps (zero LD_PRELOAD)\n");
        }
    }

    /* Wait briefly for sud-attestd pidfd cleanup -> detach & unload eac-ebpf */
    usleep(300000);

    /* Run DT_NEEDED target (ZERO LD_PRELOAD!) in LIVE Stage 2 Kernel SYSRETQ + eac-ebpf protected mode */
    {
        unlink("/tmp/sud_ready_2");
        unlink("/tmp/sud_done_2");
        pid_t tpid = fork();
        if (tpid == 0) {
            char *targv[] = {
                "/test_correctness_dt", "--expect-fastret", "--fastpath-only",
                "--ready-file", "/tmp/sud_ready_2",
                "--wait-file", "/tmp/sud_done_2", NULL
            };
            char *tenvp[] = {
                "SUD_FASTRET_ATTEST=1",
                "SUD_FASTRET_STAGE2=1",
                "SUD_FASTRET_STATS=1",
                "PATH=/bin:/usr/bin",
                NULL
            };
            execve(targv[0], targv, tenvp);
            perror("execve /test_correctness_dt (Stage 2)");
            _exit(127);
        }

        for (int i = 0; i < 200; i++) {
            if (access("/tmp/sud_ready_2", F_OK) == 0) break;
            usleep(50000);
        }

        char pidbuf[32], dpidbuf[32];
        snprintf(pidbuf, sizeof(pidbuf), "%d", (int)tpid);
        snprintf(dpidbuf, sizeof(dpidbuf), "%d", (int)dpid);
        char *pargv[] = {
            "/probe_tamper", pidbuf,
            "--service-pid", dpidbuf,
            "--probe-bpf-maps",
            NULL
        };
        char *penvp[] = { "PATH=/bin:/usr/bin", NULL };
        fails += run_cmd("External tamper probe (GAME + SERVICE + BPF_MAP denials) against eac-ebpf protected Stage 2 target",
                         pargv, penvp);

        FILE *df = fopen("/tmp/sud_done_2", "w");
        if (df) fclose(df);

        int tstatus = 0;
        waitpid(tpid, &tstatus, 0);
        if (!WIFEXITED(tstatus) || WEXITSTATUS(tstatus) != 0) {
            printf("[FAIL] DT_NEEDED Stage 2 protected target exited status=0x%x\n", tstatus);
            fails++;
        } else {
            printf("[PASS] DT_NEEDED Stage 2 protected target completed 1,150 live SYSRETQ traps (zero LD_PRELOAD)\n");
        }
    }

    /* Allow sud-attestd to drain final ringbuf events and unload eBPF on exit */
    usleep(300000);
    kill(dpid, SIGTERM);
    waitpid(dpid, NULL, 0);

    return fails;
}

int main(void)
{
    mkdir("/dev", 0755);
    mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
    mkdir("/proc", 0755);
    mkdir("/sys", 0755);
    mkdir("/tmp", 0777);
    mount("proc", "/proc", "proc", 0, NULL);
    mount("sysfs", "/sys", "sysfs", 0, NULL);
    mkdir("/sys/kernel/security", 0755);
    mount("securityfs", "/sys/kernel/security", "securityfs", 0, NULL);
    mkdir("/sys/fs/bpf", 0755);
    mount("bpf", "/sys/fs/bpf", "bpf", 0, NULL);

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
    char *base_env[] = { "PATH=/bin:/usr/bin", NULL };

    /* 0. Pre-flight check on booted kernel (verifies bpf+lockdown LSM & Stage 2 SUD) */
    char *chk_argv[] = { "/sud-attest-check", NULL };
    fails += run_cmd("sud-attest-check pre-flight on booted patched kernel",
                     chk_argv, base_env);

    /* 1. Upstream Linux kselftest sud_test (all 13 tests, 0 SKIP) */
    char *sud_argv[] = { "/sud_test", NULL };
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

    /* 2. LIVE EpicGames/eac-ebpf + sud-attestd + DT_NEEDED (zero LD_PRELOAD) + tamper block */
    fails += run_eac_ebpf_live_test();

    /* 3. libsud_fastret Stage 1 correctness suite on patched kernel */
    char *tc_argv[] = { "/test_correctness", "--expect-fastret", NULL };
    fails += run_cmd("libsud_fastret Stage 1 test_correctness (13 suites)",
                     tc_argv, s1_env);

    /* 4. LIVE Stage 2 Kernel SYSRETQ full correctness suite (12 suites live!) */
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

    /* 5. Baseline vs Stage 1 vs LIVE Stage 2 kernel-SYSRETQ benchmark */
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

    /* 6. Live Stage 2 multi-syscall fastpath-only check (QPC + Delay + Yield) */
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
