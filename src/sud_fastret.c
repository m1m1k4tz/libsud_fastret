/* src/sud_fastret.c */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/ucontext.h>
#include <time.h>
#include <unistd.h>

#ifndef PR_SET_SYSCALL_USER_DISPATCH
#define PR_SET_SYSCALL_USER_DISPATCH 59
#define PR_SYS_DISPATCH_OFF          0
#define PR_SYS_DISPATCH_ON           1
#define SYSCALL_DISPATCH_FILTER_ALLOW 0
#define SYSCALL_DISPATCH_FILTER_BLOCK 1
#endif

#ifndef SYS_USER_DISPATCH
#define SYS_USER_DISPATCH 2
#endif

#ifndef ARCH_SHSTK_STATUS
#define ARCH_SHSTK_STATUS 0x5005
#define ARCH_SHSTK_SHSTK  (1ULL << 0)
#endif

/* Verify Linux x86-64 mcontext_t layout assumed by src/trampoline_x86_64.S */
_Static_assert(sizeof(greg_t) == 8, "greg_t must be 8 bytes");
_Static_assert(__builtin_offsetof(mcontext_t, gregs) == 0, "mcontext.gregs offset");
_Static_assert(__builtin_offsetof(mcontext_t, fpregs) == 184, "mcontext.fpregs offset");
_Static_assert(REG_R8 == 0 && REG_R9 == 1 && REG_R10 == 2 && REG_R11 == 3, "gregs R8-R11");
_Static_assert(REG_R12 == 4 && REG_R13 == 5 && REG_R14 == 6 && REG_R15 == 7, "gregs R12-R15");
_Static_assert(REG_RDI == 8 && REG_RSI == 9 && REG_RBP == 10 && REG_RBX == 11, "gregs RDI-RBX");
_Static_assert(REG_RDX == 12 && REG_RAX == 13 && REG_RCX == 14, "gregs RDX-RCX");
_Static_assert(REG_RSP == 15 && REG_RIP == 16 && REG_EFL == 17, "gregs RSP-EFL");

extern void sud_fast_return_trampoline(const mcontext_t *mc,
                                       uint64_t ntstatus,
                                       volatile char *selector)
    __attribute__((noreturn));

/* Real libc function pointers */
static int (*real_prctl)(int, unsigned long, unsigned long, unsigned long, unsigned long);
static int (*real_sigaction)(int, const struct sigaction *, struct sigaction *);

/* Saved upstream Wine SIGSYS action */
static struct sigaction wine_sigsys_act;
static sigset_t wine_fallback_mask;
static volatile bool wine_has_fallback_mask = false;
static volatile bool wine_handler_registered = false;

/* Per-thread SUD state captured from Wine's prctl() call (initial-exec avoids __tls_get_addr PLT) */
static __thread volatile char *tls_sud_selector
    __attribute__((tls_model("initial-exec"))) = NULL;

/* Lock-free profiler counters for Windows Nt* syscall IDs (0x000..0x3FF) */
#define MAX_TRACKED_SYSCALLS 1024
static uint64_t g_syscall_hits[MAX_TRACKED_SYSCALLS];
static uint64_t g_fastpath_hits = 0;
static uint64_t g_fallback_hits = 0;
static bool g_enable_stats = false;
static bool g_enable_fastret = true;
static uint16_t g_user_cs64 = 0x33; /* Captured dynamically in constructor */

/*
 * Common Windows 10/11 (22H2/23H2) x64 Direct Syscall Numbers
 * Override or extend via runtime profiling output from SUD_FASTRET_STATS=1
 */
#define WIN64_NtQueryPerformanceCounter 0x0031
#define WIN64_NtDelayExecution          0x0034
#define WIN64_NtYieldExecution          0x0046

/*
 * Direct User-Space Fast-Path Evaluator
 * Returns true if handled (writes NTSTATUS to *out_status), false to fallback to Wine.
 */
static inline bool try_emulate_hot_nt_syscall(uint64_t nr,
                                              uint64_t arg1_r10,
                                              uint64_t arg2_rdx,
                                              uint64_t arg3_r8,
                                              uint64_t arg4_r9,
                                              uint64_t win_rsp,
                                              uint64_t *out_status)
{
    (void)arg3_r8;
    (void)arg4_r9;
    (void)win_rsp;

    switch (nr) {
    case WIN64_NtQueryPerformanceCounter: {
        /* NTSTATUS NtQueryPerformanceCounter(PLARGE_INTEGER Counter, PLARGE_INTEGER Freq) */
        int64_t *counter_out = (int64_t *)arg1_r10;
        int64_t *freq_out    = (int64_t *)arg2_rdx;
        if (!counter_out) {
            *out_status = 0xC0000005ULL; /* STATUS_ACCESS_VIOLATION */
            return true;
        }
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        /* Wine/Windows QPC standard 10 MHz (100ns ticks) */
        *counter_out = (int64_t)ts.tv_sec * 10000000LL + (int64_t)(ts.tv_nsec / 100);
        if (freq_out) {
            *freq_out = 10000000LL;
        }
        *out_status = 0; /* STATUS_SUCCESS */
        return true;
    }

    case WIN64_NtDelayExecution: {
        /* NTSTATUS NtDelayExecution(BOOLEAN Alertable, PLARGE_INTEGER DelayInterval) */
        uint8_t alertable = (uint8_t)(arg1_r10 & 0xFF);
        int64_t *delay_ptr = (int64_t *)arg2_rdx;
        /* Fall back to Wine if alertable APC delivery is requested or pointer is invalid */
        if (alertable || !delay_ptr) {
            return false;
        }
        int64_t ticks_100ns = *delay_ptr;
        /*
         * Only fast-path bounded relative delays (negative 100ns intervals in NT API).
         * Positive values are absolute FILETIME; huge negative values (including INT64_MIN
         * infinite-wait sentinels) fall back cleanly to Wine without signed overflow.
         */
        if (ticks_100ns > 0 || ticks_100ns < -90000000000000000LL) {
            return false;
        }
        if (ticks_100ns == 0) {
            sched_yield();
        } else {
            uint64_t abs_ticks = (uint64_t)(-ticks_100ns);
            struct timespec req, rem;
            req.tv_sec  = (time_t)(abs_ticks / 10000000ULL);
            req.tv_nsec = (long)((abs_ticks % 10000000ULL) * 100ULL);
            while (clock_nanosleep(CLOCK_MONOTONIC, 0, &req, &rem) == EINTR) {
                req = rem;
            }
        }
        *out_status = 0; /* STATUS_SUCCESS */
        return true;
    }

    case WIN64_NtYieldExecution: {
        sched_yield();
        *out_status = 0; /* STATUS_SUCCESS */
        return true;
    }

    default:
        return false;
    }
}

static void fast_sigsys_handler(int sig, siginfo_t *info, void *ucontext_void)
{
    ucontext_t *uc = (ucontext_t *)ucontext_void;
    volatile char *selector = tls_sud_selector;

    /* Only intercept Syscall User Dispatch traps */
    if (__builtin_expect(!info || info->si_code != SYS_USER_DISPATCH || !selector, 0)) {
        goto fallback;
    }

    /* Ensure Unix-side syscalls inside our handler are NOT recursively trapped */
    *selector = SYSCALL_DISPATCH_FILTER_ALLOW;

    greg_t *gregs = uc->uc_mcontext.gregs;
    uint64_t rip  = (uint64_t)gregs[REG_RIP];
    uint64_t nr   = (uint64_t)gregs[REG_RAX];
    uint64_t rsp  = (uint64_t)gregs[REG_RSP];
    uint64_t efl  = (uint64_t)gregs[REG_EFL];
    uint16_t cs   = (uint16_t)(uint64_t)gregs[REG_CSGSFS];

    /*
     * Note on Linux SUD RIP behavior:
     * On x86_64, entry_SYSCALL_64 already advanced RIP past `0f 05` (2 bytes),
     * so gregs[REG_RIP] points to the instruction *after* `syscall`.
     * Verify the preceding 2 bytes were indeed `syscall` (0x0f 0x05).
     */
    if (__builtin_expect(rip < 2 || *(const uint16_t *)(rip - 2) != 0x050f, 0)) {
        goto fallback;
    }

    if (__builtin_expect(g_enable_stats && nr < MAX_TRACKED_SYSCALLS, 0)) {
        __atomic_fetch_add(&g_syscall_hits[nr], 1, __ATOMIC_RELAXED);
    }

    /*
     * Fall back to Wine if:
     *  - fast-return is disabled (env or CET Shadow Stack active),
     *  - 16 bytes below caller RSP could cross a guard page boundary,
     *  - TF (0x100 single-step) is set (popfq would trigger #DB inside trampoline),
     *  - caller CS is not 64-bit user mode (e.g. WoW64 32-bit compatibility CS).
     */
    if (__builtin_expect(!g_enable_fastret ||
                         ((rsp & 0xFFF) < 16) ||
                         (efl & 0x100ULL) ||
                         (cs != g_user_cs64), 0)) {
        goto fallback;
    }

    uint64_t ntstatus = 0;
    if (__builtin_expect(try_emulate_hot_nt_syscall(nr,
                                                    (uint64_t)gregs[REG_R10],
                                                    (uint64_t)gregs[REG_RDX],
                                                    (uint64_t)gregs[REG_R8],
                                                    (uint64_t)gregs[REG_R9],
                                                    rsp,
                                                    &ntstatus), 1)) {
        if (__builtin_expect(g_enable_stats, 0)) {
            __atomic_fetch_add(&g_fastpath_hits, 1, __ATOMIC_RELAXED);
        }

        /* Abandon signal frame & restore xstate + GPRs straight from mcontext */
        sud_fast_return_trampoline(&uc->uc_mcontext, ntstatus, selector);
    }

fallback:
    if (g_enable_stats) {
        __atomic_fetch_add(&g_fallback_hits, 1, __ATOMIC_RELAXED);
    }
    if (__atomic_load_n(&wine_handler_registered, __ATOMIC_ACQUIRE)) {
        if (__atomic_load_n(&wine_has_fallback_mask, __ATOMIC_ACQUIRE) &&
            (!tls_sud_selector || *tls_sud_selector == SYSCALL_DISPATCH_FILTER_ALLOW)) {
            sigprocmask(SIG_BLOCK, &wine_fallback_mask, NULL);
        }
        if (wine_sigsys_act.sa_flags & SA_SIGINFO) {
            if (wine_sigsys_act.sa_sigaction) {
                wine_sigsys_act.sa_sigaction(sig, info, ucontext_void);
                return;
            }
        } else if (wine_sigsys_act.sa_handler &&
                   wine_sigsys_act.sa_handler != SIG_DFL &&
                   wine_sigsys_act.sa_handler != SIG_IGN) {
            wine_sigsys_act.sa_handler(sig);
            return;
        }
    }
    _exit(128 + SIGSYS);
}

static void resolve_real_prctl(void)
{
    if (!__atomic_load_n(&real_prctl, __ATOMIC_ACQUIRE)) {
        int (*fn)(int, unsigned long, unsigned long, unsigned long, unsigned long) =
            dlsym(RTLD_NEXT, "prctl");
        __atomic_store_n(&real_prctl, fn, __ATOMIC_RELEASE);
    }
}

static void resolve_real_sigaction(void)
{
    if (!__atomic_load_n(&real_sigaction, __ATOMIC_ACQUIRE)) {
        int (*fn)(int, const struct sigaction *, struct sigaction *) =
            dlsym(RTLD_NEXT, "sigaction");
        if (!fn) {
            fn = dlsym(RTLD_NEXT, "__sigaction");
        }
        __atomic_store_n(&real_sigaction, fn, __ATOMIC_RELEASE);
    }
}

static bool extract_fallback_mask(const sigset_t *src, sigset_t *dst)
{
    bool has_any = false;
    sigemptyset(dst);
    for (int s = 1; s < NSIG; s++) {
        if (s == SIGSYS || s == SIGKILL || s == SIGSTOP) {
            continue;
        }
        if (sigismember(src, s) == 1) {
            sigaddset(dst, s);
            has_any = true;
        }
    }
    return has_any;
}

/* Hook prctl() to capture Wine's per-thread SUD selector address */
int prctl(int option, ...)
{
    va_list ap;
    va_start(ap, option);
    unsigned long arg2 = va_arg(ap, unsigned long);
    unsigned long arg3 = va_arg(ap, unsigned long);
    unsigned long arg4 = va_arg(ap, unsigned long);
    unsigned long arg5 = va_arg(ap, unsigned long);
    va_end(ap);

    resolve_real_prctl();

    int ret = real_prctl(option, arg2, arg3, arg4, arg5);
    if (ret == 0 && option == PR_SET_SYSCALL_USER_DISPATCH) {
        if (arg2 == PR_SYS_DISPATCH_ON) {
            tls_sud_selector = (volatile char *)(uintptr_t)arg5;
        } else if (arg2 == PR_SYS_DISPATCH_OFF) {
            tls_sud_selector = NULL;
        }
    }
    return ret;
}

static int sigaction_impl(int signum, const struct sigaction *act, struct sigaction *oldact)
{
    resolve_real_sigaction();

    if (signum != SIGSYS) {
        return real_sigaction(signum, act, oldact);
    }

    bool prev_registered = __atomic_load_n(&wine_handler_registered, __ATOMIC_ACQUIRE);

    /* Query-only call: transparently report Wine's saved disposition */
    if (act == NULL) {
        if (oldact && prev_registered) {
            *oldact = wine_sigsys_act;
            return 0;
        }
        return real_sigaction(SIGSYS, NULL, oldact);
    }

    /* Resetting SIGSYS to SIG_DFL or SIG_IGN: pass through and clear interposition */
    if (!(act->sa_flags & SA_SIGINFO) &&
        (act->sa_handler == SIG_DFL || act->sa_handler == SIG_IGN)) {
        struct sigaction prev_act = wine_sigsys_act;
        int ret = real_sigaction(SIGSYS, act, prev_registered ? NULL : oldact);
        if (ret == 0) {
            if (oldact && prev_registered) {
                *oldact = prev_act;
            }
            __atomic_store_n(&wine_has_fallback_mask, false, __ATOMIC_RELEASE);
            __atomic_store_n(&wine_handler_registered, false, __ATOMIC_RELEASE);
        }
        return ret;
    }

    struct sigaction prev_act = wine_sigsys_act;
    sigset_t prev_mask = wine_fallback_mask;
    bool prev_has_mask = __atomic_load_n(&wine_has_fallback_mask, __ATOMIC_ACQUIRE);

    sigset_t next_mask;
    bool next_has_mask = extract_fallback_mask(&act->sa_mask, &next_mask);

    wine_sigsys_act = *act;
    wine_fallback_mask = next_mask;
    __atomic_store_n(&wine_has_fallback_mask, next_has_mask, __ATOMIC_RELEASE);
    __atomic_store_n(&wine_handler_registered, true, __ATOMIC_RELEASE);

    struct sigaction custom_act = *act;
    custom_act.sa_sigaction = fast_sigsys_handler;
    /*
     * SA_NODEFER + empty kernel sa_mask are mandatory: prevent kernel from masking
     * SIGSYS or any caller-specified signals on entry, allowing us to skip
     * rt_sigreturn without leaking blocked signals onto the thread.
     */
    sigemptyset(&custom_act.sa_mask);
    custom_act.sa_flags |= SA_SIGINFO | SA_NODEFER;

    int ret = real_sigaction(SIGSYS, &custom_act, prev_registered ? NULL : oldact);
    if (ret != 0) {
        wine_sigsys_act = prev_act;
        wine_fallback_mask = prev_mask;
        __atomic_store_n(&wine_has_fallback_mask, prev_has_mask, __ATOMIC_RELEASE);
        __atomic_store_n(&wine_handler_registered, prev_registered, __ATOMIC_RELEASE);
        return ret;
    }

    if (oldact && prev_registered) {
        *oldact = prev_act;
    }
    return 0;
}

/* Hook sigaction() (and glibc's __sigaction) to inject SA_NODEFER and interpose fast_sigsys_handler */
int sigaction(int signum, const struct sigaction *act, struct sigaction *oldact)
{
    return sigaction_impl(signum, act, oldact);
}

/*
 * On glibc, `sigaction` is a weak alias for `__sigaction`. Export `__sigaction`
 * explicitly so callers binding directly to `__sigaction` (e.g. legacy
 * libpthread/ntdll linkages) cannot bypass fast_sigsys_handler.
 */
int __sigaction(int signum, const struct sigaction *act, struct sigaction *oldact)
{
    return sigaction_impl(signum, act, oldact);
}

__attribute__((constructor))
static void sud_fastret_init(void)
{
    resolve_real_prctl();
    resolve_real_sigaction();

    uint16_t cs = 0;
    __asm__ volatile("movw %%cs, %0" : "=r"(cs));
    g_user_cs64 = cs;

    const char *stats_env = getenv("SUD_FASTRET_STATS");
    if (stats_env && stats_env[0] == '1') {
        g_enable_stats = true;
    }

    const char *enable_env = getenv("SUD_FASTRET_ENABLE");
    if (enable_env && enable_env[0] == '0') {
        g_enable_fastret = false;
    }

    /*
     * On Intel CET Shadow Stack (SHSTK) processes, skipping rt_sigreturn leaves
     * the kernel's signal shadow-stack token unpopped and causes #CP on `ret`.
     */
    uint64_t shstk_features = 0;
    if (syscall(SYS_arch_prctl, ARCH_SHSTK_STATUS, &shstk_features) == 0 &&
        (shstk_features & ARCH_SHSTK_SHSTK)) {
        g_enable_fastret = false;
    }
}

__attribute__((destructor))
static void sud_fastret_fini(void)
{
    if (!g_enable_stats) {
        return;
    }
    uint64_t fp = __atomic_load_n(&g_fastpath_hits, __ATOMIC_RELAXED);
    uint64_t fb = __atomic_load_n(&g_fallback_hits, __ATOMIC_RELAXED);
    if (fp == 0 && fb == 0) {
        return;
    }

    fprintf(stderr, "\n[libsud_fastret] === SUD Direct Syscall Profile (PID %d) ===\n", getpid());
    fprintf(stderr, "[libsud_fastret] Fast-Return Hits (0 sigreturn): %lu\n", (unsigned long)fp);
    fprintf(stderr, "[libsud_fastret] Wine Fallback Hits            : %lu\n", (unsigned long)fb);
    fprintf(stderr, "[libsud_fastret] Top Trapped Windows Syscall IDs:\n");
    for (int id = 0; id < MAX_TRACKED_SYSCALLS; id++) {
        uint64_t c = __atomic_load_n(&g_syscall_hits[id], __ATOMIC_RELAXED);
        if (c > 0) {
            fprintf(stderr, "  NtSyscall[0x%04x] -> %lu hits\n", id, (unsigned long)c);
        }
    }
}
