/* src/sud_fastret.c */
#define _GNU_SOURCE
#include "pe_ssn.h"
#include "sud_trampoline_abi.h"
#include "../include/sud_attest_ipc.h"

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
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/ucontext.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifndef PR_SET_SYSCALL_USER_DISPATCH
#define PR_SET_SYSCALL_USER_DISPATCH 59
#define PR_SYS_DISPATCH_OFF          0
#define PR_SYS_DISPATCH_ON           1
#define SYSCALL_DISPATCH_FILTER_ALLOW 0
#define SYSCALL_DISPATCH_FILTER_BLOCK 1
#endif

#ifndef PR_SYS_DISPATCH_EXCLUSIVE_ON
#define PR_SYS_DISPATCH_EXCLUSIVE_ON 1
#endif
#ifndef PR_SYS_DISPATCH_INCLUSIVE_ON
#define PR_SYS_DISPATCH_INCLUSIVE_ON 2
#endif

#ifndef SYS_USER_DISPATCH
#define SYS_USER_DISPATCH 2
#endif

#ifndef ARCH_SHSTK_STATUS
#define ARCH_SHSTK_STATUS 0x5005
#define ARCH_SHSTK_SHSTK  (1ULL << 0)
#endif

/* Windows NTSTATUS codes */
#define NTSTATUS_SUCCESS              0x00000000ULL
#define NTSTATUS_ACCESS_VIOLATION     0xC0000005ULL

/* Verify Linux x86-64 mcontext_t layout assumed by src/trampoline_x86_64.S */
_Static_assert(sizeof(greg_t) == 8, "greg_t must be 8 bytes");
_Static_assert(__builtin_offsetof(mcontext_t, gregs) == 0, "mcontext.gregs offset");
_Static_assert(__builtin_offsetof(mcontext_t, fpregs) == 184, "mcontext.fpregs offset");
_Static_assert(REG_R8 == 0 && REG_R9 == 1 && REG_R10 == 2 && REG_R11 == 3, "gregs R8-R11");
_Static_assert(REG_R12 == 4 && REG_R13 == 5 && REG_R14 == 6 && REG_R15 == 7, "gregs R12-R15");
_Static_assert(REG_RDI == 8 && REG_RSI == 9 && REG_RBP == 10 && REG_RBX == 11, "gregs RDI-RBX");
_Static_assert(REG_RDX == 12 && REG_RAX == 13 && REG_RCX == 14, "gregs RDX-RCX");
_Static_assert(REG_RSP == 15 && REG_RIP == 16 && REG_EFL == 17, "gregs RSP-EFL");

/* Verify Stage 2 TLS block layout (kernel RFC v2) assumed by __sud_kernel_trampoline */
_Static_assert(__builtin_offsetof(struct sud_trampoline_tls, flags) == 0, "tls flags");
_Static_assert(__builtin_offsetof(struct sud_trampoline_tls, selector_ptr) == 8, "tls selector_ptr");
_Static_assert(__builtin_offsetof(struct sud_trampoline_tls, saved_rip) == 16, "tls saved_rip");
_Static_assert(__builtin_offsetof(struct sud_trampoline_tls, saved_rflags) == 24, "tls saved_rflags");
_Static_assert(__builtin_offsetof(struct sud_trampoline_tls, trampoline_rip) == 32, "tls trampoline_rip");
_Static_assert(__builtin_offsetof(struct sud_trampoline_tls, reserved) == 40, "tls reserved");
_Static_assert(sizeof(struct sud_trampoline_tls) == 48, "tls size");

extern void sud_fast_return_trampoline(const mcontext_t *mc,
                                       uint64_t ntstatus,
                                       volatile char *selector)
    __attribute__((noreturn));

/* Fault-safe user memory accessors and fault PC labels in src/trampoline_x86_64.S */
extern int sud_safe_read_u16(const void *ptr, uint16_t *out);
extern int sud_safe_read_u64(const void *ptr, uint64_t *out);
extern int sud_safe_write_u64(void *ptr, uint64_t val);
extern const char sud_safe_r16_insn[];
extern const char sud_safe_r64_insn[];
extern const char sud_safe_w64_insn[];
extern const char sud_safe_access_fault[];
extern void sud_save_fpu_state(void *buf64, uint64_t xcr0_mask);

/* Real libc function pointers */
static int (*real_prctl)(int, unsigned long, unsigned long, unsigned long, unsigned long);
static long (*real_syscall)(long, ...);
static int (*real_sigaction)(int, const struct sigaction *, struct sigaction *);

/* Lightweight atomic spinlock protecting sigaction_impl global state */
static volatile int g_sigaction_lock = 0;

static inline void sigaction_lock(void)
{
    while (__atomic_test_and_set(&g_sigaction_lock, __ATOMIC_ACQUIRE)) {
        __asm__ volatile("pause" ::: "memory");
    }
}

static inline void sigaction_unlock(void)
{
    __atomic_clear(&g_sigaction_lock, __ATOMIC_RELEASE);
}

/* Saved upstream Wine SIGSYS action */
static struct sigaction wine_sigsys_act;
static sigset_t wine_fallback_mask;
static volatile bool wine_has_fallback_mask = false;
static volatile bool wine_handler_registered = false;

/* Saved upstream Wine SIGSEGV action (chained for non-hook faults) */
static struct sigaction wine_sigsegv_act;
static volatile bool wine_sigsegv_registered = false;

/* Per-thread SUD state captured from Wine's prctl()/syscall(SYS_prctl) call */
static __thread volatile char *tls_sud_selector
    __attribute__((tls_model("initial-exec"))) = NULL;

/* Per-thread Stage 2 kernel-trampoline control block (initial-exec, zero PLT) */
__thread struct sud_trampoline_tls tls_trampoline
    __attribute__((tls_model("initial-exec"), visibility("hidden"))) = { 0, 0, 0, 0, 0, 0 };

/* Lock-free profiler counters for Windows Nt* syscall IDs (0x000..0x3FF) */
#define MAX_TRACKED_SYSCALLS 1024
static uint64_t g_syscall_hits[MAX_TRACKED_SYSCALLS];
static uint64_t g_fastpath_hits = 0;
static uint64_t g_stage2_hits = 0;
static uint64_t g_fallback_hits = 0;
static bool g_enable_stats = false;
static bool g_enable_fastret = true;
static bool g_try_stage2 = false;
static volatile bool g_instrumentation_active = false;
static uint16_t g_user_cs64 = 0x33; /* Captured dynamically in constructor */
static uint64_t g_xcr0_mask = 0;    /* Detected OSXSAVE XCR0 mask (x87/SSE/AVX/AVX-512) */

/*
 * Reject NULL-page, wrap-around, and high-canonical kernel pointers while
 * permitting both 4-level (47-bit) and LA57 (56-bit) user virtual addresses.
 * Unmapped 4-level gaps above 47-bit are caught safely by the __ex_table.
 */
static inline bool is_valid_user_addr(const void *p, size_t len)
{
    uintptr_t a = (uintptr_t)p;
    return (a >= 0x1000ULL) && (a + len > a) && (a + len <= 0x00ffffffffffffffULL);
}

static inline bool safe_read_u16(const void *ptr, uint16_t *out)
{
    if (__builtin_expect(!is_valid_user_addr(ptr, sizeof(uint16_t)), 0)) {
        return false;
    }
    return sud_safe_read_u16(ptr, out) != 0;
}

static inline bool safe_read_u64(const void *ptr, uint64_t *out)
{
    if (__builtin_expect(!is_valid_user_addr(ptr, sizeof(uint64_t)), 0)) {
        return false;
    }
    return sud_safe_read_u64(ptr, out) != 0;
}

static inline bool safe_write_u64(void *ptr, uint64_t val)
{
    if (__builtin_expect(!is_valid_user_addr(ptr, sizeof(uint64_t)), 0)) {
        return false;
    }
    return sud_safe_write_u64(ptr, val) != 0;
}

/*
 * Clean-room passive observer for Windows ProcessInstrumentationCallback (class 0x28):
 *   NTSTATUS NtSetInformationProcess(HANDLE ProcessHandle [r10],
 *                                    PROCESSINFOCLASS Class [rdx],
 *                                    PVOID Info [r8],
 *                                    ULONG InfoLength [r9])
 * Always delegates NtSetInformationProcess untouched to Wine; when a title or
 * anti-cheat installs a non-NULL instrumentation callback on NtCurrentProcess()
 * (-1), sets g_instrumentation_active so all hot-path syscalls delegate cleanly
 * to Wine and preserve callback delivery on every syscall return.
 */
static inline void observe_instrumentation_callback(uint64_t nr,
                                                    uint64_t arg1_r10,
                                                    uint64_t arg2_rdx,
                                                    uint64_t arg3_r8,
                                                    uint64_t arg4_r9)
{
    if (__builtin_expect(nr != g_ssn_table.nt_set_information_process, 1)) {
        return;
    }
    /* NtCurrentProcess() == (HANDLE)-1, ProcessInstrumentationCallback == 0x28 */
    if (arg1_r10 != ~0ULL || (uint32_t)arg2_rdx != 0x28U) {
        return;
    }
    uint32_t info_len = (uint32_t)arg4_r9;
    const uint8_t *info_ptr = (const uint8_t *)(uintptr_t)arg3_r8;
    uint64_t cb_ptr = 0;

    /*
     * PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION on Win64:
     *   { ULONG Version (+0); ULONG Reserved (+4); PVOID Callback (+8); } (16 bytes)
     * Compact form: raw PVOID Callback (+0) when 8 <= info_len < 16.
     */
    if (info_len >= 16U) {
        if (safe_read_u64(info_ptr + 8, &cb_ptr)) {
            __atomic_store_n(&g_instrumentation_active, (cb_ptr != 0), __ATOMIC_RELEASE);
        }
    } else if (info_len >= 8U) {
        if (safe_read_u64(info_ptr, &cb_ptr)) {
            __atomic_store_n(&g_instrumentation_active, (cb_ptr != 0), __ATOMIC_RELEASE);
        }
    }
}

/*
 * Direct User-Space Fast-Path Evaluator (pure timing/scheduling syscalls only).
 * All security-, process-, and debugger-observability syscalls (including
 * NtQueryInformationProcess) always delegate cleanly to Wine/kernel truth.
 * Returns true if handled (writes NTSTATUS to *out_status), false to fallback to Wine.
 */
static inline bool try_emulate_hot_nt_syscall(uint64_t nr,
                                              uint64_t arg1_r10,
                                              uint64_t arg2_rdx,
                                              uint64_t *out_status)
{
    if (nr == g_ssn_table.nt_query_performance_counter) {
        /* NTSTATUS NtQueryPerformanceCounter(PLARGE_INTEGER Counter, PLARGE_INTEGER Freq) */
        void *counter_out = (void *)arg1_r10;
        void *freq_out    = (void *)arg2_rdx;
        if (!counter_out) {
            *out_status = NTSTATUS_ACCESS_VIOLATION;
            return true;
        }
        struct timespec ts;
        /*
         * Match Wine's monotonic_counter() (CLOCK_MONOTONIC_RAW preferred, fallback
         * to CLOCK_MONOTONIC) so direct-syscall QPC never skews against GetTickCount64
         * or RtlQueryPerformanceCounter under NTP slewing.
         */
#ifdef CLOCK_MONOTONIC_RAW
        if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts) != 0)
#endif
        {
            clock_gettime(CLOCK_MONOTONIC, &ts);
        }
        /* Wine/Windows QPC standard 10 MHz (100ns ticks) */
        uint64_t qpc = (uint64_t)ts.tv_sec * 10000000ULL + (uint64_t)(ts.tv_nsec / 100);
        if (!safe_write_u64(counter_out, qpc)) {
            *out_status = NTSTATUS_ACCESS_VIOLATION;
            return true;
        }
        if (freq_out && !safe_write_u64(freq_out, 10000000ULL)) {
            *out_status = NTSTATUS_ACCESS_VIOLATION;
            return true;
        }
        *out_status = NTSTATUS_SUCCESS;
        return true;
    }

    if (nr == g_ssn_table.nt_delay_execution) {
        /* NTSTATUS NtDelayExecution(BOOLEAN Alertable, PLARGE_INTEGER DelayInterval) */
        uint8_t alertable = (uint8_t)(arg1_r10 & 0xFF);
        const void *delay_ptr = (const void *)arg2_rdx;
        /* Fall back to Wine if alertable APC delivery is requested or pointer is NULL */
        if (alertable || !delay_ptr) {
            return false;
        }
        uint64_t raw_ticks = 0;
        if (!safe_read_u64(delay_ptr, &raw_ticks)) {
            *out_status = NTSTATUS_ACCESS_VIOLATION;
            return true;
        }
        int64_t ticks_100ns = (int64_t)raw_ticks;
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
        *out_status = NTSTATUS_SUCCESS;
        return true;
    }

    if (nr == g_ssn_table.nt_yield_execution) {
        sched_yield();
        *out_status = NTSTATUS_SUCCESS;
        return true;
    }

    if (nr == g_ssn_table.nt_query_system_time) {
        /* NTSTATUS NtQuerySystemTime(PLARGE_INTEGER SystemTime) */
        void *time_out = (void *)arg1_r10;
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        /* Windows FILETIME: 100ns ticks since 1601-01-01, half-up rounded like Wine */
        uint64_t filetime = ((uint64_t)ts.tv_sec + 11644473600ULL) * 10000000ULL +
                            (uint64_t)((ts.tv_nsec + 50) / 100);
        if (!safe_write_u64(time_out, filetime)) {
            *out_status = NTSTATUS_ACCESS_VIOLATION;
            return true;
        }
        *out_status = NTSTATUS_SUCCESS;
        return true;
    }

    return false;
}

static void fast_sigsegv_handler(int sig, siginfo_t *info, void *ucontext_void)
{
    if (ucontext_void) {
        ucontext_t *uc = (ucontext_t *)ucontext_void;
        uintptr_t fault_rip = (uintptr_t)uc->uc_mcontext.gregs[REG_RIP];
        if (fault_rip == (uintptr_t)sud_safe_r16_insn ||
            fault_rip == (uintptr_t)sud_safe_r64_insn ||
            fault_rip == (uintptr_t)sud_safe_w64_insn) {
            uc->uc_mcontext.gregs[REG_RIP] = (greg_t)(uintptr_t)sud_safe_access_fault;
            return;
        }
    }

    if (__atomic_load_n(&wine_sigsegv_registered, __ATOMIC_ACQUIRE)) {
        struct sigaction act = wine_sigsegv_act;
        if (act.sa_flags & SA_RESETHAND) {
            __atomic_store_n(&wine_sigsegv_registered, false, __ATOMIC_RELEASE);
        }
        if (act.sa_flags & SA_SIGINFO) {
            if (act.sa_sigaction) {
                act.sa_sigaction(sig, info, ucontext_void);
                return;
            }
        } else if (act.sa_handler &&
                   act.sa_handler != SIG_DFL &&
                   act.sa_handler != SIG_IGN) {
            act.sa_handler(sig);
            return;
        }
    }

    /* No caller SIGSEGV handler: restore default disposition and re-fault */
    struct sigaction dfl;
    memset(&dfl, 0, sizeof(dfl));
    dfl.sa_handler = SIG_DFL;
    if (real_sigaction) {
        real_sigaction(SIGSEGV, &dfl, NULL);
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

    /* One-time lazy PE ntdll.dll SSN auto-discovery on first SUD trap */
    if (__builtin_expect(__atomic_load_n(&g_ssn_init_state, __ATOMIC_ACQUIRE) != 2, 0)) {
        sud_ssn_init_once();
    }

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
     * Verify the preceding 2 bytes were indeed `syscall` (0x0f 0x05) using
     * fault-safe memory access (safe even on execute-only PROT_EXEC pages).
     */
    uint16_t insn = 0;
    if (__builtin_expect(rip < 2 || !safe_read_u16((const void *)(uintptr_t)(rip - 2), &insn) ||
                         insn != 0x050f, 0)) {
        goto fallback;
    }

    if (__builtin_expect(g_enable_stats && nr < MAX_TRACKED_SYSCALLS, 0)) {
        __atomic_fetch_add(&g_syscall_hits[nr], 1, __ATOMIC_RELAXED);
    }

    observe_instrumentation_callback(nr,
                                     (uint64_t)gregs[REG_R10],
                                     (uint64_t)gregs[REG_RDX],
                                     (uint64_t)gregs[REG_R8],
                                     (uint64_t)gregs[REG_R9]);

    /*
     * Fall back to Wine if:
     *  - fast-return is disabled (env or CET Shadow Stack active),
     *  - a Windows ProcessInstrumentationCallback is active (must invoke callback),
     *  - 16 bytes below caller RSP could cross a guard page boundary,
     *  - TF (0x100 single-step) is set (popfq would trigger #DB inside trampoline),
     *  - caller CS is not 64-bit user mode (e.g. WoW64 32-bit compatibility CS).
     */
    if (__builtin_expect(!g_enable_fastret ||
                         __atomic_load_n(&g_instrumentation_active, __ATOMIC_ACQUIRE) ||
                         ((rsp & 0xFFF) < 16) ||
                         (efl & 0x100ULL) ||
                         (cs != g_user_cs64), 0)) {
        goto fallback;
    }

    uint64_t ntstatus = 0;
    if (__builtin_expect(try_emulate_hot_nt_syscall(nr,
                                                    (uint64_t)gregs[REG_R10],
                                                    (uint64_t)gregs[REG_RDX],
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

struct sud_trampoline_tls *sud_fastret_get_trampoline_tls(void)
{
    if (!tls_trampoline.trampoline_rip) {
        tls_trampoline.trampoline_rip = (uint64_t)(uintptr_t)&__sud_kernel_trampoline;
    }
    return &tls_trampoline;
}

/*
 * Stage 2 C fast-path dispatcher invoked from __sud_kernel_trampoline.
 * Compiled with -mgeneral-regs-only: zero XMM/YMM/ZMM registers touched.
 * Returns { status, handled=1 } on fast-path hit, { 0, handled=0 } for fallback.
 */
__attribute__((visibility("hidden")))
struct sud_dispatch_result sud_stage2_dispatch(uint64_t nr,
                                               uint64_t arg1_r10,
                                               uint64_t arg2_rdx,
                                               uint64_t arg3_r8,
                                               uint64_t arg4_r9,
                                               uint64_t win_rsp)
{
    (void)win_rsp;

    struct sud_dispatch_result res = { 0, 0 };

    if (__builtin_expect(__atomic_load_n(&g_ssn_init_state, __ATOMIC_ACQUIRE) != 2, 0)) {
        sud_ssn_init_once();
    }

    if (__builtin_expect(g_enable_stats && nr < MAX_TRACKED_SYSCALLS, 0)) {
        __atomic_fetch_add(&g_syscall_hits[nr], 1, __ATOMIC_RELAXED);
    }

    observe_instrumentation_callback(nr, arg1_r10, arg2_rdx, arg3_r8, arg4_r9);

    /*
     * Note: unlike Stage 1 (which can run on an SA_ONSTACK altstack),
     * __sud_kernel_trampoline has already pushed 64 bytes onto win_rsp
     * before calling sud_stage2_dispatch(), so [win_rsp - 16] is already
     * proven mapped and writable regardless of (win_rsp & 0xFFF).
     */
    if (__builtin_expect(!g_enable_fastret ||
                         __atomic_load_n(&g_instrumentation_active, __ATOMIC_ACQUIRE) ||
                         !tls_trampoline.selector_ptr ||
                         (tls_trampoline.saved_rflags & 0x100ULL), 0)) {
        return res;
    }

    uint64_t ntstatus = 0;
    if (__builtin_expect(try_emulate_hot_nt_syscall(nr, arg1_r10, arg2_rdx,
                                                    &ntstatus), 1)) {
        if (__builtin_expect(g_enable_stats, 0)) {
            __atomic_fetch_add(&g_stage2_hits, 1, __ATOMIC_RELAXED);
            __atomic_fetch_add(&g_fastpath_hits, 1, __ATOMIC_RELAXED);
        }
        res.status  = ntstatus;
        res.handled = 1;
    }
    return res;
}

/*
 * Stage 2 cold/unhandled Nt* syscall fallback: save live hardware FPU/SIMD
 * state into a 64-byte-aligned Linux _fpstate buffer before running glibc/Wine
 * code, synthesize ucontext_t + siginfo_t for Wine's registered sigsys_handler,
 * and exit via sud_fast_return_trampoline (restoring full XMM/YMM/ZMM/MXCSR).
 */
__attribute__((noreturn, visibility("hidden")))
void sud_stage2_fallback(const greg_t *gregs)
{
    uint8_t fpbuf[3072] __attribute__((aligned(64)));
    sud_save_fpu_state(fpbuf, g_xcr0_mask);

    if (g_enable_stats) {
        __atomic_fetch_add(&g_fallback_hits, 1, __ATOMIC_RELAXED);
    }

    if (!__atomic_load_n(&wine_handler_registered, __ATOMIC_ACQUIRE) ||
        !tls_trampoline.selector_ptr) {
        _exit(128 + SIGSYS);
    }

    ucontext_t uc;
    memset(&uc, 0, sizeof(uc));
    memcpy(uc.uc_mcontext.gregs, gregs, 18 * sizeof(greg_t));
    uc.uc_mcontext.gregs[REG_RIP] = (greg_t)tls_trampoline.saved_rip;
    uc.uc_mcontext.gregs[REG_RCX] = (greg_t)tls_trampoline.saved_rip;
    uc.uc_mcontext.gregs[REG_EFL] = (greg_t)tls_trampoline.saved_rflags;
    uc.uc_mcontext.gregs[REG_R11] = (greg_t)tls_trampoline.saved_rflags;
    uc.uc_mcontext.fpregs = (fpregset_t)(void *)fpbuf;

    siginfo_t si;
    memset(&si, 0, sizeof(si));
    si.si_signo     = SIGSYS;
    si.si_code      = SYS_USER_DISPATCH;
    si.si_call_addr = (void *)(uintptr_t)tls_trampoline.saved_rip;
    si.si_syscall   = (int)gregs[REG_RAX];

    sigset_t old_mask;
    bool masked = false;
    if (__atomic_load_n(&wine_has_fallback_mask, __ATOMIC_ACQUIRE)) {
        if (sigprocmask(SIG_BLOCK, &wine_fallback_mask, &old_mask) == 0) {
            masked = true;
        }
    }

    if (wine_sigsys_act.sa_flags & SA_SIGINFO) {
        if (wine_sigsys_act.sa_sigaction) {
            wine_sigsys_act.sa_sigaction(SIGSYS, &si, &uc);
        } else {
            _exit(128 + SIGSYS);
        }
    } else if (wine_sigsys_act.sa_handler &&
               wine_sigsys_act.sa_handler != SIG_DFL &&
               wine_sigsys_act.sa_handler != SIG_IGN) {
        wine_sigsys_act.sa_handler(SIGSYS);
    } else {
        _exit(128 + SIGSYS);
    }

    if (masked) {
        sigprocmask(SIG_SETMASK, &old_mask, NULL);
    }

    sud_fast_return_trampoline(&uc.uc_mcontext,
                               (uint64_t)uc.uc_mcontext.gregs[REG_RAX],
                               tls_trampoline.selector_ptr);
}

static void resolve_real_prctl(void)
{
    if (!__atomic_load_n(&real_prctl, __ATOMIC_ACQUIRE)) {
        int (*fn)(int, unsigned long, unsigned long, unsigned long, unsigned long) =
            dlsym(RTLD_NEXT, "prctl");
        __atomic_store_n(&real_prctl, fn, __ATOMIC_RELEASE);
    }
}

static void resolve_real_syscall(void)
{
    if (!__atomic_load_n(&real_syscall, __ATOMIC_ACQUIRE)) {
        long (*fn)(long, ...) = dlsym(RTLD_NEXT, "syscall");
        __atomic_store_n(&real_syscall, fn, __ATOMIC_RELEASE);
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

static inline void update_tls_sud_selector(unsigned long mode, unsigned long selector_arg)
{
    if (mode == PR_SYS_DISPATCH_EXCLUSIVE_ON || mode == PR_SYS_DISPATCH_INCLUSIVE_ON) {
        volatile char *sel = (volatile char *)(uintptr_t)selector_arg;
        tls_sud_selector              = sel;
        tls_trampoline.flags          = mode;
        tls_trampoline.selector_ptr   = sel;
        tls_trampoline.trampoline_rip = (uint64_t)(uintptr_t)&__sud_kernel_trampoline;
        tls_trampoline.reserved       = 0;
    } else if (mode == PR_SYS_DISPATCH_TRAMPOLINE_ON) {
        const struct sud_trampoline_tls *cfg =
            (const struct sud_trampoline_tls *)(uintptr_t)selector_arg;
        if (cfg) {
            tls_sud_selector              = cfg->selector_ptr;
            tls_trampoline.flags          = cfg->flags;
            tls_trampoline.selector_ptr   = cfg->selector_ptr;
            tls_trampoline.trampoline_rip = cfg->trampoline_rip;
            tls_trampoline.reserved       = 0;
        }
    } else if (mode == PR_SYS_DISPATCH_OFF) {
        tls_sud_selector            = NULL;
        tls_trampoline.flags        = 0;
        tls_trampoline.selector_ptr = NULL;
        tls_trampoline.reserved     = 0;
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

/* Hook prctl() to capture Wine's per-thread SUD selector (EXCLUSIVE, INCLUSIVE, & Stage 2 TRAMPOLINE) */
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

    /* Optional Stage 2 upgrade (RFC v2) supporting both EXCLUSIVE_ON and INCLUSIVE_ON */
    if (option == PR_SET_SYSCALL_USER_DISPATCH && g_try_stage2 && g_enable_fastret &&
        (arg2 == PR_SYS_DISPATCH_EXCLUSIVE_ON || arg2 == PR_SYS_DISPATCH_INCLUSIVE_ON) &&
        arg5 != 0) {
        tls_trampoline.flags          = arg2;
        tls_trampoline.selector_ptr   = (volatile char *)(uintptr_t)arg5;
        tls_trampoline.trampoline_rip = (uint64_t)(uintptr_t)&__sud_kernel_trampoline;
        tls_trampoline.reserved       = 0;
        int s2_ret = real_prctl(option, PR_SYS_DISPATCH_TRAMPOLINE_ON, arg3, arg4,
                                (unsigned long)(uintptr_t)&tls_trampoline);
        if (s2_ret == 0) {
            tls_sud_selector = (volatile char *)(uintptr_t)arg5;
            return 0;
        }
        /* Kernel returned -EINVAL (stock kernel): transparently fall back to Stage 1 */
    }

    int ret = real_prctl(option, arg2, arg3, arg4, arg5);
    if (ret == 0 && option == PR_SET_SYSCALL_USER_DISPATCH) {
        update_tls_sud_selector(arg2, arg5);
    }
    return ret;
}

/* Hook syscall() to capture direct syscall(SYS_prctl, PR_SET_SYSCALL_USER_DISPATCH, ...) */
long syscall(long number, ...)
{
    va_list ap;
    va_start(ap, number);
    unsigned long a1 = va_arg(ap, unsigned long);
    unsigned long a2 = va_arg(ap, unsigned long);
    unsigned long a3 = va_arg(ap, unsigned long);
    unsigned long a4 = va_arg(ap, unsigned long);
    unsigned long a5 = va_arg(ap, unsigned long);
    unsigned long a6 = va_arg(ap, unsigned long);
    va_end(ap);

    resolve_real_syscall();

    if (number == SYS_prctl && a1 == PR_SET_SYSCALL_USER_DISPATCH &&
        g_try_stage2 && g_enable_fastret &&
        (a2 == PR_SYS_DISPATCH_EXCLUSIVE_ON || a2 == PR_SYS_DISPATCH_INCLUSIVE_ON) &&
        a5 != 0) {
        tls_trampoline.flags          = a2;
        tls_trampoline.selector_ptr   = (volatile char *)(uintptr_t)a5;
        tls_trampoline.trampoline_rip = (uint64_t)(uintptr_t)&__sud_kernel_trampoline;
        tls_trampoline.reserved       = 0;
        long s2_ret = real_syscall(SYS_prctl, a1, PR_SYS_DISPATCH_TRAMPOLINE_ON, a3, a4,
                                   (unsigned long)(uintptr_t)&tls_trampoline, 0UL);
        if (s2_ret == 0) {
            tls_sud_selector = (volatile char *)(uintptr_t)a5;
            return 0;
        }
    }

    long ret = real_syscall(number, a1, a2, a3, a4, a5, a6);
    if (ret == 0 && number == SYS_prctl && a1 == PR_SET_SYSCALL_USER_DISPATCH) {
        update_tls_sud_selector(a2, a5);
    }
    return ret;
}

static int sigaction_sigsegv_locked(const struct sigaction *act, struct sigaction *oldact)
{
    bool prev_registered = __atomic_load_n(&wine_sigsegv_registered, __ATOMIC_ACQUIRE);

    if (act == NULL) {
        if (oldact) {
            if (prev_registered) {
                *oldact = wine_sigsegv_act;
            } else {
                memset(oldact, 0, sizeof(*oldact));
                oldact->sa_handler = SIG_DFL;
            }
        }
        return 0;
    }

    struct sigaction prev_act = wine_sigsegv_act;

    /* Resetting SIGSEGV to SIG_DFL/SIG_IGN: keep our __ex_table handler active, clear chain */
    if (!(act->sa_flags & SA_SIGINFO) &&
        (act->sa_handler == SIG_DFL || act->sa_handler == SIG_IGN)) {
        struct sigaction custom_act;
        memset(&custom_act, 0, sizeof(custom_act));
        custom_act.sa_sigaction = fast_sigsegv_handler;
        custom_act.sa_flags = SA_SIGINFO | SA_NODEFER;
        int ret = real_sigaction(SIGSEGV, &custom_act, NULL);
        if (ret == 0) {
            if (oldact) {
                if (prev_registered) {
                    *oldact = prev_act;
                } else {
                    memset(oldact, 0, sizeof(*oldact));
                    oldact->sa_handler = SIG_DFL;
                }
            }
            __atomic_store_n(&wine_sigsegv_registered, false, __ATOMIC_RELEASE);
        }
        return ret;
    }

    wine_sigsegv_act = *act;
    __atomic_store_n(&wine_sigsegv_registered, true, __ATOMIC_RELEASE);

    struct sigaction custom_act = *act;
    custom_act.sa_sigaction = fast_sigsegv_handler;
    custom_act.sa_flags = (custom_act.sa_flags | SA_SIGINFO) & ~SA_RESETHAND;

    int ret = real_sigaction(SIGSEGV, &custom_act, NULL);
    if (ret != 0) {
        wine_sigsegv_act = prev_act;
        __atomic_store_n(&wine_sigsegv_registered, prev_registered, __ATOMIC_RELEASE);
        return ret;
    }

    if (oldact) {
        if (prev_registered) {
            *oldact = prev_act;
        } else {
            memset(oldact, 0, sizeof(*oldact));
            oldact->sa_handler = SIG_DFL;
        }
    }
    return 0;
}

static int sigaction_impl(int signum, const struct sigaction *act, struct sigaction *oldact)
{
    resolve_real_sigaction();

    if (signum == SIGSEGV) {
        sigaction_lock();
        int ret = sigaction_sigsegv_locked(act, oldact);
        sigaction_unlock();
        return ret;
    }

    if (signum != SIGSYS) {
        return real_sigaction(signum, act, oldact);
    }

    sigaction_lock();

    bool prev_registered = __atomic_load_n(&wine_handler_registered, __ATOMIC_ACQUIRE);

    /* Query-only call: transparently report Wine's saved disposition */
    if (act == NULL) {
        int ret = 0;
        if (oldact && prev_registered) {
            *oldact = wine_sigsys_act;
        } else {
            ret = real_sigaction(SIGSYS, NULL, oldact);
        }
        sigaction_unlock();
        return ret;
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
        sigaction_unlock();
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
        sigaction_unlock();
        return ret;
    }

    if (oldact && prev_registered) {
        *oldact = prev_act;
    }
    sigaction_unlock();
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

static bool     g_attest_registered = false;
static uint32_t g_attest_posture_mask = 0;
static uint32_t g_attest_ebpf_active = 0;
static uint64_t g_attest_cookie = 0;

int sud_fastret_get_attest_state(uint32_t *posture_mask,
                                 uint32_t *ebpf_active,
                                 uint64_t *cookie)
{
    if (!g_attest_registered) {
        return 0;
    }
    if (posture_mask) *posture_mask = g_attest_posture_mask;
    if (ebpf_active)  *ebpf_active  = g_attest_ebpf_active;
    if (cookie)       *cookie       = g_attest_cookie;
    return 1;
}

#ifndef SYS_getrandom
#define SYS_getrandom 318
#endif

static void fill_attest_nonce(uint8_t nonce[32], uint32_t pid)
{
    /* Prefer kernel CSPRNG via direct SYS_getrandom (zero SIMD, zero extra links) */
    if (real_syscall) {
        size_t off = 0;
        while (off < 32) {
            long r = real_syscall(SYS_getrandom, nonce + off, 32 - off, 0UL, 0UL, 0UL, 0UL);
            if (r > 0) {
                off += (size_t)r;
                continue;
            }
            if (r < 0 && errno == EINTR) {
                continue;
            }
            break;
        }
        if (off == 32) {
            return;
        }
    }

    /* Fallback on ancient kernels lacking SYS_getrandom */
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        uint64_t seed = ((uint64_t)ts.tv_sec << 32) ^ (uint64_t)ts.tv_nsec ^ ((uint64_t)pid << 17);
        for (int i = 0; i < 4; i++) {
            seed ^= seed >> 12;
            seed ^= seed << 25;
            seed ^= seed >> 27;
            uint64_t v = seed * 0x2545F4914F6CDD1DULL;
            memcpy(&nonce[i * 8], &v, sizeof(v));
        }
    }
}

static void sud_attest_handshake(bool want_stage2)
{
    const char *env_sock = getenv("SUD_ATTEST_SOCK");
    bool using_default_sock = (!env_sock || !env_sock[0] ||
                               strcmp(env_sock, SUD_ATTEST_DEFAULT_SOCK) == 0);
    const char *sock_path = using_default_sock ? SUD_ATTEST_DEFAULT_SOCK : env_sock;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t slen = strlen(sock_path);
    if (slen == 0 || slen >= sizeof(addr.sun_path)) {
        return;
    }
    memcpy(addr.sun_path, sock_path, slen + 1);

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return;
    }

    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return;
    }

    /*
     * Authenticate the daemon endpoint via SO_PEERCRED before trusting its reply:
     *  - Default system socket (/run/sud-attestd/attest.sock): must be root (uid 0).
     *  - Explicit SUD_ATTEST_SOCK override (dev/CI): allow root or same effective UID.
     */
    struct ucred peer;
    socklen_t peer_len = sizeof(peer);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &peer_len) != 0 ||
        peer_len != sizeof(peer) ||
        (using_default_sock ? (peer.uid != 0) : (peer.uid != 0 && peer.uid != geteuid()))) {
        close(fd);
        return;
    }

    struct sud_attest_req req;
    memset(&req, 0, sizeof(req));
    req.magic   = SUD_ATTEST_IPC_MAGIC;
    req.version = SUD_ATTEST_IPC_VERSION;
    req.op      = SUD_ATTEST_OP_REGISTER;
    req.flags   = SUD_ATTEST_FLAG_QUOTE | (want_stage2 ? SUD_ATTEST_FLAG_STAGE2 : 0U);
    req.pid     = (uint32_t)getpid();
    fill_attest_nonce(req.nonce, req.pid);

    if (send(fd, &req, sizeof(req), MSG_NOSIGNAL) == (ssize_t)sizeof(req)) {
        struct sud_attest_resp resp;
        ssize_t n = recv(fd, &resp, sizeof(resp), 0);
        if (n == (ssize_t)sizeof(resp) &&
            resp.magic == SUD_ATTEST_IPC_MAGIC &&
            resp.version == SUD_ATTEST_IPC_VERSION &&
            resp.status == SUD_ATTEST_STATUS_OK) {
            g_attest_registered   = true;
            g_attest_posture_mask = resp.posture_mask;
            g_attest_ebpf_active  = resp.ebpf_active;
            g_attest_cookie       = resp.cookie;
        }
    }

    close(fd);
}

__attribute__((constructor))
static void sud_fastret_init(void)
{
    resolve_real_prctl();
    resolve_real_syscall();
    resolve_real_sigaction();

    uint16_t cs = 0;
    __asm__ volatile("movw %%cs, %0" : "=r"(cs));
    g_user_cs64 = cs;

    /* Detect OSXSAVE + XCR0 mask (x87|SSE|AVX|AVX-512 = 0xE7) for Stage 2 cold fallback */
    uint32_t eax = 1, ebx = 0, ecx = 0, edx = 0;
    __asm__ volatile("cpuid" : "+a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx));
    if (ecx & (1U << 27)) {
        uint32_t xlo = 0, xhi = 0;
        __asm__ volatile("xgetbv" : "=a"(xlo), "=d"(xhi) : "c"(0U));
        uint64_t xcr0 = ((uint64_t)xhi << 32) | (uint64_t)xlo;
        g_xcr0_mask = xcr0 & 0xE7ULL; /* Fits comfortably in 3072-byte fpbuf */
    }

    const char *stats_env = getenv("SUD_FASTRET_STATS");
    if (stats_env && stats_env[0] == '1') {
        g_enable_stats = true;
    }

    const char *enable_env = getenv("SUD_FASTRET_ENABLE");
    if (enable_env && enable_env[0] == '0') {
        g_enable_fastret = false;
    }

    const char *stage2_env = getenv("SUD_FASTRET_STAGE2");
    if (stage2_env && stage2_env[0] == '1') {
        g_try_stage2 = true;
    }

    /*
     * On Intel CET Shadow Stack (SHSTK) processes, skipping rt_sigreturn leaves
     * the kernel's signal shadow-stack token unpopped and causes #CP on `ret`.
     */
    uint64_t shstk_features = 0;
    if (real_syscall &&
        real_syscall(SYS_arch_prctl, ARCH_SHSTK_STATUS, &shstk_features) == 0 &&
        (shstk_features & ARCH_SHSTK_SHSTK)) {
        g_enable_fastret = false;
    }

    /* Install __ex_table SIGSEGV catcher for fault-safe user pointer access */
    if (real_sigaction) {
        struct sigaction prev, sa;
        memset(&prev, 0, sizeof(prev));
        memset(&sa, 0, sizeof(sa));
        sa.sa_sigaction = fast_sigsegv_handler;
        sa.sa_flags = SA_SIGINFO | SA_NODEFER;
        sigaction_lock();
        if (real_sigaction(SIGSEGV, &sa, &prev) == 0) {
            if ((prev.sa_flags & SA_SIGINFO) ||
                (prev.sa_handler != SIG_DFL && prev.sa_handler != SIG_IGN)) {
                wine_sigsegv_act = prev;
                __atomic_store_n(&wine_sigsegv_registered, true, __ATOMIC_RELEASE);
            }
        }
        sigaction_unlock();
    }

    /* Opt-in attestation daemon IPC handshake (zero overhead when unset) */
    const char *attest_env = getenv("SUD_FASTRET_ATTEST");
    if (attest_env && attest_env[0] == '1') {
        sud_attest_handshake(g_try_stage2);
    }
}

__attribute__((destructor))
static void sud_fastret_fini(void)
{
    if (!g_enable_stats) {
        return;
    }
    uint64_t fp = __atomic_load_n(&g_fastpath_hits, __ATOMIC_RELAXED);
    uint64_t s2 = __atomic_load_n(&g_stage2_hits, __ATOMIC_RELAXED);
    uint64_t fb = __atomic_load_n(&g_fallback_hits, __ATOMIC_RELAXED);
    if (fp == 0 && fb == 0 && !g_attest_registered) {
        return;
    }

    fprintf(stderr, "\n[libsud_fastret] === SUD Direct Syscall Profile (PID %d) ===\n", getpid());
    fprintf(stderr, "[libsud_fastret] SSN Source                    : %s\n",
            g_ssn_table.discovered_from_pe ? "ntdll.dll PE exports" : "Win10/11 defaults");
    if (g_attest_registered) {
        fprintf(stderr, "[libsud_fastret] Attestation Daemon            : active (ebpf=%u posture=0x%02x cookie=0x%016lx)\n",
                g_attest_ebpf_active, g_attest_posture_mask, (unsigned long)g_attest_cookie);
    }
    if (__atomic_load_n(&g_instrumentation_active, __ATOMIC_ACQUIRE)) {
        fprintf(stderr, "[libsud_fastret] ProcessInstrumentationCallback: active (delegating all traps to Wine)\n");
    }
    fprintf(stderr, "[libsud_fastret] Fast-Return Hits (0 sigreturn): %lu\n", (unsigned long)fp);
    if (s2 > 0) {
        fprintf(stderr, "[libsud_fastret]   of which Stage 2 Trampoline : %lu\n", (unsigned long)s2);
    }
    fprintf(stderr, "[libsud_fastret] Wine Fallback Hits            : %lu\n", (unsigned long)fb);
    fprintf(stderr, "[libsud_fastret] Top Trapped Windows Syscall IDs:\n");
    for (int id = 0; id < MAX_TRACKED_SYSCALLS; id++) {
        uint64_t c = __atomic_load_n(&g_syscall_hits[id], __ATOMIC_RELAXED);
        if (c > 0) {
            fprintf(stderr, "  NtSyscall[0x%04x] -> %lu hits\n", id, (unsigned long)c);
        }
    }
}
