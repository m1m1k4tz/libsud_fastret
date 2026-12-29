/* tests/test_correctness.c */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <link.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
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

#define WIN64_NtQueryPerformanceCounter 0x0031ULL
#define WIN64_NtDelayExecution          0x0034ULL
#define WIN64_NtYieldExecution          0x0046ULL
#define WIN64_UNKNOWN_SYSCALL           0x0199ULL

#define STATUS_SUCCESS          0x00000000ULL
#define STATUS_NOT_IMPLEMENTED  0xC0000002ULL
#define STATUS_ACCESS_VIOLATION 0xC0000005ULL

#ifndef SYS_USER_DISPATCH
#define SYS_USER_DISPATCH 2
#endif

#define UNKNOWN_MAGIC_OUT       0x199FEEDFACEULL
/* CF(0) | PF(2) | AF(4) | ZF(6) | SF(7) | DF(10) | OF(11) */
#define ARITH_DF_RFLAGS_MASK    0x0CD5ULL
/* Non-default MXCSR: FTZ(15) | Round-Down(13) | all exceptions masked(7..12) | DAZ(6) */
#define CUSTOM_MXCSR_A          0x9FC0U
/* Alternate non-default MXCSR: Round-Up(14) | all exceptions masked(7..12) */
#define CUSTOM_MXCSR_B          0x5F80U

/* Layout must match tests/probe_x86_64.S exactly */
struct reg_snapshot {
    uint64_t rbx_in;
    uint64_t rbp_in;
    uint64_t r12_in;
    uint64_t r13_in;
    uint64_t r14_in;
    uint64_t r15_in;
    uint64_t rdx_in;
    uint64_t rsi_in;
    uint64_t rdi_in;
    uint64_t r8_in;
    uint64_t r9_in;
    uint64_t r10_in;
    uint64_t rflags_in;
    uint64_t syscall_nr;
    uint64_t rsp_before;
    uint32_t mxcsr_in;
    uint32_t _pad;

    uint64_t rbx_out;
    uint64_t rbp_out;
    uint64_t r12_out;
    uint64_t r13_out;
    uint64_t r14_out;
    uint64_t r15_out;
    uint64_t rdx_out;
    uint64_t rsi_out;
    uint64_t rdi_out;
    uint64_t r8_out;
    uint64_t r9_out;
    uint64_t r10_out;
    uint64_t rflags_out;
    uint64_t rax_out;
    uint64_t rsp_after;
    uint32_t mxcsr_out;
    uint32_t _pad2;

    uint64_t xmm_in[16][2];
    uint64_t xmm_out[16][2];
};

_Static_assert(offsetof(struct reg_snapshot, rbx_in) == 0, "rbx_in offset");
_Static_assert(offsetof(struct reg_snapshot, r10_in) == 88, "r10_in offset");
_Static_assert(offsetof(struct reg_snapshot, rflags_in) == 96, "rflags_in offset");
_Static_assert(offsetof(struct reg_snapshot, syscall_nr) == 104, "syscall_nr offset");
_Static_assert(offsetof(struct reg_snapshot, rsp_before) == 112, "rsp_before offset");
_Static_assert(offsetof(struct reg_snapshot, mxcsr_in) == 120, "mxcsr_in offset");
_Static_assert(offsetof(struct reg_snapshot, rbx_out) == 128, "rbx_out offset");
_Static_assert(offsetof(struct reg_snapshot, rflags_out) == 224, "rflags_out offset");
_Static_assert(offsetof(struct reg_snapshot, rax_out) == 232, "rax_out offset");
_Static_assert(offsetof(struct reg_snapshot, rsp_after) == 240, "rsp_after offset");
_Static_assert(offsetof(struct reg_snapshot, mxcsr_out) == 248, "mxcsr_out offset");
_Static_assert(offsetof(struct reg_snapshot, xmm_in) == 256, "xmm_in offset");
_Static_assert(offsetof(struct reg_snapshot, xmm_out) == 512, "xmm_out offset");

struct avx_snapshot {
    uint64_t syscall_nr;
    uint64_t arg1_r10;
    uint64_t arg2_rdx;
    uint64_t rax_out;
    uint32_t mxcsr_in;
    uint32_t mxcsr_out;
    uint64_t _pad[3];
    uint64_t ymm_in[16][4];
    uint64_t ymm_out[16][4];
};

_Static_assert(offsetof(struct avx_snapshot, mxcsr_in) == 32, "avx mxcsr_in offset");
_Static_assert(offsetof(struct avx_snapshot, mxcsr_out) == 36, "avx mxcsr_out offset");
_Static_assert(offsetof(struct avx_snapshot, ymm_in) == 64, "avx ymm_in offset");
_Static_assert(offsetof(struct avx_snapshot, ymm_out) == 576, "avx ymm_out offset");

extern void sud_probe_syscall(struct reg_snapshot *snap, void *pe_stub);
extern void sud_probe_avx_syscall(struct avx_snapshot *snap, void *pe_stub);
extern uint64_t sud_probe_guard_page(void *pe_stub, uint64_t nr,
                                     uint64_t arg1_r10, uint64_t arg2_rdx,
                                     void *page_boundary_rsp);

/* Direct declaration of glibc's internal strong symbol alias for sigaction */
extern int __sigaction(int signum, const struct sigaction *act, struct sigaction *oldact);

#define CHECK(cond, fmt, ...)                                                   \
    do {                                                                        \
        if (!(cond)) {                                                          \
            fprintf(stderr, "FAIL [%s:%d]: " fmt "\n",                          \
                    __FILE__, __LINE__, ##__VA_ARGS__);                         \
            exit(1);                                                            \
        }                                                                       \
    } while (0)

struct exec_region {
    uintptr_t target_addr;
    uintptr_t start;
    size_t    len;
    bool      found;
};

static int phdr_find_libc_exec_cb(struct dl_phdr_info *info, size_t size, void *data)
{
    (void)size;
    struct exec_region *r = (struct exec_region *)data;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X)) {
            continue;
        }
        uintptr_t seg_start = (uintptr_t)info->dlpi_addr + (uintptr_t)ph->p_vaddr;
        uintptr_t seg_end   = seg_start + (size_t)ph->p_memsz;
        if (r->target_addr >= seg_start && r->target_addr < seg_end) {
            r->start = seg_start;
            r->len   = (size_t)ph->p_memsz;
            r->found = true;
            return 1;
        }
    }
    return 0;
}

static void find_libc_exec_region(uintptr_t *out_start, size_t *out_len)
{
    struct exec_region r;
    memset(&r, 0, sizeof(r));
    /* _exit lives in libc.so.6's executable segment alongside __restore_rt */
    r.target_addr = (uintptr_t)&_exit;
    dl_iterate_phdr(phdr_find_libc_exec_cb, &r);
    CHECK(r.found && r.len > 0, "failed to locate libc.so.6 executable segment");
    *out_start = r.start;
    *out_len   = r.len;
}

static uintptr_t g_libc_exec_start = 0;
static size_t    g_libc_exec_len   = 0;
static void     *g_pe_stub         = NULL;
static bool      g_expect_fastret  = false;

static __thread volatile char tls_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
static __thread volatile uint64_t tls_fallback_hits = 0;
static __thread volatile uint64_t tls_non_sud_sigsys_hits = 0;
static __thread volatile uint64_t tls_last_fallback_nr = 0;
static __thread volatile bool     tls_saw_sigusr1_blocked_in_fallback = false;

static void mock_wine_sigsys_handler(int sig, siginfo_t *info, void *ucontext_void)
{
    (void)sig;

    if (!info || info->si_code != SYS_USER_DISPATCH) {
        tls_non_sud_sigsys_hits++;
        return;
    }

    tls_selector = SYSCALL_DISPATCH_FILTER_ALLOW;

    sigset_t cur;
    if (sigprocmask(SIG_SETMASK, NULL, &cur) == 0 && sigismember(&cur, SIGUSR1) == 1) {
        tls_saw_sigusr1_blocked_in_fallback = true;
    }

    ucontext_t *uc = (ucontext_t *)ucontext_void;
    greg_t *gregs = uc->uc_mcontext.gregs;
    uint64_t nr = (uint64_t)gregs[REG_RAX];
    uint64_t arg1 = (uint64_t)gregs[REG_R10];
    uint64_t arg2 = (uint64_t)gregs[REG_RDX];

    tls_fallback_hits++;
    tls_last_fallback_nr = nr;

    switch (nr) {
    case WIN64_NtQueryPerformanceCounter: {
        int64_t *counter = (int64_t *)arg1;
        int64_t *freq    = (int64_t *)arg2;
        if (!counter) {
            gregs[REG_RAX] = (greg_t)STATUS_ACCESS_VIOLATION;
        } else {
            struct timespec ts;
            clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
            *counter = (int64_t)ts.tv_sec * 10000000LL + (int64_t)(ts.tv_nsec / 100);
            if (freq) {
                *freq = 10000000LL;
            }
            gregs[REG_RAX] = (greg_t)STATUS_SUCCESS;
        }
        break;
    }
    case WIN64_NtDelayExecution: {
        gregs[REG_RAX] = (greg_t)STATUS_SUCCESS;
        break;
    }
    case WIN64_NtYieldExecution: {
        gregs[REG_RAX] = (greg_t)STATUS_SUCCESS;
        break;
    }
    case WIN64_UNKNOWN_SYSCALL: {
        uint64_t *out = (uint64_t *)arg1;
        if (out) {
            *out = UNKNOWN_MAGIC_OUT;
        }
        gregs[REG_RAX] = (greg_t)STATUS_NOT_IMPLEMENTED;
        break;
    }
    default:
        gregs[REG_RAX] = (greg_t)STATUS_NOT_IMPLEMENTED;
        break;
    }

    /*
     * Re-arm SUD BLOCK before rt_sigreturn: libc's __restore_rt is inside
     * [g_libc_exec_start, g_libc_exec_start + g_libc_exec_len), so rt_sigreturn
     * executes cleanly while PE code resumes with SUD still armed.
     */
    tls_selector = SYSCALL_DISPATCH_FILTER_BLOCK;
}

static void enable_thread_sud(void)
{
    tls_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    int rc = prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON,
                   g_libc_exec_start, g_libc_exec_len, &tls_selector);
    CHECK(rc == 0, "prctl(PR_SET_SYSCALL_USER_DISPATCH ON) failed: %s", strerror(errno));
}

static void disable_thread_sud(void)
{
    tls_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    int rc = prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
    CHECK(rc == 0, "prctl(PR_SET_SYSCALL_USER_DISPATCH OFF) failed: %s", strerror(errno));
}

static void init_pe_stub(void)
{
    g_pe_stub = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(g_pe_stub != MAP_FAILED, "mmap pe_stub failed: %s", strerror(errno));

    /* Ensure pe_stub does not overlap the libc allowed SUD region */
    uintptr_t pe_addr = (uintptr_t)g_pe_stub;
    CHECK(pe_addr < g_libc_exec_start || pe_addr >= g_libc_exec_start + g_libc_exec_len,
          "pe_stub unexpectedly overlaps libc executable region");

    /* Pure Win64 direct syscall tail: `syscall; ret` */
    const uint8_t stub[] = { 0x0f, 0x05, 0xc3 };
    memcpy(g_pe_stub, stub, sizeof(stub));
}

static void fill_pattern_snap(struct reg_snapshot *snap, uint64_t iter,
                              uint64_t nr, uint64_t arg1_r10, uint64_t arg2_rdx)
{
    static const uint64_t flag_patterns[8] = {
        0x0002ULL,                                    /* all arithmetic+DF flags clear */
        0x0002ULL | 0x0001ULL,                        /* CF */
        0x0002ULL | 0x0040ULL | 0x0400ULL,            /* ZF | DF */
        0x0002ULL | 0x0080ULL | 0x0800ULL,            /* SF | OF */
        0x0002ULL | 0x0004ULL | 0x0010ULL | 0x0400ULL,/* PF | AF | DF */
        0x0002ULL | 0x0841ULL,                        /* CF | ZF | OF */
        0x0002ULL | 0x0495ULL,                        /* CF | PF | AF | SF | DF */
        0x0002ULL | ARITH_DF_RFLAGS_MASK              /* CF | PF | AF | ZF | SF | DF | OF */
    };

    memset(snap, 0, sizeof(*snap));
    uint64_t seed = (iter + 1ULL) * 0x9E3779B97F4A7C15ULL;
    snap->rbx_in = seed ^ 0x1111222233334444ULL;
    snap->rbp_in = seed ^ 0x2222333344445555ULL;
    snap->r12_in = seed ^ 0x3333444455556666ULL;
    snap->r13_in = seed ^ 0x4444555566667777ULL;
    snap->r14_in = seed ^ 0x5555666677778888ULL;
    snap->r15_in = seed ^ 0x6666777788889999ULL;
    snap->rdx_in = arg2_rdx;
    snap->rsi_in = seed ^ 0x777788889999AAAAULL;
    snap->rdi_in = seed ^ 0x88889999AAAABBBBULL;
    snap->r8_in  = seed ^ 0x9999AAAABBBBCCCCULL;
    snap->r9_in  = seed ^ 0xAAAABBBBCCCCDDDDULL;
    snap->r10_in = arg1_r10;
    snap->rflags_in  = flag_patterns[iter & 7U];
    snap->syscall_nr = nr;
    snap->mxcsr_in   = (iter & 1U) ? CUSTOM_MXCSR_A : CUSTOM_MXCSR_B;

    for (int i = 0; i < 16; i++) {
        snap->xmm_in[i][0] = seed ^ (0xF00DCAFE00000000ULL + (uint64_t)i * 0x10101ULL);
        snap->xmm_in[i][1] = (~seed) ^ (0xDEADBEEF00000000ULL + (uint64_t)i * 0x20202ULL);
    }
}

static void verify_preserved_state(const struct reg_snapshot *snap, uint64_t iter, const char *label)
{
    CHECK(snap->rsp_after == snap->rsp_before,
          "%s iter=%lu: RSP drift (before=0x%lx after=0x%lx)",
          label, (unsigned long)iter, (unsigned long)snap->rsp_before, (unsigned long)snap->rsp_after);
    CHECK(snap->rbx_out == snap->rbx_in, "%s iter=%lu: RBX corrupted", label, (unsigned long)iter);
    CHECK(snap->rbp_out == snap->rbp_in, "%s iter=%lu: RBP corrupted", label, (unsigned long)iter);
    CHECK(snap->r12_out == snap->r12_in, "%s iter=%lu: R12 corrupted", label, (unsigned long)iter);
    CHECK(snap->r13_out == snap->r13_in, "%s iter=%lu: R13 corrupted", label, (unsigned long)iter);
    CHECK(snap->r14_out == snap->r14_in, "%s iter=%lu: R14 corrupted", label, (unsigned long)iter);
    CHECK(snap->r15_out == snap->r15_in, "%s iter=%lu: R15 corrupted", label, (unsigned long)iter);
    CHECK(snap->rdx_out == snap->rdx_in, "%s iter=%lu: RDX corrupted", label, (unsigned long)iter);
    CHECK(snap->rsi_out == snap->rsi_in, "%s iter=%lu: RSI corrupted", label, (unsigned long)iter);
    CHECK(snap->rdi_out == snap->rdi_in, "%s iter=%lu: RDI corrupted", label, (unsigned long)iter);
    CHECK(snap->r8_out  == snap->r8_in,  "%s iter=%lu: R8 corrupted",  label, (unsigned long)iter);
    CHECK(snap->r9_out  == snap->r9_in,  "%s iter=%lu: R9 corrupted",  label, (unsigned long)iter);
    CHECK(snap->r10_out == snap->r10_in, "%s iter=%lu: R10 corrupted", label, (unsigned long)iter);

    uint64_t expected_fl = snap->rflags_in & ARITH_DF_RFLAGS_MASK;
    uint64_t actual_fl   = snap->rflags_out & ARITH_DF_RFLAGS_MASK;
    CHECK(actual_fl == expected_fl,
          "%s iter=%lu: RFLAGS mismatch (expected=0x%lx actual=0x%lx)",
          label, (unsigned long)iter, (unsigned long)expected_fl, (unsigned long)actual_fl);

    CHECK(snap->mxcsr_out == snap->mxcsr_in,
          "%s iter=%lu: MXCSR corrupted (expected=0x%x actual=0x%x)",
          label, (unsigned long)iter, snap->mxcsr_in, snap->mxcsr_out);

    for (int i = 0; i < 16; i++) {
        CHECK(snap->xmm_out[i][0] == snap->xmm_in[i][0] &&
              snap->xmm_out[i][1] == snap->xmm_in[i][1],
              "%s iter=%lu: XMM%d corrupted (got %016lx:%016lx, expected %016lx:%016lx)",
              label, (unsigned long)iter, i,
              (unsigned long)snap->xmm_out[i][1], (unsigned long)snap->xmm_out[i][0],
              (unsigned long)snap->xmm_in[i][1], (unsigned long)snap->xmm_in[i][0]);
    }
}

/* Test 1: sigaction + __sigaction interposition, transparent query, and no signal-mask leak */
static void test_sigaction_interposition(void)
{
    struct sigaction sa, queried, old;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = mock_wine_sigsys_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    sigaddset(&sa.sa_mask, SIGUSR1);
    sigaddset(&sa.sa_mask, SIGSYS);

    CHECK(sigaction(SIGSYS, &sa, NULL) == 0, "sigaction(SIGSYS) failed");

    /* Transparent query via sigaction(SIGSYS, NULL, &queried) */
    memset(&queried, 0, sizeof(queried));
    CHECK(sigaction(SIGSYS, NULL, &queried) == 0, "sigaction query failed");
    CHECK(queried.sa_sigaction == mock_wine_sigsys_handler,
          "sigaction(SIGSYS, NULL, &oldact) did not transparently return caller's handler");

    /* Re-register via direct glibc __sigaction() symbol */
    memset(&old, 0, sizeof(old));
    CHECK(__sigaction(SIGSYS, &sa, &old) == 0, "__sigaction(SIGSYS) failed");
    CHECK(old.sa_sigaction == mock_wine_sigsys_handler,
          "__sigaction oldact did not return previous handler");

    /* Verify __sigaction registration is interposed by libsud_fastret */
    enable_thread_sud();
    tls_fallback_hits = 0;

    int64_t qpc = 0, freq = 0;
    struct reg_snapshot snap;
    fill_pattern_snap(&snap, 0, WIN64_NtQueryPerformanceCounter,
                      (uint64_t)(uintptr_t)&qpc, (uint64_t)(uintptr_t)&freq);
    tls_selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    sud_probe_syscall(&snap, g_pe_stub);
    CHECK(tls_selector == SYSCALL_DISPATCH_FILTER_BLOCK, "selector not BLOCK after __sigaction trap");
    tls_selector = SYSCALL_DISPATCH_FILTER_ALLOW;

    CHECK(snap.rax_out == STATUS_SUCCESS, "QPC via __sigaction failed");
    CHECK(qpc > 0 && freq == 10000000LL, "QPC output invalid via __sigaction");
    if (g_expect_fastret) {
        CHECK(tls_fallback_hits == 0,
              "__sigaction bypassed libsud_fastret (fallback_hits=%lu)",
              (unsigned long)tls_fallback_hits);
    }

    /* Verify neither SIGSYS nor SIGUSR1 leaked into blocked thread sigmask */
    sigset_t cur_mask;
    CHECK(sigprocmask(SIG_SETMASK, NULL, &cur_mask) == 0, "sigprocmask failed");
    CHECK(sigismember(&cur_mask, SIGSYS) == 0, "SIGSYS leaked into thread signal mask!");
    CHECK(sigismember(&cur_mask, SIGUSR1) == 0, "SIGUSR1 leaked into thread signal mask!");

    /* Test SIG_DFL reset and re-install */
    struct sigaction dfl;
    memset(&dfl, 0, sizeof(dfl));
    dfl.sa_handler = SIG_DFL;
    CHECK(sigaction(SIGSYS, &dfl, &old) == 0, "sigaction(SIG_DFL) failed");
    CHECK(old.sa_sigaction == mock_wine_sigsys_handler, "oldact after SIG_DFL mismatch");
    CHECK(sigaction(SIGSYS, &sa, NULL) == 0, "re-install after SIG_DFL failed");

    disable_thread_sud();
    printf("[PASS] test_sigaction_interposition (sigaction + __sigaction + zero mask leak)\n");
}

/* Test 2: 10,000 fast-returned SUD traps checking GPRs, RSP, RFLAGS, XMM0-XMM5 */
static void test_reg_flags_xmm_10k(void)
{
    enable_thread_sud();
    tls_fallback_hits = 0;

    int64_t qpc = 0, freq = 0;
    int64_t zero_delay = 0;
    struct reg_snapshot snap;

    tls_selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    for (uint64_t i = 0; i < 10000; i++) {
        uint64_t nr, arg1, arg2;
        if ((i % 3) == 0) {
            nr   = WIN64_NtQueryPerformanceCounter;
            arg1 = (uint64_t)(uintptr_t)&qpc;
            arg2 = (uint64_t)(uintptr_t)&freq;
        } else if ((i % 3) == 1) {
            nr   = WIN64_NtDelayExecution;
            arg1 = 0; /* alertable = FALSE */
            arg2 = (uint64_t)(uintptr_t)&zero_delay;
        } else {
            nr   = WIN64_NtYieldExecution;
            arg1 = 0x123456789ABCDEF0ULL ^ i;
            arg2 = 0x0FEDCBA987654321ULL ^ i;
        }

        fill_pattern_snap(&snap, i, nr, arg1, arg2);
        sud_probe_syscall(&snap, g_pe_stub);

        CHECK(snap.rax_out == STATUS_SUCCESS,
              "iter=%lu nr=0x%lx returned 0x%lx",
              (unsigned long)i, (unsigned long)nr, (unsigned long)snap.rax_out);
        CHECK(tls_selector == SYSCALL_DISPATCH_FILTER_BLOCK,
              "iter=%lu lost SUD BLOCK state", (unsigned long)i);
        verify_preserved_state(&snap, i, "10k_fastret");
    }
    tls_selector = SYSCALL_DISPATCH_FILTER_ALLOW;

    if (g_expect_fastret) {
        CHECK(tls_fallback_hits == 0,
              "expected 0 fallbacks across 10,000 fast-path traps, got %lu",
              (unsigned long)tls_fallback_hits);
    }

    disable_thread_sud();
    printf("[PASS] test_reg_flags_xmm_10k (10,000 traps: GPRs + RSP + RFLAGS + XMM0-XMM15 intact)\n");
}

/* Test 3: Multi-syscall semantics + unknown syscall 0x0199 fallback + persistent BLOCK state */
static void test_multi_syscall_and_fallback(void)
{
    enable_thread_sud();
    tls_fallback_hits = 0;
    tls_saw_sigusr1_blocked_in_fallback = false;

    struct reg_snapshot snap;
    int64_t qpc1 = 0, qpc2 = 0, freq = 0;

    tls_selector = SYSCALL_DISPATCH_FILTER_BLOCK;

    /* 3a. NtQueryPerformanceCounter monotonic + 10MHz freq */
    fill_pattern_snap(&snap, 1, WIN64_NtQueryPerformanceCounter,
                      (uint64_t)(uintptr_t)&qpc1, (uint64_t)(uintptr_t)&freq);
    sud_probe_syscall(&snap, g_pe_stub);
    CHECK(snap.rax_out == STATUS_SUCCESS && qpc1 > 0 && freq == 10000000LL,
          "QPC #1 failed (status=0x%lx qpc=%ld freq=%ld)",
          (unsigned long)snap.rax_out, (long)qpc1, (long)freq);

    /* 3b. NtQueryPerformanceCounter NULL counter -> STATUS_ACCESS_VIOLATION via fast path */
    fill_pattern_snap(&snap, 2, WIN64_NtQueryPerformanceCounter, 0, (uint64_t)(uintptr_t)&freq);
    sud_probe_syscall(&snap, g_pe_stub);
    CHECK(snap.rax_out == STATUS_ACCESS_VIOLATION,
          "QPC NULL expected STATUS_ACCESS_VIOLATION, got 0x%lx", (unsigned long)snap.rax_out);
    verify_preserved_state(&snap, 2, "qpc_null");

    /* 3c. NtDelayExecution relative -10000 (1 ms) via fast path */
    struct timespec t0, t1;
    int64_t rel_1ms = -10000LL;
    tls_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    tls_selector = SYSCALL_DISPATCH_FILTER_BLOCK;

    fill_pattern_snap(&snap, 3, WIN64_NtDelayExecution, 0, (uint64_t)(uintptr_t)&rel_1ms);
    sud_probe_syscall(&snap, g_pe_stub);
    CHECK(snap.rax_out == STATUS_SUCCESS, "NtDelayExecution(1ms) failed");
    verify_preserved_state(&snap, 3, "delay_1ms");

    tls_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    clock_gettime(CLOCK_MONOTONIC, &t1);
    if (g_expect_fastret) {
        int64_t elapsed_us = (t1.tv_sec - t0.tv_sec) * 1000000LL +
                             (t1.tv_nsec - t0.tv_nsec) / 1000LL;
        CHECK(elapsed_us >= 500, "NtDelayExecution(1ms) returned too fast (%ld us)", (long)elapsed_us);
        CHECK(tls_fallback_hits == 0, "fast-path QPC/Delay unexpectedly fell back");
    }

    /* 3d. NtDelayExecution alertable=1 and positive (absolute) delay MUST fall back */
    uint64_t fb_before = tls_fallback_hits;
    int64_t pos_delay = 10000LL;
    tls_selector = SYSCALL_DISPATCH_FILTER_BLOCK;

    fill_pattern_snap(&snap, 4, WIN64_NtDelayExecution, 1, (uint64_t)(uintptr_t)&rel_1ms);
    sud_probe_syscall(&snap, g_pe_stub);
    CHECK(snap.rax_out == STATUS_SUCCESS, "alertable NtDelayExecution fallback failed");
    CHECK(tls_selector == SYSCALL_DISPATCH_FILTER_BLOCK, "lost BLOCK after alertable fallback");
    CHECK(tls_fallback_hits == fb_before + 1, "alertable NtDelayExecution did not fall back");

    fill_pattern_snap(&snap, 5, WIN64_NtDelayExecution, 0, (uint64_t)(uintptr_t)&pos_delay);
    sud_probe_syscall(&snap, g_pe_stub);
    CHECK(snap.rax_out == STATUS_SUCCESS, "absolute NtDelayExecution fallback failed");
    CHECK(tls_selector == SYSCALL_DISPATCH_FILTER_BLOCK, "lost BLOCK after absolute fallback");
    CHECK(tls_fallback_hits == fb_before + 2, "absolute NtDelayExecution did not fall back");

    /* INT64_MIN infinite-delay sentinel must fall back cleanly without signed negation UB */
    int64_t min_delay = INT64_MIN;
    fill_pattern_snap(&snap, 6, WIN64_NtDelayExecution, 0, (uint64_t)(uintptr_t)&min_delay);
    sud_probe_syscall(&snap, g_pe_stub);
    CHECK(snap.rax_out == STATUS_SUCCESS, "INT64_MIN NtDelayExecution fallback failed");
    CHECK(tls_selector == SYSCALL_DISPATCH_FILTER_BLOCK, "lost BLOCK after INT64_MIN fallback");
    CHECK(tls_fallback_hits == fb_before + 3, "INT64_MIN NtDelayExecution did not fall back");

    /* 3e. Interleave unknown syscall 0x0199 with fast-path syscalls WITHOUT re-arming selector */
    fb_before = tls_fallback_hits;
    for (uint64_t i = 0; i < 100; i++) {
        uint64_t magic = 0;
        fill_pattern_snap(&snap, 100 + i, WIN64_UNKNOWN_SYSCALL,
                          (uint64_t)(uintptr_t)&magic, 0xCAFEBABEULL);
        sud_probe_syscall(&snap, g_pe_stub);
        CHECK(snap.rax_out == STATUS_NOT_IMPLEMENTED,
              "unknown 0x0199 iter=%lu unexpected status 0x%lx",
              (unsigned long)i, (unsigned long)snap.rax_out);
        CHECK(magic == UNKNOWN_MAGIC_OUT,
              "unknown 0x0199 iter=%lu did not run fallback handler", (unsigned long)i);
        CHECK(tls_selector == SYSCALL_DISPATCH_FILTER_BLOCK,
              "unknown 0x0199 iter=%lu lost SUD BLOCK state!", (unsigned long)i);
        verify_preserved_state(&snap, i, "unknown_0199");

        /* Immediately follow with QPC and Yield without re-setting tls_selector */
        fill_pattern_snap(&snap, 200 + i, WIN64_NtQueryPerformanceCounter,
                          (uint64_t)(uintptr_t)&qpc2, (uint64_t)(uintptr_t)&freq);
        sud_probe_syscall(&snap, g_pe_stub);
        CHECK(snap.rax_out == STATUS_SUCCESS && qpc2 >= qpc1,
              "post-fallback QPC iter=%lu failed", (unsigned long)i);
        CHECK(tls_selector == SYSCALL_DISPATCH_FILTER_BLOCK,
              "post-fallback QPC iter=%lu lost BLOCK state", (unsigned long)i);
        verify_preserved_state(&snap, i, "post_fallback_qpc");
        qpc1 = qpc2;

        fill_pattern_snap(&snap, 300 + i, WIN64_NtYieldExecution, 0, 0);
        sud_probe_syscall(&snap, g_pe_stub);
        CHECK(snap.rax_out == STATUS_SUCCESS, "post-fallback Yield failed");
        CHECK(tls_selector == SYSCALL_DISPATCH_FILTER_BLOCK,
              "post-fallback Yield lost BLOCK state");
        verify_preserved_state(&snap, i, "post_fallback_yield");
    }
    tls_selector = SYSCALL_DISPATCH_FILTER_ALLOW;

    if (g_expect_fastret) {
        CHECK(tls_fallback_hits == fb_before + 100,
              "expected exactly 100 fallback hits for 100x 0x0199, got %lu",
              (unsigned long)(tls_fallback_hits - fb_before));
    }
    CHECK(tls_saw_sigusr1_blocked_in_fallback,
          "caller sa_mask (SIGUSR1) was not active during fallback handler");

    sigset_t cur_mask;
    CHECK(sigprocmask(SIG_SETMASK, NULL, &cur_mask) == 0, "sigprocmask failed");
    CHECK(sigismember(&cur_mask, SIGUSR1) == 0, "SIGUSR1 remained blocked after fallback!");
    CHECK(sigismember(&cur_mask, SIGSYS) == 0, "SIGSYS remained blocked after fallback!");

    disable_thread_sud();
    printf("[PASS] test_multi_syscall_and_fallback (0x0031/0x0034/0x0046 + 100x 0x0199 fallback + BLOCK persistence)\n");
}

/* Test 4: SA_ONSTACK + PROT_NONE guard page below RSP ((rsp & 0xFFF) < 16 fallback) */
static void test_guard_page_rsp_and_altstack(void)
{
    size_t page_sz = (size_t)sysconf(_SC_PAGESIZE);
    void *region = mmap(NULL, 2 * page_sz, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(region != MAP_FAILED, "mmap guard test failed");
    CHECK(mprotect(region, page_sz, PROT_NONE) == 0, "mprotect PROT_NONE failed");

    uint8_t *page1 = (uint8_t *)region + page_sz;
    enable_thread_sud();
    uint64_t fb_before = tls_fallback_hits;

    int64_t qpc = 0, freq = 0;
    tls_selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    /* page1 + 8 -> after `call`, RSP at `syscall` is page1 + 0 ((rsp & 0xFFF) == 0 < 16) */
    uint64_t status = sud_probe_guard_page(g_pe_stub, WIN64_NtQueryPerformanceCounter,
                                           (uint64_t)(uintptr_t)&qpc,
                                           (uint64_t)(uintptr_t)&freq,
                                           page1 + 8);
    CHECK(tls_selector == SYSCALL_DISPATCH_FILTER_BLOCK, "lost BLOCK after guard-page fallback");
    tls_selector = SYSCALL_DISPATCH_FILTER_ALLOW;

    CHECK(status == STATUS_SUCCESS && qpc > 0 && freq == 10000000LL,
          "guard-page fallback returned invalid status/QPC");
    CHECK(tls_fallback_hits == fb_before + 1,
          "guard-page boundary did not fall back to Wine handler");

    disable_thread_sud();
    munmap(region, 2 * page_sz);
    printf("[PASS] test_guard_page_rsp_and_altstack (PROT_NONE guard page + SA_ONSTACK safe fallback)\n");
}

/* Test 5: Multi-threaded per-thread TLS SUD selector isolation */
static void *worker_thread_fn(void *arg)
{
    uint64_t tid = (uint64_t)(uintptr_t)arg;

    /* Each thread registers its own sigaltstack, mirroring Wine thread init */
    size_t alt_sz = 65536;
    void *alt_mem = mmap(NULL, alt_sz, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(alt_mem != MAP_FAILED, "worker altstack mmap failed");
    stack_t ss = { .ss_sp = alt_mem, .ss_flags = 0, .ss_size = alt_sz };
    CHECK(sigaltstack(&ss, NULL) == 0, "worker sigaltstack failed");

    enable_thread_sud();
    tls_fallback_hits = 0;

    int64_t qpc = 0, prev_qpc = 0, freq = 0;
    struct reg_snapshot snap;

    tls_selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    for (uint64_t i = 0; i < 2500; i++) {
        uint64_t seed = (tid << 20) + i;
        fill_pattern_snap(&snap, seed, WIN64_NtQueryPerformanceCounter,
                          (uint64_t)(uintptr_t)&qpc, (uint64_t)(uintptr_t)&freq);
        sud_probe_syscall(&snap, g_pe_stub);
        CHECK(snap.rax_out == STATUS_SUCCESS && qpc >= prev_qpc && freq == 10000000LL,
              "worker %lu QPC failed iter=%lu", (unsigned long)tid, (unsigned long)i);
        verify_preserved_state(&snap, seed, "worker_qpc");
        prev_qpc = qpc;

        if ((i % 250) == 0) {
            uint64_t magic = 0;
            fill_pattern_snap(&snap, seed + 1, WIN64_UNKNOWN_SYSCALL,
                              (uint64_t)(uintptr_t)&magic, 0);
            sud_probe_syscall(&snap, g_pe_stub);
            CHECK(snap.rax_out == STATUS_NOT_IMPLEMENTED && magic == UNKNOWN_MAGIC_OUT,
                  "worker %lu unknown fallback failed", (unsigned long)tid);
            CHECK(tls_selector == SYSCALL_DISPATCH_FILTER_BLOCK,
                  "worker %lu lost BLOCK state", (unsigned long)tid);
            verify_preserved_state(&snap, seed + 1, "worker_unknown");
        }
    }
    tls_selector = SYSCALL_DISPATCH_FILTER_ALLOW;

    if (g_expect_fastret) {
        CHECK(tls_fallback_hits == 10,
              "worker %lu expected 10 fallback hits, got %lu",
              (unsigned long)tid, (unsigned long)tls_fallback_hits);
    }

    disable_thread_sud();
    stack_t dis = { .ss_flags = SS_DISABLE };
    sigaltstack(&dis, NULL);
    munmap(alt_mem, alt_sz);
    return NULL;
}

static void test_multithreaded_tls_selectors(void)
{
    pthread_t threads[4];
    for (uintptr_t i = 0; i < 4; i++) {
        CHECK(pthread_create(&threads[i], NULL, worker_thread_fn, (void *)i) == 0,
              "pthread_create %lu failed", (unsigned long)i);
    }
    for (int i = 0; i < 4; i++) {
        CHECK(pthread_join(threads[i], NULL) == 0, "pthread_join %d failed", i);
    }
    printf("[PASS] test_multithreaded_tls_selectors (4 threads x 2,500 concurrent traps + fallbacks)\n");
}

/* Test 6: Full 256-bit AVX YMM0-YMM15 (upper 128-bit lanes) + custom MXCSR via xrstor64 */
static void test_avx_ymm_and_mxcsr(void)
{
    if (!__builtin_cpu_supports("avx")) {
        printf("[SKIP] test_avx_ymm_and_mxcsr (CPU lacks AVX)\n");
        return;
    }

    enable_thread_sud();
    tls_fallback_hits = 0;

    int64_t qpc = 0, freq = 0;
    struct avx_snapshot snap;

    tls_selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    for (uint64_t iter = 0; iter < 1000; iter++) {
        memset(&snap, 0, sizeof(snap));
        snap.syscall_nr = (iter & 1U) ? WIN64_NtYieldExecution : WIN64_NtQueryPerformanceCounter;
        snap.arg1_r10   = (uint64_t)(uintptr_t)&qpc;
        snap.arg2_rdx   = (uint64_t)(uintptr_t)&freq;
        snap.mxcsr_in   = (iter & 1U) ? CUSTOM_MXCSR_A : CUSTOM_MXCSR_B;

        uint64_t seed = (iter + 1ULL) * 0xBF58476D1CE4E5B9ULL;
        for (int r = 0; r < 16; r++) {
            snap.ymm_in[r][0] = seed ^ (0x1000000000000000ULL + (uint64_t)r);
            snap.ymm_in[r][1] = (~seed) ^ (0x2000000000000000ULL + (uint64_t)r);
            /* Upper 128-bit YMM lanes (zeroed by kernel fpu__clear_user_states unless xrstor64 runs) */
            snap.ymm_in[r][2] = (seed * 3ULL) ^ (0x3000000000000000ULL + (uint64_t)r);
            snap.ymm_in[r][3] = (~(seed * 5ULL)) ^ (0x4000000000000000ULL + (uint64_t)r);
        }

        sud_probe_avx_syscall(&snap, g_pe_stub);
        CHECK(snap.rax_out == STATUS_SUCCESS, "AVX iter=%lu unexpected status 0x%lx",
              (unsigned long)iter, (unsigned long)snap.rax_out);
        CHECK(snap.mxcsr_out == snap.mxcsr_in,
              "AVX iter=%lu MXCSR corrupted (expected=0x%x actual=0x%x)",
              (unsigned long)iter, snap.mxcsr_in, snap.mxcsr_out);

        for (int r = 0; r < 16; r++) {
            for (int lane = 0; lane < 4; lane++) {
                CHECK(snap.ymm_out[r][lane] == snap.ymm_in[r][lane],
                      "AVX iter=%lu YMM%d lane%d corrupted (got 0x%016lx expected 0x%016lx)",
                      (unsigned long)iter, r, lane,
                      (unsigned long)snap.ymm_out[r][lane],
                      (unsigned long)snap.ymm_in[r][lane]);
            }
        }
    }
    tls_selector = SYSCALL_DISPATCH_FILTER_ALLOW;

    if (g_expect_fastret) {
        CHECK(tls_fallback_hits == 0,
              "AVX fast-return test saw %lu unexpected fallbacks",
              (unsigned long)tls_fallback_hits);
    }

    disable_thread_sud();
    printf("[PASS] test_avx_ymm_and_mxcsr (1,000 traps: full 256-bit YMM0-YMM15 upper+lower lanes + MXCSR intact)\n");
}

/* Test 7: Non-SUD SIGSYS (SI_USER via raise) cleanly passes through to Wine's handler */
static void test_non_sud_sigsys_fallback(void)
{
    enable_thread_sud();
    tls_non_sud_sigsys_hits = 0;
    tls_selector = SYSCALL_DISPATCH_FILTER_ALLOW;

    CHECK(raise(SIGSYS) == 0, "raise(SIGSYS) failed");
    CHECK(tls_non_sud_sigsys_hits == 1,
          "non-SUD SIGSYS (SI_USER) did not reach Wine handler (hits=%lu)",
          (unsigned long)tls_non_sud_sigsys_hits);
    CHECK(tls_selector == SYSCALL_DISPATCH_FILTER_ALLOW,
          "non-SUD SIGSYS unexpectedly mutated tls_selector");

    /* Confirm SUD fast-return still works immediately afterwards */
    int64_t qpc = 0, freq = 0;
    struct reg_snapshot snap;
    fill_pattern_snap(&snap, 42, WIN64_NtQueryPerformanceCounter,
                      (uint64_t)(uintptr_t)&qpc, (uint64_t)(uintptr_t)&freq);
    tls_fallback_hits = 0;
    tls_selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    sud_probe_syscall(&snap, g_pe_stub);
    CHECK(tls_selector == SYSCALL_DISPATCH_FILTER_BLOCK, "lost BLOCK after non-SUD SIGSYS");
    tls_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    CHECK(snap.rax_out == STATUS_SUCCESS && qpc > 0 && freq == 10000000LL,
          "post-SI_USER QPC failed");
    if (g_expect_fastret) {
        CHECK(tls_fallback_hits == 0, "post-SI_USER QPC unexpectedly fell back");
    }

    disable_thread_sud();
    printf("[PASS] test_non_sud_sigsys_fallback (SI_USER SIGSYS cleanly delegated without corrupting SUD state)\n");
}

/* Fastpath-only mode for strace zero-rt_sigreturn runtime verification */
static void run_fastpath_only(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = mock_wine_sigsys_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    CHECK(sigaction(SIGSYS, &sa, NULL) == 0, "sigaction failed");

    enable_thread_sud();
    tls_fallback_hits = 0;

    int64_t qpc = 0, freq = 0, zero_delay = 0;
    struct reg_snapshot snap;

    tls_selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    for (uint64_t i = 0; i < 1000; i++) {
        fill_pattern_snap(&snap, i, WIN64_NtQueryPerformanceCounter,
                          (uint64_t)(uintptr_t)&qpc, (uint64_t)(uintptr_t)&freq);
        sud_probe_syscall(&snap, g_pe_stub);
        CHECK(snap.rax_out == STATUS_SUCCESS, "fastpath-only QPC failed");
    }
    for (uint64_t i = 0; i < 50; i++) {
        fill_pattern_snap(&snap, i, WIN64_NtDelayExecution, 0, (uint64_t)(uintptr_t)&zero_delay);
        sud_probe_syscall(&snap, g_pe_stub);
        CHECK(snap.rax_out == STATUS_SUCCESS, "fastpath-only Delay(0) failed");
    }
    for (uint64_t i = 0; i < 100; i++) {
        fill_pattern_snap(&snap, i, WIN64_NtYieldExecution, 0, 0);
        sud_probe_syscall(&snap, g_pe_stub);
        CHECK(snap.rax_out == STATUS_SUCCESS, "fastpath-only Yield failed");
    }
    tls_selector = SYSCALL_DISPATCH_FILTER_ALLOW;

    if (g_expect_fastret) {
        CHECK(tls_fallback_hits == 0, "fastpath-only saw %lu fallbacks", (unsigned long)tls_fallback_hits);
    }

    disable_thread_sud();
    printf("[PASS] fastpath-only (1,150 traps completed: 1000 QPC + 50 Delay + 100 Yield)\n");
}

int main(int argc, char **argv)
{
    bool fastpath_only = false;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--expect-fastret") == 0) {
            g_expect_fastret = true;
        } else if (strcmp(argv[i], "--fastpath-only") == 0) {
            fastpath_only = true;
        } else {
            fprintf(stderr, "Usage: %s [--expect-fastret] [--fastpath-only]\n", argv[0]);
            return 2;
        }
    }

    find_libc_exec_region(&g_libc_exec_start, &g_libc_exec_len);
    init_pe_stub();

    /* Install main-thread sigaltstack (mirrors Wine's SA_ONSTACK SIGSYS handling) */
    size_t alt_sz = 65536;
    void *alt_mem = mmap(NULL, alt_sz, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(alt_mem != MAP_FAILED, "main altstack mmap failed");
    stack_t ss = { .ss_sp = alt_mem, .ss_flags = 0, .ss_size = alt_sz };
    CHECK(sigaltstack(&ss, NULL) == 0, "main sigaltstack failed");

    if (fastpath_only) {
        run_fastpath_only();
    } else {
        test_sigaction_interposition();
        test_reg_flags_xmm_10k();
        test_multi_syscall_and_fallback();
        test_guard_page_rsp_and_altstack();
        test_multithreaded_tls_selectors();
        test_avx_ymm_and_mxcsr();
        test_non_sud_sigsys_fallback();
        printf("ALL CORRECTNESS TESTS PASSED (%s mode)\n",
               g_expect_fastret ? "LD_PRELOAD fast-return" : "baseline/fallback");
    }

    stack_t dis = { .ss_flags = SS_DISABLE };
    sigaltstack(&dis, NULL);
    munmap(alt_mem, alt_sz);
    munmap(g_pe_stub, 4096);
    return 0;
}
