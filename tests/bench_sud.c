/* tests/bench_sud.c */
#define _GNU_SOURCE
#include <signal.h>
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

static volatile char g_selector = SYSCALL_DISPATCH_FILTER_ALLOW;

/* Simulates stock Wine 11.5 sigsys_handler + kernel rt_sigreturn */
static void stock_wine_sigsys_handler(int sig, siginfo_t *info, void *ucontext_void)
{
    (void)sig;
    (void)info;
    g_selector = SYSCALL_DISPATCH_FILTER_ALLOW;

    ucontext_t *uc = (ucontext_t *)ucontext_void;
    uint64_t nr = (uint64_t)uc->uc_mcontext.gregs[REG_RAX];
    if (nr == 0x0031) {
        int64_t *counter = (int64_t *)uc->uc_mcontext.gregs[REG_R10];
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
        if (counter) {
            *counter = (int64_t)ts.tv_sec * 10000000LL + (ts.tv_nsec / 100);
        }
        uc->uc_mcontext.gregs[REG_RAX] = 0;
    }

    /* Leave g_selector = ALLOW so libc's rt_sigreturn trampoline is not trapped by SUD. */
    /* Returning from here triggers kernel rt_sigreturn! */
}

typedef uint64_t (*pe_ntqpc_fn)(int64_t *counter_out, int64_t *freq_out);

int main(int argc, char **argv)
{
    const int iterations = (argc > 1) ? atoi(argv[1]) : 500000;

    /* 1. Map an executable page simulating a Windows PE binary's direct syscall stub */
    void *pe_page = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pe_page == MAP_FAILED) {
        perror("mmap");
        return 1;
    }

    /*
     * Assemble a SysV-callable wrapper around a real Win64 direct syscall stub:
     *   mov r10, rdi        (49 89 fa)       ; Win64 arg1 (R10) <- SysV arg1 (RDI)
     *   mov rdx, rsi        (48 89 f2)       ; Win64 arg2 (RDX) <- SysV arg2 (RSI)
     *   mov eax, 0x00000031 (b8 31 00 00 00) ; NtQueryPerformanceCounter
     *   syscall             (0f 05)          ; Trapped by SUD!
     *   ret                 (c3)
     */
    const uint8_t stub[] = {
        0x49, 0x89, 0xfa,
        0x48, 0x89, 0xf2,
        0xb8, 0x31, 0x00, 0x00, 0x00,
        0x0f, 0x05,
        0xc3
    };
    memcpy(pe_page, stub, sizeof(stub));
    pe_ntqpc_fn pe_syscall = (pe_ntqpc_fn)pe_page;

    /* 2. Install stock SIGSYS handler (hooked if libsud_fastret.so is preloaded) */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = stock_wine_sigsys_handler;
    sa.sa_flags = SA_SIGINFO;
    if (sigaction(SIGSYS, &sa, NULL) != 0) {
        perror("sigaction");
        return 1;
    }

    /*
     * 3. Enable SUD: toggle g_selector around the PE loop just like Wine.
     */
    if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, 0, 0, &g_selector) != 0) {
        perror("prctl(PR_SET_SYSCALL_USER_DISPATCH) - requires Linux 5.11+");
        return 1;
    }

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC_RAW, &t0);

    int64_t qpc_val = 0;
    for (int i = 0; i < iterations; i++) {
        g_selector = SYSCALL_DISPATCH_FILTER_BLOCK;
        pe_syscall(&qpc_val, NULL);
    }
    g_selector = SYSCALL_DISPATCH_FILTER_ALLOW;

    clock_gettime(CLOCK_MONOTONIC_RAW, &t1);
    prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);

    double elapsed_ns = (double)(t1.tv_sec - t0.tv_sec) * 1e9 + (double)(t1.tv_nsec - t0.tv_nsec);
    printf("Iterations : %d\n", iterations);
    printf("Total time : %.2f ms\n", elapsed_ns / 1e6);
    printf("Per syscall: %.1f ns/call (last QPC=%ld)\n", elapsed_ns / iterations, (long)qpc_val);
    return 0;
}
