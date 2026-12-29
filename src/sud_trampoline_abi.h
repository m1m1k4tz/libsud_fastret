/* src/sud_trampoline_abi.h */
#ifndef SUD_FASTRET_TRAMPOLINE_ABI_H
#define SUD_FASTRET_TRAMPOLINE_ABI_H

#include <stdint.h>

/*
 * Stage 2 Linux kernel RFC v2 prctl mode (PR_SET_SYSCALL_USER_DISPATCH).
 * On stock kernels (Linux 5.11–6.x without the Stage 2 patch), prctl() returns
 * -EINVAL and libsud_fastret transparently falls back to Stage 1 SIGSYS fast-return.
 */
#ifndef PR_SYS_DISPATCH_TRAMPOLINE_ON
#define PR_SYS_DISPATCH_TRAMPOLINE_ON 3
#endif

/*
 * Per-thread Stage 2 kernel->userspace trampoline TLS control block.
 * Matches `struct syscall_user_dispatch_trampoline` in kernel RFC v2 byte-for-byte.
 * Offsets must match __sud_kernel_trampoline in src/trampoline_x86_64.S exactly.
 */
struct sud_trampoline_tls {
    uint64_t       flags;          /* +0:  PR_SYS_DISPATCH_EXCLUSIVE_ON (1) or INCLUSIVE_ON (2) */
    volatile char *selector_ptr;   /* +8:  Wine's per-thread SUD selector byte */
    uint64_t       saved_rip;      /* +16: Written by kernel: exact PE return RIP (syscall + 2) */
    uint64_t       saved_rflags;   /* +24: Written by kernel: exact PE saved RFLAGS */
    uint64_t       trampoline_rip; /* +32: &__sud_kernel_trampoline */
    uint64_t       reserved;       /* +40: Must be 0 */
};

/*
 * 16-byte SysV x86-64 return value (RAX = status, RDX = handled) from
 * sud_stage2_dispatch() so the assembly trampoline needs zero stack args.
 */
struct sud_dispatch_result {
    uint64_t status;
    uint64_t handled;
};

/* Exported Stage 2 kernel-arrival trampoline (aliased as __wine_sud_kernel_trampoline) */
extern void __sud_kernel_trampoline(void);
extern void __wine_sud_kernel_trampoline(void);

/* Exported helper returning this thread's Stage 2 TLS block (for kernel/tests) */
struct sud_trampoline_tls *sud_fastret_get_trampoline_tls(void);

#endif /* SUD_FASTRET_TRAMPOLINE_ABI_H */
