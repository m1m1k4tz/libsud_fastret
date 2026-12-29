/* src/trampoline_x86_64.S */
.intel_syntax noprefix
.text
.globl sud_fast_return_trampoline
.type sud_fast_return_trampoline, @function

/*
 * void sud_fast_return_trampoline(const mcontext_t *mc,
 *                                 uint64_t ntstatus,
 *                                 volatile char *selector)
 *     __attribute__((noreturn));
 *
 * SysV x86-64 arguments:
 *   RDI = &uc->uc_mcontext  (gregs[] at +0, fpregs pointer at +184)
 *   RSI = NTSTATUS return value
 *   RDX = tls_sud_selector (volatile char *)
 *
 * Why xrstor64/fxrstor64 is mandatory even with -mgeneral-regs-only:
 *   Linux's SIGSYS delivery calls fpu__clear_user_states() before entering
 *   user space, zeroing XMM0-XMM15 / YMM / ZMM and resetting MXCSR.
 *   Restoring directly from mcontext.fpregs via a single xrstor64 restores
 *   ALL user vector/FP state (x87, MXCSR, XMM0-XMM15, YMM0-YMM15, ZMM0-ZMM31)
 *   with zero memcpy and zero rt_sigreturn syscall.
 *
 * Bare-metal AMD64 SYSRETQ register hygiene:
 *   On return to Windows PE code, RCX == exact return_RIP (gregs[REG_RIP]) and
 *   R11 == saved_RFLAGS (gregs[REG_EFL]) — zero hook/selector pointer leakage.
 *
 * Verified offsets (via _Static_assert in src/sud_fastret.c):
 *   REG_R8=0, REG_R9=8, REG_R10=16, REG_R11=24, REG_R12=32, REG_R13=40,
 *   REG_R14=48, REG_R15=56, REG_RDI=64, REG_RSI=72, REG_RBP=80, REG_RBX=88,
 *   REG_RDX=96, REG_RAX=104, REG_RCX=112, REG_RSP=120, REG_RIP=128, REG_EFL=136
 *   mcontext_t.fpregs = +184
 *   _fpstate.sw_reserved.magic1 = +464 (FP_XSTATE_MAGIC1 = 0x46505853)
 *   _fpstate.sw_reserved.xfeatures = +472 (64-bit XCR0 mask saved by kernel)
 */
sud_fast_return_trampoline:
    /* Hold selector_ptr in RCX temporarily; overwritten with return_RIP before ret */
    mov rcx, rdx

    /* Restore full x87/SSE/AVX/AVX-512/MXCSR state directly from signal fpregs */
    mov r8, qword ptr [rdi + 184]       /* mcontext_t.fpregs */
    test r8, r8
    jz .Lno_fpregs
    cmp dword ptr [r8 + 464], 0x46505853 /* FP_XSTATE_MAGIC1 ("FPXS") */
    jne .Lfxrstor
    mov eax, dword ptr [r8 + 472]       /* sw_reserved.xfeatures[31:0]  */
    mov edx, dword ptr [r8 + 476]       /* sw_reserved.xfeatures[63:32] */
    xrstor64 [r8]
    jmp .Lno_fpregs
.Lfxrstor:
    fxrstor64 [r8]
.Lno_fpregs:

    /* Stage return RIP and saved RFLAGS onto target Windows stack (no Win64 red zone) */
    mov rax, qword ptr [rdi + 120]      /* target Windows RSP (REG_RSP) */
    mov r11, qword ptr [rdi + 128]      /* target Windows RIP (REG_RIP) */
    mov qword ptr [rax - 8], r11        /* [win_rsp - 8]  = return RIP */
    mov r11, qword ptr [rdi + 136]      /* saved RFLAGS (REG_EFL; kept in R11 for SYSRETQ) */
    mov qword ptr [rax - 16], r11       /* [win_rsp - 16] = saved RFLAGS */
    mov rax, rsi                        /* NTSTATUS return value -> RAX */

    /* Restore all preserved GPRs directly from ucontext gregs[] (zero-copy) */
    mov r8,  qword ptr [rdi + 0]        /* REG_R8  */
    mov r9,  qword ptr [rdi + 8]        /* REG_R9  */
    mov r10, qword ptr [rdi + 16]       /* REG_R10 */
    mov r12, qword ptr [rdi + 32]       /* REG_R12 */
    mov r13, qword ptr [rdi + 40]       /* REG_R13 */
    mov r14, qword ptr [rdi + 48]       /* REG_R14 */
    mov r15, qword ptr [rdi + 56]       /* REG_R15 */
    mov rsi, qword ptr [rdi + 72]       /* REG_RSI */
    mov rbp, qword ptr [rdi + 80]       /* REG_RBP */
    mov rbx, qword ptr [rdi + 88]       /* REG_RBX */
    mov rdx, qword ptr [rdi + 96]       /* REG_RDX */

    /* Switch to Windows stack and restore RDI last */
    mov rsp, qword ptr [rdi + 120]      /* REG_RSP */
    mov rdi, qword ptr [rdi + 64]       /* REG_RDI */
    sub rsp, 16                         /* Point RSP at [saved RFLAGS, return RIP] */

    /*
     * Restore RFLAGS, re-enable SUD blocking, scrub RCX to exact return_RIP
     * (neither `mov` touches RFLAGS), and return directly to PE code.
     */
    popfq                               /* Pops RFLAGS; RSP is now [win_rsp - 8] */
    mov byte ptr [rcx], 1               /* *selector = SYSCALL_DISPATCH_FILTER_BLOCK */
    mov rcx, qword ptr [rsp]            /* SYSRETQ hygiene: RCX = return_RIP */
    ret                                 /* Pops return RIP; RSP is now exact win_rsp */

.size sud_fast_return_trampoline, .-sud_fast_return_trampoline

/*
 * Zero-overhead fault-safe user memory accessors (kernel __ex_table pattern).
 * If any of the 3 labeled instructions triggers SIGSEGV, fast_sigsegv_handler
 * redirects RIP to sud_safe_access_fault, returning 0 instead of crashing.
 */
.hidden sud_safe_read_u16
.hidden sud_safe_read_u64
.hidden sud_safe_write_u64
.hidden sud_safe_write_u32
.hidden sud_safe_r16_insn
.hidden sud_safe_r64_insn
.hidden sud_safe_w64_insn
.hidden sud_safe_w32_insn
.hidden sud_safe_access_fault

.globl sud_safe_read_u16
.type sud_safe_read_u16, @function
/* int sud_safe_read_u16(const void *ptr, uint16_t *out); */
sud_safe_read_u16:
.globl sud_safe_r16_insn
sud_safe_r16_insn:
    movzx eax, word ptr [rdi]
    mov word ptr [rsi], ax
    mov eax, 1
    ret
.size sud_safe_read_u16, .-sud_safe_read_u16

.globl sud_safe_read_u64
.type sud_safe_read_u64, @function
/* int sud_safe_read_u64(const void *ptr, uint64_t *out); */
sud_safe_read_u64:
.globl sud_safe_r64_insn
sud_safe_r64_insn:
    mov rax, qword ptr [rdi]
    mov qword ptr [rsi], rax
    mov eax, 1
    ret
.size sud_safe_read_u64, .-sud_safe_read_u64

.globl sud_safe_write_u64
.type sud_safe_write_u64, @function
/* int sud_safe_write_u64(void *ptr, uint64_t val); */
sud_safe_write_u64:
.globl sud_safe_w64_insn
sud_safe_w64_insn:
    mov qword ptr [rdi], rsi
    mov eax, 1
    ret
.size sud_safe_write_u64, .-sud_safe_write_u64

.globl sud_safe_write_u32
.type sud_safe_write_u32, @function
/* int sud_safe_write_u32(void *ptr, uint32_t val); */
sud_safe_write_u32:
.globl sud_safe_w32_insn
sud_safe_w32_insn:
    mov dword ptr [rdi], esi
    mov eax, 1
    ret
.size sud_safe_write_u32, .-sud_safe_write_u32

.globl sud_safe_access_fault
.type sud_safe_access_fault, @function
sud_safe_access_fault:
    xor eax, eax
    ret
.size sud_safe_access_fault, .-sud_safe_access_fault

/*
 * void sud_save_fpu_state(void *buf64, uint64_t xcr0_mask);
 *
 * Used ONLY on the Stage 2 cold fallback path (before invoking glibc/Wine C
 * code that may clobber XMM/YMM/ZMM). Produces a Linux-compatible _fpstate
 * buffer consumed directly by sud_fast_return_trampoline (xrstor64/fxrstor64).
 */
.hidden sud_save_fpu_state
.globl sud_save_fpu_state
.type sud_save_fpu_state, @function
sud_save_fpu_state:
    test rsi, rsi
    jz .Ldo_fxsave
    /* Zero 64-byte XSAVE header at [rdi + 512..575] with pure integer stores */
    xor eax, eax
    mov qword ptr [rdi + 512], rax
    mov qword ptr [rdi + 520], rax
    mov qword ptr [rdi + 528], rax
    mov qword ptr [rdi + 536], rax
    mov qword ptr [rdi + 544], rax
    mov qword ptr [rdi + 552], rax
    mov qword ptr [rdi + 560], rax
    mov qword ptr [rdi + 568], rax
    mov eax, esi
    mov rdx, rsi
    shr rdx, 32
    xsave64 [rdi]
    /* Populate Linux sw_reserved.magic1 ("FPXS") and xfeatures for xrstor64 */
    mov dword ptr [rdi + 464], 0x46505853
    mov qword ptr [rdi + 472], rsi
    ret
.Ldo_fxsave:
    fxsave64 [rdi]
    mov dword ptr [rdi + 464], 0
    ret
.size sud_save_fpu_state, .-sud_save_fpu_state

/*
 * Stage 2 User-Space Kernel-Arrival Trampoline (PR_SYS_DISPATCH_TRAMPOLINE_ON)
 * Exported as both `__sud_kernel_trampoline` and `__wine_sud_kernel_trampoline`.
 *
 * Arrival contract from Stage 2 kernel SYSRETQ:
 *   - Zero kernel SIGSYS delivery, zero xsave, zero fpu__clear_user_states()
 *     (XMM0-XMM15, YMM0-YMM15, ZMM0-ZMM31, MXCSR, x87 remain live in hardware)
 *   - RAX = Windows Nt* syscall ID
 *   - R10, RDX, R8, R9 + [RSP + 0x28...] = exact Win64 syscall arguments
 *   - RSP = exact PE stack at `syscall`
 *   - tls_trampoline.flags        (+0)  = PR_SYS_DISPATCH_EXCLUSIVE_ON or INCLUSIVE_ON
 *   - tls_trampoline.selector_ptr (+8)  = Wine's selector (cleared to ALLOW by kernel)
 *   - tls_trampoline.saved_rip    (+16) = exact PE return address (syscall + 2)
 *   - tls_trampoline.saved_rflags (+24) = exact PE saved RFLAGS
 */
.globl __sud_kernel_trampoline
.type __sud_kernel_trampoline, @function
.globl __wine_sud_kernel_trampoline
.type __wine_sud_kernel_trampoline, @function
__sud_kernel_trampoline:
__wine_sud_kernel_trampoline:
    cld                                 /* SysV C ABI requires DF=0; saved_rflags holds caller DF */
    mov r11, rsp                        /* r11 = exact win_rsp before any pushes */
    push rbp                            /* [r11 - 8]  = saved RBP */
    mov rbp, rsp                        /* rbp = r11 - 8; exact win_rsp = rbp + 8 */
    push rdi                            /* [rbp - 8]  = saved RDI */
    push rsi                            /* [rbp - 16] = saved RSI */
    push rdx                            /* [rbp - 24] = saved RDX */
    push r8                             /* [rbp - 32] = saved R8  */
    push r9                             /* [rbp - 40] = saved R9  */
    push r10                            /* [rbp - 48] = saved R10 */
    push rax                            /* [rbp - 56] = saved RAX (syscall nr) */
    and rsp, -16                        /* 16-byte align RSP for SysV C call */

    /* sud_stage2_dispatch(nr, arg1_r10, arg2_rdx, arg3_r8, arg4_r9, win_rsp) */
    mov rdi, rax                        /* arg1: nr */
    mov rsi, r10                        /* arg2: arg1_r10 */
    /* rdx already holds arg2_rdx */
    mov rcx, r8                         /* arg4: arg3_r8 */
    mov r8,  r9                         /* arg5: arg4_r9 */
    mov r9,  r11                        /* arg6: exact win_rsp */
    call sud_stage2_dispatch            /* Returns RAX = ntstatus, RDX = handled (1 or 0) */

    test rdx, rdx
    jz .Lstage2_fallback

    /* Load &tls_trampoline into RCX via initial-exec TLS (0 PLT calls) */
    mov r11, qword ptr [rip + tls_trampoline@GOTTPOFF]
    mov rcx, qword ptr fs:[0]
    add rcx, r11

    /* Restore all caller GPRs (RBX, R12-R15 preserved by SysV C ABI; -mgeneral-regs-only preserves SIMD) */
    mov rdi, qword ptr [rbp - 8]
    mov rsi, qword ptr [rbp - 16]
    mov rdx, qword ptr [rbp - 24]
    mov r8,  qword ptr [rbp - 32]
    mov r9,  qword ptr [rbp - 40]
    mov r10, qword ptr [rbp - 48]
    mov rsp, rbp
    pop rbp                             /* RSP is now exact win_rsp */

    /* Stage saved_rip and saved_rflags on target Windows stack (no Win64 red zone) */
    mov r11, qword ptr [rcx + 16]       /* tls_trampoline.saved_rip */
    mov qword ptr [rsp - 8], r11        /* [win_rsp - 8]  = saved_rip */
    mov r11, qword ptr [rcx + 24]       /* tls_trampoline.saved_rflags (kept in R11 for SYSRETQ) */
    mov qword ptr [rsp - 16], r11       /* [win_rsp - 16] = saved_rflags */
    mov rcx, qword ptr [rcx + 8]        /* tls_trampoline.selector_ptr */
    sub rsp, 16                         /* RSP -> [saved_rflags, saved_rip] */

    popfq                               /* Restore RFLAGS; RSP -> [win_rsp - 8] */
    mov byte ptr [rcx], 1               /* *selector = SYSCALL_DISPATCH_FILTER_BLOCK */
    mov rcx, qword ptr [rsp]            /* SYSRETQ hygiene: RCX = saved_rip */
    ret                                 /* Pops saved_rip; RSP == exact win_rsp */

.Lstage2_fallback:
    /*
     * Cold/unhandled Nt* syscall: pack Linux gregs[0..17] layout on aligned stack
     * and delegate to sud_stage2_fallback(greg_t *gregs), which invokes Wine's
     * registered sigsys_handler and fast-returns without rt_sigreturn.
     */
    sub rsp, 144                        /* 18 * 8 = 144 bytes (stays 16-byte aligned) */
    mov rax, qword ptr [rbp - 32]
    mov qword ptr [rsp + 0],   rax      /* REG_R8  */
    mov rax, qword ptr [rbp - 40]
    mov qword ptr [rsp + 8],   rax      /* REG_R9  */
    mov rax, qword ptr [rbp - 48]
    mov qword ptr [rsp + 16],  rax      /* REG_R10 */
    mov qword ptr [rsp + 24],  0        /* REG_R11 (filled from saved_rflags in C) */
    mov qword ptr [rsp + 32],  r12      /* REG_R12 */
    mov qword ptr [rsp + 40],  r13      /* REG_R13 */
    mov qword ptr [rsp + 48],  r14      /* REG_R14 */
    mov qword ptr [rsp + 56],  r15      /* REG_R15 */
    mov rax, qword ptr [rbp - 8]
    mov qword ptr [rsp + 64],  rax      /* REG_RDI */
    mov rax, qword ptr [rbp - 16]
    mov qword ptr [rsp + 72],  rax      /* REG_RSI */
    mov rax, qword ptr [rbp + 0]
    mov qword ptr [rsp + 80],  rax      /* REG_RBP */
    mov qword ptr [rsp + 88],  rbx      /* REG_RBX */
    mov rax, qword ptr [rbp - 24]
    mov qword ptr [rsp + 96],  rax      /* REG_RDX */
    mov rax, qword ptr [rbp - 56]
    mov qword ptr [rsp + 104], rax      /* REG_RAX (original syscall nr) */
    mov qword ptr [rsp + 112], 0        /* REG_RCX (filled from saved_rip in C) */
    lea rax, [rbp + 8]
    mov qword ptr [rsp + 120], rax      /* REG_RSP (exact win_rsp) */
    mov qword ptr [rsp + 128], 0        /* REG_RIP (filled from saved_rip in C) */
    mov qword ptr [rsp + 136], 0        /* REG_EFL (filled from saved_rflags in C) */

    mov rdi, rsp                        /* arg1: greg_t *gregs */
    call sud_stage2_fallback            /* noreturn */
.size __sud_kernel_trampoline, .-__sud_kernel_trampoline
.size __wine_sud_kernel_trampoline, .-__wine_sud_kernel_trampoline

.section .note.GNU-stack,"",@progbits
