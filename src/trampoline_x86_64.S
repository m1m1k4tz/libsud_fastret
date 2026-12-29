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
.hidden sud_safe_read_u64
.hidden sud_safe_write_u64
.hidden sud_safe_write_u32
.hidden sud_safe_r64_insn
.hidden sud_safe_w64_insn
.hidden sud_safe_w32_insn
.hidden sud_safe_access_fault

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

.section .note.GNU-stack,"",@progbits
