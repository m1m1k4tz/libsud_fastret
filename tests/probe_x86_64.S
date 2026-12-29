/* tests/probe_x86_64.S */
.intel_syntax noprefix
.text

/*
 * Offsets must match `struct reg_snapshot` in tests/test_correctness.c:
 *   0   : rbx_in           128 : rbx_out
 *   8   : rbp_in           136 : rbp_out
 *   16  : r12_in           144 : r12_out
 *   24  : r13_in           152 : r13_out
 *   32  : r14_in           160 : r14_out
 *   40  : r15_in           168 : r15_out
 *   48  : rdx_in           176 : rdx_out
 *   56  : rsi_in           184 : rsi_out
 *   64  : rdi_in           192 : rdi_out
 *   72  : r8_in            200 : r8_out
 *   80  : r9_in            208 : r9_out
 *   88  : r10_in           216 : r10_out
 *   96  : rflags_in        224 : rflags_out
 *   104 : syscall_nr       232 : rax_out
 *   112 : rsp_before       240 : rsp_after
 *   120 : mxcsr_in (u32)   248 : mxcsr_out (u32)
 *   124 : _pad (u32)       252 : _pad2 (u32)
 *   256 : xmm_in[16][16]   (256..511)
 *   512 : xmm_out[16][16]  (512..767)
 */

.globl sud_probe_syscall
.type sud_probe_syscall, @function
/* void sud_probe_syscall(struct reg_snapshot *snap, void *pe_stub); */
sud_probe_syscall:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    /* Save caller's original MXCSR on stack */
    sub rsp, 8
    stmxcsr dword ptr [rsp]

    push rdi                        /* [rsp + 8] = snap */
    push rsi                        /* [rsp + 0] = pe_stub */

    mov qword ptr [rdi + 112], rsp  /* snap->rsp_before */

    /* Load custom MXCSR & all 16 vector registers XMM0-XMM15 */
    ldmxcsr dword ptr [rdi + 120]
    movdqu xmm0,  xmmword ptr [rdi + 256]
    movdqu xmm1,  xmmword ptr [rdi + 272]
    movdqu xmm2,  xmmword ptr [rdi + 288]
    movdqu xmm3,  xmmword ptr [rdi + 304]
    movdqu xmm4,  xmmword ptr [rdi + 320]
    movdqu xmm5,  xmmword ptr [rdi + 336]
    movdqu xmm6,  xmmword ptr [rdi + 352]
    movdqu xmm7,  xmmword ptr [rdi + 368]
    movdqu xmm8,  xmmword ptr [rdi + 384]
    movdqu xmm9,  xmmword ptr [rdi + 400]
    movdqu xmm10, xmmword ptr [rdi + 416]
    movdqu xmm11, xmmword ptr [rdi + 432]
    movdqu xmm12, xmmword ptr [rdi + 448]
    movdqu xmm13, xmmword ptr [rdi + 464]
    movdqu xmm14, xmmword ptr [rdi + 480]
    movdqu xmm15, xmmword ptr [rdi + 496]

    /* Load callee-saved & caller-saved GPR test patterns + syscall args */
    mov rbx, qword ptr [rdi + 0]
    mov rbp, qword ptr [rdi + 8]
    mov r12, qword ptr [rdi + 16]
    mov r13, qword ptr [rdi + 24]
    mov r14, qword ptr [rdi + 32]
    mov r15, qword ptr [rdi + 40]
    mov rdx, qword ptr [rdi + 48]
    mov rsi, qword ptr [rdi + 56]
    mov r8,  qword ptr [rdi + 72]
    mov r9,  qword ptr [rdi + 80]
    mov r10, qword ptr [rdi + 88]
    mov rax, qword ptr [rdi + 104]

    /* Load caller RFLAGS (arithmetic flags + DF) */
    push qword ptr [rdi + 96]
    popfq

    /* Load RDI last */
    mov rdi, qword ptr [rdi + 64]

    /* Invoke PE `syscall; ret` stub without touching flags or GPRs */
    call qword ptr [rsp]

    /* Immediately capture post-syscall RFLAGS, then clear DF for SysV C code */
    pushfq
    cld
    /* RCX is clobbered across x64 syscall; reuse it to reload `snap` */
    mov rcx, qword ptr [rsp + 16]

    mov qword ptr [rcx + 232], rax  /* snap->rax_out */
    pop qword ptr [rcx + 224]       /* snap->rflags_out; RSP back to rsp_before */
    mov qword ptr [rcx + 240], rsp  /* snap->rsp_after */
    stmxcsr dword ptr [rcx + 248]   /* snap->mxcsr_out */

    mov qword ptr [rcx + 128], rbx
    mov qword ptr [rcx + 136], rbp
    mov qword ptr [rcx + 144], r12
    mov qword ptr [rcx + 152], r13
    mov qword ptr [rcx + 160], r14
    mov qword ptr [rcx + 168], r15
    mov qword ptr [rcx + 176], rdx
    mov qword ptr [rcx + 184], rsi
    mov qword ptr [rcx + 192], rdi
    mov qword ptr [rcx + 200], r8
    mov qword ptr [rcx + 208], r9
    mov qword ptr [rcx + 216], r10

    movdqu xmmword ptr [rcx + 512], xmm0
    movdqu xmmword ptr [rcx + 528], xmm1
    movdqu xmmword ptr [rcx + 544], xmm2
    movdqu xmmword ptr [rcx + 560], xmm3
    movdqu xmmword ptr [rcx + 576], xmm4
    movdqu xmmword ptr [rcx + 592], xmm5
    movdqu xmmword ptr [rcx + 608], xmm6
    movdqu xmmword ptr [rcx + 624], xmm7
    movdqu xmmword ptr [rcx + 640], xmm8
    movdqu xmmword ptr [rcx + 656], xmm9
    movdqu xmmword ptr [rcx + 672], xmm10
    movdqu xmmword ptr [rcx + 688], xmm11
    movdqu xmmword ptr [rcx + 704], xmm12
    movdqu xmmword ptr [rcx + 720], xmm13
    movdqu xmmword ptr [rcx + 736], xmm14
    movdqu xmmword ptr [rcx + 752], xmm15

    add rsp, 16
    ldmxcsr dword ptr [rsp]         /* Restore caller's original MXCSR */
    add rsp, 8

    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.size sud_probe_syscall, .-sud_probe_syscall

/*
 * Offsets must match `struct avx_snapshot` in tests/test_correctness.c:
 *   0    : syscall_nr
 *   8    : arg1_r10
 *   16   : arg2_rdx
 *   24   : rax_out
 *   32   : mxcsr_in (u32), 36 : mxcsr_out (u32)
 *   64   : ymm_in[16][32]  (64..575)
 *   576  : ymm_out[16][32] (576..1087)
 */
.globl sud_probe_avx_syscall
.type sud_probe_avx_syscall, @function
/* void sud_probe_avx_syscall(struct avx_snapshot *snap, void *pe_stub); */
sud_probe_avx_syscall:
    sub rsp, 8
    stmxcsr dword ptr [rsp]
    push rdi                        /* [rsp + 8] = snap */
    push rsi                        /* [rsp + 0] = pe_stub */

    ldmxcsr dword ptr [rdi + 32]
    vmovdqu ymm0,  ymmword ptr [rdi + 64]
    vmovdqu ymm1,  ymmword ptr [rdi + 96]
    vmovdqu ymm2,  ymmword ptr [rdi + 128]
    vmovdqu ymm3,  ymmword ptr [rdi + 160]
    vmovdqu ymm4,  ymmword ptr [rdi + 192]
    vmovdqu ymm5,  ymmword ptr [rdi + 224]
    vmovdqu ymm6,  ymmword ptr [rdi + 256]
    vmovdqu ymm7,  ymmword ptr [rdi + 288]
    vmovdqu ymm8,  ymmword ptr [rdi + 320]
    vmovdqu ymm9,  ymmword ptr [rdi + 352]
    vmovdqu ymm10, ymmword ptr [rdi + 384]
    vmovdqu ymm11, ymmword ptr [rdi + 416]
    vmovdqu ymm12, ymmword ptr [rdi + 448]
    vmovdqu ymm13, ymmword ptr [rdi + 480]
    vmovdqu ymm14, ymmword ptr [rdi + 512]
    vmovdqu ymm15, ymmword ptr [rdi + 544]

    mov rax, qword ptr [rdi + 0]
    mov r10, qword ptr [rdi + 8]
    mov rdx, qword ptr [rdi + 16]

    call qword ptr [rsp]

    mov rcx, qword ptr [rsp + 8]
    mov qword ptr [rcx + 24], rax
    stmxcsr dword ptr [rcx + 36]

    vmovdqu ymmword ptr [rcx + 576],  ymm0
    vmovdqu ymmword ptr [rcx + 608],  ymm1
    vmovdqu ymmword ptr [rcx + 640],  ymm2
    vmovdqu ymmword ptr [rcx + 672],  ymm3
    vmovdqu ymmword ptr [rcx + 704],  ymm4
    vmovdqu ymmword ptr [rcx + 736],  ymm5
    vmovdqu ymmword ptr [rcx + 768],  ymm6
    vmovdqu ymmword ptr [rcx + 800],  ymm7
    vmovdqu ymmword ptr [rcx + 832],  ymm8
    vmovdqu ymmword ptr [rcx + 864],  ymm9
    vmovdqu ymmword ptr [rcx + 896],  ymm10
    vmovdqu ymmword ptr [rcx + 928],  ymm11
    vmovdqu ymmword ptr [rcx + 960],  ymm12
    vmovdqu ymmword ptr [rcx + 992],  ymm13
    vmovdqu ymmword ptr [rcx + 1024], ymm14
    vmovdqu ymmword ptr [rcx + 1056], ymm15
    vzeroupper

    add rsp, 16
    ldmxcsr dword ptr [rsp]
    add rsp, 8
    ret
.size sud_probe_avx_syscall, .-sud_probe_avx_syscall

.globl sud_probe_guard_page
.type sud_probe_guard_page, @function
/*
 * uint64_t sud_probe_guard_page(void *pe_stub, uint64_t nr,
 *                               uint64_t arg1_r10, uint64_t arg2_rdx,
 *                               void *page_boundary_rsp);
 */
sud_probe_guard_page:
    push rbp
    mov rbp, rsp
    mov rax, rsi                    /* nr */
    mov r10, rdx                    /* arg1_r10 */
    mov rdx, rcx                    /* arg2_rdx */
    mov rsp, r8                     /* mapped_page + 8 */
    call rdi                        /* pe_stub: pushes ret addr at mapped_page + 0 */
    mov rsp, rbp
    pop rbp
    ret
.size sud_probe_guard_page, .-sud_probe_guard_page

/*
 * struct sysretq_result {
 *   uint64_t rax_out;    // +0
 *   uint64_t rcx_out;    // +8  (must equal pe_stub + 2: exact return_RIP)
 *   uint64_t r11_out;    // +16 (must equal saved_RFLAGS)
 *   uint64_t rflags_out; // +24
 * };
 * void sud_probe_sysretq(void *pe_stub, uint64_t nr, uint64_t arg1_r10,
 *                        uint64_t arg2_rdx, uint64_t rflags_in,
 *                        struct sysretq_result *out);
 */
.globl sud_probe_sysretq
.type sud_probe_sysretq, @function
sud_probe_sysretq:
    push rbx
    mov rbx, r9                     /* rbx = out (callee-saved, survives syscall) */
    push rdi                        /* [rsp] = pe_stub */

    mov rax, rsi                    /* nr */
    mov r10, rdx                    /* arg1_r10 */
    mov rdx, rcx                    /* arg2_rdx */

    push r8                         /* rflags_in */
    popfq

    call qword ptr [rsp]            /* Invoke `syscall; ret` without clobbering RCX/R11 */

    /* Immediately capture RAX, RCX, R11, and RFLAGS before touching them */
    mov qword ptr [rbx + 0],  rax
    mov qword ptr [rbx + 8],  rcx
    mov qword ptr [rbx + 16], r11
    pushfq
    cld
    pop qword ptr [rbx + 24]

    add rsp, 8
    pop rbx
    ret
.size sud_probe_sysretq, .-sud_probe_sysretq

/*
 * uint64_t sud_probe_ntqip(void *pe_stub, uint64_t nr, uint64_t handle,
 *                          uint64_t info_class, void *info_buf,
 *                          uint64_t info_len, uint32_t *ret_len_out);
 *
 * SysV args: rdi=pe_stub, rsi=nr, rdx=handle, rcx=info_class,
 *            r8=info_buf, r9=info_len, [rsp+8]=ret_len_out
 * Sets up exact Win64 shadow space + 5th stack arg so [win_rsp + 0x28] == ret_len_out.
 */
.globl sud_probe_ntqip
.type sud_probe_ntqip, @function
sud_probe_ntqip:
    push rbp
    mov rbp, rsp
    mov rax, qword ptr [rbp + 16]   /* 7th SysV arg: ret_len_out */
    sub rsp, 48                     /* 32-byte Win64 shadow space + 8-byte arg5 + 8 align */
    mov qword ptr [rsp + 32], rax   /* [caller_rsp + 0x20] -> [win_rsp + 0x28] after call */

    mov r10, rdx                    /* Win64 arg1 (R10) = handle */
    mov rdx, rcx                    /* Win64 arg2 (RDX) = info_class */
    /* r8 = info_buf, r9 = info_len already in place */
    mov rax, rsi                    /* syscall nr */
    call rdi                        /* invoke pe_stub (`syscall; ret`) */

    mov rsp, rbp
    pop rbp
    ret
.size sud_probe_ntqip, .-sud_probe_ntqip

/*
 * void sud_probe_stage2_call(struct reg_snapshot *snap,
 *                            struct sud_trampoline_tls *tls,
 *                            void *trampoline,
 *                            uint64_t *rcx_out,
 *                            uint64_t *r11_out);
 *
 * Simulates exact Stage 2 kernel SYSRETQ arrival at __wine_sud_kernel_trampoline:
 *   - Writes tls->saved_rip = &.Lstage2_ret, tls->saved_rflags = snap->rflags_in
 *   - Clears *tls->selector_ptr = 0 (ALLOW)
 *   - Loads GPRs, MXCSR, XMM0-XMM15, RFLAGS
 *   - Clobbers RCX = trampoline and R11 = 0xDEADBEEF (as hardware SYSRETQ does)
 *   - Jumps directly into trampoline (zero kernel SIGSYS, zero xsave)
 */
.globl sud_probe_stage2_call
.type sud_probe_stage2_call, @function
sud_probe_stage2_call:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    sub rsp, 8
    stmxcsr dword ptr [rsp]

    push r8                         /* [rsp + 24] = r11_out */
    push rcx                        /* [rsp + 16] = rcx_out */
    push rdi                        /* [rsp + 8]  = snap */
    push rdx                        /* [rsp + 0]  = trampoline */

    mov qword ptr [rdi + 112], rsp  /* snap->rsp_before */

    /* Populate Stage 2 TLS block (RFC v2) as kernel would before SYSRETQ */
    lea rax, [rip + .Lstage2_ret]
    mov qword ptr [rsi + 16], rax   /* tls->saved_rip */
    mov rax, qword ptr [rdi + 96]
    mov qword ptr [rsi + 24], rax   /* tls->saved_rflags */
    mov rax, qword ptr [rsi + 8]    /* tls->selector_ptr */
    mov byte ptr [rax], 0           /* *selector = ALLOW */

    /* Load custom MXCSR & XMM0-XMM15 */
    ldmxcsr dword ptr [rdi + 120]
    movdqu xmm0,  xmmword ptr [rdi + 256]
    movdqu xmm1,  xmmword ptr [rdi + 272]
    movdqu xmm2,  xmmword ptr [rdi + 288]
    movdqu xmm3,  xmmword ptr [rdi + 304]
    movdqu xmm4,  xmmword ptr [rdi + 320]
    movdqu xmm5,  xmmword ptr [rdi + 336]
    movdqu xmm6,  xmmword ptr [rdi + 352]
    movdqu xmm7,  xmmword ptr [rdi + 368]
    movdqu xmm8,  xmmword ptr [rdi + 384]
    movdqu xmm9,  xmmword ptr [rdi + 400]
    movdqu xmm10, xmmword ptr [rdi + 416]
    movdqu xmm11, xmmword ptr [rdi + 432]
    movdqu xmm12, xmmword ptr [rdi + 448]
    movdqu xmm13, xmmword ptr [rdi + 464]
    movdqu xmm14, xmmword ptr [rdi + 480]
    movdqu xmm15, xmmword ptr [rdi + 496]

    /* Load caller GPRs + syscall args */
    mov rbx, qword ptr [rdi + 0]
    mov rbp, qword ptr [rdi + 8]
    mov r12, qword ptr [rdi + 16]
    mov r13, qword ptr [rdi + 24]
    mov r14, qword ptr [rdi + 32]
    mov r15, qword ptr [rdi + 40]
    mov rdx, qword ptr [rdi + 48]
    mov rsi, qword ptr [rdi + 56]
    mov r8,  qword ptr [rdi + 72]
    mov r9,  qword ptr [rdi + 80]
    mov r10, qword ptr [rdi + 88]
    mov rax, qword ptr [rdi + 104]

    push qword ptr [rdi + 96]
    popfq

    mov rdi, qword ptr [rdi + 64]

    /* Simulate SYSRETQ arrival: RCX = trampoline, R11 = clobbered, jmp trampoline */
    mov rcx, qword ptr [rsp + 0]
    mov r11, 0xDEADBEEF
    jmp rcx

.Lstage2_ret:
    /* Immediately capture RFLAGS, RCX, R11 before modifying anything */
    pushfq
    cld
    push rcx
    mov rcx, qword ptr [rsp + 32]   /* rcx_out (rsp + 16 before 2 pushes) */
    pop qword ptr [rcx]             /* *rcx_out = post-return RCX */
    mov rcx, qword ptr [rsp + 32]   /* r11_out (rsp + 24 before 1 push) */
    mov qword ptr [rcx], r11        /* *r11_out = post-return R11 */

    mov rcx, qword ptr [rsp + 16]   /* snap */
    mov qword ptr [rcx + 232], rax  /* snap->rax_out */
    pop qword ptr [rcx + 224]       /* snap->rflags_out; RSP back to rsp_before */
    mov qword ptr [rcx + 240], rsp  /* snap->rsp_after */
    stmxcsr dword ptr [rcx + 248]   /* snap->mxcsr_out */

    mov qword ptr [rcx + 128], rbx
    mov qword ptr [rcx + 136], rbp
    mov qword ptr [rcx + 144], r12
    mov qword ptr [rcx + 152], r13
    mov qword ptr [rcx + 160], r14
    mov qword ptr [rcx + 168], r15
    mov qword ptr [rcx + 176], rdx
    mov qword ptr [rcx + 184], rsi
    mov qword ptr [rcx + 192], rdi
    mov qword ptr [rcx + 200], r8
    mov qword ptr [rcx + 208], r9
    mov qword ptr [rcx + 216], r10

    movdqu xmmword ptr [rcx + 512], xmm0
    movdqu xmmword ptr [rcx + 528], xmm1
    movdqu xmmword ptr [rcx + 544], xmm2
    movdqu xmmword ptr [rcx + 560], xmm3
    movdqu xmmword ptr [rcx + 576], xmm4
    movdqu xmmword ptr [rcx + 592], xmm5
    movdqu xmmword ptr [rcx + 608], xmm6
    movdqu xmmword ptr [rcx + 624], xmm7
    movdqu xmmword ptr [rcx + 640], xmm8
    movdqu xmmword ptr [rcx + 656], xmm9
    movdqu xmmword ptr [rcx + 672], xmm10
    movdqu xmmword ptr [rcx + 688], xmm11
    movdqu xmmword ptr [rcx + 704], xmm12
    movdqu xmmword ptr [rcx + 720], xmm13
    movdqu xmmword ptr [rcx + 736], xmm14
    movdqu xmmword ptr [rcx + 752], xmm15

    add rsp, 32
    ldmxcsr dword ptr [rsp]
    add rsp, 8

    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.size sud_probe_stage2_call, .-sud_probe_stage2_call

/*
 * void sud_probe_stage2_avx(struct avx_snapshot *snap,
 *                           struct sud_trampoline_tls *tls,
 *                           void *trampoline);
 */
.globl sud_probe_stage2_avx
.type sud_probe_stage2_avx, @function
sud_probe_stage2_avx:
    sub rsp, 8
    stmxcsr dword ptr [rsp]
    push rdi                        /* [rsp + 8] = snap */
    push rdx                        /* [rsp + 0] = trampoline */

    lea rax, [rip + .Lstage2_avx_ret]
    mov qword ptr [rsi + 16], rax   /* tls->saved_rip */
    mov qword ptr [rsi + 24], 0x202 /* tls->saved_rflags */
    mov rax, qword ptr [rsi + 8]    /* tls->selector_ptr */
    mov byte ptr [rax], 0           /* *selector = ALLOW */

    ldmxcsr dword ptr [rdi + 32]
    vmovdqu ymm0,  ymmword ptr [rdi + 64]
    vmovdqu ymm1,  ymmword ptr [rdi + 96]
    vmovdqu ymm2,  ymmword ptr [rdi + 128]
    vmovdqu ymm3,  ymmword ptr [rdi + 160]
    vmovdqu ymm4,  ymmword ptr [rdi + 192]
    vmovdqu ymm5,  ymmword ptr [rdi + 224]
    vmovdqu ymm6,  ymmword ptr [rdi + 256]
    vmovdqu ymm7,  ymmword ptr [rdi + 288]
    vmovdqu ymm8,  ymmword ptr [rdi + 320]
    vmovdqu ymm9,  ymmword ptr [rdi + 352]
    vmovdqu ymm10, ymmword ptr [rdi + 384]
    vmovdqu ymm11, ymmword ptr [rdi + 416]
    vmovdqu ymm12, ymmword ptr [rdi + 448]
    vmovdqu ymm13, ymmword ptr [rdi + 480]
    vmovdqu ymm14, ymmword ptr [rdi + 512]
    vmovdqu ymm15, ymmword ptr [rdi + 544]

    mov rax, qword ptr [rdi + 0]
    mov r10, qword ptr [rdi + 8]
    mov rdx, qword ptr [rdi + 16]

    mov rcx, qword ptr [rsp + 0]
    jmp rcx

.Lstage2_avx_ret:
    mov rcx, qword ptr [rsp + 8]
    mov qword ptr [rcx + 24], rax
    stmxcsr dword ptr [rcx + 36]

    vmovdqu ymmword ptr [rcx + 576],  ymm0
    vmovdqu ymmword ptr [rcx + 608],  ymm1
    vmovdqu ymmword ptr [rcx + 640],  ymm2
    vmovdqu ymmword ptr [rcx + 672],  ymm3
    vmovdqu ymmword ptr [rcx + 704],  ymm4
    vmovdqu ymmword ptr [rcx + 736],  ymm5
    vmovdqu ymmword ptr [rcx + 768],  ymm6
    vmovdqu ymmword ptr [rcx + 800],  ymm7
    vmovdqu ymmword ptr [rcx + 832],  ymm8
    vmovdqu ymmword ptr [rcx + 864],  ymm9
    vmovdqu ymmword ptr [rcx + 896],  ymm10
    vmovdqu ymmword ptr [rcx + 928],  ymm11
    vmovdqu ymmword ptr [rcx + 960],  ymm12
    vmovdqu ymmword ptr [rcx + 992],  ymm13
    vmovdqu ymmword ptr [rcx + 1024], ymm14
    vmovdqu ymmword ptr [rcx + 1056], ymm15
    vzeroupper

    add rsp, 16
    ldmxcsr dword ptr [rsp]
    add rsp, 8
    ret
.size sud_probe_stage2_avx, .-sud_probe_stage2_avx

.section .note.GNU-stack,"",@progbits
