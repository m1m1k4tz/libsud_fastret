/*
 * tests/test_userspace_security.c
 *
 * Userspace security-audit & adversarial test suite for libsud_fastret.so
 * (Stage 1 LD_PRELOAD fast-return and Stage 2 live kernel SYSRETQ trampoline).
 *
 * Run with:
 *   LD_PRELOAD=./libsud_fastret.so ./test_userspace_security
 *   SUD_FASTRET_STAGE2=1 LD_PRELOAD=./libsud_fastret.so ./test_userspace_security
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/ucontext.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PR_SET_SYSCALL_USER_DISPATCH
# define PR_SET_SYSCALL_USER_DISPATCH	59
# define PR_SYS_DISPATCH_OFF		0
# define SYSCALL_DISPATCH_FILTER_ALLOW	0
# define SYSCALL_DISPATCH_FILTER_BLOCK	1
#endif

#ifndef PR_SYS_DISPATCH_EXCLUSIVE_ON
# define PR_SYS_DISPATCH_EXCLUSIVE_ON	1
#endif
#ifndef PR_SYS_DISPATCH_INCLUSIVE_ON
# define PR_SYS_DISPATCH_INCLUSIVE_ON	2
#endif

#ifndef SYS_USER_DISPATCH
# define SYS_USER_DISPATCH	2
#endif

#define NTSTATUS_SUCCESS		0x00000000ULL
#define NTSTATUS_INFO_LENGTH_MISMATCH	0xC0000004ULL
#define NTSTATUS_ACCESS_VIOLATION	0xC0000005ULL
#define NTSTATUS_PORT_NOT_SET		0xC0000353ULL
#define NTSTATUS_WINE_FALLBACK_MARKER	0xC0000002ULL

#define SSN_NtQueryInformationProcess	0x0019ULL
#define SSN_NtSetInformationProcess	0x001cULL
#define SSN_NtQueryPerformanceCounter	0x0031ULL
#define SSN_NtDelayExecution		0x0034ULL
#define SSN_NtYieldExecution		0x0046ULL
#define SSN_NtQuerySystemTime		0x005aULL
#define SSN_UnknownColdSyscall		0x0199ULL

static int g_pass;
static int g_skip;
static int g_fail;

static __thread volatile char tls_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
static __thread volatile uint64_t tls_fb_hits;
static __thread volatile int tls_fb_usr1_blocked;
static __thread volatile int tls_fb_usr2_blocked;

static volatile sig_atomic_t g_user_segv_hits;
static void *g_user_segv_expected_page;

#define PASS(name, fmt, ...) do { \
	g_pass++; \
	printf("[PASS] %s" fmt "\n", (name), ##__VA_ARGS__); \
} while (0)

#define SKIP(name, fmt, ...) do { \
	g_skip++; \
	printf("[SKIP] %s: " fmt "\n", (name), ##__VA_ARGS__); \
} while (0)

#define FAIL(name, fmt, ...) do { \
	g_fail++; \
	fprintf(stderr, "[FAIL] %s: " fmt "\n", (name), ##__VA_ARGS__); \
} while (0)

static void wr_u16(uint8_t *p, uint16_t v) { memcpy(p, &v, sizeof(v)); }
static void wr_u32(uint8_t *p, uint32_t v) { memcpy(p, &v, sizeof(v)); }

/* Mock Wine SIGSYS fallback handler */
static void mock_wine_sigsys(int sig, siginfo_t *info, void *uctx)
{
	(void)sig;
	(void)info;
	tls_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
	tls_fb_hits++;

	sigset_t cur;
	if (sigprocmask(SIG_SETMASK, NULL, &cur) == 0) {
		tls_fb_usr1_blocked = sigismember(&cur, SIGUSR1) == 1 ? 1 : 0;
		tls_fb_usr2_blocked = sigismember(&cur, SIGUSR2) == 1 ? 1 : 0;
	}

	if (uctx) {
		ucontext_t *uc = (ucontext_t *)uctx;
		uc->uc_mcontext.gregs[REG_RAX] = (greg_t)NTSTATUS_WINE_FALLBACK_MARKER;
	}
}

static void install_mock_wine_sigsys(bool with_mask)
{
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = mock_wine_sigsys;
	sa.sa_flags = SA_SIGINFO;
	sigemptyset(&sa.sa_mask);
	if (with_mask) {
		sigaddset(&sa.sa_mask, SIGUSR1);
		sigaddset(&sa.sa_mask, SIGUSR2);
	}
	sigaction(SIGSYS, &sa, NULL);
}

static int enable_sud(void)
{
	tls_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
	return prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_EXCLUSIVE_ON,
		     0, 0, (void *)&tls_sel);
}

static void disable_sud(void)
{
	tls_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
	prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
}

/* Issue a Win64-ABI syscall with optional 5th stack arg at [rsp + 0x28] */
static __attribute__((noinline)) uint64_t win64_syscall5(uint64_t nr,
							 uint64_t arg1_r10,
							 uint64_t arg2_rdx,
							 uint64_t arg3_r8,
							 uint64_t arg4_r9,
							 uint64_t arg5_stack)
{
	uint64_t ret;
	__asm__ volatile(
		"subq $0x38, %%rsp\n\t"
		"movq %[a5], 0x28(%%rsp)\n\t"
		"movq %[a1], %%r10\n\t"
		"movq %[a3], %%r8\n\t"
		"movq %[a4], %%r9\n\t"
		"syscall\n\t"
		"addq $0x38, %%rsp\n\t"
		: "=a"(ret)
		: "a"(nr),
		  [a1] "r"(arg1_r10),
		  "d"(arg2_rdx),
		  [a3] "r"(arg3_r8),
		  [a4] "r"(arg4_r9),
		  [a5] "r"(arg5_stack)
		: "rcx", "r10", "r8", "r9", "r11", "memory"
	);
	return ret;
}

static void build_valid_pe64(uint8_t *pe, size_t pe_size,
			     const char *export_name, uint32_t ssn)
{
	memset(pe, 0, pe_size);
	pe[0] = 'M';
	pe[1] = 'Z';
	wr_u32(pe + 0x3c, 0x80U);

	uint8_t *nt = pe + 0x80;
	wr_u32(nt + 0, 0x00004550U);
	wr_u16(nt + 4, 0x8664U);
	wr_u16(nt + 20, 0x00f0U);
	wr_u16(nt + 24, 0x020bU);
	wr_u32(nt + 24 + 56, (uint32_t)pe_size);
	wr_u32(nt + 24 + 108, 16U);
	wr_u32(nt + 24 + 112, 0x200U);
	wr_u32(nt + 24 + 116, 0x200U);

	uint8_t *exp = pe + 0x200;
	wr_u32(exp + 20, 1U);     /* NumberOfFunctions */
	wr_u32(exp + 24, 1U);     /* NumberOfNames */
	wr_u32(exp + 28, 0x240U); /* AddressOfFunctions */
	wr_u32(exp + 32, 0x260U); /* AddressOfNames */
	wr_u32(exp + 36, 0x280U); /* AddressOfNameOrdinals */

	wr_u32(pe + 0x240, 0x400U);
	wr_u32(pe + 0x260, 0x300U);
	wr_u16(pe + 0x280, 0U);

	size_t nlen = strlen(export_name);
	memcpy(pe + 0x300, export_name, nlen + 1);

	uint8_t *stub = pe + 0x400;
	stub[0] = 0x4c; stub[1] = 0x8b; stub[2] = 0xd1; /* mov r10, rcx */
	stub[3] = 0xb8; wr_u32(stub + 4, ssn);          /* mov eax, ssn */
	stub[8] = 0x0f; stub[9] = 0x05;                 /* syscall */
	stub[10] = 0xc3;                                /* ret */
}

/* 1. PE64 parser adversarial fuzzing, OOB bounds, & prefix-collision resistance */
static void test_pe64_parser_fuzz_and_prefix_collision(void)
{
	const char *name = "test_pe64_parser_fuzz_and_prefix_collision";
	typedef int (*load_pe_fn)(const void *, size_t);
	typedef void (*reset_pe_fn)(void);
	load_pe_fn load_pe = (load_pe_fn)(uintptr_t)dlsym(RTLD_DEFAULT, "sud_fastret_load_pe_ssn");
	reset_pe_fn reset_pe = (reset_pe_fn)(uintptr_t)dlsym(RTLD_DEFAULT, "sud_fastret_reset_default_ssn");
	uint8_t pe[4096];
	bool ok = true;

	if (!load_pe || !reset_pe) {
		SKIP(name, "requires LD_PRELOAD=./libsud_fastret.so");
		return;
	}

	/* NULL / tiny / bad magic */
	if (load_pe(NULL, 4096) == 0 || load_pe(pe, 0x80) == 0) {
		FAIL(name, "accepted NULL or tiny PE buffer");
		ok = false;
	}

	/* Bad DOS magic */
	build_valid_pe64(pe, sizeof(pe), "NtYieldExecution", 0x0146U);
	pe[0] = 'X';
	if (load_pe(pe, sizeof(pe)) == 0) { FAIL(name, "accepted bad MZ"); ok = false; }

	/* e_lfanew < 0x40 and overflow e_lfanew */
	build_valid_pe64(pe, sizeof(pe), "NtYieldExecution", 0x0146U);
	wr_u32(pe + 0x3c, 0x20U);
	if (load_pe(pe, sizeof(pe)) == 0) { FAIL(name, "accepted e_lfanew < 0x40"); ok = false; }
	wr_u32(pe + 0x3c, 0xffffffffU);
	if (load_pe(pe, sizeof(pe)) == 0) { FAIL(name, "accepted e_lfanew=0xffffffff"); ok = false; }

	/* Bad PE signature, i386 machine, PE32 magic, truncated SizeOfOptionalHeader */
	build_valid_pe64(pe, sizeof(pe), "NtYieldExecution", 0x0146U);
	wr_u32(pe + 0x80, 0x12345678U);
	if (load_pe(pe, sizeof(pe)) == 0) { FAIL(name, "accepted bad PE sig"); ok = false; }

	build_valid_pe64(pe, sizeof(pe), "NtYieldExecution", 0x0146U);
	wr_u16(pe + 0x80 + 4, 0x014cU); /* i386 */
	if (load_pe(pe, sizeof(pe)) == 0) { FAIL(name, "accepted i386 PE"); ok = false; }

	build_valid_pe64(pe, sizeof(pe), "NtYieldExecution", 0x0146U);
	wr_u16(pe + 0x80 + 24, 0x010bU); /* PE32 */
	if (load_pe(pe, sizeof(pe)) == 0) { FAIL(name, "accepted PE32 magic"); ok = false; }

	build_valid_pe64(pe, sizeof(pe), "NtYieldExecution", 0x0146U);
	wr_u16(pe + 0x80 + 20, 64U); /* SizeOfOptionalHeader < 120 */
	if (load_pe(pe, sizeof(pe)) == 0) { FAIL(name, "accepted truncated SizeOfOptionalHeader"); ok = false; }

	build_valid_pe64(pe, sizeof(pe), "NtYieldExecution", 0x0146U);
	wr_u16(pe + 0x80 + 20, 0xfff0U); /* SizeOfOptionalHeader > max_size */
	if (load_pe(pe, sizeof(pe)) == 0) { FAIL(name, "accepted OOB SizeOfOptionalHeader"); ok = false; }

	/* Export directory OOB / huge counts / invalid ordinal / huge SSN */
	build_valid_pe64(pe, sizeof(pe), "NtYieldExecution", 0x0146U);
	wr_u32(pe + 0x200 + 24, 70000U); /* num_names > 65536 */
	if (load_pe(pe, sizeof(pe)) == 0) { FAIL(name, "accepted num_names > 65536"); ok = false; }

	build_valid_pe64(pe, sizeof(pe), "NtYieldExecution", 0x0146U);
	wr_u16(pe + 0x280, 5U); /* ord >= num_funcs */
	if (load_pe(pe, sizeof(pe)) == 0) { FAIL(name, "accepted OOB ordinal"); ok = false; }

	build_valid_pe64(pe, sizeof(pe), "NtYieldExecution", 0x2000U); /* ssn >= 0x1000 */
	if (load_pe(pe, sizeof(pe)) == 0) { FAIL(name, "accepted SSN >= 0x1000"); ok = false; }

	/* Prefix collision attack: "NtDelayExecutionEx" MUST NOT match "NtDelayExecution" */
	build_valid_pe64(pe, sizeof(pe), "NtDelayExecutionEx", 0x0134U);
	if (load_pe(pe, sizeof(pe)) == 0) {
		FAIL(name, "prefix collision: NtDelayExecutionEx matched NtDelayExecution");
		ok = false;
	}

	/* Non-NUL-terminated string right at end of image MUST NOT match */
	build_valid_pe64(pe, sizeof(pe), "NtDelayExecution", 0x0134U);
	wr_u32(pe + 0x260, (uint32_t)(sizeof(pe) - 16));
	memcpy(pe + sizeof(pe) - 16, "NtDelayExecution", 16); /* no NUL byte */
	if (load_pe(pe, sizeof(pe)) == 0) {
		FAIL(name, "non-NUL-terminated export at end of PE matched");
		ok = false;
	}

	/* Valid PE still loads cleanly, then reset to defaults */
	build_valid_pe64(pe, sizeof(pe), "NtYieldExecution", 0x0146U);
	if (load_pe(pe, sizeof(pe)) != 0) {
		FAIL(name, "valid PE64 rejected");
		ok = false;
	}
	reset_pe();

	if (ok)
		PASS(name, " (14 malformed/OOB/prefix/non-NUL PE64 cases rejected cleanly)");
}

/* 2. LA57 >47-bit user pointer support in is_valid_user_addr() */
static void test_la57_high_user_pointers(void)
{
	const char *name = "test_la57_high_user_pointers";
	void *p = mmap((void *)(1ULL << 48), 4096, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (p == MAP_FAILED || (uintptr_t)p < (1ULL << 47)) {
		if (p != MAP_FAILED)
			munmap(p, 4096);
		SKIP(name, "kernel uses 4-level paging (no >47-bit user mappings)");
		return;
	}

	install_mock_wine_sigsys(false);
	if (enable_sud() != 0) {
		munmap(p, 4096);
		FAIL(name, "enable_sud failed");
		return;
	}

	uint64_t *qpc = (uint64_t *)p;
	uint64_t *freq = (uint64_t *)p + 1;
	uint64_t *ft = (uint64_t *)p + 2;
	*qpc = 0; *freq = 0; *ft = 0;

	tls_fb_hits = 0;
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	uint64_t s1 = win64_syscall5(SSN_NtQueryPerformanceCounter,
				     (uintptr_t)qpc, (uintptr_t)freq, 0, 0, 0);
	uint64_t s2 = win64_syscall5(SSN_NtQuerySystemTime,
				     (uintptr_t)ft, 0, 0, 0, 0);
	disable_sud();

	bool ok = (s1 == NTSTATUS_SUCCESS && s2 == NTSTATUS_SUCCESS &&
		   *qpc > 0 && *freq == 10000000ULL && *ft > 130000000000000000ULL &&
		   tls_fb_hits == 0);
	munmap(p, 4096);

	if (ok)
		PASS(name, " (LA57 pointer 0x%lx accepted cleanly on fast-path)", (unsigned long)(uintptr_t)p);
	else
		FAIL(name, "LA57 pointer failed: s1=0x%lx s2=0x%lx fb=%lu",
		     (unsigned long)s1, (unsigned long)s2, (unsigned long)tls_fb_hits);
}

/* 3. High-canonical kernel pointers must return STATUS_ACCESS_VIOLATION across all Nt* syscalls */
static void test_kernel_pointer_rejection_all_syscalls(void)
{
	const char *name = "test_kernel_pointer_rejection_all_syscalls";
	static const uint64_t kptrs[] = {
		0xffff800000000000ULL,
		0xffffffff80000000ULL,
		0xfffffffffffffff8ULL,
		0xffffffffffffffffULL,
	};
	uint64_t valid_u64 = 0;
	bool ok = true;

	install_mock_wine_sigsys(false);
	if (enable_sud() != 0) {
		FAIL(name, "enable_sud failed");
		return;
	}

	tls_fb_hits = 0;
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	for (size_t i = 0; i < sizeof(kptrs) / sizeof(kptrs[0]); i++) {
		uint64_t kp = kptrs[i];
		if (win64_syscall5(SSN_NtQueryPerformanceCounter, kp, 0, 0, 0, 0) != NTSTATUS_ACCESS_VIOLATION)
			ok = false;
		if (win64_syscall5(SSN_NtQueryPerformanceCounter, (uintptr_t)&valid_u64, kp, 0, 0, 0) != NTSTATUS_ACCESS_VIOLATION)
			ok = false;
		if (win64_syscall5(SSN_NtQuerySystemTime, kp, 0, 0, 0, 0) != NTSTATUS_ACCESS_VIOLATION)
			ok = false;
		if (win64_syscall5(SSN_NtDelayExecution, 0, kp, 0, 0, 0) != NTSTATUS_ACCESS_VIOLATION)
			ok = false;
	}
	disable_sud();

	if (ok && tls_fb_hits == 0)
		PASS(name, " (16 kernel-pointer probes returned 0xC0000005 with 0 crashes)");
	else
		FAIL(name, "kernel pointer check failed (ok=%d fb=%lu)", ok, (unsigned long)tls_fb_hits);
}

/* 4. Page-straddling, PROT_READ, PROT_NONE, & NULL faults across all 3 pointer-taking hot Nt* syscalls */
static void test_fault_safe_page_straddle_and_prot(void)
{
	const char *name = "test_fault_safe_page_straddle_and_prot";
	unsigned char *two = mmap(NULL, 8192, PROT_READ | PROT_WRITE,
				  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	unsigned char *none_pg = mmap(NULL, 4096, PROT_NONE,
				      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (two == MAP_FAILED || none_pg == MAP_FAILED) {
		FAIL(name, "mmap failed");
		return;
	}
	mprotect(two + 4096, 4096, PROT_READ);
	void *straddle_ro = two + 4096 - 4; /* 4 bytes RW + 4 bytes RO */
	void *ro_ptr = two + 4096;
	uint64_t valid_u64 = 0;
	bool ok = true;

	install_mock_wine_sigsys(false);
	if (enable_sud() != 0) {
		FAIL(name, "enable_sud failed");
		return;
	}

	tls_fb_hits = 0;
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;

	/* QPC: NULL Counter, straddle Counter, valid Counter + NULL Freq (valid), valid Counter + RO Freq */
	if (win64_syscall5(SSN_NtQueryPerformanceCounter, 0, 0, 0, 0, 0) != NTSTATUS_ACCESS_VIOLATION) ok = false;
	if (win64_syscall5(SSN_NtQueryPerformanceCounter, (uintptr_t)straddle_ro, 0, 0, 0, 0) != NTSTATUS_ACCESS_VIOLATION) ok = false;
	if (win64_syscall5(SSN_NtQueryPerformanceCounter, (uintptr_t)&valid_u64, 0, 0, 0, 0) != NTSTATUS_SUCCESS) ok = false;
	if (win64_syscall5(SSN_NtQueryPerformanceCounter, (uintptr_t)&valid_u64, (uintptr_t)ro_ptr, 0, 0, 0) != NTSTATUS_ACCESS_VIOLATION) ok = false;

	/* SystemTime: NULL, PROT_READ, straddle RO */
	if (win64_syscall5(SSN_NtQuerySystemTime, 0, 0, 0, 0, 0) != NTSTATUS_ACCESS_VIOLATION) ok = false;
	if (win64_syscall5(SSN_NtQuerySystemTime, (uintptr_t)ro_ptr, 0, 0, 0, 0) != NTSTATUS_ACCESS_VIOLATION) ok = false;
	if (win64_syscall5(SSN_NtQuerySystemTime, (uintptr_t)straddle_ro, 0, 0, 0, 0) != NTSTATUS_ACCESS_VIOLATION) ok = false;

	/* DelayExecution: PROT_NONE, unmapped 0xdeadbeef */
	if (win64_syscall5(SSN_NtDelayExecution, 0, (uintptr_t)none_pg, 0, 0, 0) != NTSTATUS_ACCESS_VIOLATION) ok = false;
	if (win64_syscall5(SSN_NtDelayExecution, 0, 0xdeadbeefULL, 0, 0, 0) != NTSTATUS_ACCESS_VIOLATION) ok = false;

	disable_sud();
	munmap(two, 8192);
	munmap(none_pg, 4096);

	if (ok && tls_fb_hits == 0)
		PASS(name, " (9 NULL/RO/NONE/page-straddling cases returned 0xC0000005 cleanly)");
	else
		FAIL(name, "fault-safe check failed (ok=%d fb=%lu)", ok, (unsigned long)tls_fb_hits);
}

/* 5. NtQueryInformationProcess MUST NEVER be fast-pathed (strict anti-cheat & debugger observability) */
static void test_nt_query_info_process_boundaries(void)
{
	const char *name = "test_nt_query_info_process_boundaries";
	uint64_t out64 = 0xdeadbeefULL;
	uint32_t out32 = 0xdeadbeefU;
	uint32_t retlen = 0x55555555U;
	bool ok = true;

	install_mock_wine_sigsys(false);
	if (enable_sud() != 0) {
		FAIL(name, "enable_sud failed");
		return;
	}

	tls_fb_hits = 0;

	/* Non-NtCurrentProcess handles MUST delegate to Wine */
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	if (win64_syscall5(SSN_NtQueryInformationProcess, 0, 7, (uintptr_t)&out64, 8, 0) != NTSTATUS_WINE_FALLBACK_MARKER) ok = false;
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	if (win64_syscall5(SSN_NtQueryInformationProcess, 0x1234, 7, (uintptr_t)&out64, 8, 0) != NTSTATUS_WINE_FALLBACK_MARKER) ok = false;
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	if (win64_syscall5(SSN_NtQueryInformationProcess, (uint64_t)-2, 0x1f, (uintptr_t)&out32, 4, 0) != NTSTATUS_WINE_FALLBACK_MARKER) ok = false;

	/* Unknown classes MUST delegate to Wine */
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	if (win64_syscall5(SSN_NtQueryInformationProcess, (uint64_t)-1, 0, (uintptr_t)&out64, 8, 0) != NTSTATUS_WINE_FALLBACK_MARKER) ok = false;
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	if (win64_syscall5(SSN_NtQueryInformationProcess, (uint64_t)-1, 0x20, (uintptr_t)&out64, 8, 0) != NTSTATUS_WINE_FALLBACK_MARKER) ok = false;

	/*
	 * Debugger-query classes (ProcessDebugPort=7, ProcessDebugObjectHandle=0x1e,
	 * ProcessDebugFlags=0x1f, including dirty upper-32 class values) MUST ALSO
	 * delegate to Wine/kernel truth and NEVER fabricate debugger state.
	 */
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	if (win64_syscall5(SSN_NtQueryInformationProcess, (uint64_t)-1, 7, (uintptr_t)&out64, 8, (uintptr_t)&retlen) != NTSTATUS_WINE_FALLBACK_MARKER) ok = false;
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	if (win64_syscall5(SSN_NtQueryInformationProcess, (uint64_t)-1, 0xdeadbeef00000007ULL, (uintptr_t)&out64, 8, (uintptr_t)&retlen) != NTSTATUS_WINE_FALLBACK_MARKER) ok = false;
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	if (win64_syscall5(SSN_NtQueryInformationProcess, (uint64_t)-1, 0x1e, (uintptr_t)&out64, 8, (uintptr_t)&retlen) != NTSTATUS_WINE_FALLBACK_MARKER) ok = false;
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	if (win64_syscall5(SSN_NtQueryInformationProcess, (uint64_t)-1, 0x1f, (uintptr_t)&out32, 4, (uintptr_t)&retlen) != NTSTATUS_WINE_FALLBACK_MARKER) ok = false;

	/* Output buffers must remain untouched by the SUD runtime */
	if (out64 != 0xdeadbeefULL || out32 != 0xdeadbeefU || retlen != 0x55555555U)
		ok = false;

	disable_sud();
	if (ok && tls_fb_hits == 9)
		PASS(name, " (all 9 NtQueryInformationProcess calls including debug classes 7/0x1e/0x1f delegated to Wine)");
	else
		FAIL(name, "NtQueryInformationProcess delegation audit failed (ok=%d fb=%lu)",
		     ok, (unsigned long)tls_fb_hits);
}

/* 6. NtDelayExecution edge cases (alertable, high-byte alertable, NULL, +1, INT64_MIN, huge neg, 0) */
static void test_nt_delay_execution_boundaries(void)
{
	const char *name = "test_nt_delay_execution_boundaries";
	int64_t pos = 1;
	int64_t min64 = INT64_MIN;
	int64_t huge_neg = -90000000000000001LL;
	int64_t zero = 0;
	bool ok = true;

	install_mock_wine_sigsys(false);
	if (enable_sud() != 0) {
		FAIL(name, "enable_sud failed");
		return;
	}

	tls_fb_hits = 0;

	/* Must fall back: alertable=1, NULL ptr, positive absolute, INT64_MIN, < -9e16 */
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	if (win64_syscall5(SSN_NtDelayExecution, 1, (uintptr_t)&zero, 0, 0, 0) != NTSTATUS_WINE_FALLBACK_MARKER) ok = false;
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	if (win64_syscall5(SSN_NtDelayExecution, 0, 0, 0, 0, 0) != NTSTATUS_WINE_FALLBACK_MARKER) ok = false;
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	if (win64_syscall5(SSN_NtDelayExecution, 0, (uintptr_t)&pos, 0, 0, 0) != NTSTATUS_WINE_FALLBACK_MARKER) ok = false;
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	if (win64_syscall5(SSN_NtDelayExecution, 0, (uintptr_t)&min64, 0, 0, 0) != NTSTATUS_WINE_FALLBACK_MARKER) ok = false;
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	if (win64_syscall5(SSN_NtDelayExecution, 0, (uintptr_t)&huge_neg, 0, 0, 0) != NTSTATUS_WINE_FALLBACK_MARKER) ok = false;
	if (tls_fb_hits != 5) ok = false;

	/* Must fast-path: alertable=0x100 (low BOOLEAN byte is 0) with delay=0 */
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	if (win64_syscall5(SSN_NtDelayExecution, 0x100ULL, (uintptr_t)&zero, 0, 0, 0) != NTSTATUS_SUCCESS) ok = false;
	if (tls_fb_hits != 5) ok = false;

	disable_sud();
	if (ok)
		PASS(name, " (alertable/NULL/absolute/INT64_MIN/huge-neg fall back; high-byte 0x100 fast-paths)");
	else
		FAIL(name, "NtDelayExecution boundary failed (fb=%lu)", (unsigned long)tls_fb_hits);
}

/* 7. SIGSEGV chaining + SA_RESETHAND immunity for __ex_table */
static void user_segv_handler(int sig, siginfo_t *info, void *uctx)
{
	(void)sig;
	(void)uctx;
	if (info && info->si_addr == g_user_segv_expected_page) {
		g_user_segv_hits++;
		mprotect(g_user_segv_expected_page, 4096, PROT_READ | PROT_WRITE);
	}
}

static void test_sigsegv_chaining_and_resethand_immunity(void)
{
	const char *name = "test_sigsegv_chaining_and_resethand_immunity";
	struct sigaction sa, old;
	volatile uint32_t *pg = mmap(NULL, 4096, PROT_READ,
				     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (pg == MAP_FAILED) {
		FAIL(name, "mmap failed");
		return;
	}

	g_user_segv_hits = 0;
	g_user_segv_expected_page = (void *)(uintptr_t)pg;

	/* Register user SIGSEGV handler WITH SA_RESETHAND */
	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = user_segv_handler;
	sa.sa_flags = SA_SIGINFO | SA_RESETHAND;
	if (sigaction(SIGSEGV, &sa, NULL) != 0) {
		munmap((void *)(uintptr_t)pg, 4096);
		FAIL(name, "sigaction(SIGSEGV) failed");
		return;
	}

	/* Query sigaction(SIGSEGV) must report user_segv_handler, NOT fast_sigsegv_handler */
	memset(&old, 0, sizeof(old));
	sigaction(SIGSEGV, NULL, &old);
	bool query_ok = (old.sa_sigaction == user_segv_handler);

	install_mock_wine_sigsys(false);
	if (enable_sud() != 0) {
		FAIL(name, "enable_sud failed");
		return;
	}

	/* Trigger TWO __ex_table faults: neither may invoke user_segv_handler or disarm __ex_table */
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	uint64_t r1 = win64_syscall5(SSN_NtQueryPerformanceCounter, 0xdeadbeefULL, 0, 0, 0, 0);
	uint64_t r2 = win64_syscall5(SSN_NtQueryPerformanceCounter, 0xdeadbeefULL, 0, 0, 0, 0);
	tls_sel = SYSCALL_DISPATCH_FILTER_ALLOW;

	bool ex_ok = (r1 == NTSTATUS_ACCESS_VIOLATION && r2 == NTSTATUS_ACCESS_VIOLATION &&
		      g_user_segv_hits == 0);

	/* Now trigger a genuine user-code SIGSEGV: must chain to user_segv_handler! */
	*pg = 0x12345678U;
	bool chain_ok = (g_user_segv_hits == 1 && *pg == 0x12345678U);

	/* Even AFTER one-shot user SIGSEGV fired, __ex_table must STILL remain active! */
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	uint64_t r3 = win64_syscall5(SSN_NtQueryPerformanceCounter, 0xdeadbeefULL, 0, 0, 0, 0);
	disable_sud();

	/* Restore SIGSEGV default */
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = SIG_DFL;
	sigaction(SIGSEGV, &sa, NULL);
	munmap((void *)(uintptr_t)pg, 4096);

	if (query_ok && ex_ok && chain_ok && r3 == NTSTATUS_ACCESS_VIOLATION)
		PASS(name, " (SA_RESETHAND cannot disarm __ex_table; genuine user SIGSEGV chains cleanly)");
	else
		FAIL(name, "query_ok=%d ex_ok=%d chain_ok=%d r3=0x%lx",
		     query_ok, ex_ok, chain_ok, (unsigned long)r3);
}

/* 8. Execute-only (PROT_EXEC) code page & page-boundary RIP safety */
static void test_execute_only_code_page_safety(void)
{
	const char *name = "test_execute_only_code_page_safety";
	unsigned char *pages = mmap(NULL, 8192, PROT_READ | PROT_WRITE,
				    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (pages == MAP_FAILED) {
		FAIL(name, "mmap failed");
		return;
	}
	/* Page 0: PROT_NONE; Page 1: `syscall; ret` right at offset 0 (so rip == page1 + 2, or PROT_EXEC) */
	pages[4096] = 0x0f;
	pages[4097] = 0x05;
	pages[4098] = 0xc3;
	mprotect(pages, 4096, PROT_NONE);
	if (mprotect(pages + 4096, 4096, PROT_EXEC) != 0) {
		munmap(pages, 8192);
		SKIP(name, "PROT_EXEC-only mapping not supported");
		return;
	}

	typedef uint64_t (*xom_fn)(void);
	xom_fn fn = (xom_fn)(void *)(pages + 4096);
	uint64_t qpc = 0, freq = 0;

	install_mock_wine_sigsys(false);
	if (enable_sud() != 0) {
		munmap(pages, 8192);
		FAIL(name, "enable_sud failed");
		return;
	}

	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	register uint64_t rax __asm__("rax") = SSN_NtQueryPerformanceCounter;
	register uint64_t r10 __asm__("r10") = (uintptr_t)&qpc;
	register uint64_t rdx __asm__("rdx") = (uintptr_t)&freq;
	__asm__ volatile(
		"call *%[fn]\n\t"
		: "+r"(rax)
		: "r"(r10), "r"(rdx), [fn] "r"(fn)
		: "rcx", "r11", "memory"
	);
	uint64_t ret = rax;
	disable_sud();
	munmap(pages, 8192);

	/* Either fast-path succeeded (readable EXEC) OR fell back cleanly to Wine (strict XOM) — zero crash! */
	if (ret == NTSTATUS_SUCCESS || ret == NTSTATUS_WINE_FALLBACK_MARKER)
		PASS(name, " (PROT_EXEC-only syscall handled without SIGSEGV, ret=0x%lx)", (unsigned long)ret);
	else
		FAIL(name, "unexpected ret=0x%lx", (unsigned long)ret);
}

/* 9. Signal mask isolation on both fast-path and fallback-path (Stage 1 & Stage 2) */
static void test_sigmask_isolation_fast_and_fallback(void)
{
	const char *name = "test_sigmask_isolation_fast_and_fallback";
	sigset_t mask;
	uint64_t qpc = 0, freq = 0;
	bool ok = true;

	sigemptyset(&mask);
	sigaddset(&mask, SIGUSR1);
	sigaddset(&mask, SIGUSR2);
	sigaddset(&mask, SIGSYS);
	sigprocmask(SIG_UNBLOCK, &mask, NULL);

	install_mock_wine_sigsys(true);
	if (enable_sud() != 0) {
		FAIL(name, "enable_sud failed");
		return;
	}

	/* 100 fast-path traps must NEVER leak SIGSYS/SIGUSR1/SIGUSR2 into thread mask */
	tls_fb_hits = 0;
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	for (int i = 0; i < 100; i++) {
		if (win64_syscall5(SSN_NtQueryPerformanceCounter, (uintptr_t)&qpc, (uintptr_t)&freq, 0, 0, 0) != NTSTATUS_SUCCESS)
			ok = false;
	}
	tls_sel = SYSCALL_DISPATCH_FILTER_ALLOW;

	sigprocmask(SIG_SETMASK, NULL, &mask);
	if (sigismember(&mask, SIGSYS) || sigismember(&mask, SIGUSR1) || sigismember(&mask, SIGUSR2)) {
		FAIL(name, "fast-path leaked blocked signal mask");
		ok = false;
	}

	/* Cold fallback trap MUST block SIGUSR1/SIGUSR2 inside Wine handler, then restore on return */
	tls_fb_usr1_blocked = 0;
	tls_fb_usr2_blocked = 0;
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	uint64_t fb_ret = win64_syscall5(SSN_UnknownColdSyscall, 0, 0, 0, 0, 0);
	disable_sud();

	sigprocmask(SIG_SETMASK, NULL, &mask);
	if (fb_ret != NTSTATUS_WINE_FALLBACK_MARKER || tls_fb_hits != 1 ||
	    !tls_fb_usr1_blocked || !tls_fb_usr2_blocked ||
	    sigismember(&mask, SIGUSR1) || sigismember(&mask, SIGUSR2)) {
		FAIL(name, "fallback mask mismatch: ret=0x%lx hits=%lu in_fb=(%d,%d) after=(%d,%d)",
		     (unsigned long)fb_ret, (unsigned long)tls_fb_hits,
		     tls_fb_usr1_blocked, tls_fb_usr2_blocked,
		     sigismember(&mask, SIGUSR1), sigismember(&mask, SIGUSR2));
		ok = false;
	}

	if (ok)
		PASS(name, " (0 mask leak on 100 fast-paths; sa_mask applied & restored on fallback)");
}

/* 10. sigaction / __sigaction transparency (never leak internal hook addresses) */
static void test_sigaction_interposition_transparency(void)
{
	const char *name = "test_sigaction_interposition_transparency";
	struct sigaction sa, q1, q2;
	bool ok = true;

	install_mock_wine_sigsys(false);
	memset(&q1, 0, sizeof(q1));
	sigaction(SIGSYS, NULL, &q1);
	if (q1.sa_sigaction != mock_wine_sigsys) {
		FAIL(name, "sigaction(SIGSYS, NULL) leaked wrong handler");
		ok = false;
	}

	/* Reset SIGSYS to SIG_DFL and confirm oldact returns mock_wine_sigsys */
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = SIG_DFL;
	memset(&q2, 0, sizeof(q2));
	if (sigaction(SIGSYS, &sa, &q2) != 0 || q2.sa_sigaction != mock_wine_sigsys) {
		FAIL(name, "SIG_DFL reset did not return previous mock_wine_sigsys");
		ok = false;
	}

	/* Query after SIG_DFL must return SIG_DFL */
	memset(&q1, 0, sizeof(q1));
	sigaction(SIGSYS, NULL, &q1);
	if (q1.sa_handler != SIG_DFL) {
		FAIL(name, "SIGSYS query after SIG_DFL did not return SIG_DFL");
		ok = false;
	}

	/* Query SIGSEGV when unregistered must report SIG_DFL (not fast_sigsegv_handler) */
	memset(&q1, 0, sizeof(q1));
	sigaction(SIGSEGV, NULL, &q1);
	if (q1.sa_handler != SIG_DFL) {
		FAIL(name, "SIGSEGV query leaked fast_sigsegv_handler");
		ok = false;
	}

	if (ok)
		PASS(name, " (SIGSYS and SIGSEGV queries/resets transparent with 0 internal pointer leaks)");
}

/* 11. 4-thread concurrent __ex_table + fast-path + sigaction query stress */
struct mt_arg {
	int tid;
	int ok;
};

static void *mt_security_worker(void *arg)
{
	struct mt_arg *a = (struct mt_arg *)arg;
	uint64_t qpc = 0, freq = 0;
	struct sigaction q;
	a->ok = 1;

	if (enable_sud() != 0) {
		a->ok = 0;
		return NULL;
	}

	for (int i = 0; i < 500; i++) {
		tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
		uint64_t s1 = win64_syscall5(SSN_NtQueryPerformanceCounter,
					     (uintptr_t)&qpc, (uintptr_t)&freq, 0, 0, 0);
		uint64_t s2 = win64_syscall5(SSN_NtQueryPerformanceCounter,
					     0xdeadbeefULL, 0, 0, 0, 0);
		tls_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
		if (s1 != NTSTATUS_SUCCESS || s2 != NTSTATUS_ACCESS_VIOLATION) {
			a->ok = 0;
			break;
		}
		if ((i & 31) == 0) {
			sigaction(SIGSYS, NULL, &q);
			if (q.sa_sigaction != mock_wine_sigsys) {
				a->ok = 0;
				break;
			}
		}
	}
	disable_sud();
	return NULL;
}

static void test_multithreaded_fault_and_sigaction_stress(void)
{
	const char *name = "test_multithreaded_fault_and_sigaction_stress";
	pthread_t th[4];
	struct mt_arg args[4];
	bool ok = true;

	install_mock_wine_sigsys(false);
	for (int i = 0; i < 4; i++) {
		args[i].tid = i;
		args[i].ok = 0;
		if (pthread_create(&th[i], NULL, mt_security_worker, &args[i]) != 0)
			ok = false;
	}
	for (int i = 0; i < 4; i++) {
		pthread_join(th[i], NULL);
		if (!args[i].ok)
			ok = false;
	}

	if (ok)
		PASS(name, " (4 threads x 500 valid + 500 __ex_table faults + concurrent sigaction queries)");
	else
		FAIL(name, "multithreaded security stress failed");
}

/* 12. CLOCK_MONOTONIC_RAW QPC parity with Wine monotonic_counter() */
static void test_clock_monotonic_raw_qpc_parity(void)
{
	const char *name = "test_clock_monotonic_raw_qpc_parity";
#ifndef CLOCK_MONOTONIC_RAW
	SKIP(name, "CLOCK_MONOTONIC_RAW not defined");
	return;
#else
	struct timespec ts_before, ts_after;
	uint64_t qpc = 0, freq = 0;

	install_mock_wine_sigsys(false);
	if (enable_sud() != 0) {
		FAIL(name, "enable_sud failed");
		return;
	}

	if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts_before) != 0) {
		disable_sud();
		SKIP(name, "CLOCK_MONOTONIC_RAW unavailable on host kernel");
		return;
	}

	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	uint64_t ret = win64_syscall5(SSN_NtQueryPerformanceCounter,
				      (uintptr_t)&qpc, (uintptr_t)&freq, 0, 0, 0);
	tls_sel = SYSCALL_DISPATCH_FILTER_ALLOW;

	clock_gettime(CLOCK_MONOTONIC_RAW, &ts_after);
	disable_sud();

	uint64_t raw_before = (uint64_t)ts_before.tv_sec * 10000000ULL +
			      (uint64_t)(ts_before.tv_nsec / 100);
	uint64_t raw_after  = (uint64_t)ts_after.tv_sec * 10000000ULL +
			      (uint64_t)(ts_after.tv_nsec / 100);

	if (ret == NTSTATUS_SUCCESS && freq == 10000000ULL &&
	    qpc >= raw_before && qpc <= raw_after) {
		PASS(name, " (QPC=%lu tightly bounded by CLOCK_MONOTONIC_RAW [%lu..%lu], 0 NTP skew)",
		     (unsigned long)qpc, (unsigned long)raw_before, (unsigned long)raw_after);
	} else {
		FAIL(name, "ret=0x%lx freq=%lu qpc=%lu raw=[%lu..%lu]",
		     (unsigned long)ret, (unsigned long)freq, (unsigned long)qpc,
		     (unsigned long)raw_before, (unsigned long)raw_after);
	}
#endif
}

/* 13. Clean-room ProcessInstrumentationCallback (class 0x28) auto-delegation */
static void test_process_instrumentation_callback_delegation(void)
{
	const char *name = "test_process_instrumentation_callback_delegation";
	struct {
		uint32_t version;
		uint32_t reserved;
		uint64_t callback;
	} instr_set = { 0, 0, 0x0000000140001000ULL }, instr_clr = { 0, 0, 0 };
	uint64_t compact_set = 0x0000000140002000ULL;
	uint64_t compact_clr = 0;
	uint64_t qpc = 0, freq = 0;
	bool ok = true;

	install_mock_wine_sigsys(false);
	if (enable_sud() != 0) {
		FAIL(name, "enable_sud failed");
		return;
	}

	/* Baseline: QPC fast-paths normally */
	tls_fb_hits = 0;
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	uint64_t r0 = win64_syscall5(SSN_NtQueryPerformanceCounter,
				     (uintptr_t)&qpc, (uintptr_t)&freq, 0, 0, 0);
	tls_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
	if (r0 != NTSTATUS_SUCCESS || tls_fb_hits != 0) {
		FAIL(name, "baseline QPC did not fast-path (ret=0x%lx fb=%lu)",
		     (unsigned long)r0, (unsigned long)tls_fb_hits);
		ok = false;
	}

	/* Invalid probes (foreign handle, wrong class, short len, unmapped ptr) must NOT toggle state */
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	uint64_t p1 = win64_syscall5(SSN_NtSetInformationProcess, 0x1234ULL, 0x28ULL,
				     (uintptr_t)&instr_set, sizeof(instr_set), 0);
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	uint64_t p2 = win64_syscall5(SSN_NtSetInformationProcess, ~0ULL, 0x10ULL,
				     (uintptr_t)&instr_set, sizeof(instr_set), 0);
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	uint64_t p3 = win64_syscall5(SSN_NtSetInformationProcess, ~0ULL, 0x28ULL,
				     (uintptr_t)&instr_set, 4ULL, 0);
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	uint64_t p4 = win64_syscall5(SSN_NtSetInformationProcess, ~0ULL, 0x28ULL,
				     0xdeadbeefULL, sizeof(instr_set), 0);
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	uint64_t r_still_fast = win64_syscall5(SSN_NtQueryPerformanceCounter,
					       (uintptr_t)&qpc, (uintptr_t)&freq, 0, 0, 0);
	tls_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
	if (p1 != NTSTATUS_WINE_FALLBACK_MARKER || p2 != NTSTATUS_WINE_FALLBACK_MARKER ||
	    p3 != NTSTATUS_WINE_FALLBACK_MARKER || p4 != NTSTATUS_WINE_FALLBACK_MARKER ||
	    r_still_fast != NTSTATUS_SUCCESS) {
		FAIL(name, "invalid NtSetInformationProcess probes corrupted state (r=%lx)",
		     (unsigned long)r_still_fast);
		ok = false;
	}

	/* Set 16-byte PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION -> QPC MUST delegate to Wine */
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	uint64_t s_set = win64_syscall5(SSN_NtSetInformationProcess, ~0ULL, 0x28ULL,
					(uintptr_t)&instr_set, sizeof(instr_set), 0);
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	uint64_t r_delegated = win64_syscall5(SSN_NtQueryPerformanceCounter,
					      (uintptr_t)&qpc, (uintptr_t)&freq, 0, 0, 0);
	tls_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
	if (s_set != NTSTATUS_WINE_FALLBACK_MARKER || r_delegated != NTSTATUS_WINE_FALLBACK_MARKER) {
		FAIL(name, "16-byte instrumentation callback did not delegate QPC (s=0x%lx qpc=0x%lx)",
		     (unsigned long)s_set, (unsigned long)r_delegated);
		ok = false;
	}

	/* Clear 16-byte callback -> QPC MUST cleanly resume fast-path */
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	uint64_t s_clr = win64_syscall5(SSN_NtSetInformationProcess, ~0ULL, 0x28ULL,
					(uintptr_t)&instr_clr, sizeof(instr_clr), 0);
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	uint64_t r_resumed = win64_syscall5(SSN_NtQueryPerformanceCounter,
					    (uintptr_t)&qpc, (uintptr_t)&freq, 0, 0, 0);
	tls_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
	if (s_clr != NTSTATUS_WINE_FALLBACK_MARKER || r_resumed != NTSTATUS_SUCCESS) {
		FAIL(name, "clearing 16-byte callback did not resume fast-path (s=0x%lx qpc=0x%lx)",
		     (unsigned long)s_clr, (unsigned long)r_resumed);
		ok = false;
	}

	/* Compact 8-byte PVOID form set & clear */
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	(void)win64_syscall5(SSN_NtSetInformationProcess, ~0ULL, 0x28ULL,
			     (uintptr_t)&compact_set, sizeof(compact_set), 0);
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	uint64_t r_cdeleg = win64_syscall5(SSN_NtQueryPerformanceCounter,
					   (uintptr_t)&qpc, (uintptr_t)&freq, 0, 0, 0);
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	(void)win64_syscall5(SSN_NtSetInformationProcess, ~0ULL, 0x28ULL,
			     (uintptr_t)&compact_clr, sizeof(compact_clr), 0);
	tls_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	uint64_t r_cresume = win64_syscall5(SSN_NtQueryPerformanceCounter,
					    (uintptr_t)&qpc, (uintptr_t)&freq, 0, 0, 0);
	disable_sud();

	if (r_cdeleg != NTSTATUS_WINE_FALLBACK_MARKER || r_cresume != NTSTATUS_SUCCESS) {
		FAIL(name, "8-byte compact callback toggle failed (deleg=0x%lx resume=0x%lx)",
		     (unsigned long)r_cdeleg, (unsigned long)r_cresume);
		ok = false;
	}

	if (ok) {
		PASS(name, " (16B & 8B ProcessInstrumentationCallback set/clear + bad-probe isolation verified)");
	}
}

int main(void)
{
	bool preloaded = (dlsym(RTLD_DEFAULT, "sud_fastret_load_pe_ssn") != NULL);
	const char *s2_env = getenv("SUD_FASTRET_STAGE2");
	printf("=== SUD Userspace Security Audit Suite (preloaded=%s, stage2_env=%s) ===\n",
	       preloaded ? "yes" : "no",
	       (s2_env && s2_env[0] == '1') ? "1" : "0");

	if (!preloaded) {
		fprintf(stderr, "[FAIL] test_userspace_security must be run with LD_PRELOAD=./libsud_fastret.so\n");
		return 1;
	}

	test_pe64_parser_fuzz_and_prefix_collision();
	test_la57_high_user_pointers();
	test_kernel_pointer_rejection_all_syscalls();
	test_fault_safe_page_straddle_and_prot();
	test_nt_query_info_process_boundaries();
	test_nt_delay_execution_boundaries();
	test_sigsegv_chaining_and_resethand_immunity();
	test_execute_only_code_page_safety();
	test_sigmask_isolation_fast_and_fallback();
	test_sigaction_interposition_transparency();
	test_multithreaded_fault_and_sigaction_stress();
	test_clock_monotonic_raw_qpc_parity();
	test_process_instrumentation_callback_delegation();

	printf("\nUserspace Security Summary: pass=%d skip=%d fail=%d\n",
	       g_pass, g_skip, g_fail);
	return g_fail > 0 ? 1 : 0;
}
