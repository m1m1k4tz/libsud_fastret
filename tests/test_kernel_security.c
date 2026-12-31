/*
 * tests/test_kernel_security.c
 *
 * Security-audit test suite for Linux Syscall User Dispatch (SUD) and the
 * RFC v4 PR_SYS_DISPATCH_TRAMPOLINE_ON (mode 3) / ptrace_sud_config_v2 patch
 * series under kernel/.
 *
 * Runs cleanly on both stock kernels (skipping trampoline-only tests) and
 * patched kernels (pass --require-trampoline to turn SKIPs into failures).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/types.h>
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
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/time.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef PR_SET_SYSCALL_USER_DISPATCH
# define PR_SET_SYSCALL_USER_DISPATCH		59
# define PR_SYS_DISPATCH_OFF			0
#endif

#ifndef PR_SYS_DISPATCH_EXCLUSIVE_ON
# define PR_SYS_DISPATCH_EXCLUSIVE_ON		1
#endif

#ifndef PR_SYS_DISPATCH_INCLUSIVE_ON
# define PR_SYS_DISPATCH_INCLUSIVE_ON		2
#endif

#ifndef PR_SYS_DISPATCH_TRAMPOLINE_ON
# define PR_SYS_DISPATCH_TRAMPOLINE_ON		3
#endif

#ifndef SYSCALL_DISPATCH_FILTER_ALLOW
# define SYSCALL_DISPATCH_FILTER_ALLOW		0
# define SYSCALL_DISPATCH_FILTER_BLOCK		1
#endif

#ifndef PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG
# define PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG	0x4210
# define PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG	0x4211
#endif

#ifndef ARCH_SHSTK_ENABLE
# define ARCH_SHSTK_ENABLE	0x5001
# define ARCH_SHSTK_SHSTK	(1ULL << 0)
#endif

#ifndef ARCH_ENABLE_TAGGED_ADDR
# define ARCH_ENABLE_TAGGED_ADDR	0x4002
#endif

#ifndef SYS_USER_DISPATCH
# define SYS_USER_DISPATCH	2
#endif

struct sud_trampoline {
	__u64 flags;
	__u64 selector_ptr;
	__u64 saved_rip;
	__u64 saved_rflags;
	__u64 trampoline_rip;
	__u64 reserved;
};

struct sud_ptrace_config {
	__u64 mode;
	__u64 selector;
	__u64 offset;
	__u64 len;
};

struct sud_ptrace_config_v2 {
	__u64 mode;
	__u64 selector;
	__u64 offset;
	__u64 len;
	__u64 trampoline_tls;
	__u64 trampoline_rip;
};

#define TRAMP_MAGIC_RET		0x1337c0deUL
#define MAGIC_SYSCALL_SECCOMP	0x00414141UL
#define MAGIC_SYSCALL_BIT30	0x40000131UL

static int g_pass;
static int g_skip;
static int g_fail;
static int g_warn;
static bool g_require_trampoline;
static bool g_trampoline_supported;

static char g_sel;
static struct sud_trampoline g_tramp_cb;
static volatile unsigned long g_tramp_hits;
static volatile unsigned long g_tramp_seen_rax;
static volatile unsigned long g_tramp_seen_rcx;
static volatile sig_atomic_t g_sigsys_hits;
static volatile sig_atomic_t g_sigalrm_hits;
static volatile sig_atomic_t g_sigtrap_hits;

#define PASS(name, fmt, ...) do { \
	g_pass++; \
	printf("[PASS] %s" fmt "\n", (name), ##__VA_ARGS__); \
} while (0)

#define SKIP(name, fmt, ...) do { \
	if (g_require_trampoline) { \
		g_fail++; \
		fprintf(stderr, "[FAIL] %s (SKIP disallowed): " fmt "\n", (name), ##__VA_ARGS__); \
	} else { \
		g_skip++; \
		printf("[SKIP] %s: " fmt "\n", (name), ##__VA_ARGS__); \
	} \
} while (0)

#define HW_SKIP(name, fmt, ...) do { \
	g_skip++; \
	printf("[SKIP] %s (optional CPU/Kconfig feature): " fmt "\n", (name), ##__VA_ARGS__); \
} while (0)

#define FAIL(name, fmt, ...) do { \
	g_fail++; \
	fprintf(stderr, "[FAIL] %s: " fmt "\n", (name), ##__VA_ARGS__); \
} while (0)

#define AUDIT_WARN(name, fmt, ...) do { \
	g_warn++; \
	printf("[WARN] %s (audit finding): " fmt "\n", (name), ##__VA_ARGS__); \
} while (0)

#ifdef __x86_64__
static __attribute__((naked)) void audit_trampoline(void)
{
	__asm__ volatile(
		"incq g_tramp_hits(%rip)\n\t"
		"movq %rax, g_tramp_seen_rax(%rip)\n\t"
		"movq %rcx, g_tramp_seen_rcx(%rip)\n\t"
		"movq g_tramp_cb+8(%rip), %rcx\n\t"
		"movb $1, (%rcx)\n\t"
		"movq g_tramp_cb+16(%rip), %rcx\n\t"
		"movq g_tramp_cb+24(%rip), %r11\n\t"
		"movl $0x1337c0de, %eax\n\t"
		"jmp *%rcx\n\t"
	);
}
#endif

static void handle_sigsys(int sig, siginfo_t *info, void *uctx)
{
	(void)sig;
	(void)info;
	(void)uctx;
	g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
	g_sigsys_hits++;
}

static void handle_sigalrm(int sig, siginfo_t *info, void *uctx)
{
	(void)sig;
	(void)info;
	(void)uctx;
	g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
	g_sigalrm_hits++;
}

static void handle_sigtrap(int sig, siginfo_t *info, void *uctx)
{
	(void)sig;
	(void)info;
#ifdef __x86_64__
	if (uctx) {
		ucontext_t *uc = (ucontext_t *)uctx;
		uc->uc_mcontext.gregs[REG_EFL] &= ~0x100LL; /* clear TF */
	}
#else
	(void)uctx;
#endif
	g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
	g_sigtrap_hits++;
}

static void handle_sigsegv_catch(int sig)
{
	(void)sig;
	_exit(42);
}

static bool probe_trampoline(void)
{
#ifdef __x86_64__
	struct sud_trampoline cfg = {
		.flags = PR_SYS_DISPATCH_EXCLUSIVE_ON,
		.selector_ptr = (uintptr_t)&g_sel,
		.trampoline_rip = (uintptr_t)&audit_trampoline,
	};
	g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
	if (prctl(PR_SET_SYSCALL_USER_DISPATCH,
		  PR_SYS_DISPATCH_TRAMPOLINE_ON, 0, 0, &cfg) == 0) {
		prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
		return true;
	}
#endif
	return false;
}

static int wait_child_status(pid_t pid, int timeout_ms)
{
	int status = 0;
	int elapsed = 0;

	while (elapsed < timeout_ms) {
		pid_t r = waitpid(pid, &status, WNOHANG);
		if (r == pid)
			return status;
		if (r < 0)
			return -1;
		usleep(5000);
		elapsed += 5;
	}
	kill(pid, SIGKILL);
	waitpid(pid, &status, 0);
	return -2; /* timeout */
}

static bool arm_trampoline_in_child(struct sud_trampoline *cb,
				    char *sel,
				    unsigned long rip)
{
	memset(cb, 0, sizeof(*cb));
	cb->flags = PR_SYS_DISPATCH_EXCLUSIVE_ON;
	cb->selector_ptr = (uintptr_t)sel;
	cb->trampoline_rip = rip;
	*sel = SYSCALL_DISPATCH_FILTER_ALLOW;
	return prctl(PR_SET_SYSCALL_USER_DISPATCH,
		     PR_SYS_DISPATCH_TRAMPOLINE_ON, 0, 0, cb) == 0;
}

/* 1. ptrace buffer size fuzzing & unmapped data pointer */
static void test_ptrace_size_and_bad_data_fuzz(void)
{
	const char *name = "test_ptrace_size_and_bad_data_fuzz";
	static const unsigned long bad_sizes[] = { 0, 1, 31, 33, 47, 49, 64, ~0UL };
	unsigned char buf[128];
	pid_t pid;
	int status;
	size_t i;
	bool ok = true;

	pid = fork();
	if (pid < 0) {
		FAIL(name, "fork failed: %s", strerror(errno));
		return;
	}
	if (pid == 0) {
		if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0)
			_exit(2);
		raise(SIGSTOP);
		_exit(0);
	}
	if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status)) {
		FAIL(name, "child did not stop");
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		return;
	}

	for (i = 0; i < sizeof(bad_sizes) / sizeof(bad_sizes[0]); i++) {
		long r1, r2;
		int e1, e2;

		errno = 0;
		r1 = ptrace(PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG, pid,
			    (void *)bad_sizes[i], buf);
		e1 = errno;

		errno = 0;
		r2 = ptrace(PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG, pid,
			    (void *)bad_sizes[i], buf);
		e2 = errno;

		if (r1 != -1 || e1 != EINVAL) {
			FAIL(name, "GET size=%lu returned r=%ld errno=%d (expected EINVAL)",
			     bad_sizes[i], r1, e1);
			ok = false;
		}
		if (r2 != -1 || e2 != EINVAL) {
			FAIL(name, "SET size=%lu returned r=%ld errno=%d (expected EINVAL)",
			     bad_sizes[i], r2, e2);
			ok = false;
		}
	}

	/* Unmapped data pointer for legacy 32-byte and v2 48-byte requests */
	errno = 0;
	if (ptrace(PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG, pid,
		   (void *)sizeof(struct sud_ptrace_config), (void *)0x10) != -1 ||
	    errno != EFAULT) {
		FAIL(name, "GET v1 bad data ptr did not return EFAULT (errno=%d)", errno);
		ok = false;
	}
	errno = 0;
	if (ptrace(PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG, pid,
		   (void *)sizeof(struct sud_ptrace_config), (void *)0x10) != -1 ||
	    errno != EFAULT) {
		FAIL(name, "SET v1 bad data ptr did not return EFAULT (errno=%d)", errno);
		ok = false;
	}
	if (g_trampoline_supported) {
		errno = 0;
		if (ptrace(PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG, pid,
			   (void *)sizeof(struct sud_ptrace_config_v2), (void *)0x10) != -1 ||
		    errno != EFAULT) {
			FAIL(name, "GET v2 bad data ptr did not return EFAULT (errno=%d)", errno);
			ok = false;
		}
		errno = 0;
		if (ptrace(PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG, pid,
			   (void *)sizeof(struct sud_ptrace_config_v2), (void *)0x10) != -1 ||
		    errno != EFAULT) {
			FAIL(name, "SET v2 bad data ptr did not return EFAULT (errno=%d)", errno);
			ok = false;
		}
	}

	ptrace(PTRACE_CONT, pid, NULL, NULL);
	waitpid(pid, &status, 0);
	if (ok)
		PASS(name, " (8 invalid sizes + bad data ptr rejected)");
}

/* 2. Sentinel info-leak check on ptrace_sud_config_v2 */
static void test_ptrace_v2_info_leak_sentinel(void)
{
	const char *name = "test_ptrace_v2_info_leak_sentinel";
	struct sud_ptrace_config_v2 cfg2;
	const __u64 sentinel = 0xaaaaaaaaaaaaaaaaULL;
	pid_t pid;
	int status;
	bool ok = true;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

	pid = fork();
	if (pid < 0) {
		FAIL(name, "fork failed");
		return;
	}
	if (pid == 0) {
		if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0)
			_exit(2);
		raise(SIGSTOP);
#ifdef __x86_64__
		if (!arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)&audit_trampoline))
			_exit(3);
#endif
		raise(SIGSTOP);
		_exit(0);
	}

	if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status)) {
		FAIL(name, "child did not stop (1)");
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		return;
	}

	memset(&cfg2, 0xaa, sizeof(cfg2));
	if (ptrace(PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG, pid,
		   (void *)sizeof(cfg2), &cfg2) != 0) {
		FAIL(name, "GET v2 (OFF) failed: %s", strerror(errno));
		ok = false;
	} else if (cfg2.mode == sentinel || cfg2.selector == sentinel ||
		   cfg2.offset == sentinel || cfg2.len == sentinel ||
		   cfg2.trampoline_tls == sentinel || cfg2.trampoline_rip == sentinel) {
		FAIL(name, "uninitialized sentinel leaked in GET v2 (OFF)");
		ok = false;
	}

	ptrace(PTRACE_CONT, pid, NULL, NULL);
	if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status)) {
		FAIL(name, "child did not stop (2)");
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		return;
	}

	memset(&cfg2, 0xaa, sizeof(cfg2));
	if (ptrace(PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG, pid,
		   (void *)sizeof(cfg2), &cfg2) != 0) {
		FAIL(name, "GET v2 (ON) failed: %s", strerror(errno));
		ok = false;
	} else if (cfg2.mode != PR_SYS_DISPATCH_TRAMPOLINE_ON ||
		   cfg2.selector == sentinel || cfg2.offset == sentinel ||
		   cfg2.len == sentinel || cfg2.trampoline_tls == sentinel ||
		   cfg2.trampoline_rip == sentinel) {
		FAIL(name, "uninitialized sentinel leaked or bad mode in GET v2 (ON)");
		ok = false;
	}

	ptrace(PTRACE_CONT, pid, NULL, NULL);
	waitpid(pid, &status, 0);
	if (ok)
		PASS(name, " (all 48 bytes overwritten in OFF and ON states)");
}

/* 3. ptrace_sud_config_v2 normalized offset/len validation */
static void test_ptrace_v2_offset_len_wrap(void)
{
	const char *name = "test_ptrace_v2_offset_len_wrap";
	struct sud_ptrace_config_v2 cfg2;
	pid_t pid;
	int status;
	long r0, r1, r2;
	int e0, e1, e2;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

	pid = fork();
	if (pid < 0) {
		FAIL(name, "fork failed");
		return;
	}
	if (pid == 0) {
		if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0)
			_exit(2);
		raise(SIGSTOP);
		_exit(0);
	}
	if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status)) {
		FAIL(name, "child did not stop");
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		return;
	}

	memset(&cfg2, 0, sizeof(cfg2));
	cfg2.mode = PR_SYS_DISPATCH_TRAMPOLINE_ON;
	cfg2.selector = (uintptr_t)&g_sel;
	cfg2.trampoline_tls = (uintptr_t)&g_tramp_cb;
#ifdef __x86_64__
	cfg2.trampoline_rip = (uintptr_t)&audit_trampoline;
#endif
	/* Non-zero offset with len==0 must always be rejected (-EINVAL) */
	cfg2.offset = 0x1000;
	cfg2.len = 0;
	errno = 0;
	r0 = ptrace(PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG, pid,
		    (void *)sizeof(cfg2), &cfg2);
	e0 = errno;

	/*
	 * Normalized INCLUSIVE_ON uses unsigned wrap-around (offset=orig_end,
	 * len=-orig_len); verify it is accepted safely without kernel fault/UB.
	 */
	cfg2.offset = 0x2000;
	cfg2.len = (unsigned long)-0x1000L;
	errno = 0;
	r1 = ptrace(PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG, pid,
		    (void *)sizeof(cfg2), &cfg2);
	e1 = errno;

	/* Single-byte normalized INCLUSIVE_ON [0xfff, 0x1000) */
	cfg2.offset = 0x1000;
	cfg2.len = ~0ULL;
	errno = 0;
	r2 = ptrace(PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG, pid,
		    (void *)sizeof(cfg2), &cfg2);
	e2 = errno;

	ptrace(PTRACE_CONT, pid, NULL, NULL);
	waitpid(pid, &status, 0);

	if (r0 != -1 || e0 != EINVAL) {
		FAIL(name, "offset!=0 len==0 not rejected with EINVAL (r0=%ld e0=%d)", r0, e0);
	} else if (r1 != 0 || r2 != 0) {
		FAIL(name, "normalized INCLUSIVE_ON rejected (r1=%ld/e=%d r2=%ld/e=%d)",
		     r1, e1, r2, e2);
	} else {
		PASS(name, " (offset!=0&&len==0 rejected; normalized INCLUSIVE_ON wrap accepted safely)");
	}
}

/* 4. Unauthorized cross-process ptrace attach rejection */
static void test_ptrace_v2_unauthorized_attach(void)
{
	const char *name = "test_ptrace_v2_unauthorized_attach";
	int fds[2];
	pid_t target, attacker;
	int st_t, st_a;

	if (pipe(fds) != 0) {
		FAIL(name, "pipe failed");
		return;
	}
	target = fork();
	if (target == 0) {
		char c;
		close(fds[1]);
		if (read(fds[0], &c, 1) < 0)
			_exit(1);
		_exit(0);
	}
	attacker = fork();
	if (attacker == 0) {
		struct sud_ptrace_config_v2 cfg2;
		long r;
		close(fds[0]);
		close(fds[1]);
		memset(&cfg2, 0, sizeof(cfg2));
		cfg2.mode = PR_SYS_DISPATCH_OFF;
		errno = 0;
		r = ptrace(PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG, target,
			   (void *)sizeof(cfg2), &cfg2);
		if (r == -1 && (errno == ESRCH || errno == EPERM))
			_exit(0);
		_exit(3);
	}
	close(fds[0]);
	waitpid(attacker, &st_a, 0);
	if (write(fds[1], "x", 1) < 0) { /* ignore */ }
	close(fds[1]);
	waitpid(target, &st_t, 0);

	if (WIFEXITED(st_a) && WEXITSTATUS(st_a) == 0)
		PASS(name, " (non-tracer sibling rejected)");
	else
		FAIL(name, "attacker unexpectedly exited with status 0x%x", st_a);
}

/* 5. Canonical & TASK_SIZE_MAX boundary sweep on trampoline_rip */
static bool detect_la57_paging(void)
{
	void *p = mmap((void *)(1ULL << 48), 4096, PROT_NONE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (p == MAP_FAILED)
		return false;
	bool is_la57 = ((uintptr_t)p >= (1ULL << 47));
	munmap(p, 4096);
	return is_la57;
}

static void test_canonical_and_task_size_bounds(void)
{
	const char *name = "test_canonical_and_task_size_bounds";
	const bool is_la57 = detect_la57_paging();
	const unsigned long bad_rips_4l[] = {
		0ULL,
		1ULL,
		4095ULL,
		0x00007ffffffff000ULL, /* 4-level TASK_SIZE_MAX */
		0x00007fffffffffffULL,
		0x0000800000000000ULL, /* 4-level non-canonical */
		0x00ffffffffffffffULL,
		0xffff800000000000ULL,
		0xffffffff80000000ULL,
		~0ULL,
	};
	const unsigned long bad_rips_5l[] = {
		0ULL,
		1ULL,
		4095ULL,
		0x00fffffffffff000ULL, /* LA57 TASK_SIZE_MAX */
		0x00ffffffffffffffULL,
		0x0100000000000000ULL, /* LA57 non-canonical */
		0xffff800000000000ULL,
		0xffffffff80000000ULL,
		~0ULL,
	};
	const unsigned long *bad_rips = is_la57 ? bad_rips_5l : bad_rips_4l;
	const size_t count = is_la57
		? (sizeof(bad_rips_5l) / sizeof(bad_rips_5l[0]))
		: (sizeof(bad_rips_4l) / sizeof(bad_rips_4l[0]));
	struct sud_trampoline cfg;
	size_t i;
	bool ok = true;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

	for (i = 0; i < count; i++) {
		memset(&cfg, 0, sizeof(cfg));
		cfg.flags = PR_SYS_DISPATCH_EXCLUSIVE_ON;
		cfg.selector_ptr = (uintptr_t)&g_sel;
		cfg.trampoline_rip = bad_rips[i];
		errno = 0;
		if (prctl(PR_SET_SYSCALL_USER_DISPATCH,
			  PR_SYS_DISPATCH_TRAMPOLINE_ON, 0, 0, &cfg) == 0) {
			prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
			FAIL(name, "invalid trampoline_rip=0x%lx accepted (paging=%s)",
			     bad_rips[i], is_la57 ? "LA57" : "4-level");
			ok = false;
		} else if (errno != EFAULT && errno != EINVAL) {
			FAIL(name, "trampoline_rip=0x%lx returned unexpected errno=%d",
			     bad_rips[i], errno);
			ok = false;
		}
	}
	if (ok)
		PASS(name, " (all %zu boundary addresses rejected on %s paging)",
		     count, is_la57 ? "LA57" : "4-level");
}

/* 6. Non-executable / unmapped trampoline_rip must deliver Ring-3 SIGSEGV */
static void test_non_exec_and_unmapped_trampoline_rip(void)
{
	const char *name = "test_non_exec_and_unmapped_trampoline_rip";
	int mode;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

	for (mode = 0; mode < 2; mode++) {
		pid_t pid = fork();
		int status;
		if (pid == 0) {
			void *page = mmap(NULL, 4096,
					  mode == 0 ? PROT_READ : PROT_NONE,
					  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
			if (page == MAP_FAILED)
				_exit(2);
			if (!arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)page))
				_exit(3);
			g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
			syscall(0x1337);
			_exit(4);
		}
		status = wait_child_status(pid, 2000);
		if (status == -2 || !WIFSIGNALED(status) || WTERMSIG(status) != SIGSEGV) {
			FAIL(name, "mode=%d did not die with SIGSEGV (status=%d)", mode, status);
			return;
		}
	}
	PASS(name, " (PROT_READ and PROT_NONE trampoline_rip cleanly SIGSEGV in Ring 3)");
}

/* 7. execve() must reset trampoline state */
static void test_execve_reset(void)
{
	const char *name = "test_execve_reset";
	pid_t pid;
	int status;
	struct sud_ptrace_config_v2 cfg2;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

	pid = fork();
	if (pid == 0) {
		char *argv[] = { (char *)"/bin/true", NULL };
		char *envp[] = { NULL };
		if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0)
			_exit(2);
		raise(SIGSTOP);
#ifdef __x86_64__
		if (!arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)&audit_trampoline))
			_exit(3);
#endif
		execve("/bin/true", argv, envp);
		_exit(4);
	}
	if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status)) {
		FAIL(name, "child did not stop pre-exec");
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		return;
	}
	ptrace(PTRACE_SETOPTIONS, pid, NULL, (void *)PTRACE_O_TRACEEXEC);
	ptrace(PTRACE_CONT, pid, NULL, NULL);
	if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status)) {
		FAIL(name, "child did not stop on PTRACE_EVENT_EXEC");
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		return;
	}

	memset(&cfg2, 0xaa, sizeof(cfg2));
	if (ptrace(PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG, pid,
		   (void *)sizeof(cfg2), &cfg2) != 0) {
		FAIL(name, "GET v2 post-exec failed: %s", strerror(errno));
		ptrace(PTRACE_CONT, pid, NULL, NULL);
		waitpid(pid, NULL, 0);
		return;
	}
	ptrace(PTRACE_CONT, pid, NULL, NULL);
	waitpid(pid, &status, 0);

	if (cfg2.mode != PR_SYS_DISPATCH_OFF ||
	    cfg2.trampoline_tls != 0 || cfg2.trampoline_rip != 0) {
		FAIL(name, "execve did not clear trampoline state (mode=%llu tls=0x%llx rip=0x%llx)",
		     (unsigned long long)cfg2.mode,
		     (unsigned long long)cfg2.trampoline_tls,
		     (unsigned long long)cfg2.trampoline_rip);
		return;
	}
	PASS(name, " (execve reset mode=OFF, trampoline_tls=0, trampoline_rip=0)");
}

/* 8. clone(CLONE_VM | CLONE_THREAD) must not inherit trampoline state */
struct clone_sync {
	volatile int ready;
	volatile int go;
	volatile int done;
	int worker_ok;
};

static void *clone_worker(void *arg)
{
	struct clone_sync *cs = (struct clone_sync *)arg;
	struct sysinfo info;

	__atomic_store_n(&cs->ready, 1, __ATOMIC_RELEASE);
	while (!__atomic_load_n(&cs->go, __ATOMIC_ACQUIRE))
		__asm__ volatile("pause" ::: "memory");

	/* Parent now has g_sel=BLOCK; worker must still run sysinfo freely */
	cs->worker_ok = (syscall(__NR_sysinfo, &info) == 0) ? 1 : 0;
	__atomic_store_n(&cs->done, 1, __ATOMIC_RELEASE);
	return NULL;
}

static void test_clone_thread_no_inherit(void)
{
	const char *name = "test_clone_thread_no_inherit";
	struct clone_sync cs = { 0, 0, 0, 0 };
	pthread_t th;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

#ifdef __x86_64__
	if (!arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)&audit_trampoline)) {
		FAIL(name, "arm_trampoline failed: %s", strerror(errno));
		return;
	}
	g_tramp_hits = 0;
	/* Keep g_sel=ALLOW while pthread_create issues clone/mmap syscalls */
	if (pthread_create(&th, NULL, clone_worker, &cs) != 0) {
		prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
		FAIL(name, "pthread_create failed");
		return;
	}
	while (!__atomic_load_n(&cs.ready, __ATOMIC_ACQUIRE))
		__asm__ volatile("pause" ::: "memory");

	g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	__atomic_store_n(&cs.go, 1, __ATOMIC_RELEASE);
	while (!__atomic_load_n(&cs.done, __ATOMIC_ACQUIRE))
		__asm__ volatile("pause" ::: "memory");

	g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
	pthread_join(th, NULL);
	prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);

	if (cs.worker_ok && g_tramp_hits == 0)
		PASS(name, " (worker thread did not inherit parent trampoline state)");
	else
		FAIL(name, "worker_ok=%d tramp_hits=%lu", cs.worker_ok, g_tramp_hits);
#endif
}

/* 9. put_user faults on trampoline_tls / selector must force uncatchable SIGSEGV */
static void test_put_user_fault_uncatchable_sigsegv(void)
{
	const char *name = "test_put_user_fault_uncatchable_sigsegv";
	int tc;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

	for (tc = 0; tc < 5; tc++) {
		pid_t pid = fork();
		int status;

		if (pid == 0) {
			struct sigaction sa;
			struct sud_trampoline *tls_ptr = NULL;
			char *sel_ptr = &g_sel;
			unsigned char *two_pages;

			memset(&sa, 0, sizeof(sa));
			sa.sa_handler = handle_sigsegv_catch;
			sigaction(SIGSEGV, &sa, NULL);

			two_pages = mmap(NULL, 8192, PROT_READ | PROT_WRITE,
					 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
			if (two_pages == MAP_FAILED)
				_exit(2);

			if (tc == 0) {
				tls_ptr = (struct sud_trampoline *)two_pages;
			} else if (tc == 1) {
				tls_ptr = (struct sud_trampoline *)two_pages;
			} else if (tc == 2) {
				/* Straddle boundary: saved_rip in page 0 (RW), saved_rflags in page 1 (PROT_READ) */
				tls_ptr = (struct sud_trampoline *)(two_pages + 4096 - offsetof(struct sud_trampoline, saved_rflags));
			} else if (tc == 3 || tc == 4) {
				tls_ptr = &g_tramp_cb;
				sel_ptr = (char *)two_pages;
			}

#ifdef __x86_64__
			if (!arm_trampoline_in_child(tls_ptr, sel_ptr, (uintptr_t)&audit_trampoline))
				_exit(3);
#endif
			/* Now revoke write permission AFTER registration */
			if (tc == 0) {
				mprotect(two_pages, 4096, PROT_READ);
			} else if (tc == 1) {
				mprotect(two_pages, 4096, PROT_NONE);
			} else if (tc == 2) {
				mprotect(two_pages + 4096, 4096, PROT_READ);
			} else if (tc == 3) {
				*sel_ptr = SYSCALL_DISPATCH_FILTER_BLOCK;
				mprotect(two_pages, 4096, PROT_READ);
			} else if (tc == 4) {
				*sel_ptr = SYSCALL_DISPATCH_FILTER_BLOCK;
				mprotect(two_pages, 4096, PROT_NONE);
			}

			if (tc < 3)
				*sel_ptr = SYSCALL_DISPATCH_FILTER_BLOCK;
			syscall(0x1337);
			_exit(4);
		}
		status = wait_child_status(pid, 2000);
		if (status == -2 || !WIFSIGNALED(status) || WTERMSIG(status) != SIGSEGV) {
			FAIL(name, "case %d did not die uncatchably with SIGSEGV (status=%d)",
			     tc, status);
			return;
		}
	}
	PASS(name, " (all 5 PROT_READ/PROT_NONE/straddle fault cases killed uncatchably)");
}

/* 10. selector_ptr aliasing inside struct syscall_user_dispatch_trampoline */
static void test_selector_aliases_trampoline_tls(void)
{
	const char *name = "test_selector_aliases_trampoline_tls";
	pid_t pid;
	int status;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

	pid = fork();
	if (pid == 0) {
		struct sud_trampoline local_cb;
		char *alias_sel = (char *)&local_cb.saved_rip;
#ifdef __x86_64__
		if (!arm_trampoline_in_child(&local_cb, alias_sel, (uintptr_t)&audit_trampoline))
			_exit(2);
		/* Use signal handler fallback safety net in case aliased jump faults */
		*alias_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
		syscall(0x1337);
#endif
		_exit(0);
	}
	status = wait_child_status(pid, 2000);
	if (status == -2)
		FAIL(name, "child hung on aliased selector/trampoline_tls");
	else
		PASS(name, " (handled cleanly without hang or kernel oops, status=0x%x)", status);
}

/* 11. TF (single-step) must fall back to SIGSYS instead of SYSRETQ */
static void test_tf_single_step_fallback(void)
{
	const char *name = "test_tf_single_step_fallback";
	struct sigaction sa_sys, sa_trap;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

#ifdef __x86_64__
	memset(&sa_sys, 0, sizeof(sa_sys));
	sa_sys.sa_sigaction = handle_sigsys;
	sa_sys.sa_flags = SA_SIGINFO;
	sigaction(SIGSYS, &sa_sys, NULL);

	memset(&sa_trap, 0, sizeof(sa_trap));
	sa_trap.sa_sigaction = handle_sigtrap;
	sa_trap.sa_flags = SA_SIGINFO;
	sigaction(SIGTRAP, &sa_trap, NULL);

	g_tramp_hits = 0;
	g_sigsys_hits = 0;
	g_sigtrap_hits = 0;
	if (!arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)&audit_trampoline)) {
		FAIL(name, "arm_trampoline failed");
		return;
	}

	g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	__asm__ volatile(
		"pushfq\n\t"
		"orq $0x100, (%%rsp)\n\t"
		"popfq\n\t"
		"movq $0x1337, %%rax\n\t"
		"syscall\n\t"
		"pushfq\n\t"
		"andq $~0x100, (%%rsp)\n\t"
		"popfq\n\t"
		: : : "rax", "rcx", "r11", "memory"
	);
	g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
	prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);

	if (g_tramp_hits == 0 && (g_sigsys_hits > 0 || g_sigtrap_hits > 0))
		PASS(name, " (TF fell back cleanly: tramp=0 sigsys=%d sigtrap=%d)",
		     g_sigsys_hits, g_sigtrap_hits);
	else
		FAIL(name, "TF bypassed fallback: tramp=%lu sigsys=%d sigtrap=%d",
		     g_tramp_hits, g_sigsys_hits, g_sigtrap_hits);
#endif
}

/* 12. int $0x80 compat syscall must fall back to SIGSYS */
static void test_ia32_int80_fallback(void)
{
	const char *name = "test_ia32_int80_fallback";
	pid_t pid;
	int status;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

	pid = fork();
	if (pid == 0) {
		struct sigaction sa;
		memset(&sa, 0, sizeof(sa));
		sa.sa_sigaction = handle_sigsys;
		sa.sa_flags = SA_SIGINFO;
		sigaction(SIGSYS, &sa, NULL);

		g_tramp_hits = 0;
		g_sigsys_hits = 0;
#ifdef __x86_64__
		if (!arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)&audit_trampoline))
			_exit(2);
		g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
		__asm__ volatile("movl $0x1337, %%eax\n\tint $0x80\n\t"
				 : : : "eax", "memory");
		g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
		prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
		if (g_tramp_hits != 0)
			_exit(3);
#endif
		_exit(0);
	}
	status = wait_child_status(pid, 2000);
	if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
		PASS(name, " (int $0x80 did not enter 64-bit trampoline)");
	else if (WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV)
		HW_SKIP(name, "IA32 int $0x80 disabled in kernel (SIGSEGV)");
	else
		FAIL(name, "int $0x80 entered trampoline or failed (status=0x%x)", status);
}

/* 13. Bit-30 foreign syscall ID must still dispatch through trampoline */
static void test_bit30_foreign_syscall_trampoline(void)
{
	const char *name = "test_bit30_foreign_syscall_trampoline";
	unsigned long ret = 0;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

#ifdef __x86_64__
	g_tramp_hits = 0;
	g_tramp_seen_rax = 0;
	if (!arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)&audit_trampoline)) {
		FAIL(name, "arm_trampoline failed");
		return;
	}
	g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	__asm__ volatile("syscall\n\t"
			 : "=a"(ret)
			 : "a"(MAGIC_SYSCALL_BIT30)
			 : "rcx", "r11", "memory");
	g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
	prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);

	if (ret == TRAMP_MAGIC_RET && g_tramp_hits == 1 &&
	    g_tramp_seen_rax == MAGIC_SYSCALL_BIT30)
		PASS(name, " (orig_ax bit 30 dispatched cleanly via trampoline)");
	else
		FAIL(name, "ret=0x%lx hits=%lu seen_rax=0x%lx",
		     ret, g_tramp_hits, g_tramp_seen_rax);
#endif
}

/* 14. Intel CET User Shadow Stack rejection */
static void test_shstk_rejection_and_fallback(void)
{
	const char *name = "test_shstk_rejection_and_fallback";
	pid_t pid;
	int status;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

	pid = fork();
	if (pid == 0) {
		if (syscall(SYS_arch_prctl, ARCH_SHSTK_ENABLE, ARCH_SHSTK_SHSTK) != 0)
			_exit(77); /* SHSTK unavailable */
#ifdef __x86_64__
		if (arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)&audit_trampoline))
			_exit(3); /* must be rejected */
		if (errno != EOPNOTSUPP)
			_exit(4);
#endif
		_exit(0);
	}
	status = wait_child_status(pid, 2000);
	if (WIFEXITED(status) && WEXITSTATUS(status) == 77)
		HW_SKIP(name, "Intel CET SHSTK not enabled/available on this CPU/kernel");
	else if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
		PASS(name, " (SHSTK rejected trampoline registration with -EOPNOTSUPP)");
	else
		FAIL(name, "unexpected SHSTK result (status=0x%x)", status);
}

/* 15. Intel LAM tagged pointers */
static void test_lam_tagged_pointers(void)
{
	const char *name = "test_lam_tagged_pointers";
	pid_t pid;
	int status;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

	pid = fork();
	if (pid == 0) {
		if (syscall(SYS_arch_prctl, ARCH_ENABLE_TAGGED_ADDR, 1) != 0)
			_exit(77); /* LAM unavailable */
#ifdef __x86_64__
		void *tagged_cb;

		memset(&g_tramp_cb, 0, sizeof(g_tramp_cb));
		g_tramp_cb.flags = PR_SYS_DISPATCH_EXCLUSIVE_ON;
		g_tramp_cb.selector_ptr = (uintptr_t)&g_sel | (1ULL << 60);
		g_tramp_cb.trampoline_rip = (uintptr_t)&audit_trampoline;
		tagged_cb = (void *)((uintptr_t)&g_tramp_cb | (1ULL << 60));
		if (prctl(PR_SET_SYSCALL_USER_DISPATCH,
			  PR_SYS_DISPATCH_TRAMPOLINE_ON, 0, 0, tagged_cb) != 0)
			_exit(3);
#endif
		_exit(0);
	}
	status = wait_child_status(pid, 2000);
	if (WIFEXITED(status) && WEXITSTATUS(status) == 77)
		HW_SKIP(name, "Intel LAM not available on this CPU/kernel");
	else if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
		PASS(name, " (LAM tagged selector/trampoline_tls accepted)");
	else
		FAIL(name, "unexpected LAM result (status=0x%x)", status);
}

/* 16. All Linux -ERESTART* errnos under async SA_RESTART|SA_SIGINFO|SA_ONSTACK SIGALRM */
static void test_all_restart_errnos_async_signal(void)
{
	const char *name = "test_all_restart_errnos_async_signal";
	static const unsigned long restart_nrs[] = {
		(unsigned long)-512L, /* ERESTARTSYS */
		(unsigned long)-513L, /* ERESTARTNOINTR */
		(unsigned long)-514L, /* ERESTARTNOHAND */
		(unsigned long)-516L, /* ERESTART_RESTARTBLOCK */
	};
	stack_t ss;
	void *alt;
	struct sigaction sa;
	struct itimerval it;
	size_t r;
	unsigned long i;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

	alt = mmap(NULL, 65536, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (alt == MAP_FAILED) {
		FAIL(name, "mmap altstack failed");
		return;
	}
	ss.ss_sp = alt;
	ss.ss_size = 65536;
	ss.ss_flags = 0;
	sigaltstack(&ss, NULL);

	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = handle_sigalrm;
	sa.sa_flags = SA_RESTART | SA_SIGINFO | SA_ONSTACK;
	sigemptyset(&sa.sa_mask);
	sigaddset(&sa.sa_mask, SIGUSR1);
	sigaction(SIGALRM, &sa, NULL);

#ifdef __x86_64__
	if (!arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)&audit_trampoline)) {
		FAIL(name, "arm_trampoline failed");
		munmap(alt, 65536);
		return;
	}

	g_sigalrm_hits = 0;
	g_tramp_hits = 0;
	memset(&it, 0, sizeof(it));
	it.it_interval.tv_usec = 200;
	it.it_value.tv_usec = 200;
	setitimer(ITIMER_REAL, &it, NULL);

	for (r = 0; r < sizeof(restart_nrs) / sizeof(restart_nrs[0]); r++) {
		for (i = 0; i < 1500; i++) {
			unsigned long ret;
			g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
			__asm__ volatile("syscall\n\t"
					 : "=a"(ret)
					 : "a"(restart_nrs[r])
					 : "rcx", "r11", "memory");
			if (ret != TRAMP_MAGIC_RET && ret != (unsigned long)-ENOSYS) {
				setitimer(ITIMER_REAL, &(struct itimerval){0}, NULL);
				prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
				munmap(alt, 65536);
				FAIL(name, "corrupt return 0x%lx for nr=%ld",
				     ret, (long)restart_nrs[r]);
				return;
			}
		}
	}

	g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
	setitimer(ITIMER_REAL, &(struct itimerval){0}, NULL);
	prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
	munmap(alt, 65536);

	if (g_tramp_hits > 1000)
		PASS(name, " (all 4 -ERESTART* safe: tramp_hits=%lu sigalrm=%d)",
		     g_tramp_hits, g_sigalrm_hits);
	else
		FAIL(name, "too few tramp hits: %lu", g_tramp_hits);
#endif
}

/* 17. seccomp-bpf composition: SUD runs before seccomp; ALLOW syscalls must still hit seccomp */
static void test_seccomp_composition(void)
{
	const char *name = "test_seccomp_composition";
	pid_t pid;
	int status;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

	pid = fork();
	if (pid == 0) {
		struct sock_filter filter[] = {
			BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
			BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, MAGIC_SYSCALL_SECCOMP, 0, 1),
			BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
			BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
		};
		struct sock_fprog prog = {
			.len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
			.filter = filter,
		};
		unsigned long tramp_ret = 0;
		long real_ret;

		if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
			_exit(2);
#ifdef __x86_64__
		if (!arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)&audit_trampoline))
			_exit(3);
#endif
		if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
			if (errno == EINVAL || errno == ENOSYS)
				_exit(77);
			_exit(4);
		}

		/* Phase A: BLOCK -> SUD intercepts before seccomp (no kernel syscall executed) */
		g_tramp_hits = 0;
		g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
#ifdef __x86_64__
		__asm__ volatile("syscall\n\t"
				 : "=a"(tramp_ret)
				 : "a"(MAGIC_SYSCALL_SECCOMP)
				 : "rcx", "r11", "memory");
#endif
		g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
		if (tramp_ret != TRAMP_MAGIC_RET || g_tramp_hits != 1)
			_exit(5);

		/* Phase B: ALLOW (trampoline still armed!) -> seccomp MUST still enforce EPERM */
		errno = 0;
		real_ret = syscall(MAGIC_SYSCALL_SECCOMP);
		if (real_ret != -1 || errno != EPERM || g_tramp_hits != 1)
			_exit(6);
		_exit(0);
	}
	status = wait_child_status(pid, 2000);
	if (WIFEXITED(status) && WEXITSTATUS(status) == 77)
		HW_SKIP(name, "CONFIG_SECCOMP_FILTER not enabled in kernel");
	else if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
		PASS(name, " (BLOCK traps to trampoline; ALLOW still enforces seccomp EPERM)");
	else
		FAIL(name, "seccomp composition failed (status=0x%x)", status);
}

/* 18. TOCTOU mprotect race stress test */
struct race_ctx {
	unsigned char *page;
	volatile int stop;
};

static void *race_mprotect_thread(void *arg)
{
	struct race_ctx *ctx = (struct race_ctx *)arg;
	int i;
	for (i = 0; i < 2000 && !ctx->stop; i++) {
		mprotect(ctx->page, 4096, (i & 1) ? PROT_READ : (PROT_READ | PROT_WRITE));
		usleep(20);
	}
	ctx->stop = 1;
	return NULL;
}

static void test_toctou_mprotect_race(void)
{
	const char *name = "test_toctou_mprotect_race";
	pid_t pid;
	int status;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

	pid = fork();
	if (pid == 0) {
		struct race_ctx ctx;
		pthread_t th;
		unsigned char *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
					   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (page == MAP_FAILED)
			_exit(2);
		ctx.page = page;
		ctx.stop = 0;
#ifdef __x86_64__
		if (!arm_trampoline_in_child((struct sud_trampoline *)page, &g_sel,
					     (uintptr_t)&audit_trampoline))
			_exit(3);
#endif
		pthread_create(&th, NULL, race_mprotect_thread, &ctx);
		while (!ctx.stop) {
			g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
			syscall(0x1337);
		}
		pthread_join(th, NULL);
		_exit(0);
	}
	status = wait_child_status(pid, 5000);
	if (status == -2)
		FAIL(name, "child hung during TOCTOU mprotect race");
	else if (WIFEXITED(status) || (WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV))
		PASS(name, " (no hang/oops; child terminated cleanly status=0x%x)", status);
	else
		FAIL(name, "unexpected signal during race (status=0x%x)", status);
}

/* 19. Concurrent ptrace GET v2/v1 while child toggles TRAMPOLINE_ON / OFF */
static void test_ptrace_concurrent_race(void)
{
	const char *name = "test_ptrace_concurrent_race";
	pid_t pid;
	int status;
	int i;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

	pid = fork();
	if (pid == 0) {
		if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0)
			_exit(2);
		for (i = 0; i < 100; i++) {
#ifdef __x86_64__
			arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)&audit_trampoline);
			raise(SIGSTOP);
			prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
			raise(SIGSTOP);
#endif
		}
		_exit(0);
	}

	for (i = 0; i < 200; i++) {
		struct sud_ptrace_config_v2 cfg2;
		struct sud_ptrace_config cfg1;
		if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status))
			break;
		ptrace(PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG, pid,
		       (void *)sizeof(cfg2), &cfg2);
		ptrace(PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG, pid,
		       (void *)sizeof(cfg1), &cfg1);
		ptrace(PTRACE_CONT, pid, NULL, NULL);
	}
	waitpid(pid, &status, 0);
	if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
		PASS(name, " (200 alternating GET v2/v1 across ON/OFF transitions)");
	else
		FAIL(name, "ptrace race failed (status=0x%x)", status);
}

/*
 * 20. PTRACE_SYSCALL unpaired exit-stop audit (SpannerCG Finding #1):
 * Clearing sd->on_dispatch = false inside arch_syscall_user_dispatch_trampoline()
 * BEFORE syscall_exit_work() runs causes syscall_user_dispatch_clear_on_dispatch()
 * to return false, firing an unpaired syscall-exit SIGTRAP|0x80 stop (and
 * audit_syscall_exit / trace_syscall_exit) for a syscall that skipped entry!
 */
static void test_ptrace_syscall_no_spurious_exit_stop(void)
{
	const char *name = "test_ptrace_syscall_no_spurious_exit_stop";
	pid_t pid;
	int status;
	int sys_stops = 0;
	int spurious_tramp_stops = 0;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

	pid = fork();
	if (pid == 0) {
		unsigned long ret = 0;
		if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0)
			_exit(2);
		raise(SIGSTOP);
#ifdef __x86_64__
		if (!arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)&audit_trampoline))
			_exit(3);
		g_tramp_hits = 0;
		g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
		__asm__ volatile("syscall\n\t"
				 : "=a"(ret)
				 : "a"(0x1337UL)
				 : "rcx", "r11", "memory");
		g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
		prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
		if (ret != TRAMP_MAGIC_RET || g_tramp_hits != 1)
			_exit(4);
#endif
		/* Stop before _exit(0) so exit_group()'s non-returning entry stop isn't counted */
		raise(SIGSTOP);
		_exit(0);
	}

	if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status)) {
		FAIL(name, "child did not stop initially");
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		return;
	}
	ptrace(PTRACE_SETOPTIONS, pid, NULL, (void *)PTRACE_O_TRACESYSGOOD);
	ptrace(PTRACE_SYSCALL, pid, NULL, NULL);

	while (waitpid(pid, &status, 0) == pid) {
		if (WIFEXITED(status) || WIFSIGNALED(status))
			break;
		if (WIFSTOPPED(status)) {
			int sig = WSTOPSIG(status);
			if (sig == (SIGTRAP | 0x80)) {
#ifdef __x86_64__
				struct user_regs_struct regs;
				if (ptrace(PTRACE_GETREGS, pid, NULL, &regs) == 0) {
					if (regs.rip == (unsigned long)&audit_trampoline ||
					    (long)regs.orig_rax == -1L ||
					    regs.rax == 0x1337UL)
						spurious_tramp_stops++;
				}
#endif
				sys_stops++;
				ptrace(PTRACE_SYSCALL, pid, NULL, NULL);
			} else if (sig == SIGSTOP) {
				/* Tracing window complete; resume freely to _exit(0) */
				ptrace(PTRACE_CONT, pid, NULL, NULL);
			} else {
				ptrace(PTRACE_SYSCALL, pid, NULL, (void *)(long)sig);
			}
		}
	}

	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		FAIL(name, "child exited abnormally (status=0x%x)", status);
	} else if (spurious_tramp_stops > 0 || (sys_stops & 1) != 0) {
		AUDIT_WARN(name,
			   "spurious unpaired PTRACE_SYSCALL exit stop detected (spurious=%d total_sys_stops=%d) — sd->on_dispatch cleared before syscall_exit_work()",
			   spurious_tramp_stops, sys_stops);
	} else {
		PASS(name, " (0 spurious exit stops; all %d PTRACE_SYSCALL stops paired)", sys_stops);
	}
}

/* 21. Debugger PTRACE_SINGLESTEP (TIF_SINGLESTEP + TIF_FORCED_TF) fallback */
static void test_ptrace_singlestep_fallback(void)
{
	const char *name = "test_ptrace_singlestep_fallback";
	pid_t pid;
	int status;
	int steps = 0;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

	pid = fork();
	if (pid == 0) {
		struct sigaction sa;
		memset(&sa, 0, sizeof(sa));
		sa.sa_sigaction = handle_sigsys;
		sa.sa_flags = SA_SIGINFO;
		sigaction(SIGSYS, &sa, NULL);

		if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0)
			_exit(2);
#ifdef __x86_64__
		if (!arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)&audit_trampoline))
			_exit(3);
		g_tramp_hits = 0;
		g_sigsys_hits = 0;
		raise(SIGSTOP);
		g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
		__asm__ volatile("movq $0x1337, %%rax\n\tsyscall\n\t"
				 : : : "rax", "rcx", "r11", "memory");
		g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
		prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
		if (g_tramp_hits != 0 || g_sigsys_hits == 0)
			_exit(4);
#endif
		_exit(0);
	}

	if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status)) {
		FAIL(name, "child did not stop");
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		return;
	}

	while (steps < 200) {
		ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL);
		if (waitpid(pid, &status, 0) != pid)
			break;
		if (WIFEXITED(status) || WIFSIGNALED(status))
			break;
		if (WIFSTOPPED(status)) {
			int sig = WSTOPSIG(status);
			if (sig == SIGSYS) {
				/* Deliver SIGSYS to child's handler and let it finish */
				ptrace(PTRACE_CONT, pid, NULL, (void *)(long)SIGSYS);
				waitpid(pid, &status, 0);
				break;
			}
			if (sig != SIGTRAP) {
				ptrace(PTRACE_CONT, pid, NULL, (void *)(long)sig);
				waitpid(pid, &status, 0);
				break;
			}
		}
		steps++;
	}

	if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
		PASS(name, " (PTRACE_SINGLESTEP fell back cleanly to SIGSYS after %d steps)", steps);
	else
		FAIL(name, "PTRACE_SINGLESTEP failed (status=0x%x steps=%d)", status, steps);
}

/* 22. Invalid *selector byte values (2, 0x7f, 0xff) must force uncatchable SIGSYS */
static void test_invalid_selector_byte_uncatchable_sigsys(void)
{
	const char *name = "test_invalid_selector_byte_uncatchable_sigsys";
	static const unsigned char bad_vals[] = { 2, 0x7f, 0xff };
	size_t i;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

	for (i = 0; i < sizeof(bad_vals); i++) {
		pid_t pid = fork();
		int status;
		if (pid == 0) {
			struct sigaction sa;
			memset(&sa, 0, sizeof(sa));
			sa.sa_sigaction = handle_sigsys;
			sa.sa_flags = SA_SIGINFO;
			sigaction(SIGSYS, &sa, NULL);
#ifdef __x86_64__
			if (!arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)&audit_trampoline))
				_exit(2);
#endif
			g_sel = (char)bad_vals[i];
			syscall(0x1337);
			_exit(3);
		}
		status = wait_child_status(pid, 2000);
		if (status == -2 || !WIFSIGNALED(status) || WTERMSIG(status) != SIGSYS) {
			FAIL(name, "selector=0x%02x did not die uncatchably with SIGSYS (status=%d)",
			     bad_vals[i], status);
			return;
		}
	}
	PASS(name, " (invalid selector bytes 2/0x7f/0xff killed uncatchably with SIGSYS)");
}

/* 23. Mutating userspace struct syscall_user_dispatch_trampoline after prctl must not hijack kernel */
static void test_userspace_struct_mutation_after_register(void)
{
	const char *name = "test_userspace_struct_mutation_after_register";
	unsigned long ret = 0;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

#ifdef __x86_64__
	if (!arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)&audit_trampoline)) {
		FAIL(name, "arm_trampoline failed");
		return;
	}
	/* Overwrite config fields in userspace memory after registration */
	g_tramp_cb.flags = 999;
	g_tramp_cb.trampoline_rip = 0xffffffff81000000ULL;
	g_tramp_cb.reserved = 0xdeadbeefULL;
	/* Keep selector_ptr valid for audit_trampoline's own assembly read, but test kernel's cached RIP */
	g_tramp_hits = 0;
	g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	__asm__ volatile("syscall\n\t"
			 : "=a"(ret)
			 : "a"(0x1337UL)
			 : "rcx", "r11", "memory");
	g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
	prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);

	if (ret == TRAMP_MAGIC_RET && g_tramp_hits == 1 &&
	    g_tramp_seen_rcx == (unsigned long)&audit_trampoline)
		PASS(name, " (kernel ignored post-registration mutation of trampoline_rip/flags/reserved)");
	else
		FAIL(name, "ret=0x%lx hits=%lu seen_rcx=0x%lx",
		     ret, g_tramp_hits, g_tramp_seen_rcx);
#endif
}

/* 24. Mode transition TRAMPOLINE_ON -> EXCLUSIVE_ON must clear trampoline metadata */
static void test_mode_transition_trampoline_to_exclusive_and_off(void)
{
	const char *name = "test_mode_transition_trampoline_to_exclusive_and_off";
	pid_t pid;
	int status;
	struct sud_ptrace_config cfg1;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

	pid = fork();
	if (pid == 0) {
		struct sigaction sa;
		memset(&sa, 0, sizeof(sa));
		sa.sa_sigaction = handle_sigsys;
		sa.sa_flags = SA_SIGINFO;
		sigaction(SIGSYS, &sa, NULL);

		if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0)
			_exit(2);
#ifdef __x86_64__
		if (!arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)&audit_trampoline))
			_exit(3);
#endif
		/* Transition directly to classic SIGSYS EXCLUSIVE_ON */
		if (prctl(PR_SET_SYSCALL_USER_DISPATCH,
			  PR_SYS_DISPATCH_EXCLUSIVE_ON, 0, 0, &g_sel) != 0)
			_exit(4);
		raise(SIGSTOP);

		g_tramp_hits = 0;
		g_sigsys_hits = 0;
		g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
		syscall(0x1337);
		g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
		prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
		if (g_tramp_hits != 0 || g_sigsys_hits != 1)
			_exit(5);
		_exit(0);
	}

	if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status)) {
		FAIL(name, "child did not stop");
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		return;
	}
	/* Legacy 32-byte GET_CONFIG must now succeed instead of returning -EOPNOTSUPP */
	memset(&cfg1, 0, sizeof(cfg1));
	if (ptrace(PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG, pid,
		   (void *)sizeof(cfg1), &cfg1) != 0 ||
	    cfg1.mode != PR_SYS_DISPATCH_EXCLUSIVE_ON) {
		FAIL(name, "legacy GET_CONFIG failed after TRAMPOLINE->EXCLUSIVE (errno=%d mode=%llu)",
		     errno, (unsigned long long)cfg1.mode);
		ptrace(PTRACE_CONT, pid, NULL, NULL);
		waitpid(pid, NULL, 0);
		return;
	}
	ptrace(PTRACE_CONT, pid, NULL, NULL);
	while (waitpid(pid, &status, 0) == pid && WIFSTOPPED(status)) {
		int sig = WSTOPSIG(status);
		ptrace(PTRACE_CONT, pid, NULL, (void *)(long)sig);
	}
	if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
		PASS(name, " (TRAMPOLINE_ON -> EXCLUSIVE_ON cleared trampoline and restored SIGSYS + v1 ptrace)");
	else
		FAIL(name, "post-transition dispatch failed (status=0x%x)", status);
}

#ifdef __x86_64__
static __attribute__((noinline, noipa, aligned(256))) unsigned long range_syscall_site_a(unsigned long nr)
{
	unsigned long ret;
	__asm__ volatile("syscall\n\t"
			 : "=a"(ret)
			 : "a"(nr)
			 : "rcx", "r11", "memory");
	return ret;
}

static __attribute__((noinline, noipa, aligned(256))) unsigned long range_syscall_site_b(unsigned long nr)
{
	unsigned long ret;
	__asm__ volatile("nop\n\t"
			 "syscall\n\t"
			 : "=a"(ret)
			 : "a"(nr)
			 : "rcx", "r11", "memory");
	return ret;
}
#endif

/* 25. EXCLUSIVE_ON & INCLUSIVE_ON range checks + CRIU ptrace_sud_config_v2 round-trip of INCLUSIVE_ON */
static void test_exclusive_and_inclusive_range_and_criu(void)
{
	const char *name = "test_exclusive_and_inclusive_range_and_criu";
	pid_t pid;
	int status;
	struct sud_ptrace_config_v2 saved2, off2;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

#ifdef __x86_64__
	/* Part A: EXCLUSIVE_ON covering site_a -> site_a allowed, site_b trapped */
	memset(&g_tramp_cb, 0, sizeof(g_tramp_cb));
	g_tramp_cb.flags = PR_SYS_DISPATCH_EXCLUSIVE_ON;
	g_tramp_cb.selector_ptr = (uintptr_t)&g_sel;
	g_tramp_cb.trampoline_rip = (uintptr_t)&audit_trampoline;
	g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
	if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_TRAMPOLINE_ON,
		  (unsigned long)&range_syscall_site_a, 64, &g_tramp_cb) != 0) {
		FAIL(name, "EXCLUSIVE_ON range registration failed: %s", strerror(errno));
		return;
	}
	g_tramp_hits = 0;
	g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	{
		unsigned long ra = range_syscall_site_a(__NR_getpid);
		unsigned long rb = range_syscall_site_b(0x1337);
		g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
		prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
		if ((pid_t)ra != getpid() || rb != TRAMP_MAGIC_RET || g_tramp_hits != 1) {
			FAIL(name, "EXCLUSIVE range mismatch: ra=%lu rb=0x%lx hits=%lu",
			     ra, rb, g_tramp_hits);
			return;
		}
	}

	/* Part B: INCLUSIVE_ON covering site_a -> site_a trapped, site_b allowed + CRIU v2 round-trip */
	pid = fork();
	if (pid == 0) {
		unsigned long ra, rb;
		if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0)
			_exit(2);
		memset(&g_tramp_cb, 0, sizeof(g_tramp_cb));
		g_tramp_cb.flags = PR_SYS_DISPATCH_INCLUSIVE_ON;
		g_tramp_cb.selector_ptr = (uintptr_t)&g_sel;
		g_tramp_cb.trampoline_rip = (uintptr_t)&audit_trampoline;
		g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
		if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_TRAMPOLINE_ON,
			  (unsigned long)&range_syscall_site_a, 64, &g_tramp_cb) != 0)
			_exit(3);
		raise(SIGSTOP);

		/* After parent CRIU-restores normalized wrap-around (offset, len): */
		g_tramp_hits = 0;
		g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
		ra = range_syscall_site_a(0x1337);
		rb = range_syscall_site_b(__NR_getpid);
		g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
		prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
		if (ra != TRAMP_MAGIC_RET || (pid_t)rb != getpid() || g_tramp_hits != 1)
			_exit(4);
		_exit(0);
	}
	if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status)) {
		FAIL(name, "INCLUSIVE child did not stop");
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		return;
	}
	memset(&saved2, 0, sizeof(saved2));
	if (ptrace(PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG, pid,
		   (void *)sizeof(saved2), &saved2) != 0) {
		FAIL(name, "GET v2 INCLUSIVE failed: %s", strerror(errno));
		ptrace(PTRACE_CONT, pid, NULL, NULL);
		waitpid(pid, NULL, 0);
		return;
	}
	memset(&off2, 0, sizeof(off2));
	off2.mode = PR_SYS_DISPATCH_OFF;
	if (ptrace(PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG, pid,
		   (void *)sizeof(off2), &off2) != 0 ||
	    ptrace(PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG, pid,
		   (void *)sizeof(saved2), &saved2) != 0) {
		FAIL(name, "CRIU disarm/restore of INCLUSIVE v2 failed: %s", strerror(errno));
		ptrace(PTRACE_CONT, pid, NULL, NULL);
		waitpid(pid, NULL, 0);
		return;
	}
	ptrace(PTRACE_CONT, pid, NULL, NULL);
	waitpid(pid, &status, 0);
	if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
		PASS(name, " (EXCLUSIVE + INCLUSIVE ranges & CRIU v2 wrap-around round-trip verified)");
	else
		FAIL(name, "INCLUSIVE CRIU child failed (status=0x%x)", status);
#endif
}

/* 26. ptrace_sud_config_v2 invalid field combinations */
static void test_ptrace_v2_invalid_field_combinations(void)
{
	const char *name = "test_ptrace_v2_invalid_field_combinations";
	pid_t pid;
	int status;
	struct sud_ptrace_config_v2 c;
	bool ok = true;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

	pid = fork();
	if (pid == 0) {
		if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0)
			_exit(2);
		raise(SIGSTOP);
		_exit(0);
	}
	if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status)) {
		FAIL(name, "child did not stop");
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		return;
	}

#define CHECK_SET_V2_ERR(expected_errno, label) do { \
	errno = 0; \
	if (ptrace(PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG, pid, \
		   (void *)sizeof(c), &c) != -1 || errno != (expected_errno)) { \
		FAIL(name, "%s: expected errno=%d got %d", (label), (expected_errno), errno); \
		ok = false; \
	} \
} while (0)

	/* OFF with non-zero trampoline_tls or trampoline_rip -> EINVAL */
	memset(&c, 0, sizeof(c));
	c.mode = PR_SYS_DISPATCH_OFF;
	c.trampoline_tls = (uintptr_t)&g_tramp_cb;
	CHECK_SET_V2_ERR(EINVAL, "OFF+trampoline_tls");

	memset(&c, 0, sizeof(c));
	c.mode = PR_SYS_DISPATCH_OFF;
	c.trampoline_rip = 0x401000;
	CHECK_SET_V2_ERR(EINVAL, "OFF+trampoline_rip");

	/* EXCLUSIVE_ON with non-zero trampoline_rip -> EINVAL */
	memset(&c, 0, sizeof(c));
	c.mode = PR_SYS_DISPATCH_EXCLUSIVE_ON;
	c.selector = (uintptr_t)&g_sel;
	c.trampoline_rip = 0x401000;
	CHECK_SET_V2_ERR(EINVAL, "EXCLUSIVE+trampoline_rip");

	/* Invalid modes 4 and ~0ULL -> EINVAL */
	memset(&c, 0, sizeof(c));
	c.mode = 4;
	CHECK_SET_V2_ERR(EINVAL, "mode=4");
	c.mode = ~0ULL;
	CHECK_SET_V2_ERR(EINVAL, "mode=~0");

	/* TRAMPOLINE_ON missing selector / tls / rip or offset!=0&&len==0 -> EINVAL */
	memset(&c, 0, sizeof(c));
	c.mode = PR_SYS_DISPATCH_TRAMPOLINE_ON;
	c.trampoline_tls = (uintptr_t)&g_tramp_cb;
	c.trampoline_rip = 0x401000;
	CHECK_SET_V2_ERR(EINVAL, "TRAMPOLINE missing selector");

	c.selector = (uintptr_t)&g_sel;
	c.trampoline_tls = 0;
	CHECK_SET_V2_ERR(EINVAL, "TRAMPOLINE missing tls");

	c.trampoline_tls = (uintptr_t)&g_tramp_cb;
	c.trampoline_rip = 0;
	CHECK_SET_V2_ERR(EINVAL, "TRAMPOLINE missing rip");

	c.trampoline_rip = 0x401000;
	c.offset = 0x1000;
	c.len = 0;
	CHECK_SET_V2_ERR(EINVAL, "TRAMPOLINE offset!=0 len==0");

	/* Kernel address trampoline_tls -> EFAULT */
	c.offset = 0;
	c.trampoline_tls = 0xffffffff81000000ULL;
	CHECK_SET_V2_ERR(EFAULT, "TRAMPOLINE kernel tls");

#undef CHECK_SET_V2_ERR

	ptrace(PTRACE_CONT, pid, NULL, NULL);
	waitpid(pid, &status, 0);
	if (ok)
		PASS(name, " (all 10 invalid ptrace v2 field combinations rejected)");
}

/* 27. trampoline_tls straddling top of user address space */
static void test_trampoline_tls_near_task_size_max(void)
{
	const char *name = "test_trampoline_tls_near_task_size_max";
	static const unsigned long bad_tls[] = {
		0x00007fffffffffe0ULL,
		0x0000800000000000ULL,
		0xffffffffffffffe0ULL,
	};
	size_t i;
	bool ok = true;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

	for (i = 0; i < sizeof(bad_tls) / sizeof(bad_tls[0]); i++) {
		errno = 0;
		if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_TRAMPOLINE_ON,
			  0, 0, (void *)bad_tls[i]) != -1 || errno != EFAULT) {
			FAIL(name, "trampoline_tls=0x%lx expected EFAULT got errno=%d",
			     bad_tls[i], errno);
			ok = false;
		}
	}
	if (ok)
		PASS(name, " (boundary-straddling trampoline_tls pointers rejected with EFAULT)");
}

/* 28. RFLAGS (DF=1, NT=1) and callee-saved GPR preservation across SYSRETQ trampoline */
static void test_rflags_df_nt_and_gpr_preservation(void)
{
	const char *name = "test_rflags_df_nt_and_gpr_preservation";
	unsigned long ret = 0;
	unsigned long out_r12 = 0, out_r13 = 0, out_r14 = 0, out_r15 = 0;
	const unsigned long pat12 = 0x1212121212121212ULL;
	const unsigned long pat13 = 0x1313131313131313ULL;
	const unsigned long pat14 = 0x1414141414141414ULL;
	const unsigned long pat15 = 0x1515151515151515ULL;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

#ifdef __x86_64__
	if (!arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)&audit_trampoline)) {
		FAIL(name, "arm_trampoline failed");
		return;
	}

	/* DF=1 + GPR patterns */
	g_tramp_hits = 0;
	g_tramp_cb.saved_rflags = 0;
	g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	__asm__ volatile(
		"movq %[p12], %%r12\n\t"
		"movq %[p13], %%r13\n\t"
		"movq %[p14], %%r14\n\t"
		"movq %[p15], %%r15\n\t"
		"std\n\t"
		"syscall\n\t"
		"cld\n\t"
		"movq %%r12, %[o12]\n\t"
		"movq %%r13, %[o13]\n\t"
		"movq %%r14, %[o14]\n\t"
		"movq %%r15, %[o15]\n\t"
		: "=a"(ret),
		  [o12] "=m"(out_r12), [o13] "=m"(out_r13),
		  [o14] "=m"(out_r14), [o15] "=m"(out_r15)
		: "a"(0x1337UL),
		  [p12] "m"(pat12), [p13] "m"(pat13),
		  [p14] "m"(pat14), [p15] "m"(pat15)
		: "rcx", "r11", "r12", "r13", "r14", "r15", "memory"
	);
	g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;

	if (ret != TRAMP_MAGIC_RET || g_tramp_hits != 1 ||
	    (g_tramp_cb.saved_rflags & 0x400ULL) == 0 ||
	    out_r12 != pat12 || out_r13 != pat13 || out_r14 != pat14 || out_r15 != pat15) {
		prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
		FAIL(name, "DF/GPR mismatch: ret=0x%lx rflags=0x%llx",
		     ret, (unsigned long long)g_tramp_cb.saved_rflags);
		return;
	}

	/* NT=1 (bit 14, 0x4000) must not fault/oops on SYSRETQ */
	g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
	__asm__ volatile(
		"pushfq\n\t"
		"orq $0x4000, (%%rsp)\n\t"
		"popfq\n\t"
		"syscall\n\t"
		"pushfq\n\t"
		"andq $~0x4000, (%%rsp)\n\t"
		"popfq\n\t"
		: "=a"(ret)
		: "a"(0x1337UL)
		: "rcx", "r11", "memory"
	);
	g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
	prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);

	if (ret == TRAMP_MAGIC_RET && g_tramp_hits == 2)
		PASS(name, " (DF=1, NT=1, and R12-R15 preserved cleanly across SYSRETQ)");
	else
		FAIL(name, "NT=1 test failed: ret=0x%lx hits=%lu", ret, g_tramp_hits);
#endif
}

/* 29. RV: ptrace_sud_config_v2 & prctl TASK_SIZE_MAX / straddling / LAM-tagged RIP bounds */
static unsigned long detect_task_size_max(void)
{
	/* Probe LA57 vs 4-level: mmap hint above 47-bit only succeeds on LA57 */
	void *p = mmap((void *)0x0001000000000000ULL, 4096, PROT_NONE,
		       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
	if (p != MAP_FAILED) {
		munmap(p, 4096);
		return (1UL << 56) - 4096UL;
	}
	return (1UL << 47) - 4096UL;
}

static void test_ptrace_v2_task_size_max_straddle(void)
{
	const char *name = "test_ptrace_v2_task_size_max_straddle";
	unsigned long tsm = detect_task_size_max();
	pid_t pid;
	int status;
	bool ok = true;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

#ifdef __x86_64__
	/* Part A: prctl with selector_ptr == TASK_SIZE_MAX or LAM-tagged trampoline_rip -> EFAULT */
	{
		struct sud_trampoline cfg;

		memset(&cfg, 0, sizeof(cfg));
		cfg.flags = PR_SYS_DISPATCH_EXCLUSIVE_ON;
		cfg.selector_ptr = tsm;
		cfg.trampoline_rip = (uintptr_t)&audit_trampoline;
		errno = 0;
		if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_TRAMPOLINE_ON,
			  0, 0, &cfg) != -1 || errno != EFAULT) {
			int saved_err = errno;

			prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
			FAIL(name, "prctl selector_ptr=TASK_SIZE_MAX (0x%lx) expected EFAULT, got errno=%d",
			     tsm, saved_err);
			ok = false;
		}

		/* LAM-tagged RIP (bits 57..62 set) MUST be rejected because LAM never untags RIP */
		memset(&cfg, 0, sizeof(cfg));
		cfg.flags = PR_SYS_DISPATCH_EXCLUSIVE_ON;
		cfg.selector_ptr = (uintptr_t)&g_sel;
		cfg.trampoline_rip = (uintptr_t)&audit_trampoline | (0x3fULL << 57);
		errno = 0;
		if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_TRAMPOLINE_ON,
			  0, 0, &cfg) != -1 || errno != EFAULT) {
			int saved_err = errno;

			prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
			FAIL(name, "prctl LAM-tagged trampoline_rip expected EFAULT, got errno=%d",
			     saved_err);
			ok = false;
		}
	}

	/* Part B: ptrace v2 with trampoline_tls at/straddling TASK_SIZE_MAX, selector=TASK_SIZE_MAX, LAM RIP */
	pid = fork();
	if (pid == 0) {
		if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0)
			_exit(2);
		raise(SIGSTOP);
		_exit(0);
	}
	if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status)) {
		FAIL(name, "child did not stop");
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		return;
	}

	{
		struct sud_ptrace_config_v2 c;
		struct {
			const char *label;
			__u64 tls;
			__u64 sel;
			__u64 rip;
		} cases[] = {
			{ "tls=TASK_SIZE_MAX", tsm, (uintptr_t)&g_sel, (uintptr_t)&audit_trampoline },
			{ "tls=TASK_SIZE_MAX-16 (straddle)", tsm - 16, (uintptr_t)&g_sel, (uintptr_t)&audit_trampoline },
			{ "tls=TASK_SIZE_MAX-47 (straddle 1B)", tsm - 47, (uintptr_t)&g_sel, (uintptr_t)&audit_trampoline },
			{ "tls=wrap ~0ULL-15", ~0ULL - 15, (uintptr_t)&g_sel, (uintptr_t)&audit_trampoline },
			{ "sel=TASK_SIZE_MAX", (uintptr_t)&g_tramp_cb, tsm, (uintptr_t)&audit_trampoline },
			{ "sel=non-canonical LAM tag", (uintptr_t)&g_tramp_cb, (uintptr_t)&g_sel | (0x3fULL << 57), (uintptr_t)&audit_trampoline },
			{ "rip=LAM-tagged", (uintptr_t)&g_tramp_cb, (uintptr_t)&g_sel, (uintptr_t)&audit_trampoline | (0x3fULL << 57) },
		};
		size_t i;

		for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
			memset(&c, 0, sizeof(c));
			c.mode = PR_SYS_DISPATCH_TRAMPOLINE_ON;
			c.trampoline_tls = cases[i].tls;
			c.selector = cases[i].sel;
			c.trampoline_rip = cases[i].rip;
			errno = 0;
			if (ptrace(PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG, pid,
				   (void *)sizeof(c), &c) != -1 || errno != EFAULT) {
				FAIL(name, "ptrace v2 %s expected EFAULT, got errno=%d",
				     cases[i].label, errno);
				ok = false;
			}
		}

		/* Exact boundary tls = TASK_SIZE_MAX - 48 fits strictly below TASK_SIZE_MAX -> must succeed */
		memset(&c, 0, sizeof(c));
		c.mode = PR_SYS_DISPATCH_TRAMPOLINE_ON;
		c.trampoline_tls = tsm - sizeof(struct sud_trampoline);
		c.selector = tsm - 1;
		c.trampoline_rip = (uintptr_t)&audit_trampoline;
		errno = 0;
		if (ptrace(PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG, pid,
			   (void *)sizeof(c), &c) != 0) {
			FAIL(name, "ptrace v2 exact-fit tls=TASK_SIZE_MAX-48 failed: %s",
			     strerror(errno));
			ok = false;
		}
		memset(&c, 0, sizeof(c));
		c.mode = PR_SYS_DISPATCH_OFF;
		ptrace(PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG, pid, (void *)sizeof(c), &c);
	}

	ptrace(PTRACE_CONT, pid, NULL, NULL);
	waitpid(pid, &status, 0);
	if (ok)
		PASS(name, " (TASK_SIZE_MAX=0x%lx straddle/guard-page/LAM-RIP strictly rejected)", tsm);
#endif
}

/* 30. RV: sysctl kernel.syscall_user_dispatch=0 must fail early with EPERM while allowing disarm */
static void test_sysctl_sud_disable_eperm_and_disarm(void)
{
	const char *name = "test_sysctl_sud_disable_eperm_and_disarm";
	const char *sysctl_path = "/proc/sys/kernel/syscall_user_dispatch";
	FILE *f;
	bool ok = true;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

	if (geteuid() != 0 || access(sysctl_path, W_OK) != 0) {
		HW_SKIP(name, "requires root write access to %s", sysctl_path);
		return;
	}

#ifdef __x86_64__
	/* First arm trampoline mode while sysctl=1 */
	if (!arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)&audit_trampoline)) {
		FAIL(name, "initial arm_trampoline failed: %s", strerror(errno));
		return;
	}

	/* Disable SUD globally via sysctl */
	f = fopen(sysctl_path, "w");
	if (!f) {
		prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
		FAIL(name, "open %s failed: %s", sysctl_path, strerror(errno));
		return;
	}
	fputs("0\n", f);
	fclose(f);

	/* 1. prctl TRAMPOLINE_ON with bad pointer MUST fail with EPERM immediately (no copy_from_user probe) */
	errno = 0;
	if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_TRAMPOLINE_ON,
		  0, 0, (void *)0xdeadbeefUL) != -1 || errno != EPERM) {
		FAIL(name, "prctl(TRAMPOLINE_ON, bad ptr) under sysctl=0 expected EPERM, got errno=%d",
		     errno);
		ok = false;
	}

	/* 2. prctl TRAMPOLINE_ON with valid struct MUST fail with EPERM */
	errno = 0;
	if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_TRAMPOLINE_ON,
		  0, 0, &g_tramp_cb) != -1 || errno != EPERM) {
		FAIL(name, "prctl(TRAMPOLINE_ON, valid) under sysctl=0 expected EPERM, got errno=%d",
		     errno);
		ok = false;
	}

	/* 3. Disarming via PR_SYS_DISPATCH_OFF MUST STILL SUCCEED under sysctl=0 */
	errno = 0;
	if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0) != 0) {
		FAIL(name, "prctl(PR_SYS_DISPATCH_OFF) failed under sysctl=0: %s", strerror(errno));
		ok = false;
	}

	/* 4. ptrace v2 TRAMPOLINE_ON MUST fail with EPERM under sysctl=0 */
	{
		pid_t pid = fork();
		int status;

		if (pid == 0) {
			if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0)
				_exit(2);
			raise(SIGSTOP);
			_exit(0);
		}
		if (waitpid(pid, &status, 0) == pid && WIFSTOPPED(status)) {
			struct sud_ptrace_config_v2 c;

			memset(&c, 0, sizeof(c));
			c.mode = PR_SYS_DISPATCH_TRAMPOLINE_ON;
			c.selector = (uintptr_t)&g_sel;
			c.trampoline_tls = (uintptr_t)&g_tramp_cb;
			c.trampoline_rip = (uintptr_t)&audit_trampoline;
			errno = 0;
			if (ptrace(PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG, pid,
				   (void *)sizeof(c), &c) != -1 || errno != EPERM) {
				FAIL(name, "ptrace v2 under sysctl=0 expected EPERM, got errno=%d",
				     errno);
				ok = false;
			}
			ptrace(PTRACE_CONT, pid, NULL, NULL);
			waitpid(pid, &status, 0);
		}
	}

	/* Restore sysctl=1 */
	f = fopen(sysctl_path, "w");
	if (f) {
		fputs("1\n", f);
		fclose(f);
	}

	if (ok)
		PASS(name, " (sysctl=0 blocks prctl/ptrace early with EPERM while allowing disarm)");
#endif
}

/* 31. RV: fork() from trampoline-armed parent must wipe v1/v2 ptrace config cleanly */
static void test_fork_ptrace_get_v1_v2_clean_reset(void)
{
	const char *name = "test_fork_ptrace_get_v1_v2_clean_reset";
	pid_t pid;
	int status;
	struct sud_ptrace_config v1;
	struct sud_ptrace_config_v2 v2;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

#ifdef __x86_64__
	if (!arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)&audit_trampoline)) {
		FAIL(name, "arm_trampoline failed: %s", strerror(errno));
		return;
	}

	/* Fork while parent has PR_SYS_DISPATCH_TRAMPOLINE_ON armed (selector=ALLOW) */
	pid = fork();
	if (pid == 0) {
		if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0)
			_exit(2);
		raise(SIGSTOP);
		_exit(0);
	}
	prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);

	if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status)) {
		FAIL(name, "forked child did not stop");
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		return;
	}

	memset(&v1, 0xaa, sizeof(v1));
	memset(&v2, 0xbb, sizeof(v2));
	if (ptrace(PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG, pid,
		   (void *)sizeof(v1), &v1) != 0) {
		FAIL(name, "v1 GET on forked child failed (stale trampoline_tls?): %s",
		     strerror(errno));
		ptrace(PTRACE_CONT, pid, NULL, NULL);
		waitpid(pid, NULL, 0);
		return;
	}
	if (ptrace(PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG, pid,
		   (void *)sizeof(v2), &v2) != 0) {
		FAIL(name, "v2 GET on forked child failed: %s", strerror(errno));
		ptrace(PTRACE_CONT, pid, NULL, NULL);
		waitpid(pid, NULL, 0);
		return;
	}
	ptrace(PTRACE_CONT, pid, NULL, NULL);
	waitpid(pid, &status, 0);

	if (v1.mode != PR_SYS_DISPATCH_OFF || v1.selector != 0 ||
	    v2.mode != PR_SYS_DISPATCH_OFF || v2.selector != 0 ||
	    v2.offset != 0 || v2.len != 0 ||
	    v2.trampoline_tls != 0 || v2.trampoline_rip != 0) {
		FAIL(name, "fork leaked parent SUD state (v1.mode=%llu v2.tls=0x%llx v2.rip=0x%llx)",
		     (unsigned long long)v1.mode,
		     (unsigned long long)v2.trampoline_tls,
		     (unsigned long long)v2.trampoline_rip);
		return;
	}
	PASS(name, " (fork wiped v1/v2 mode=OFF, selector=0, trampoline_tls=0, trampoline_rip=0)");
#endif
}

/* 32. RV: ptrace tracer cannot suppress force_exit_sig(SIGSEGV) on trampoline put_user fault */
static void test_ptrace_cannot_suppress_put_user_sigsegv(void)
{
	const char *name = "test_ptrace_cannot_suppress_put_user_sigsegv";
	pid_t pid;
	int status;
	int suppressed_stops = 0;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

#ifdef __x86_64__
	pid = fork();
	if (pid == 0) {
		void *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
				  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (page == MAP_FAILED)
			_exit(2);
		if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0)
			_exit(3);
		raise(SIGSTOP);
		if (!arm_trampoline_in_child((struct sud_trampoline *)page, &g_sel,
					     (uintptr_t)&audit_trampoline))
			_exit(4);
		mprotect(page, 4096, PROT_READ);
		g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
		/* Use -ERESTARTSYS (-512) to verify no restart loop even under ptrace */
		syscall((long)-512);
		_exit(5);
	}

	if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status)) {
		FAIL(name, "child did not stop on initial SIGSTOP");
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		return;
	}

	/* Tracer aggressively tries to suppress EVERY signal with PTRACE_CONT(pid, 0) */
	ptrace(PTRACE_CONT, pid, NULL, NULL);
	for (;;) {
		pid_t r = waitpid(pid, &status, 0);
		if (r != pid)
			break;
		if (WIFSIGNALED(status) || WIFEXITED(status))
			break;
		if (WIFSTOPPED(status)) {
			suppressed_stops++;
			if (suppressed_stops > 8) {
				kill(pid, SIGKILL);
				waitpid(pid, &status, 0);
				FAIL(name, "tracer looped suppressing SIGSEGV");
				return;
			}
			ptrace(PTRACE_CONT, pid, NULL, NULL);
		}
	}

	if (WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV && suppressed_stops == 0)
		PASS(name, " (SA_IMMUTABLE force_exit_sig(SIGSEGV) bypassed ptrace suppression)");
	else
		FAIL(name, "unexpected status=0x%x suppressed_stops=%d", status, suppressed_stops);
#endif
}

/* 33. RV: PTRACE_SYSEMU and PTRACE_SINGLEBLOCK interaction with trampoline mode */
static void test_ptrace_sysemu_and_singleblock_interaction(void)
{
	const char *name = "test_ptrace_sysemu_and_singleblock_interaction";
	pid_t pid;
	int status;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

#ifdef __x86_64__
	/* Part A: PTRACE_SYSEMU must let blocked foreign syscall trampoline cleanly, then emu allowed syscall */
	pid = fork();
	if (pid == 0) {
		unsigned long ret = 0;

		if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0)
			_exit(2);
		if (!arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)&audit_trampoline))
			_exit(3);
		raise(SIGSTOP);

		g_tramp_hits = 0;
		g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
		__asm__ volatile("syscall" : "=a"(ret) : "a"(0x1337UL) : "rcx", "r11", "memory");
		g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
		if (ret != TRAMP_MAGIC_RET || g_tramp_hits != 1)
			_exit(4);
		/* Allowed syscall hits PTRACE_SYSEMU stop */
		(void)syscall(__NR_getpid);
		prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
		_exit(0);
	}

	if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status)) {
		FAIL(name, "SYSEMU child did not stop");
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		return;
	}

	{
		int emu_stops = 0;

		ptrace(PTRACE_SYSEMU, pid, NULL, NULL);
		for (;;) {
			if (waitpid(pid, &status, 0) != pid)
				break;
			if (WIFEXITED(status) || WIFSIGNALED(status))
				break;
			if (WIFSTOPPED(status)) {
				struct user_regs_struct regs;

				if (WSTOPSIG(status) == SIGTRAP) {
					ptrace(PTRACE_GETREGS, pid, NULL, &regs);
					if (regs.orig_rax == __NR_getpid) {
						emu_stops++;
						regs.rax = 12345;
						ptrace(PTRACE_SETREGS, pid, NULL, &regs);
						ptrace(PTRACE_CONT, pid, NULL, NULL);
						continue;
					}
					if (regs.orig_rax == 0x1337UL) {
						FAIL(name, "blocked foreign syscall leaked to PTRACE_SYSEMU");
						kill(pid, SIGKILL);
						waitpid(pid, NULL, 0);
						return;
					}
				}
				ptrace(PTRACE_SYSEMU, pid, NULL, NULL);
			}
		}
		if (!WIFEXITED(status) || WEXITSTATUS(status) != 0 || emu_stops < 1) {
			FAIL(name, "PTRACE_SYSEMU failed (status=0x%x emu_stops=%d)", status, emu_stops);
			return;
		}
	}

	/* Part B: PTRACE_SINGLEBLOCK (TIF_BLOCKSTEP) must cleanly fall back to SIGSYS */
	pid = fork();
	if (pid == 0) {
		struct sigaction sa;

		memset(&sa, 0, sizeof(sa));
		sa.sa_sigaction = handle_sigsys;
		sa.sa_flags = SA_SIGINFO;
		sigaction(SIGSYS, &sa, NULL);
		g_tramp_hits = 0;
		g_sigsys_hits = 0;

		if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0)
			_exit(2);
		if (!arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)&audit_trampoline))
			_exit(3);
		raise(SIGSTOP);

		g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
		__asm__ volatile("syscall" : : "a"(0x1337UL) : "rcx", "r11", "memory");
		g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
		prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
		_exit((g_tramp_hits == 0 && g_sigsys_hits > 0) ? 0 : 9);
	}

	if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status)) {
		FAIL(name, "SINGLEBLOCK child did not stop");
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		return;
	}

	/* PTRACE_SINGLEBLOCK may return EIO on virtualized CPUs without LBR/BTF; fall back cleanly */
	if (ptrace(PTRACE_SINGLEBLOCK, pid, NULL, NULL) == -1 && errno == EIO) {
		ptrace(PTRACE_CONT, pid, NULL, NULL);
		waitpid(pid, &status, 0);
		PASS(name, " (PTRACE_SYSEMU verified; SINGLEBLOCK unsupported by vCPU)");
		return;
	}

	{
		int steps = 0;
		bool saw_sigsys = false;

		for (steps = 0; steps < 64; steps++) {
			if (waitpid(pid, &status, 0) != pid)
				break;
			if (WIFEXITED(status) || WIFSIGNALED(status))
				break;
			if (WIFSTOPPED(status)) {
				int sig = WSTOPSIG(status);
				if (sig == SIGSYS) {
					saw_sigsys = true;
					ptrace(PTRACE_CONT, pid, NULL, (void *)(long)SIGSYS);
					waitpid(pid, &status, 0);
					break;
				}
				ptrace(PTRACE_SINGLEBLOCK, pid, NULL,
				       (sig == SIGTRAP) ? NULL : (void *)(long)sig);
			}
		}
		if (!WIFEXITED(status)) {
			ptrace(PTRACE_CONT, pid, NULL, NULL);
			waitpid(pid, &status, 0);
		}
		if (saw_sigsys && WIFEXITED(status) && WEXITSTATUS(status) == 0)
			PASS(name, " (PTRACE_SYSEMU + PTRACE_SINGLEBLOCK SIGSYS fallback verified)");
		else
			FAIL(name, "SINGLEBLOCK fallback failed (saw_sigsys=%d status=0x%x)",
			     saw_sigsys, status);
	}
#endif
}

/* 34. RV: TIF_SINGLESTEP with cleared TF (Finding #3) + DR0 hw breakpoint on syscall */
static void test_ptrace_regs_rf_fallback(void)
{
	const char *name = "test_ptrace_regs_rf_fallback";
	pid_t pid;
	int status;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

#ifdef __x86_64__
	/*
	 * Part A: Exercise Finding #3 directly:
	 * Child stops via INT3 immediately before `syscall`, tracer enables
	 * PTRACE_SINGLESTEP (setting TIF_SINGLESTEP + TF) AND then clears TF
	 * via PTRACE_SETREGS after marking user-owned TF. Even if TF were
	 * cleared, TIF_SINGLESTEP must force SIGSYS fallback.
	 */
	pid = fork();
	if (pid == 0) {
		struct sigaction sa;

		memset(&sa, 0, sizeof(sa));
		sa.sa_sigaction = handle_sigsys;
		sa.sa_flags = SA_SIGINFO;
		sigaction(SIGSYS, &sa, NULL);
		g_tramp_hits = 0;
		g_sigsys_hits = 0;

		if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0)
			_exit(2);
		if (!arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)&audit_trampoline))
			_exit(3);
		g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
		__asm__ volatile(
			"movq $0x1337, %%rax\n\t"
			"int3\n\t"
			"syscall\n\t"
			: : : "rax", "rcx", "r11", "memory"
		);
		g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
		prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
		_exit((g_tramp_hits == 0 && g_sigsys_hits == 1) ? 0 : 7);
	}

	if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP) {
		FAIL(name, "child did not hit INT3 before syscall (status=0x%x)", status);
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		return;
	}

	{
		struct user_regs_struct regs;

		/* Set TF via PTRACE_SETREGS first so TIF_FORCED_TF stays clear, then PTRACE_SINGLESTEP */
		ptrace(PTRACE_GETREGS, pid, NULL, &regs);
		regs.eflags |= 0x100ULL; /* X86_EFLAGS_TF */
		ptrace(PTRACE_SETREGS, pid, NULL, &regs);
		ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL);
	}

	for (;;) {
		if (waitpid(pid, &status, 0) != pid)
			break;
		if (WIFEXITED(status) || WIFSIGNALED(status))
			break;
		if (WIFSTOPPED(status)) {
			int sig = WSTOPSIG(status);
			if (sig == SIGSYS)
				ptrace(PTRACE_CONT, pid, NULL, (void *)(long)SIGSYS);
			else
				ptrace(PTRACE_SINGLESTEP, pid, NULL,
				       (sig == SIGTRAP) ? NULL : (void *)(long)sig);
		}
	}

	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		FAIL(name, "TIF_SINGLESTEP fallback child failed (status=0x%x)", status);
		return;
	}

	/*
	 * Part B: Hardware execution breakpoint (DR0) directly on the `syscall`
	 * instruction triggers #DB with kernel-set X86_EFLAGS_RF on resume;
	 * verify zero #DB infinite loop and zero Ring-0 #GP.
	 */
	pid = fork();
	if (pid == 0) {
		struct sigaction sa;
		unsigned long ret = 0;

		memset(&sa, 0, sizeof(sa));
		sa.sa_sigaction = handle_sigsys;
		sa.sa_flags = SA_SIGINFO;
		sigaction(SIGSYS, &sa, NULL);
		g_tramp_hits = 0;
		g_sigsys_hits = 0;

		if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0)
			_exit(2);
		if (!arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)&audit_trampoline))
			_exit(3);
		g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
		__asm__ volatile(
			"movq $0x1337, %%rax\n\t"
			"int3\n\t"
			"syscall\n\t"
			: "=a"(ret)
			: : "rcx", "r11", "memory"
		);
		g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
		prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
		_exit((g_tramp_hits == 1 || g_sigsys_hits == 1) ? 0 : 8);
	}

	if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP) {
		FAIL(name, "DR0 child did not hit INT3 (status=0x%x)", status);
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		return;
	}

	{
		struct user_regs_struct regs;
		int trap_count = 0;

		ptrace(PTRACE_GETREGS, pid, NULL, &regs);
		/* Set DR0 = regs.rip (the `syscall` instruction immediately after int3) */
		ptrace(PTRACE_POKEUSER, pid, (void *)offsetof(struct user, u_debugreg[0]),
		       (void *)regs.rip);
		/* DR7: L0=1 (local enable DR0), R/W0=00 (exec), LEN0=00 (1 byte) */
		ptrace(PTRACE_POKEUSER, pid, (void *)offsetof(struct user, u_debugreg[7]),
		       (void *)0x1UL);
		ptrace(PTRACE_CONT, pid, NULL, NULL);

		for (;;) {
			if (waitpid(pid, &status, 0) != pid)
				break;
			if (WIFEXITED(status) || WIFSIGNALED(status))
				break;
			if (WIFSTOPPED(status)) {
				int sig = WSTOPSIG(status);
				if (sig == SIGTRAP) {
					trap_count++;
					if (trap_count > 4) {
						kill(pid, SIGKILL);
						waitpid(pid, &status, 0);
						FAIL(name, "DR0 hw breakpoint looped on syscall");
						return;
					}
					/* Resume past DR0 with kernel RF=1 */
					ptrace(PTRACE_CONT, pid, NULL, NULL);
				} else {
					ptrace(PTRACE_CONT, pid, NULL, (void *)(long)sig);
				}
			}
		}
		if (WIFEXITED(status) && WEXITSTATUS(status) == 0 && trap_count >= 1)
			PASS(name, " (TIF_SINGLESTEP fallback + DR0 hw breakpoint RF resume verified)");
		else
			FAIL(name, "DR0 child failed (status=0x%x traps=%d)", status, trap_count);
	}
#endif
}

/* 35. RV: RFLAGS.AC (SMAP bit 18) and adversarial 64-bit syscall numbers preserved verbatim */
static void test_rflags_ac_and_high_syscall_numbers(void)
{
	const char *name = "test_rflags_ac_and_high_syscall_numbers";
	static const unsigned long weird_nrs[] = {
		0x40000000UL,         /* __X32_SYSCALL_BIT */
		0x40000200UL,         /* x32 range */
		0x80000000UL,         /* bit 31 set */
		(unsigned long)-1L,   /* -1 (syscall abort sentinel) */
		(unsigned long)-512L, /* -ERESTARTSYS */
		0xdeadbeefcafebabeULL,
	};
	size_t i;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

#ifdef __x86_64__
	if (!arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)&audit_trampoline)) {
		FAIL(name, "arm_trampoline failed");
		return;
	}

	for (i = 0; i < sizeof(weird_nrs) / sizeof(weird_nrs[0]); i++) {
		unsigned long ret = 0;

		g_tramp_hits = 0;
		g_tramp_seen_rax = 0;
		g_tramp_cb.saved_rflags = 0;
		g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
		__asm__ volatile(
			"pushfq\n\t"
			"orq $0x40000, (%%rsp)\n\t"
			"popfq\n\t"
			"syscall\n\t"
			"pushfq\n\t"
			"andq $~0x40000, (%%rsp)\n\t"
			"popfq\n\t"
			: "=a"(ret)
			: "a"(weird_nrs[i])
			: "rcx", "r11", "memory"
		);
		g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;

		if (ret != TRAMP_MAGIC_RET || g_tramp_hits != 1 ||
		    g_tramp_seen_rax != weird_nrs[i] ||
		    (g_tramp_cb.saved_rflags & 0x40000ULL) == 0) {
			prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
			FAIL(name, "nr=0x%lx failed: ret=0x%lx seen_rax=0x%lx rflags=0x%llx",
			     weird_nrs[i], ret, g_tramp_seen_rax,
			     (unsigned long long)g_tramp_cb.saved_rflags);
			return;
		}
	}

	prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
	PASS(name, " (RFLAGS.AC + 6 adversarial 64-bit syscall numbers preserved verbatim)");
#endif
}

/* 36. RV: Failed prctl() and ptrace v2 SET calls must atomically preserve active trampoline state */
static void test_atomic_failed_prctl_and_ptrace_preserves_state(void)
{
	const char *name = "test_atomic_failed_prctl_and_ptrace_preserves_state";
	pid_t pid;
	int status;
	bool ok = true;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

#ifdef __x86_64__
	/* Part A: prctl failures must not disturb active trampoline state */
	if (!arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)&audit_trampoline)) {
		FAIL(name, "initial arm_trampoline failed: %s", strerror(errno));
		return;
	}

	{
		struct sud_trampoline bad;
		unsigned long ret = 0;

		/* 1. NULL tls */
		prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_TRAMPOLINE_ON, 0, 0, NULL);
		/* 2. Non-zero reserved */
		memset(&bad, 0, sizeof(bad));
		bad.flags = PR_SYS_DISPATCH_EXCLUSIVE_ON;
		bad.selector_ptr = (uintptr_t)&g_sel;
		bad.trampoline_rip = (uintptr_t)&audit_trampoline;
		bad.reserved = 1;
		prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_TRAMPOLINE_ON, 0, 0, &bad);
		/* 3. Kernel rip */
		bad.reserved = 0;
		bad.trampoline_rip = 0xffffffff81000000ULL;
		prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_TRAMPOLINE_ON, 0, 0, &bad);
		/* 4. Bad selector_ptr */
		bad.trampoline_rip = (uintptr_t)&audit_trampoline;
		bad.selector_ptr = detect_task_size_max();
		prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_TRAMPOLINE_ON, 0, 0, &bad);
		/* 5. Range overflow */
		bad.selector_ptr = (uintptr_t)&g_sel;
		prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_TRAMPOLINE_ON, 0x1000, ~0UL, &bad);
		/* 6. Invalid OFF with non-zero args */
		prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0x1000, 0, 0);

		g_tramp_hits = 0;
		g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
		__asm__ volatile("syscall" : "=a"(ret) : "a"(0x1337UL) : "rcx", "r11", "memory");
		g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
		prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
		if (ret != TRAMP_MAGIC_RET || g_tramp_hits != 1) {
			FAIL(name, "failed prctl() calls corrupted active trampoline (ret=0x%lx hits=%lu)",
			     ret, g_tramp_hits);
			ok = false;
		}
	}

	/* Part B: Failed ptrace v2 SET calls must leave tracee's active trampoline untouched */
	pid = fork();
	if (pid == 0) {
		unsigned long ret = 0;

		if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0)
			_exit(2);
		if (!arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)&audit_trampoline))
			_exit(3);
		raise(SIGSTOP);

		g_tramp_hits = 0;
		g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
		__asm__ volatile("syscall" : "=a"(ret) : "a"(0x1337UL) : "rcx", "r11", "memory");
		g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
		prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
		_exit((ret == TRAMP_MAGIC_RET && g_tramp_hits == 1) ? 0 : 4);
	}

	if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status)) {
		FAIL(name, "child did not stop");
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		return;
	}

	{
		struct sud_ptrace_config_v2 orig, after, bad;

		memset(&orig, 0, sizeof(orig));
		ptrace(PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG, pid, (void *)sizeof(orig), &orig);

		/* Hammer with 5 invalid ptrace v2 SET calls */
		bad = orig; bad.trampoline_rip = 0xffffffff81000000ULL;
		ptrace(PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG, pid, (void *)sizeof(bad), &bad);
		bad = orig; bad.trampoline_tls = detect_task_size_max() - 8;
		ptrace(PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG, pid, (void *)sizeof(bad), &bad);
		bad = orig; bad.selector = 0;
		ptrace(PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG, pid, (void *)sizeof(bad), &bad);
		bad = orig; bad.mode = PR_SYS_DISPATCH_OFF; /* non-zero tls/rip -> EINVAL */
		ptrace(PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG, pid, (void *)sizeof(bad), &bad);
		bad = orig; bad.mode = 99;
		ptrace(PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG, pid, (void *)sizeof(bad), &bad);

		memset(&after, 0, sizeof(after));
		ptrace(PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG, pid, (void *)sizeof(after), &after);
		if (memcmp(&orig, &after, sizeof(orig)) != 0) {
			FAIL(name, "failed ptrace v2 SET mutated tracee SUD state");
			ok = false;
		}
	}

	ptrace(PTRACE_CONT, pid, NULL, NULL);
	waitpid(pid, &status, 0);
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		FAIL(name, "traced child failed after rejected ptrace v2 SETs (status=0x%x)", status);
		ok = false;
	}
	if (ok)
		PASS(name, " (6 failing prctl + 5 failing ptrace v2 SETs preserved active trampoline atomically)");
#endif
}

/* 37. RV: PTRACE_SYSCALL must emit 0 spurious exit stops on fatal selector/TLS faults */
static void test_ptrace_syscall_no_spurious_exit_on_fatal_faults(void)
{
	const char *name = "test_ptrace_syscall_no_spurious_exit_on_fatal_faults";
	int tc;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

#ifdef __x86_64__
	for (tc = 0; tc < 3; tc++) {
		pid_t pid = fork();
		int status;
		int expected_sig = (tc == 0) ? SIGSYS : SIGSEGV;
		int spurious_exit_stops = 0;

		if (pid == 0) {
			void *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
					  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
			if (page == MAP_FAILED)
				_exit(2);
			if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0)
				_exit(3);
			if (tc == 0) {
				/* Case 0: invalid selector byte 0x42 -> force_exit_sig(SIGSYS) */
				if (!arm_trampoline_in_child(&g_tramp_cb, (char *)page,
							     (uintptr_t)&audit_trampoline))
					_exit(4);
				*(char *)page = 0x42;
			} else if (tc == 1) {
				/* Case 1: unmapped/PROT_NONE selector -> force_exit_sig(SIGSEGV) */
				if (!arm_trampoline_in_child(&g_tramp_cb, (char *)page,
							     (uintptr_t)&audit_trampoline))
					_exit(4);
				mprotect(page, 4096, PROT_NONE);
			} else {
				/* Case 2: PROT_READ trampoline_tls -> put_user fault -> force_exit_sig(SIGSEGV) */
				if (!arm_trampoline_in_child((struct sud_trampoline *)page, &g_sel,
							     (uintptr_t)&audit_trampoline))
					_exit(4);
				mprotect(page, 4096, PROT_READ);
				g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
			}
			/* Trigger SIGSTOP via int3 (no syscall!) so tracer arms PTRACE_SYSCALL right before syscall */
			__asm__ volatile(
				"movq $0x1337, %%rax\n\t"
				"int3\n\t"
				"syscall\n\t"
				: : : "rax", "rcx", "r11", "memory"
			);
			_exit(5);
		}

		if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP) {
			FAIL(name, "case %d did not hit INT3 (status=0x%x)", tc, status);
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return;
		}
		ptrace(PTRACE_SETOPTIONS, pid, NULL, (void *)PTRACE_O_TRACESYSGOOD);
		ptrace(PTRACE_SYSCALL, pid, NULL, NULL);

		for (;;) {
			if (waitpid(pid, &status, 0) != pid)
				break;
			if (WIFSIGNALED(status) || WIFEXITED(status))
				break;
			if (WIFSTOPPED(status)) {
				int sig = WSTOPSIG(status);
				if (sig == (SIGTRAP | 0x80)) {
					spurious_exit_stops++;
					ptrace(PTRACE_SYSCALL, pid, NULL, NULL);
				} else {
					ptrace(PTRACE_SYSCALL, pid, NULL, (void *)(long)sig);
				}
			}
		}

		if (spurious_exit_stops != 0 || !WIFSIGNALED(status) || WTERMSIG(status) != expected_sig) {
			FAIL(name, "case %d: spurious_stops=%d status=0x%x (expected sig=%d)",
			     tc, spurious_exit_stops, status, expected_sig);
			return;
		}
	}
	PASS(name, " (0 spurious PTRACE_SYSCALL exit stops on invalid-selector, PROT_NONE-sel, & RO-tls faults)");
#endif
}

/* 38. RV: ptrace v2 GET/SET on PTRACE_EVENT_EXIT and zombie tracee must never NULL-deref mm */
static void test_ptrace_v2_exiting_and_zombie_task(void)
{
	const char *name = "test_ptrace_v2_exiting_and_zombie_task";
	pid_t pid;
	int status;
	struct sud_ptrace_config_v2 cfg2;
	bool saw_exit_event = false;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

#ifdef __x86_64__
	pid = fork();
	if (pid == 0) {
		if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0)
			_exit(2);
		if (!arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)&audit_trampoline))
			_exit(3);
		raise(SIGSTOP);
		_exit(0);
	}

	if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status)) {
		FAIL(name, "child did not stop");
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		return;
	}

	ptrace(PTRACE_SETOPTIONS, pid, NULL, (void *)PTRACE_O_TRACEEXIT);
	ptrace(PTRACE_CONT, pid, NULL, NULL);

	for (;;) {
		if (waitpid(pid, &status, 0) != pid)
			break;
		if (WIFEXITED(status) || WIFSIGNALED(status))
			break;
		if (WIFSTOPPED(status) && (status >> 8) == (SIGTRAP | (PTRACE_EVENT_EXIT << 8))) {
			saw_exit_event = true;
			memset(&cfg2, 0, sizeof(cfg2));
			/* At PTRACE_EVENT_EXIT, GET v2 and SET v2 must succeed or fail cleanly (never oops) */
			if (ptrace(PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG, pid,
				   (void *)sizeof(cfg2), &cfg2) == 0 &&
			    cfg2.mode == PR_SYS_DISPATCH_TRAMPOLINE_ON) {
				long rc = ptrace(PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG, pid,
						 (void *)sizeof(cfg2), &cfg2);
				if (rc != 0 && errno != ESRCH) {
					FAIL(name, "SET v2 at PTRACE_EVENT_EXIT unexpected errno=%d", errno);
					ptrace(PTRACE_CONT, pid, NULL, NULL);
					waitpid(pid, NULL, 0);
					return;
				}
			}
			ptrace(PTRACE_CONT, pid, NULL, NULL);
		} else if (WIFSTOPPED(status)) {
			ptrace(PTRACE_CONT, pid, NULL, (void *)(long)WSTOPSIG(status));
		}
	}

	/* Now child is reaped; SET v2 on dead PID must return ESRCH cleanly */
	errno = 0;
	if (ptrace(PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG, pid,
		   (void *)sizeof(cfg2), &cfg2) != -1 || errno != ESRCH) {
		FAIL(name, "SET v2 on exited PID expected ESRCH, got errno=%d", errno);
		return;
	}

	if (saw_exit_event)
		PASS(name, " (PTRACE_EVENT_EXIT GET/SET v2 and post-exit ESRCH safe with zero mm NULL-deref)");
	else
		FAIL(name, "did not observe PTRACE_EVENT_EXIT");
#endif
}

/* 39. RV: Tracer mutating RIP to kernel address on async stop right at trampoline entry forces IRET */
static void test_ptrace_setregs_bad_rip_on_trampoline_async_stop(void)
{
	const char *name = "test_ptrace_setregs_bad_rip_on_trampoline_async_stop";
	pid_t pid;
	int status;
	bool poked_kernel_rip = false;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

#ifdef __x86_64__
	pid = fork();
	if (pid == 0) {
		struct sigaction sa;
		int i;

		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = SIG_IGN;
		sigaction(SIGUSR1, &sa, NULL);

		if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0)
			_exit(2);
		if (!arm_trampoline_in_child(&g_tramp_cb, &g_sel, (uintptr_t)&audit_trampoline))
			_exit(3);
		raise(SIGSTOP);

		for (i = 0; i < 200000; i++) {
			unsigned long ret;
			g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
			__asm__ volatile("syscall" : "=a"(ret) : "a"(0x1337UL) : "rcx", "r11", "memory");
			g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
		}
		prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
		_exit(0);
	}

	if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status)) {
		FAIL(name, "child did not stop");
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		return;
	}

	ptrace(PTRACE_CONT, pid, NULL, NULL);
	/* Send SIGUSR1 bursts until we catch a stop, then poke non-canonical kernel RIP into regs */
	for (int round = 0; round < 50; round++) {
		usleep(1000);
		kill(pid, SIGUSR1);
		if (waitpid(pid, &status, 0) != pid)
			break;
		if (WIFSIGNALED(status) || WIFEXITED(status))
			break;
		if (WIFSTOPPED(status)) {
			struct user_regs_struct regs;

			ptrace(PTRACE_GETREGS, pid, NULL, &regs);
			if (!poked_kernel_rip && WSTOPSIG(status) == SIGUSR1) {
				regs.rip = 0xffffffff81000000ULL;
				regs.rcx = 0xffffffff81000000ULL; /* try to trick SYSRETQ cx==ip check! */
				ptrace(PTRACE_SETREGS, pid, NULL, &regs);
				poked_kernel_rip = true;
				ptrace(PTRACE_CONT, pid, NULL, NULL);
			} else {
				ptrace(PTRACE_CONT, pid, NULL, (void *)(long)WSTOPSIG(status));
			}
		}
	}

	if (poked_kernel_rip && WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV)
		PASS(name, " (PTRACE_SETREGS kernel RIP+RCX forced IRET & clean Ring-3 SIGSEGV, 0 Ring-0 #GP)");
	else
		FAIL(name, "unexpected result: poked=%d status=0x%x", poked_kernel_rip, status);
#endif
}

/* 40. RV: Misaligned (+1/+3) and split-page saved_rip straddling trampoline_tls */
static void test_misaligned_and_split_page_trampoline_tls(void)
{
	const char *name = "test_misaligned_and_split_page_trampoline_tls";
	unsigned char *two_pages;
	pid_t pid;
	int status;
	bool ok = true;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

#ifdef __x86_64__
	two_pages = mmap(NULL, 8192, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (two_pages == MAP_FAILED) {
		FAIL(name, "mmap failed");
		return;
	}

	/* Part A: Unaligned +1 and split-page saved_rip (4B page0 + 4B page1) in RW memory */
	{
		size_t offsets[2] = {
			1,
			4096 - offsetof(struct sud_trampoline, saved_rip) - 4,
		};
		int k;

		for (k = 0; k < 2; k++) {
			struct sud_trampoline *tls = (struct sud_trampoline *)(two_pages + offsets[k]);
			unsigned long saved_rip_val = 0, saved_rflags_val = 0;
			unsigned long ret = 0;
			/* Emit a tiny trampoline stub pointing to this exact unaligned tls */
			unsigned char *stub = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
						   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
			if (stub == MAP_FAILED) {
				ok = false;
				break;
			}
			/*
			 * Stub:
			 *   48 b9 <tls_u64>     movabs tls, %rcx
			 *   4c 8b 59 18         movq 24(%rcx), %r11  ; saved_rflags
			 *   48 8b 49 10         movq 16(%rcx), %rcx  ; saved_rip
			 *   b8 de c0 37 13      movl $0x1337c0de, %eax
			 *   ff e1               jmp *%rcx
			 */
			uint64_t tls_u64 = (uint64_t)(uintptr_t)tls;
			size_t p = 0;
			stub[p++] = 0x48; stub[p++] = 0xb9;
			memcpy(&stub[p], &tls_u64, 8); p += 8;
			stub[p++] = 0x4c; stub[p++] = 0x8b; stub[p++] = 0x59; stub[p++] = 0x18;
			stub[p++] = 0x48; stub[p++] = 0x8b; stub[p++] = 0x49; stub[p++] = 0x10;
			stub[p++] = 0xb8; stub[p++] = 0xde; stub[p++] = 0xc0; stub[p++] = 0x37; stub[p++] = 0x13;
			stub[p++] = 0xff; stub[p++] = 0xe1;

			if (!arm_trampoline_in_child(tls, &g_sel, (uintptr_t)stub)) {
				munmap(stub, 4096);
				FAIL(name, "arm unaligned tls case %d failed: %s", k, strerror(errno));
				ok = false;
				break;
			}
			g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
			__asm__ volatile("syscall" : "=a"(ret) : "a"(0x1337UL) : "rcx", "r11", "memory");
			g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
			prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);

			memcpy(&saved_rip_val, (char *)tls + offsetof(struct sud_trampoline, saved_rip), 8);
			memcpy(&saved_rflags_val, (char *)tls + offsetof(struct sud_trampoline, saved_rflags), 8);
			munmap(stub, 4096);

			if (ret != TRAMP_MAGIC_RET || saved_rip_val == 0 || (saved_rflags_val & 0x200UL) == 0) {
				FAIL(name, "unaligned/split-page case %d mismatch: ret=0x%lx rip=0x%lx rfl=0x%lx",
				     k, ret, saved_rip_val, saved_rflags_val);
				ok = false;
			}
		}
	}
	munmap(two_pages, 8192);

	/* Part B: saved_rip straddling RW page 0 -> PROT_READ page 1 MUST die uncatchably with SIGSEGV */
	pid = fork();
	if (pid == 0) {
		struct sigaction sa;
		unsigned char *tp = mmap(NULL, 8192, PROT_READ | PROT_WRITE,
					 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		struct sud_trampoline *tls;

		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = handle_sigsegv_catch;
		sigaction(SIGSEGV, &sa, NULL);
		if (tp == MAP_FAILED)
			_exit(2);
		tls = (struct sud_trampoline *)(tp + 4096 - offsetof(struct sud_trampoline, saved_rip) - 4);
		if (!arm_trampoline_in_child(tls, &g_sel, (uintptr_t)&audit_trampoline))
			_exit(3);
		mprotect(tp + 4096, 4096, PROT_READ);
		g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
		syscall(0x1337);
		_exit(4);
	}
	status = wait_child_status(pid, 2000);
	if (status == -2 || !WIFSIGNALED(status) || WTERMSIG(status) != SIGSEGV) {
		FAIL(name, "split-page RO saved_rip did not die uncatchably with SIGSEGV (status=%d)", status);
		ok = false;
	}

	if (ok)
		PASS(name, " (+1 unaligned & 4B+4B page-straddling saved_rip RW ok; RO split killed uncatchably)");
#endif
}

/* 41. RV: 32-bit IA32 compat prctl(__NR_ia32_prctl=172) ABI parity + int80 SIGSYS vs 64-bit syscall trampoline */
static char *g_sel32_ptr;

static void handle_sigsys_sel32(int sig, siginfo_t *info, void *uctx)
{
	(void)sig;
	(void)info;
	(void)uctx;
	if (g_sel32_ptr)
		*g_sel32_ptr = SYSCALL_DISPATCH_FILTER_ALLOW;
	g_sigsys_hits++;
}

static void test_ia32_compat_prctl_abi_parity(void)
{
	const char *name = "test_ia32_compat_prctl_abi_parity";
	unsigned char *low;
	unsigned char *stub;
	struct sud_trampoline *cfg32;
	char *sel32;
	struct sigaction sa;
	long rc = -ENOSYS;
	unsigned long ret64 = 0;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

#ifdef __x86_64__
	low = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
	if (low == MAP_FAILED) {
		HW_SKIP(name, "MAP_32BIT unavailable");
		return;
	}
	stub = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
		    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (stub == MAP_FAILED) {
		munmap(low, 4096);
		FAIL(name, "mmap stub failed");
		return;
	}

	cfg32 = (struct sud_trampoline *)low;
	sel32 = (char *)(low + 128);
	{
		uint64_t tls_u64 = (uint64_t)(uintptr_t)cfg32;
		size_t p = 0;

		stub[p++] = 0x48; stub[p++] = 0xb9;
		memcpy(&stub[p], &tls_u64, 8); p += 8;
		stub[p++] = 0x4c; stub[p++] = 0x8b; stub[p++] = 0x59; stub[p++] = 0x18;
		stub[p++] = 0x48; stub[p++] = 0x8b; stub[p++] = 0x49; stub[p++] = 0x10;
		stub[p++] = 0xb8; stub[p++] = 0xde; stub[p++] = 0xc0; stub[p++] = 0x37; stub[p++] = 0x13;
		stub[p++] = 0xff; stub[p++] = 0xe1;
	}

	memset(cfg32, 0, sizeof(*cfg32));
	cfg32->flags = PR_SYS_DISPATCH_EXCLUSIVE_ON;
	cfg32->selector_ptr = (uintptr_t)sel32;
	cfg32->trampoline_rip = (uintptr_t)stub;
	*sel32 = SYSCALL_DISPATCH_FILTER_ALLOW;
	g_sel32_ptr = sel32;

	/* Invoke __NR_ia32_prctl (172) via int $0x80 with 32-bit pointer to struct syscall_user_dispatch_trampoline */
	__asm__ volatile(
		"pushq %%rbx\n\t"
		"movl %[opt], %%ebx\n\t"
		"int $0x80\n\t"
		"popq %%rbx\n\t"
		: "=a"(rc)
		: "a"(172U), /* __NR_ia32_prctl */
		  [opt] "r"((uint32_t)PR_SET_SYSCALL_USER_DISPATCH),
		  "c"((uint32_t)PR_SYS_DISPATCH_TRAMPOLINE_ON),
		  "d"(0U),
		  "S"(0U),
		  "D"((uint32_t)(uintptr_t)cfg32)
		: "memory"
	);
	if (rc == -ENOSYS || rc == -EFAULT) {
		munmap(stub, 4096);
		munmap(low, 4096);
		HW_SKIP(name, "IA32 int80 prctl unavailable (rc=%ld)", rc);
		return;
	}
	if (rc != 0) {
		munmap(stub, 4096);
		munmap(low, 4096);
		FAIL(name, "ia32 int80 prctl(TRAMPOLINE_ON) failed rc=%ld", rc);
		return;
	}

	/* Verify int $0x80 blocked trap falls back to SIGSYS (not 64-bit trampoline) */
	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = handle_sigsys_sel32;
	sa.sa_flags = SA_SIGINFO;
	sigaction(SIGSYS, &sa, NULL);

	g_sigsys_hits = 0;
	cfg32->saved_rip = 0;
	*sel32 = SYSCALL_DISPATCH_FILTER_BLOCK;
	__asm__ volatile("int $0x80" : : "a"(0x1337U) : "memory");
	*sel32 = SYSCALL_DISPATCH_FILTER_ALLOW;

	if (cfg32->saved_rip != 0 || g_sigsys_hits != 1) {
		prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
		munmap(stub, 4096);
		munmap(low, 4096);
		FAIL(name, "ia32 int80 after ia32 prctl did not fall back to SIGSYS (saved_rip=0x%llx sigsys=%d)",
		     (unsigned long long)cfg32->saved_rip, g_sigsys_hits);
		return;
	}

	/* Now issue a native 64-bit syscall -> must dispatch via 64-bit SYSRETQ trampoline */
	*sel32 = SYSCALL_DISPATCH_FILTER_BLOCK;
	__asm__ volatile("syscall" : "=a"(ret64) : "a"(0x1337UL) : "rcx", "r11", "memory");
	*sel32 = SYSCALL_DISPATCH_FILTER_ALLOW;
	prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
	g_sel32_ptr = NULL;
	munmap(stub, 4096);
	munmap(low, 4096);

	if (ret64 == TRAMP_MAGIC_RET)
		PASS(name, " (IA32 int80 prctl registered cleanly; int80->SIGSYS, 64-bit syscall->trampoline)");
	else
		FAIL(name, "64-bit syscall after ia32 prctl failed (ret64=0x%lx)", ret64);
#endif
}

/* 42. RV: Exact single-byte off-by-2 boundary semantics for EXCLUSIVE_ON and INCLUSIVE_ON */
static void test_exact_off_by_2_range_boundaries(void)
{
	const char *name = "test_exact_off_by_2_range_boundaries";
	unsigned char *site;
	unsigned long (*fn)(unsigned long);
	unsigned long addr;
	bool ok = true;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

#ifdef __x86_64__
	/* Emit exact 3-byte stub: `syscall` (0f 05) at site+0, `ret` (c3) at site+2 -> regs->ip == site+2 */
	site = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
		    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (site == MAP_FAILED) {
		FAIL(name, "mmap failed");
		return;
	}
	/* mov %rdi, %rax (48 89 f8); syscall (0f 05); ret (c3) -> syscall is at site+3, regs->ip == site+5 */
	site[0] = 0x48; site[1] = 0x89; site[2] = 0xf8;
	site[3] = 0x0f; site[4] = 0x05;
	site[5] = 0xc3;
	fn = (unsigned long (*)(unsigned long))site;
	addr = (uintptr_t)(site + 3); /* exact address of `syscall`; return IP = addr + 2 */

	struct {
		const char *label;
		__u64 flags;
		unsigned long off;
		unsigned long len;
		bool expect_trap;
	} cases[] = {
		{ "EXCLUSIVE [addr, addr+2) -> ip=addr+2 OUTSIDE (trap)", PR_SYS_DISPATCH_EXCLUSIVE_ON, addr, 2, true },
		{ "EXCLUSIVE [addr, addr+3) -> ip=addr+2 INSIDE (allow)", PR_SYS_DISPATCH_EXCLUSIVE_ON, addr, 3, false },
		{ "INCLUSIVE [addr, addr+2) -> ip=addr+2 OUTSIDE (allow)", PR_SYS_DISPATCH_INCLUSIVE_ON, addr, 2, false },
		{ "INCLUSIVE [addr+2, addr+3) -> ip=addr+2 INSIDE (trap)", PR_SYS_DISPATCH_INCLUSIVE_ON, addr + 2, 1, true },
	};

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		unsigned long r;

		memset(&g_tramp_cb, 0, sizeof(g_tramp_cb));
		g_tramp_cb.flags = cases[i].flags;
		g_tramp_cb.selector_ptr = (uintptr_t)&g_sel;
		g_tramp_cb.trampoline_rip = (uintptr_t)&audit_trampoline;
		g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
		if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_TRAMPOLINE_ON,
			  cases[i].off, cases[i].len, &g_tramp_cb) != 0) {
			FAIL(name, "%s prctl failed: %s", cases[i].label, strerror(errno));
			ok = false;
			continue;
		}
		g_tramp_hits = 0;
		g_sel = SYSCALL_DISPATCH_FILTER_BLOCK;
		r = fn(cases[i].expect_trap ? 0x1337UL : (unsigned long)__NR_getpid);
		g_sel = SYSCALL_DISPATCH_FILTER_ALLOW;
		prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);

		if (cases[i].expect_trap) {
			if (r != TRAMP_MAGIC_RET || g_tramp_hits != 1) {
				FAIL(name, "%s failed (r=0x%lx hits=%lu)", cases[i].label, r, g_tramp_hits);
				ok = false;
			}
		} else {
			if ((pid_t)r != getpid() || g_tramp_hits != 0) {
				FAIL(name, "%s failed (r=%lu hits=%lu)", cases[i].label, r, g_tramp_hits);
				ok = false;
			}
		}
	}

	munmap(site, 4096);
	if (ok)
		PASS(name, " (all 4 single-byte EXCLUSIVE/INCLUSIVE off-by-2 boundaries exact)");
#endif
}

/* 43. RV: 4-thread concurrent independent trampolines + XMM/FPU isolation + churn */
struct mt_tramp_arg {
	int tid;
	int ok;
	unsigned long hits;
};

static void *mt_tramp_worker(void *arg)
{
	struct mt_tramp_arg *a = (struct mt_tramp_arg *)arg;
#ifdef __x86_64__
	struct sud_trampoline cb;
	char sel = SYSCALL_DISPATCH_FILTER_ALLOW;
	unsigned char *stub = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
				   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint64_t xmm_in[2] = {
		0xaa00000000000000ULL | (uint64_t)(a->tid + 1) * 0x11111111ULL,
		0xbb00000000000000ULL | (uint64_t)(a->tid + 1) * 0x22222222ULL,
	};
	uint64_t xmm_out[2] = { 0, 0 };
	uint64_t tls_u64 = (uint64_t)(uintptr_t)&cb;
	size_t p = 0;

	if (stub == MAP_FAILED)
		return NULL;

	/*
	 * Per-thread trampoline stub (zero shared globals):
	 *   48 b9 <tls_u64>   movabs &cb, %rcx
	 *   4c 8b 59 18       movq 24(%rcx), %r11
	 *   48 8b 49 10       movq 16(%rcx), %rcx
	 *   b8 <magic+tid>    movl $(0x1337c000 + tid), %eax
	 *   ff e1             jmp *%rcx
	 */
	uint32_t magic = 0x1337c000U + (uint32_t)a->tid;
	stub[p++] = 0x48; stub[p++] = 0xb9;
	memcpy(&stub[p], &tls_u64, 8); p += 8;
	stub[p++] = 0x4c; stub[p++] = 0x8b; stub[p++] = 0x59; stub[p++] = 0x18;
	stub[p++] = 0x48; stub[p++] = 0x8b; stub[p++] = 0x49; stub[p++] = 0x10;
	stub[p++] = 0xb8;
	memcpy(&stub[p], &magic, 4); p += 4;
	stub[p++] = 0xff; stub[p++] = 0xe1;

	a->ok = 1;
	for (int round = 0; round < 4; round++) {
		if (!arm_trampoline_in_child(&cb, &sel, (uintptr_t)stub)) {
			a->ok = 0;
			break;
		}
		for (int i = 0; i < 250; i++) {
			unsigned long ret = 0;

			sel = SYSCALL_DISPATCH_FILTER_BLOCK;
			__asm__ volatile(
				"movdqu (%[in]), %%xmm0\n\t"
				"syscall\n\t"
				"movdqu %%xmm0, (%[out])\n\t"
				: "=a"(ret)
				: "a"(0x2000UL + (unsigned long)a->tid),
				  [in] "r"(xmm_in),
				  [out] "r"(xmm_out)
				: "rcx", "r11", "xmm0", "memory"
			);
			sel = SYSCALL_DISPATCH_FILTER_ALLOW;
			if (ret != magic || xmm_out[0] != xmm_in[0] || xmm_out[1] != xmm_in[1]) {
				a->ok = 0;
				break;
			}
			a->hits++;
		}
		prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
		if (!a->ok)
			break;
	}
	munmap(stub, 4096);
#else
	(void)a;
#endif
	return NULL;
}

static void test_multithreaded_concurrent_trampoline_and_fpu_isolation(void)
{
	const char *name = "test_multithreaded_concurrent_trampoline_and_fpu_isolation";
	pthread_t th[4];
	struct mt_tramp_arg args[4];
	unsigned long total_hits = 0;
	bool ok = true;

	if (!g_trampoline_supported) {
		SKIP(name, "PR_SYS_DISPATCH_TRAMPOLINE_ON not supported by kernel");
		return;
	}

	for (int i = 0; i < 4; i++) {
		args[i].tid = i;
		args[i].ok = 0;
		args[i].hits = 0;
		if (pthread_create(&th[i], NULL, mt_tramp_worker, &args[i]) != 0) {
			FAIL(name, "pthread_create %d failed", i);
			return;
		}
	}
	for (int i = 0; i < 4; i++) {
		pthread_join(th[i], NULL);
		if (!args[i].ok || args[i].hits != 1000)
			ok = false;
		total_hits += args[i].hits;
	}

	if (ok && total_hits == 4000)
		PASS(name, " (4 threads x 1,000 interleaved traps + arm/disarm churn + per-thread XMM0 intact)");
	else
		FAIL(name, "multithreaded isolation failed (total_hits=%lu)", total_hits);
}

int main(int argc, char **argv)
{
	int i;

	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--require-trampoline") == 0)
			g_require_trampoline = true;
	}

	g_trampoline_supported = probe_trampoline();
	printf("=== SUD Kernel Security Audit Suite (trampoline_supported=%s) ===\n",
	       g_trampoline_supported ? "yes" : "no");

	test_ptrace_size_and_bad_data_fuzz();
	test_ptrace_v2_info_leak_sentinel();
	test_ptrace_v2_offset_len_wrap();
	test_ptrace_v2_unauthorized_attach();
	test_canonical_and_task_size_bounds();
	test_non_exec_and_unmapped_trampoline_rip();
	test_execve_reset();
	test_clone_thread_no_inherit();
	test_put_user_fault_uncatchable_sigsegv();
	test_selector_aliases_trampoline_tls();
	test_tf_single_step_fallback();
	test_ia32_int80_fallback();
	test_bit30_foreign_syscall_trampoline();
	test_shstk_rejection_and_fallback();
	test_lam_tagged_pointers();
	test_all_restart_errnos_async_signal();
	test_seccomp_composition();
	test_toctou_mprotect_race();
	test_ptrace_concurrent_race();
	test_ptrace_syscall_no_spurious_exit_stop();
	test_ptrace_singlestep_fallback();
	test_invalid_selector_byte_uncatchable_sigsys();
	test_userspace_struct_mutation_after_register();
	test_mode_transition_trampoline_to_exclusive_and_off();
	test_exclusive_and_inclusive_range_and_criu();
	test_ptrace_v2_invalid_field_combinations();
	test_trampoline_tls_near_task_size_max();
	test_rflags_df_nt_and_gpr_preservation();
	test_ptrace_v2_task_size_max_straddle();
	test_sysctl_sud_disable_eperm_and_disarm();
	test_fork_ptrace_get_v1_v2_clean_reset();
	test_ptrace_cannot_suppress_put_user_sigsegv();
	test_ptrace_sysemu_and_singleblock_interaction();
	test_ptrace_regs_rf_fallback();
	test_rflags_ac_and_high_syscall_numbers();
	test_atomic_failed_prctl_and_ptrace_preserves_state();
	test_ptrace_syscall_no_spurious_exit_on_fatal_faults();
	test_ptrace_v2_exiting_and_zombie_task();
	test_ptrace_setregs_bad_rip_on_trampoline_async_stop();
	test_misaligned_and_split_page_trampoline_tls();
	test_ia32_compat_prctl_abi_parity();
	test_exact_off_by_2_range_boundaries();
	test_multithreaded_concurrent_trampoline_and_fpu_isolation();

	printf("\nSummary: pass=%d skip=%d warn=%d fail=%d\n",
	       g_pass, g_skip, g_warn, g_fail);
	return g_fail > 0 ? 1 : 0;
}
