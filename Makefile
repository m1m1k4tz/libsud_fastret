CC      ?= gcc
CFLAGS  := -O3 -march=native -mgeneral-regs-only -Wall -Wextra -Werror -fPIC -fno-stack-protector
LDFLAGS := -shared -ldl -Wl,-z,relro,-z,now
TEST_CFLAGS := -O2 -Wall -Wextra -Werror

all: libsud_fastret.so bench_sud test_correctness test_kernel_security test_userspace_security

libsud_fastret.so: src/sud_fastret.c src/pe_ssn.c src/trampoline_x86_64.S
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

bench_sud: tests/bench_sud.c
	$(CC) -O3 -Wall -Wextra -Werror $< -o $@ -ldl

test_correctness: tests/test_correctness.c tests/probe_x86_64.S
	$(CC) $(TEST_CFLAGS) $^ -o $@ -ldl -pthread

test_kernel_security: tests/test_kernel_security.c
	$(CC) $(TEST_CFLAGS) $< -o $@ -pthread

test_userspace_security: tests/test_userspace_security.c
	$(CC) $(TEST_CFLAGS) $< -o $@ -ldl -pthread

test: libsud_fastret.so test_correctness
	./test_correctness
	LD_PRELOAD=./libsud_fastret.so ./test_correctness --expect-fastret

test-security: libsud_fastret.so test_kernel_security test_userspace_security
	LD_PRELOAD=./libsud_fastret.so ./test_userspace_security
	./test_kernel_security

verify: libsud_fastret.so test_correctness test_kernel_security test_userspace_security
	bash tests/verify_e2e.sh

verify-kernel: all
	bash tests/verify_kernel_e2e.sh

bench: libsud_fastret.so bench_sud
	@echo "=== 1. Baseline: Stock Wine-style SUD (SIGSYS + rt_sigreturn) ==="
	./bench_sud 500000
	@echo ""
	@echo "=== 2. Stage 1 Fast-Return: LD_PRELOAD=./libsud_fastret.so (Zero rt_sigreturn) ==="
	SUD_FASTRET_STATS=1 LD_PRELOAD=./libsud_fastret.so ./bench_sud 500000
	@echo ""
	@echo "=== 3. Stage 2 Trampoline: __wine_sud_kernel_trampoline (User-Space Floor, Zero SIGSYS/xsave) ==="
	SUD_FASTRET_STATS=1 LD_PRELOAD=./libsud_fastret.so ./bench_sud --stage2 500000

clean:
	rm -f libsud_fastret.so bench_sud test_correctness test_kernel_security test_userspace_security

.PHONY: all test test-security verify verify-kernel bench clean
