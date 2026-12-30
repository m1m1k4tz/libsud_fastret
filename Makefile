CC      ?= gcc
CLANG   ?= clang
USE_CCACHE ?= 1
ifeq ($(USE_CCACHE),1)
CCACHE  := $(shell command -v ccache 2>/dev/null)
ifneq ($(CCACHE),)
ifeq ($(findstring ccache,$(CC)),)
CC      := $(CCACHE) $(CC)
endif
endif
endif
CFLAGS  := -O3 -march=native -mgeneral-regs-only -Wall -Wextra -Werror -fPIC -fno-stack-protector
LDFLAGS := -shared -ldl -Wl,-z,relro,-z,now
TEST_CFLAGS := -O2 -Wall -Wextra -Werror
TOOL_CFLAGS := -O2 -Wall -Wextra -Werror

BPFTOOL ?= $(shell if bpftool version >/dev/null 2>&1; then command -v bpftool; \
                   else ls -1 /usr/lib/linux-tools/*/bpftool 2>/dev/null | head -n1; fi)
BTF_VMLINUX ?= $(shell if [ -r /sys/kernel/btf/vmlinux ]; then echo /sys/kernel/btf/vmlinux; \
                       elif [ -r /tmp/kbuild-x86_64/vmlinux ]; then echo /tmp/kbuild-x86_64/vmlinux; fi)

EAC_EBPF_DIR := third_party/eac-ebpf/Kernel
EAC_EBPF_VMLINUX_H := $(EAC_EBPF_DIR)/vmlinux.h
EAC_EBPF_OBJ := $(EAC_EBPF_DIR)/ProcessProtection.bpf.o
EAC_EBPF_LSKEL := $(EAC_EBPF_DIR)/ProcessProtection.lskel.h
EAC_EBPF_SKEL := build/ProcessProtection.skel.h

HAVE_TSS2 := $(shell pkg-config --exists tss2-esys tss2-tctildr tss2-mu 2>/dev/null && echo 1 || echo 0)
DAEMON_CFLAGS := -O2 -Wall -Wextra -Werror
DAEMON_LDFLAGS :=
ifeq ($(HAVE_TSS2),1)
DAEMON_CFLAGS += -DHAVE_TPM2_TSS $(shell pkg-config --cflags tss2-esys tss2-tctildr tss2-mu)
DAEMON_LDFLAGS += $(shell pkg-config --libs tss2-esys tss2-tctildr tss2-mu)
endif

all: libsud_fastret.so bench_sud test_correctness test_kernel_security test_userspace_security

libsud_fastret.so: src/sud_fastret.c src/pe_ssn.c src/trampoline_x86_64.S include/sud_attest_ipc.h
	$(CC) $(CFLAGS) src/sud_fastret.c src/pe_ssn.c src/trampoline_x86_64.S -o $@ $(LDFLAGS)

bench_sud: tests/bench_sud.c
	$(CC) -O3 -Wall -Wextra -Werror $< -o $@ -ldl

test_correctness: tests/test_correctness.c tests/probe_x86_64.S
	$(CC) $(TEST_CFLAGS) $^ -o $@ -ldl -pthread

test_kernel_security: tests/test_kernel_security.c
	$(CC) $(TEST_CFLAGS) $< -o $@ -pthread

test_userspace_security: tests/test_userspace_security.c
	$(CC) $(TEST_CFLAGS) $< -o $@ -ldl -pthread

build:
	mkdir -p build

bpf: | build
	@if [ -z "$(BPFTOOL)" ]; then echo "[ERROR] bpftool not found" >&2; exit 1; fi
	@if [ -z "$(BTF_VMLINUX)" ]; then echo "[ERROR] No BTF vmlinux found (set BTF_VMLINUX=...)" >&2; exit 1; fi
	@if [ ! -s "$(EAC_EBPF_VMLINUX_H)" ] || [ "$(BTF_VMLINUX)" -nt "$(EAC_EBPF_VMLINUX_H)" ]; then \
		$(BPFTOOL) btf dump file "$(BTF_VMLINUX)" format c > $(EAC_EBPF_VMLINUX_H); \
	fi
	@if [ ! -s "$(EAC_EBPF_OBJ)" ] || [ "$(EAC_EBPF_VMLINUX_H)" -nt "$(EAC_EBPF_OBJ)" ] || \
	    [ "$(EAC_EBPF_DIR)/ProcessProtection.bpf.c" -nt "$(EAC_EBPF_OBJ)" ] || \
	    [ "$(EAC_EBPF_DIR)/ProcessProtectionEvents.h" -nt "$(EAC_EBPF_OBJ)" ]; then \
		$(MAKE) -C $(EAC_EBPF_DIR) CLANG="$(CLANG)" BPFTOOL="$(BPFTOOL)" all; \
	fi
	@if [ ! -s "$(EAC_EBPF_SKEL)" ] || [ "$(EAC_EBPF_OBJ)" -nt "$(EAC_EBPF_SKEL)" ]; then \
		$(BPFTOOL) gen skeleton $(EAC_EBPF_OBJ) > $(EAC_EBPF_SKEL); \
	fi

PREFIX ?= /usr/local
LIBDIR ?= $(PREFIX)/lib
INCLUDEDIR ?= $(PREFIX)/include/ogi
BINDIR ?= $(PREFIX)/bin
SBINDIR ?= $(PREFIX)/sbin
PKGCONFIGDIR ?= $(LIBDIR)/pkgconfig
SYSTEMDDIR ?= /usr/lib/systemd/system
SYSUSERSDIR ?= /usr/lib/sysusers.d

tools: build build/sud-attest-check build/sud-attest-verify build/libogi_client.a build/libogi_client.so.1 build/libogi_verify.a build/mock_vendor_ac build/mock_ac_server build/test_attest_security build/ogi-client.pc build/ogi-verify.pc

build/libogi_client.a: src/ogi_client.c include/ogi_client.h include/sud_attest_ipc.h | build
	$(CC) $(TOOL_CFLAGS) -fPIC -c src/ogi_client.c -o build/ogi_client.o
	ar rcs $@ build/ogi_client.o

build/libogi_client.so.1: src/ogi_client.c include/ogi_client.h include/sud_attest_ipc.h | build
	$(CC) $(TOOL_CFLAGS) -fPIC -shared -Wl,-soname,libogi_client.so.1 -Wl,-z,relro,-z,now src/ogi_client.c -o $@
	ln -sf libogi_client.so.1 build/libogi_client.so

build/libogi_verify.a: src/ogi_verify.c include/ogi_verify.h include/sud_attest_ipc.h | build
	$(CC) $(TOOL_CFLAGS) -fPIC -c src/ogi_verify.c -o build/ogi_verify.o
	ar rcs $@ build/ogi_verify.o

build/ogi-client.pc: Makefile | build
	@printf 'prefix=%s\nlibdir=%s\nincludedir=%s\n\nName: ogi-client\nDescription: MIT client SDK for open-gaming-integrity (sud-attestd)\nVersion: 1.0.0\nLibs: -L$${libdir} -logi_client\nCflags: -I$${includedir}\n' \
	  "$(PREFIX)" "$(LIBDIR)" "$(INCLUDEDIR)" > $@

build/ogi-verify.pc: Makefile | build
	@printf 'prefix=%s\nlibdir=%s\nincludedir=%s\n\nName: ogi-verify\nDescription: Zero-libtss2 OpenSSL TPM2 Quote & TCG Event Log verifier for open-gaming-integrity\nVersion: 1.0.0\nRequires.private: libcrypto\nLibs: -L$${libdir} -logi_verify -lcrypto\nCflags: -I$${includedir}\n' \
	  "$(PREFIX)" "$(LIBDIR)" "$(INCLUDEDIR)" > $@

build/sud-attest-check: tools/sud-attest-check.c include/sud_posture.h include/sud_attest_ipc.h src/sud_trampoline_abi.h | build
	$(CC) $(TOOL_CFLAGS) tools/sud-attest-check.c -o $@

build/sud-attest-verify: tools/sud-attest-verify.c build/libogi_verify.a build/libogi_client.a include/ogi_verify.h include/ogi_client.h include/sud_attest_ipc.h | build
	$(CC) $(TOOL_CFLAGS) tools/sud-attest-verify.c build/libogi_verify.a build/libogi_client.a -o $@ -lcrypto

build/mock_vendor_ac: examples/mock_vendor_ac.c build/libogi_client.a include/ogi_client.h third_party/eac-ebpf/Kernel/ProcessProtectionEvents.h | build
	$(CC) $(TOOL_CFLAGS) examples/mock_vendor_ac.c build/libogi_client.a -o $@

build/mock_ac_server: examples/mock_ac_server.c build/libogi_client.a build/libogi_verify.a include/ogi_client.h include/ogi_verify.h | build
	$(CC) $(TOOL_CFLAGS) examples/mock_ac_server.c build/libogi_client.a build/libogi_verify.a -o $@ -lcrypto

build/test_attest_security: tests/test_attest_security.c build/libogi_client.a build/libogi_verify.a include/ogi_client.h include/ogi_verify.h include/sud_posture.h third_party/eac-ebpf/Kernel/ProcessProtectionEvents.h | build
	$(CC) $(TOOL_CFLAGS) tests/test_attest_security.c build/libogi_client.a build/libogi_verify.a -o $@ -lcrypto

daemon: build build/sud-attestd

build/sud-attestd: daemon/attestd.c include/sud_attest_ipc.h include/sud_posture.h third_party/eac-ebpf/Kernel/ProcessProtectionEvents.h $(wildcard $(EAC_EBPF_SKEL)) | build
	@if [ -f "$(EAC_EBPF_SKEL)" ]; then \
		$(CC) $(DAEMON_CFLAGS) -DHAVE_EAC_EBPF daemon/attestd.c -o $@ -lbpf -lelf -lz $(DAEMON_LDFLAGS); \
	else \
		$(CC) $(DAEMON_CFLAGS) daemon/attestd.c -o $@ $(DAEMON_LDFLAGS); \
	fi

manifest: libsud_fastret.so | build
	bash scripts/patch_proton_dt_needed.sh --manifest build/libsud_fastret.manifest

install: all tools daemon
	install -d "$(DESTDIR)$(INCLUDEDIR)" "$(DESTDIR)$(LIBDIR)" "$(DESTDIR)$(PKGCONFIGDIR)" \
	           "$(DESTDIR)$(BINDIR)" "$(DESTDIR)$(SBINDIR)" \
	           "$(DESTDIR)$(SYSTEMDDIR)" "$(DESTDIR)$(SYSUSERSDIR)"
	install -m 0644 include/ogi_client.h include/ogi_verify.h include/ogi.hpp include/sud_attest_ipc.h \
	                include/sud_posture.h third_party/eac-ebpf/Kernel/ProcessProtectionEvents.h \
	                "$(DESTDIR)$(INCLUDEDIR)/"
	install -m 0644 build/libogi_client.a build/libogi_verify.a "$(DESTDIR)$(LIBDIR)/"
	install -m 0755 build/libogi_client.so.1 libsud_fastret.so "$(DESTDIR)$(LIBDIR)/"
	ln -sf libogi_client.so.1 "$(DESTDIR)$(LIBDIR)/libogi_client.so"
	install -m 0644 build/ogi-client.pc build/ogi-verify.pc "$(DESTDIR)$(PKGCONFIGDIR)/"
	install -m 0755 build/sud-attest-check build/sud-attest-verify "$(DESTDIR)$(BINDIR)/"
	install -m 0755 build/sud-attestd "$(DESTDIR)$(SBINDIR)/"
	install -m 0644 daemon/sud-attestd.service daemon/sud-attestd.socket "$(DESTDIR)$(SYSTEMDDIR)/"
	install -m 0644 daemon/sysusers-ogi.conf "$(DESTDIR)$(SYSUSERSDIR)/ogi.conf"

vendor-report: all tools
	bash scripts/vendor_report.sh

test: libsud_fastret.so test_correctness
	./test_correctness
	LD_PRELOAD=./libsud_fastret.so ./test_correctness --expect-fastret

test-security: libsud_fastret.so test_kernel_security test_userspace_security
	LD_PRELOAD=./libsud_fastret.so ./test_userspace_security
	./test_kernel_security

test-attest: all tools daemon manifest
	bash tests/test_attest.sh

verify: libsud_fastret.so test_correctness test_kernel_security test_userspace_security
	bash tests/verify_e2e.sh

verify-kernel: all tools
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
	rm -rf libsud_fastret.so bench_sud test_correctness test_kernel_security test_userspace_security build
	$(MAKE) -C $(EAC_EBPF_DIR) clean 2>/dev/null || true

.PHONY: all bpf tools daemon manifest install vendor-report test test-security test-attest verify verify-kernel bench clean
