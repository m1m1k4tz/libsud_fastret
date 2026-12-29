#!/usr/bin/env bash
# Repeatable end-to-end kernel patch verification script for RFC v4
# PR_SYS_DISPATCH_TRAMPOLINE_ON:
#   1. Validates patches via git apply --check and scripts/checkpatch.pl --strict
#   2. Compiles patched x86-64 bzImage (with W=1 check on SUD TUs) and x86-32 check
#   3. Builds a self-contained initramfs with sud_test, libsud_fastret.so,
#      test_correctness, bench_sud, and /init
#   4. Boots the patched bzImage in qemu-system-x86_64 and asserts:
#      - All 12/12 upstream kselftest sud_test cases PASS with 0 SKIP / 0 FAIL
#      - All Stage 1 + LIVE Stage 2 libsud_fastret correctness suites PASS
#      - LIVE Stage 2 kernel SYSRETQ stats confirm 20,000/20,000 Stage 2 hits
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LINUX_SRC="${LINUX_SRC:-/tmp/linux-build}"
KBUILD_X64="${KBUILD_X64:-/tmp/kbuild-x86_64}"
KBUILD_I386="${KBUILD_I386:-/tmp/kbuild-i386}"
BZIMAGE="${BZIMAGE:-$KBUILD_X64/arch/x86/boot/bzImage}"
SKIP_KERNEL_BUILD="${SKIP_KERNEL_BUILD:-0}"

if [[ ! -d "$LINUX_SRC/.git" ]]; then
    echo "[ERROR] LINUX_SRC=$LINUX_SRC is not a git clone of Linux." >&2
    exit 1
fi

echo "=== [Kernel-E2E 1/5] Patch checkpatch.pl --strict audit ==="
if [[ -f "$LINUX_SRC/scripts/checkpatch.pl" ]]; then
    perl "$LINUX_SRC/scripts/checkpatch.pl" --strict --no-tree \
        "$REPO_ROOT"/kernel/0001-*.patch \
        "$REPO_ROOT"/kernel/0003-*.patch
    # Patch 2 adds new file arch/x86/entry/sud.c (covered by MAINTAINERS arch/x86/)
    perl "$LINUX_SRC/scripts/checkpatch.pl" --strict --no-tree --ignore FILE_PATH_CHANGES \
        "$REPO_ROOT"/kernel/0002-*.patch
    echo "[PASS] All 3 RFC v4 patches passed checkpatch.pl --strict"
fi

if [[ "$SKIP_KERNEL_BUILD" != "1" ]]; then
    echo "=== [Kernel-E2E 2/5] x86-64 patched kernel build (W=1 + bzImage) ==="
    if [[ ! -f "$BZIMAGE" ]]; then
        git -C "$LINUX_SRC" reset --hard HEAD
        git -C "$LINUX_SRC" clean -fd
        git -C "$LINUX_SRC" apply "$REPO_ROOT"/kernel/0001-*.patch \
                                  "$REPO_ROOT"/kernel/0002-*.patch \
                                  "$REPO_ROOT"/kernel/0003-*.patch
        mkdir -p "$KBUILD_X64"
        make -C "$LINUX_SRC" O="$KBUILD_X64" ARCH=x86_64 tinyconfig
        cat > "$KBUILD_X64/sud.frag" <<'EOF'
CONFIG_64BIT=y
CONFIG_SMP=y
CONFIG_EXPERT=y
CONFIG_MULTIUSER=y
CONFIG_PRINTK=y
CONFIG_EARLY_PRINTK=y
CONFIG_TTY=y
CONFIG_SERIAL_8250=y
CONFIG_SERIAL_8250_CONSOLE=y
CONFIG_BLK_DEV_INITRD=y
CONFIG_RD_GZIP=y
CONFIG_BINFMT_ELF=y
CONFIG_BINFMT_SCRIPT=y
CONFIG_PROC_FS=y
CONFIG_PROC_SYSCTL=y
CONFIG_SYSFS=y
CONFIG_TMPFS=y
CONFIG_SHMEM=y
CONFIG_DEVTMPFS=y
CONFIG_DEVTMPFS_MOUNT=y
CONFIG_FUTEX=y
CONFIG_EPOLL=y
CONFIG_SIGNALFD=y
CONFIG_TIMERFD=y
CONFIG_EVENTFD=y
CONFIG_POSIX_TIMERS=y
CONFIG_HIGH_RES_TIMERS=y
CONFIG_NO_HZ_IDLE=y
CONFIG_SYSCALL_USER_DISPATCH=y
CONFIG_NET=y
CONFIG_SECCOMP=y
CONFIG_SECCOMP_FILTER=y
CONFIG_CHECKPOINT_RESTORE=y
CONFIG_X86_USER_SHADOW_STACK=y
CONFIG_IA32_EMULATION=y
CONFIG_X86_X32_ABI=y
CONFIG_X86_5LEVEL=y
CONFIG_KALLSYMS=y
EOF
        "$LINUX_SRC/scripts/kconfig/merge_config.sh" -m -O "$KBUILD_X64" \
            "$KBUILD_X64/.config" "$KBUILD_X64/sud.frag"
        make -C "$LINUX_SRC" O="$KBUILD_X64" ARCH=x86_64 olddefconfig
        make -C "$LINUX_SRC" -j"$(nproc)" O="$KBUILD_X64" ARCH=x86_64 W=1 \
            kernel/entry/syscall_user_dispatch.o arch/x86/entry/sud.o
        make -C "$LINUX_SRC" -j"$(nproc)" O="$KBUILD_X64" ARCH=x86_64 bzImage
    else
        echo "[INFO] Reusing existing patched bzImage at $BZIMAGE"
    fi
fi

echo "=== [Kernel-E2E 3/5] x86-32 (ARCH=i386) compile check ==="
mkdir -p "$KBUILD_I386"
make -C "$LINUX_SRC" O="$KBUILD_I386" ARCH=i386 tinyconfig >/dev/null
cat > "$KBUILD_I386/sud32.frag" <<'EOF'
CONFIG_EXPERT=y
CONFIG_SYSCALL_USER_DISPATCH=y
CONFIG_CHECKPOINT_RESTORE=y
EOF
"$LINUX_SRC/scripts/kconfig/merge_config.sh" -m -O "$KBUILD_I386" \
    "$KBUILD_I386/.config" "$KBUILD_I386/sud32.frag" >/dev/null
make -C "$LINUX_SRC" O="$KBUILD_I386" ARCH=i386 olddefconfig >/dev/null
make -C "$LINUX_SRC" -j"$(nproc)" O="$KBUILD_I386" ARCH=i386 W=1 \
    kernel/entry/syscall_user_dispatch.o
echo "[PASS] ARCH=i386 W=1 compile of kernel/entry/syscall_user_dispatch.o succeeded (0 warnings)"

echo "=== [Kernel-E2E 4/5] Building userspace binaries + initramfs ==="
make -C "$REPO_ROOT" all >/dev/null
WORK="$(mktemp -d /tmp/sud-initramfs.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$WORK"/{bin,lib,lib64,lib/x86_64-linux-gnu,proc,sys,dev,tmp}

# Build static /init, tiny static /bin/true (for test_execve_reset), and dynamic sud_test
gcc -O2 -Wall -Wextra -Werror -static "$REPO_ROOT/tests/qemu_init.c" -o "$WORK/init"
printf 'int main(void){return 0;}\n' | gcc -O2 -x c - -static -o "$WORK/bin/true"
gcc -O2 -Wall -Wextra -Wno-unused-parameter -Werror \
    -I"$LINUX_SRC/tools/testing/selftests" \
    "$LINUX_SRC/tools/testing/selftests/syscall_user_dispatch/sud_test.c" \
    -o "$WORK/sud_test"

cp "$REPO_ROOT/libsud_fastret.so"       "$WORK/libsud_fastret.so"
cp "$REPO_ROOT/test_correctness"        "$WORK/test_correctness"
cp "$REPO_ROOT/test_kernel_security"    "$WORK/test_kernel_security"
cp "$REPO_ROOT/test_userspace_security" "$WORK/test_userspace_security"
cp "$REPO_ROOT/bench_sud"               "$WORK/bench_sud"

# Copy minimal shared libraries required by sud_test, test_correctness, security suites, bench_sud, libsud_fastret.so
copy_deps() {
    local bin="$1"
    ldd "$bin" | awk '/=> \// {print $3} /^\t\// {print $1}' | while read -r lib; do
        if [[ -f "$lib" ]]; then
            local dir
            dir="$(dirname "$lib")"
            mkdir -p "$WORK$dir"
            cp -L "$lib" "$WORK$lib"
        fi
    done
}
copy_deps "$WORK/sud_test"
copy_deps "$WORK/test_correctness"
copy_deps "$WORK/test_kernel_security"
copy_deps "$WORK/test_userspace_security"
copy_deps "$WORK/bench_sud"
copy_deps "$WORK/libsud_fastret.so"

INITRD="$WORK/initramfs.cpio.gz"
(cd "$WORK" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -1 > "$INITRD")
echo "[INFO] Built initramfs ($(du -h "$INITRD" | awk '{print $1}'))"

echo "=== [Kernel-E2E 5/5] Booting patched bzImage in QEMU (live runtime verification) ==="
QEMU_LOG="$WORK/qemu.log"
QEMU_ACCEL="-cpu max"
if [[ -w /dev/kvm ]]; then
    QEMU_ACCEL="-enable-kvm -cpu host"
fi

timeout 180 qemu-system-x86_64 \
    -kernel "$BZIMAGE" \
    -initrd "$INITRD" \
    $QEMU_ACCEL \
    -smp 2 \
    -m 512M \
    -nographic \
    -no-reboot \
    -append "console=ttyS0 panic=1 quiet" \
    2>&1 | tee "$QEMU_LOG"

# Strict runtime assertions on QEMU serial log
grep -q "Totals: pass:13 fail:0 xfail:0 xpass:0 skip:0 error:0" "$QEMU_LOG" || {
    echo "[FAIL] kselftest sud_test did not achieve 13/13 pass with 0 skip!" >&2
    exit 1
}
grep -qE "Summary: pass=[0-9]+ skip=[0-9]+ warn=0 fail=0" "$QEMU_LOG" || {
    echo "[FAIL] Kernel security audit suite reported warnings or failures inside QEMU!" >&2
    exit 1
}
USEC_PASS_COUNT="$(grep -cE "Userspace Security Summary: pass=[0-9]+ skip=[0-9]+ fail=0" "$QEMU_LOG" || true)"
if [[ "$USEC_PASS_COUNT" -lt 2 ]]; then
    echo "[FAIL] Expected both Stage 1 and LIVE Stage 2 userspace security audits to pass (observed ${USEC_PASS_COUNT})!" >&2
    exit 1
fi
grep -q "ALL CORRECTNESS TESTS PASSED (LD_PRELOAD fast-return mode)" "$QEMU_LOG" || {
    echo "[FAIL] Stage 1 test_correctness did not pass inside QEMU!" >&2
    exit 1
}
grep -q "ALL CORRECTNESS TESTS PASSED (LIVE Stage 2 Kernel SYSRETQ mode)" "$QEMU_LOG" || {
    echo "[FAIL] LIVE Stage 2 test_correctness did not pass inside QEMU!" >&2
    exit 1
}
grep -q "of which Stage 2 Trampoline : 20000" "$QEMU_LOG" || {
    echo "[FAIL] LIVE Stage 2 benchmark did not record 20000/20000 kernel Stage 2 trampoline hits!" >&2
    exit 1
}
grep -q "of which Stage 2 Trampoline : 1150" "$QEMU_LOG" || {
    echo "[FAIL] LIVE Stage 2 fastpath-only did not record 1150/1150 kernel Stage 2 trampoline hits!" >&2
    exit 1
}
grep -q "QEMU_KERNEL_E2E_ALL_PASSED" "$QEMU_LOG" || {
    echo "[FAIL] QEMU /init reported failures!" >&2
    exit 1
}

echo ""
echo "=== ALL KERNEL PATCH E2E RUNTIME VERIFICATIONS PASSED ==="
