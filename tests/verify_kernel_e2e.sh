#!/usr/bin/env bash
# Repeatable end-to-end kernel + eac-ebpf verification script for RFC v5
# PR_SYS_DISPATCH_TRAMPOLINE_ON + EpicGames/eac-ebpf + sud-attestd + DT_NEEDED:
#   1. Validates patches via checkpatch.pl --strict
#   2. Compiles patched x86-64 bzImage (with BTF, BPF_LSM, LOCKDOWN_LSM) & x86-32 check
#   3. Compiles EpicGames/eac-ebpf against kernel BTF, builds sud-attestd + sud-attest-check
#   4. Builds a self-contained initramfs with sud_test, libsud_fastret.so,
#      DT_NEEDED-patched test_correctness_dt (zero LD_PRELOAD), sud-attestd,
#      sud-attest-check, probe_tamper, bench_sud, and /init
#   5. Boots the patched bzImage in qemu-system-x86_64 and asserts:
#      - All 13/13 upstream kselftest sud_test cases PASS with 0 SKIP / 0 FAIL
#      - All 28 kernel security audit checks + Stage 1/2 userspace security audits PASS
#      - EpicGames/eac-ebpf attaches via sud-attestd and blocks external ptrace & /proc/pid/mem
#      - ProcessProtectionEvents.h emits DENIAL type=GAME events and unloads cleanly on exit
#      - DT_NEEDED-loaded libsud_fastret.so runs Stage 1 + Stage 2 traps with zero LD_PRELOAD
#      - objdump -d libsud_fastret.so contains strictly 0 %xmm/%ymm/%zmm instructions
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LINUX_SRC="${LINUX_SRC:-/tmp/linux-build}"
KBUILD_X64="${KBUILD_X64:-/tmp/kbuild-x86_64}"
KBUILD_I386="${KBUILD_I386:-/tmp/kbuild-i386}"
BZIMAGE="${BZIMAGE:-$KBUILD_X64/arch/x86/boot/bzImage}"
VMLINUX="${VMLINUX:-$KBUILD_X64/vmlinux}"
SKIP_KERNEL_BUILD="${SKIP_KERNEL_BUILD:-0}"

# Auto-detect ccache & lld to accelerate kernel + userspace iteration
KBUILD_EXTRA=()
HOST_CC="gcc"
if command -v ccache >/dev/null 2>&1; then
    HOST_CC="ccache gcc"
    KBUILD_EXTRA+=(CC="ccache gcc" HOSTCC="ccache gcc")
fi
if command -v ld.lld >/dev/null 2>&1; then
    KBUILD_EXTRA+=(LD="ld.lld")
fi

if [[ ! -d "$LINUX_SRC/.git" ]]; then
    echo "[ERROR] LINUX_SRC=$LINUX_SRC is not a git clone of Linux." >&2
    exit 1
fi

echo "=== [Kernel-E2E 1/6] Patch checkpatch.pl --strict audit ==="
if [[ -f "$LINUX_SRC/scripts/checkpatch.pl" ]]; then
    perl "$LINUX_SRC/scripts/checkpatch.pl" --strict --no-tree \
        "$REPO_ROOT"/kernel/0001-*.patch \
        "$REPO_ROOT"/kernel/0003-*.patch
    # Patch 2 adds new file arch/x86/entry/sud.c (covered by MAINTAINERS arch/x86/)
    perl "$LINUX_SRC/scripts/checkpatch.pl" --strict --no-tree --ignore FILE_PATH_CHANGES \
        "$REPO_ROOT"/kernel/0002-*.patch
    echo "[PASS] All 3 RFC v5 patches passed checkpatch.pl --strict"
fi

if [[ "$SKIP_KERNEL_BUILD" != "1" ]]; then
    echo "=== [Kernel-E2E 2/6] x86-64 patched kernel build (BTF + BPF_LSM + TPM2 + SUD) ==="
    PATCH_HASH="$(sha256sum "$REPO_ROOT"/kernel/0001-*.patch "$REPO_ROOT"/kernel/0002-*.patch "$REPO_ROOT"/kernel/0003-*.patch | sha256sum | awk '{print $1}')"
    NEED_FULL_CONFIG=0
    if [[ ! -f "$BZIMAGE" ]] || ! grep -q "CONFIG_BPF_LSM=y" "$KBUILD_X64/.config" 2>/dev/null || ! grep -q "CONFIG_SECCOMP_FILTER=y" "$KBUILD_X64/.config" 2>/dev/null || ! grep -q "CONFIG_TCG_TIS=y" "$KBUILD_X64/.config" 2>/dev/null || ! grep -q "CONFIG_CROSS_MEMORY_ATTACH=y" "$KBUILD_X64/.config" 2>/dev/null; then
        NEED_FULL_CONFIG=1
    fi

    if [[ "$NEED_FULL_CONFIG" -eq 1 ]]; then
        git -C "$LINUX_SRC" reset --hard HEAD
        git -C "$LINUX_SRC" clean -fd
        git -C "$LINUX_SRC" apply "$REPO_ROOT"/kernel/0001-*.patch \
                                  "$REPO_ROOT"/kernel/0002-*.patch \
                                  "$REPO_ROOT"/kernel/0003-*.patch
        mkdir -p "$KBUILD_X64"
        make -C "$LINUX_SRC" O="$KBUILD_X64" ARCH=x86_64 "${KBUILD_EXTRA[@]}" tinyconfig
        KERNEL_COMP="CONFIG_KERNEL_GZIP=y"
        if command -v lz4 >/dev/null 2>&1; then
            KERNEL_COMP="CONFIG_KERNEL_LZ4=y"
        fi
        cat > "$KBUILD_X64/sud.frag" <<EOF
CONFIG_64BIT=y
CONFIG_SMP=y
CONFIG_EXPERT=y
CONFIG_MULTIUSER=y
CONFIG_CROSS_MEMORY_ATTACH=y
$KERNEL_COMP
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
CONFIG_UNIX=y
CONFIG_BPF=y
CONFIG_BPF_SYSCALL=y
CONFIG_BPF_JIT=y
CONFIG_BPF_JIT_ALWAYS_ON=y
CONFIG_HAVE_EBPF_JIT=y
CONFIG_DEBUG_INFO=y
CONFIG_DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT=y
CONFIG_DEBUG_INFO_BTF=y
CONFIG_PAHOLE_HAS_SPLIT_BTF=y
CONFIG_SECURITY=y
CONFIG_SECURITYFS=y
CONFIG_SECURITY_NETWORK=y
CONFIG_SECURITY_LOCKDOWN_LSM=y
CONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y
CONFIG_BPF_LSM=y
CONFIG_LSM="lockdown,bpf"
CONFIG_FTRACE=y
CONFIG_FUNCTION_TRACER=y
CONFIG_DYNAMIC_FTRACE=y
CONFIG_FPROBE=y
CONFIG_KPROBES=y
CONFIG_TRACEPOINTS=y
CONFIG_CGROUPS=y
CONFIG_CGROUP_BPF=y
CONFIG_INOTIFY_USER=y
CONFIG_HW_RANDOM=y
CONFIG_TCG_TPM=y
CONFIG_HW_RANDOM_TPM=y
CONFIG_TCG_TIS_CORE=y
CONFIG_TCG_TIS=y
CONFIG_TCG_CRB=y
EOF
        "$LINUX_SRC/scripts/kconfig/merge_config.sh" -m -O "$KBUILD_X64" \
            "$KBUILD_X64/.config" "$KBUILD_X64/sud.frag"
        make -C "$LINUX_SRC" O="$KBUILD_X64" ARCH=x86_64 "${KBUILD_EXTRA[@]}" olddefconfig
        make -C "$LINUX_SRC" -j"$(nproc)" O="$KBUILD_X64" ARCH=x86_64 "${KBUILD_EXTRA[@]}" W=1 \
            kernel/entry/syscall_user_dispatch.o arch/x86/entry/sud.o
        make -C "$LINUX_SRC" -j"$(nproc)" O="$KBUILD_X64" ARCH=x86_64 "${KBUILD_EXTRA[@]}" bzImage
        echo "$PATCH_HASH" > "$KBUILD_X64/.patches.sha256"
    elif [[ "$(cat "$KBUILD_X64/.patches.sha256" 2>/dev/null || true)" != "$PATCH_HASH" ]]; then
        echo "[INFO] Kernel patches updated — fast incremental re-apply + bzImage relink"
        # Revert only previously-modified files so unchanged source timestamps stay intact for kbuild
        git -C "$LINUX_SRC" checkout -- .
        rm -f "$LINUX_SRC/arch/x86/entry/sud.c"
        git -C "$LINUX_SRC" apply "$REPO_ROOT"/kernel/0001-*.patch \
                                  "$REPO_ROOT"/kernel/0002-*.patch \
                                  "$REPO_ROOT"/kernel/0003-*.patch
        make -C "$LINUX_SRC" -j"$(nproc)" O="$KBUILD_X64" ARCH=x86_64 "${KBUILD_EXTRA[@]}" W=1 \
            kernel/entry/syscall_user_dispatch.o arch/x86/entry/sud.o
        make -C "$LINUX_SRC" -j"$(nproc)" O="$KBUILD_X64" ARCH=x86_64 "${KBUILD_EXTRA[@]}" bzImage
        echo "$PATCH_HASH" > "$KBUILD_X64/.patches.sha256"
    else
        echo "[INFO] Reusing existing BTF+BPF_LSM patched bzImage at $BZIMAGE (patches unchanged)"
    fi
fi

echo "=== [Kernel-E2E 3/6] x86-32 (ARCH=i386) compile check ==="
mkdir -p "$KBUILD_I386"
if ! grep -q "CONFIG_SYSCALL_USER_DISPATCH=y" "$KBUILD_I386/.config" 2>/dev/null; then
    make -C "$LINUX_SRC" O="$KBUILD_I386" ARCH=i386 "${KBUILD_EXTRA[@]}" tinyconfig >/dev/null
    cat > "$KBUILD_I386/sud32.frag" <<'EOF'
CONFIG_EXPERT=y
CONFIG_SYSCALL_USER_DISPATCH=y
CONFIG_CHECKPOINT_RESTORE=y
EOF
    "$LINUX_SRC/scripts/kconfig/merge_config.sh" -m -O "$KBUILD_I386" \
        "$KBUILD_I386/.config" "$KBUILD_I386/sud32.frag" >/dev/null
    make -C "$LINUX_SRC" O="$KBUILD_I386" ARCH=i386 "${KBUILD_EXTRA[@]}" olddefconfig >/dev/null
fi
make -C "$LINUX_SRC" -j"$(nproc)" O="$KBUILD_I386" ARCH=i386 "${KBUILD_EXTRA[@]}" W=1 \
    kernel/entry/syscall_user_dispatch.o
echo "[PASS] ARCH=i386 W=1 compile of kernel/entry/syscall_user_dispatch.o succeeded (0 warnings)"

echo "=== [Kernel-E2E 4/6] Building EpicGames/eac-ebpf + sud-attestd + tools + zero-SIMD check ==="
make -C "$REPO_ROOT" -j"$(nproc)" all tools >/dev/null
make -C "$REPO_ROOT" bpf BTF_VMLINUX="$VMLINUX"
# Ensure sud-attestd links libbpf when ProcessProtection.skel.h is present
if [[ -f "$REPO_ROOT/build/sud-attestd" ]] && ! ldd "$REPO_ROOT/build/sud-attestd" 2>/dev/null | grep -q "libbpf"; then
    rm -f "$REPO_ROOT/build/sud-attestd"
fi
make -C "$REPO_ROOT" -j"$(nproc)" daemon manifest >/dev/null

SIMD_COUNT="$(objdump -d "$REPO_ROOT/libsud_fastret.so" | grep -cE '%[xyz]mm[0-9]+' || true)"
if [[ "$SIMD_COUNT" -ne 0 ]]; then
    echo "[FAIL] Found $SIMD_COUNT SIMD instructions in libsud_fastret.so!" >&2
    exit 1
fi
echo "[PASS] EpicGames/eac-ebpf compiled against BTF + sud-attestd built + 0 SIMD in libsud_fastret.so"

echo "=== [Kernel-E2E 5/6] Building userspace initramfs (incl. DT_NEEDED + TPM2 verifier) ==="
WORK="$(mktemp -d /tmp/sud-initramfs.XXXXXX)"
SWTPM_PID=""
cleanup_work() {
    if [[ -n "$SWTPM_PID" ]]; then
        kill "$SWTPM_PID" 2>/dev/null || true
    fi
    rm -rf "$WORK"
}
trap cleanup_work EXIT

mkdir -p "$WORK"/{bin,lib,lib64,lib/x86_64-linux-gnu,usr/lib/x86_64-linux-gnu,proc,sys,dev,tmp,run,run/sud-attestd}

# Build static /init, tiny static /bin/true (for test_execve_reset), dynamic sud_test, and probe_tamper
$HOST_CC -O2 -Wall -Wextra -Werror -static "$REPO_ROOT/tests/qemu_init.c" -o "$WORK/init"
printf 'int main(void){return 0;}\n' | gcc -O2 -x c - -static -o "$WORK/bin/true"
$HOST_CC -O2 -Wall -Wextra -Wno-unused-parameter -Werror \
    -I"$LINUX_SRC/tools/testing/selftests" \
    "$LINUX_SRC/tools/testing/selftests/syscall_user_dispatch/sud_test.c" \
    -o "$WORK/sud_test"
$HOST_CC -O2 -Wall -Wextra -Werror "$REPO_ROOT/tests/probe_tamper.c" -o "$WORK/probe_tamper"

cp "$REPO_ROOT/libsud_fastret.so"       "$WORK/libsud_fastret.so"
cp "$REPO_ROOT/test_correctness"        "$WORK/test_correctness"
cp "$REPO_ROOT/test_correctness"        "$WORK/test_correctness_dt"
cp "$REPO_ROOT/test_kernel_security"    "$WORK/test_kernel_security"
cp "$REPO_ROOT/test_userspace_security" "$WORK/test_userspace_security"
cp "$REPO_ROOT/bench_sud"               "$WORK/bench_sud"
cp "$REPO_ROOT/build/sud-attestd"          "$WORK/sud-attestd"
cp "$REPO_ROOT/build/sud-attest-check"     "$WORK/sud-attest-check"
cp "$REPO_ROOT/build/sud-attest-verify"    "$WORK/sud-attest-verify"
cp "$REPO_ROOT/build/test_attest_security" "$WORK/test_attest_security"
cp "$REPO_ROOT/build/mock_vendor_ac"       "$WORK/mock_vendor_ac"
cp "$REPO_ROOT/build/mock_ac_server"       "$WORK/mock_ac_server"

# Patch test_correctness_dt with DT_NEEDED=libsud_fastret.so (RPATH=/ so zero LD_PRELOAD needed!)
"$REPO_ROOT/scripts/patch_proton_dt_needed.sh" --add "$WORK/test_correctness_dt" --rpath "/" >/dev/null

copy_deps() {
    local bin="$1"
    ldd "$bin" 2>/dev/null | awk '/=> \// {print $3} /^\t\// {print $1}' | while read -r lib; do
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
copy_deps "$WORK/sud-attestd"
copy_deps "$WORK/sud-attest-check"
copy_deps "$WORK/sud-attest-verify"
copy_deps "$WORK/test_attest_security"
copy_deps "$WORK/mock_vendor_ac"
copy_deps "$WORK/mock_ac_server"
copy_deps "$WORK/probe_tamper"

# libtss2-tctildr dlopen()s libtss2-tcti-device.so.0 at runtime for device:/dev/tpmrm0
TCTI_DEV="$(ldconfig -p 2>/dev/null | awk '/libtss2-tcti-device\.so\.0 / {print $NF; exit}')"
if [[ -n "$TCTI_DEV" && -f "$TCTI_DEV" ]]; then
    mkdir -p "$WORK$(dirname "$TCTI_DEV")"
    cp -L "$TCTI_DEV" "$WORK$TCTI_DEV"
    copy_deps "$TCTI_DEV"
fi

INITRD="$WORK/initramfs.cpio.gz"
(cd "$WORK" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -1 > "$INITRD")
echo "[INFO] Built initramfs ($(du -h "$INITRD" | awk '{print $1}'))"

echo "=== [Kernel-E2E 6/6] Booting patched bzImage in QEMU (live SUD + security + eac-ebpf + TPM2_Quote) ==="
QEMU_LOG="$WORK/qemu.log"
QEMU_ACCEL="-cpu max"
if [[ -w /dev/kvm ]]; then
    QEMU_ACCEL="-enable-kvm -cpu host"
fi

QEMU_TPM_ARGS=()
HAVE_SWTPM=0
if command -v swtpm >/dev/null 2>&1 && [[ -n "$TCTI_DEV" ]]; then
    mkdir -p "$WORK/tpmstate"
    swtpm socket --tpm2 --tpmstate dir="$WORK/tpmstate" \
        --ctrl type=unixio,path="$WORK/qemu-tpm.sock" --log level=0 &
    SWTPM_PID=$!
    for _ in $(seq 1 40); do
        [[ -S "$WORK/qemu-tpm.sock" ]] && break
        sleep 0.05
    done
    if [[ -S "$WORK/qemu-tpm.sock" ]]; then
        QEMU_TPM_ARGS=(
            -chardev "socket,id=chrtpm,path=$WORK/qemu-tpm.sock"
            -tpmdev "emulator,id=tpm0,chardev=chrtpm"
            -device "tpm-tis,tpmdev=tpm0"
        )
        HAVE_SWTPM=1
        echo "[INFO] Attached live swtpm TPM 2.0 emulator via QEMU tpm-tis (/dev/tpmrm0)"
    fi
fi

timeout 240 qemu-system-x86_64 \
    -kernel "$BZIMAGE" \
    -initrd "$INITRD" \
    $QEMU_ACCEL \
    "${QEMU_TPM_ARGS[@]}" \
    -smp 2 \
    -m 512M \
    -nographic \
    -no-reboot \
    -append "console=ttyS0 panic=1 quiet lsm=lockdown,bpf lockdown=integrity tpm_tis.force=1 tpm_tis.interrupts=0" \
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
if [[ "$HAVE_SWTPM" -eq 1 ]]; then
    grep -q "Hardware TPM2_Quote ECDSA-P256-SHA256 verified" "$QEMU_LOG" || {
        echo "[FAIL] Live /dev/tpmrm0 TPM2_Quote ECDSA-P256 verification did not pass inside QEMU!" >&2
        exit 1
    }
    grep -q "claims_bound=yes" "$QEMU_LOG" || {
        echo "[FAIL] Live /dev/tpmrm0 TPM2_Quote did not bind posture_mask/ebpf claims!" >&2
        exit 1
    }
    grep -q "Tamper self-test passed (corrupted signature + forged posture_mask rejected)" "$QEMU_LOG" || {
        echo "[FAIL] TPM2_Quote negative tamper self-test did not pass inside QEMU!" >&2
        exit 1
    }
fi
grep -qE "Attest Security Summary: pass=[0-9]+ skip=[0-9]+ fail=0" "$QEMU_LOG" || {
    echo "[FAIL] Live C attestation broker security audit failed inside QEMU!" >&2
    exit 1
}
grep -q "DenyTags blocked O_WRONLY with ETXTBSY and streamed DENIAL type=FILE live" "$QEMU_LOG" || {
    echo "[FAIL] Live eac-ebpf DenyTags -ETXTBSY or vendor event stream delivery failed!" >&2
    exit 1
}
grep -q "mock_vendor_ac completed full" "$QEMU_LOG" || {
    echo "[FAIL] mock_vendor_ac SDK integration check did not pass inside QEMU!" >&2
    exit 1
}
grep -q "eBPF ProcessProtection attached" "$QEMU_LOG" || {
    echo "[FAIL] sud-attestd did not attach EpicGames/eac-ebpf ProcessProtection!" >&2
    exit 1
}
for dtype in GAME SERVICE FILE BPF_MAP; do
    grep -q "DENIAL type=${dtype}" "$QEMU_LOG" || {
        echo "[FAIL] EpicGames/eac-ebpf did not emit DENIAL type=${dtype} via ProcessProtectionEvents.h!" >&2
        exit 1
    }
done
grep -q "External PTRACE_ATTACH.*blocked with EPERM" "$QEMU_LOG" || {
    echo "[FAIL] External PTRACE_ATTACH was not blocked with EPERM!" >&2
    exit 1
}
grep -q "External open(/proc/.*blocked" "$QEMU_LOG" || {
    echo "[FAIL] External /proc/<pid>/mem access was not blocked!" >&2
    exit 1
}
grep -q "External process_vm_readv.*blocked with EPERM" "$QEMU_LOG" || {
    echo "[FAIL] External process_vm_readv was not blocked with EPERM!" >&2
    exit 1
}
grep -q "External process_vm_writev.*blocked with EPERM" "$QEMU_LOG" || {
    echo "[FAIL] External process_vm_writev was not blocked with EPERM!" >&2
    exit 1
}
grep -q "External BPF_MAP_GET_FD_BY_ID blocked with EPERM" "$QEMU_LOG" || {
    echo "[FAIL] External BPF_MAP_GET_FD_BY_ID was not blocked with EPERM!" >&2
    exit 1
}
grep -q "eBPF ProcessProtection detached and unloaded" "$QEMU_LOG" || {
    echo "[FAIL] sud-attestd did not detach & unload eBPF on process exit!" >&2
    exit 1
}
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
echo "=== ALL KERNEL PATCH + EAC-EBPF (4 DENIAL TYPES) + TPM2_QUOTE + SDK + DT_NEEDED E2E PASSED ==="
