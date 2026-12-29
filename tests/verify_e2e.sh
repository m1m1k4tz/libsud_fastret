#!/usr/bin/env bash
set -euo pipefail

LIB="./libsud_fastret.so"
BIN="./test_correctness"
USEC_BIN="./test_userspace_security"
KSEC_BIN="./test_kernel_security"

echo "=== [E2E 1/7] ELF symbol exports, binary hardening, & zero-SIMD / zero-PLT audit ==="
for sym in prctl syscall sigaction __sigaction __sud_kernel_trampoline __wine_sud_kernel_trampoline; do
    if ! nm -D "$LIB" | grep -qE " T ${sym}$"; then
        echo "FAIL: missing exported symbol '${sym}' in ${LIB}" >&2
        exit 1
    fi
done
for hidden_sym in sud_stage2_dispatch sud_stage2_fallback tls_trampoline sud_safe_read_u16 sud_safe_read_u64 sud_safe_write_u64 sud_safe_write_u32; do
    if nm -D --defined-only "$LIB" | grep -qE " [A-Z] ${hidden_sym}$"; then
        echo "FAIL: internal symbol '${hidden_sym}' leaked in dynamic symbol table of ${LIB}" >&2
        exit 1
    fi
done
if objdump -d "$LIB" | grep -qE '%[xyz]mm[0-9]'; then
    echo "FAIL: vector instruction found in ${LIB} (violates -mgeneral-regs-only)" >&2
    exit 1
fi
HOT_DISASM="$(objdump -d "$LIB" | sed -n '/<fast_sigsys_handler>:/,/^$/p; /<sud_fast_return_trampoline>:/,/^$/p; /<__sud_kernel_trampoline>:/,/^$/p')"
if echo "$HOT_DISASM" | grep -q '__tls_get_addr'; then
    echo "FAIL: __tls_get_addr PLT call found in hot path (expected initial-exec TLS)" >&2
    exit 1
fi
if ! readelf -lW "$LIB" | grep -qE 'GNU_STACK.*RW '; then
    echo "FAIL: PT_GNU_STACK is missing or executable in ${LIB}" >&2
    exit 1
fi
if ! readelf -lW "$LIB" | grep -q 'GNU_RELRO'; then
    echo "FAIL: PT_GNU_RELRO missing in ${LIB}" >&2
    exit 1
fi
if ! readelf -dW "$LIB" | grep -qE 'BIND_NOW|\(FLAGS_1\).*NOW'; then
    echo "FAIL: BIND_NOW (Full RELRO / eager GOT binding) missing in ${LIB}" >&2
    exit 1
fi
if readelf -dW "$LIB" | grep -q 'TEXTREL'; then
    echo "FAIL: forbidden TEXTREL found in ${LIB}" >&2
    exit 1
fi
echo "[PASS] Exports + hidden hygiene + 0 XMM/YMM/ZMM + 0 __tls_get_addr + NX stack + Full RELRO/BIND_NOW + 0 TEXTREL"

echo ""
echo "=== [E2E 2/7] Correctness suite: Baseline (no LD_PRELOAD) ==="
"$BIN"

echo ""
echo "=== [E2E 3/7] Correctness suite: Fast-Return (LD_PRELOAD=${LIB}) ==="
LD_PRELOAD="$LIB" "$BIN" --expect-fastret

echo ""
echo "=== [E2E 4/7] Correctness suite: Runtime kill-switch (SUD_FASTRET_ENABLE=0) ==="
SUD_FASTRET_ENABLE=0 LD_PRELOAD="$LIB" "$BIN"

echo ""
echo "=== [E2E 5/7] Kernel runtime verification (SUD_FASTRET_STATS + strace rt_sigreturn == 0) ==="
STATS_OUT="$(SUD_FASTRET_STATS=1 LD_PRELOAD="$LIB" "$BIN" --expect-fastret --fastpath-only 2>&1)"
echo "$STATS_OUT"

echo "$STATS_OUT" | grep -q "Fast-Return Hits (0 sigreturn): 1150" || {
    echo "FAIL: expected 1150 fast-return hits in SUD_FASTRET_STATS output" >&2
    exit 1
}
echo "$STATS_OUT" | grep -q "Wine Fallback Hits            : 0" || {
    echo "FAIL: expected 0 fallback hits in fastpath-only SUD_FASTRET_STATS output" >&2
    exit 1
}
echo "$STATS_OUT" | grep -q "NtSyscall\[0x0031\] -> 1000 hits" || {
    echo "FAIL: missing NtSyscall[0x0031] -> 1000 hits" >&2
    exit 1
}
echo "$STATS_OUT" | grep -q "NtSyscall\[0x0034\] -> 50 hits" || {
    echo "FAIL: missing NtSyscall[0x0034] -> 50 hits" >&2
    exit 1
}
echo "$STATS_OUT" | grep -q "NtSyscall\[0x0046\] -> 100 hits" || {
    echo "FAIL: missing NtSyscall[0x0046] -> 100 hits" >&2
    exit 1
}
echo "[PASS] SUD_FASTRET_STATS profile counts exact (1000 QPC + 50 Delay + 100 Yield = 1150 fast-returns, 0 fallbacks)"

if command -v strace >/dev/null 2>&1; then
    BASE_SIGRET="$(strace -e trace=rt_sigreturn "$BIN" --fastpath-only 2>&1 >/dev/null | grep -c 'rt_sigreturn(' || true)"
    FAST_SIGRET="$(strace -e trace=rt_sigreturn env LD_PRELOAD="$LIB" "$BIN" --expect-fastret --fastpath-only 2>&1 >/dev/null | grep -c 'rt_sigreturn(' || true)"
    echo "[INFO] strace rt_sigreturn count: baseline=${BASE_SIGRET}, fast-return=${FAST_SIGRET}"
    if [ "$BASE_SIGRET" -lt 1150 ]; then
        echo "FAIL: baseline expected >=1150 rt_sigreturn syscalls, observed ${BASE_SIGRET}" >&2
        exit 1
    fi
    if [ "$FAST_SIGRET" -ne 0 ]; then
        echo "FAIL: fast-return expected 0 rt_sigreturn syscalls, observed ${FAST_SIGRET}" >&2
        exit 1
    fi
    echo "[PASS] Kernel-verified zero rt_sigreturn syscalls (1150 -> 0)"
else
    echo "[WARN] strace not found; skipping kernel rt_sigreturn count check"
fi

echo ""
echo "=== [E2E 6/7] Userspace Security Audit Suite (LD_PRELOAD=${LIB}) ==="
LD_PRELOAD="$LIB" "$USEC_BIN"

echo ""
echo "=== [E2E 7/7] Kernel Security Audit Suite (host kernel) ==="
"$KSEC_BIN"

echo ""
echo "=== ALL E2E RUNTIME & SECURITY AUDIT VERIFICATIONS PASSED ==="
