#!/usr/bin/env bash
# Host-side E2E verification for sud-attest-check, DT_NEEDED packaging,
# SHA-256 manifest, sud-attestd IPC handshake, and zero-SIMD invariant.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d /tmp/sud-attest-test.XXXXXX)"
DAEMON_PID=""

cleanup() {
    if [[ -n "$DAEMON_PID" ]]; then
        kill "$DAEMON_PID" 2>/dev/null || true
        wait "$DAEMON_PID" 2>/dev/null || true
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT

echo "=== [Attest-Test 1/5] Zero-SIMD & zero-extra-deps audit on libsud_fastret.so ==="
SIMD_COUNT="$(objdump -d "$REPO_ROOT/libsud_fastret.so" | grep -cE '%[xyz]mm[0-9]+' || true)"
if [[ "$SIMD_COUNT" -ne 0 ]]; then
    echo "[FAIL] Found $SIMD_COUNT SIMD instructions in libsud_fastret.so!" >&2
    exit 1
fi
if ldd "$REPO_ROOT/libsud_fastret.so" | grep -Eq 'libbpf|libtss2'; then
    echo "[FAIL] libsud_fastret.so must NOT link libbpf or libtss2!" >&2
    exit 1
fi
echo "[PASS] libsud_fastret.so: 0 SIMD instructions, 0 libbpf/libtss2 dependencies"

echo "=== [Attest-Test 2/5] sud-attest-check CLI (human + --json) ==="
"$REPO_ROOT/build/sud-attest-check" >/dev/null
"$REPO_ROOT/build/sud-attest-check" --json > "$WORK/posture.json"
python3 - "$WORK/posture.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
assert "distro" in data and "immutable" in data and "posture_mask" in data
assert data["summary"]["total"] == 8
assert len(data["checks"]) == 8
ids = [c["id"] for c in data["checks"]]
expected = [
    "secure_boot", "tpm2", "lockdown", "lsm_bpf",
    "sig_enforce", "kexec_disabled", "iommu_strict", "sud_stage2"
]
assert ids == expected, f"unexpected check ids: {ids}"
print(f"[PASS] sud-attest-check --json valid (distro={data['distro']}, mask={data['posture_mask']})")
PY

echo "=== [Attest-Test 3/5] DT_NEEDED packaging (zero LD_PRELOAD) & revert ==="
cp "$REPO_ROOT/test_correctness" "$WORK/test_correctness_dt"
"$REPO_ROOT/scripts/patch_proton_dt_needed.sh" --add "$WORK/test_correctness_dt" --rpath "$REPO_ROOT"
"$REPO_ROOT/scripts/patch_proton_dt_needed.sh" --verify "$WORK/test_correctness_dt"

# Run with NO LD_PRELOAD at all — libsud_fastret.so loads via DT_NEEDED!
env -u LD_PRELOAD SUD_FASTRET_STATS=1 "$WORK/test_correctness_dt" --expect-fastret --fastpath-only \
    2> "$WORK/dt_stats.log"
grep -q "Fast-Return Hits (0 sigreturn): 1150" "$WORK/dt_stats.log" || {
    echo "[FAIL] DT_NEEDED binary did not hit fast-return without LD_PRELOAD!" >&2
    cat "$WORK/dt_stats.log" >&2
    exit 1
}
echo "[PASS] DT_NEEDED binary executed 1,150 fast-return traps with zero LD_PRELOAD"

"$REPO_ROOT/scripts/patch_proton_dt_needed.sh" --remove "$WORK/test_correctness_dt"
if patchelf --print-needed "$WORK/test_correctness_dt" | grep -qxF "libsud_fastret.so"; then
    echo "[FAIL] --remove did not strip libsud_fastret.so from DT_NEEDED!" >&2
    exit 1
fi
echo "[PASS] DT_NEEDED cleanly reverted with --remove"

echo "=== [Attest-Test 4/5] SHA-256 runtime manifest verification ==="
"$REPO_ROOT/scripts/patch_proton_dt_needed.sh" --manifest "$WORK/test.manifest" >/dev/null
grep -q "libsud_fastret.so" "$WORK/test.manifest"
grep -q "eac-ebpf-submodule: 4cceae9" "$WORK/test.manifest"
(cd "$REPO_ROOT" && grep -v '^#' "$WORK/test.manifest" | sha256sum -c -)
echo "[PASS] SHA-256 manifest verified cleanly"

echo "=== [Attest-Test 5/7] sud-attestd IPC handshake (SUD_FASTRET_ATTEST=1) + C security audit ==="
SOCK="$WORK/attest.sock"
"$REPO_ROOT/build/sud-attestd" --no-bpf --max-per-uid 2 --socket "$SOCK" 2> "$WORK/daemon.log" &
DAEMON_PID=$!
for _ in $(seq 1 30); do
    [[ -S "$SOCK" ]] && break
    sleep 0.05
done
[[ -S "$SOCK" ]] || { echo "[FAIL] sud-attestd did not create socket $SOCK" >&2; exit 1; }

# Re-add DT_NEEDED and run with SUD_FASTRET_ATTEST=1 (zero LD_PRELOAD)
"$REPO_ROOT/scripts/patch_proton_dt_needed.sh" --add "$WORK/test_correctness_dt" --rpath "$REPO_ROOT" >/dev/null
env -u LD_PRELOAD SUD_FASTRET_ATTEST=1 SUD_ATTEST_SOCK="$SOCK" SUD_FASTRET_STATS=1 \
    "$WORK/test_correctness_dt" --expect-fastret --fastpath-only 2> "$WORK/attest_stats.log"

grep -q "Attestation Daemon            : active" "$WORK/attest_stats.log" || {
    echo "[FAIL] libsud_fastret.so did not complete IPC attestation handshake!" >&2
    cat "$WORK/attest_stats.log" >&2
    cat "$WORK/daemon.log" >&2
    exit 1
}

# Wait briefly for pidfd exit reap in sud-attestd
sleep 0.25
grep -q "Registered pid=" "$WORK/daemon.log"
grep -q "Unregistered pid=" "$WORK/daemon.log"
echo "[PASS] sud-attestd registered target via SO_PEERCRED and cleanly unregistered on exit"

echo "=== [Attest-Test 6/7] C Attestation Broker Security Audit (test_attest_security) ==="
"$REPO_ROOT/build/test_attest_security" --socket "$SOCK" --max-per-uid 2

kill "$DAEMON_PID" 2>/dev/null || true
wait "$DAEMON_PID" 2>/dev/null || true
DAEMON_PID=""

echo "=== [Attest-Test 7/7] Hardware-signed TPM2_Quote (swtpm) + OpenSSL verifier + mock_vendor_ac ==="
if command -v swtpm >/dev/null 2>&1 && ldd "$REPO_ROOT/build/sud-attestd" 2>/dev/null | grep -q "libtss2-esys"; then
    mkdir -p "$WORK/tpmstate"
    swtpm socket --tpm2 --tpmstate dir="$WORK/tpmstate" \
        --server type=unixio,path="$WORK/swtpm.sock" \
        --ctrl type=unixio,path="$WORK/swtpm.sock.ctrl" \
        --flags not-need-init,startup-clear >/dev/null 2>&1 &
    SWTPM_PID=$!
    for _ in $(seq 1 40); do
        [[ -S "$WORK/swtpm.sock" && -S "$WORK/swtpm.sock.ctrl" ]] && break
        sleep 0.05
    done
    SOCK_TPM="$WORK/attest_tpm.sock"
    "$REPO_ROOT/build/sud-attestd" --no-bpf --socket "$SOCK_TPM" \
        --tpm-tcti "swtpm:path=$WORK/swtpm.sock" 2> "$WORK/daemon_tpm.log" &
    DAEMON_PID=$!
    for _ in $(seq 1 40); do
        [[ -S "$SOCK_TPM" ]] && break
        sleep 0.05
    done
    "$REPO_ROOT/build/sud-attest-verify" --socket "$SOCK_TPM" --require-tpm --self-test-tamper --out "$WORK/quote.ogiq"
    "$REPO_ROOT/build/sud-attest-verify" --bundle "$WORK/quote.ogiq" --require-tpm --json > "$WORK/quote.json"
    python3 - "$WORK/quote.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["verified"] is True, d
assert d["mode"] == "tpm2_ecdsa_p256", d
assert d["claims_bound"] is True, d
assert d["pcr_count"] == 8, d
assert len(d["ak_sha256"]) == 64 and len(d["pcr_digest"]) == 64, d
print(f"[PASS] Remote OpenSSL verifier validated offline .ogiq bundle (mode={d['mode']}, claims_bound=True, ak={d['ak_sha256'][:16]}...)")
PY
    "$REPO_ROOT/build/test_attest_security" --socket "$SOCK_TPM" --max-per-uid 8
    "$REPO_ROOT/build/mock_vendor_ac" --socket "$SOCK_TPM" --lock-file "$REPO_ROOT/libsud_fastret.so"
    "$REPO_ROOT/build/mock_ac_server" --socket "$SOCK_TPM" --lock-file "$REPO_ROOT/libsud_fastret.so"
    kill "$DAEMON_PID" 2>/dev/null || true
    wait "$DAEMON_PID" 2>/dev/null || true
    DAEMON_PID=""
    kill "$SWTPM_PID" 2>/dev/null || true
    wait "$SWTPM_PID" 2>/dev/null || true
else
    echo "[SKIP] swtpm or libtss2-esys unavailable on host; skipping live TPM2_Quote check"
fi

echo ""
echo "=== ALL HOST ATTESTATION, SDK & DT_NEEDED TESTS PASSED ==="
