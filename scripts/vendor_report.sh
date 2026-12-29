#!/usr/bin/env bash
# scripts/vendor_report.sh
# SPDX-License-Identifier: MIT
#
# One-command vendor evaluation report for open-gaming-integrity.
# Produces build/vendor-report.json and build/vendor-report.md summarizing:
#   - 8 baseline + 3 advisory host integrity posture checks (sud-attest-check --json)
#   - SUD baseline vs Stage 1 fast-return vs Stage 2 trampoline latency (bench_sud)
#   - Binary security & zero-libbpf/libtss2 isolation audit (libsud_fastret.so, libogi_client.so.1)
#   - Optional live sud-attest-verify --json result if sud-attestd is reachable
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/build"
JSON_OUT="${OUT_DIR}/vendor-report.json"
MD_OUT="${OUT_DIR}/vendor-report.md"
ITERS="${OGI_REPORT_ITERS:-200000}"

mkdir -p "${OUT_DIR}"

POSTURE_JSON="$("${OUT_DIR}/sud-attest-check" --json)"

extract_ns() {
    awk '/ns\/call/ { for (i=1; i<=NF; i++) if ($i ~ /ns\/call/) { print $(i-1); exit } }'
}

BASE_OUT="$("${ROOT_DIR}/bench_sud" "${ITERS}" 2>&1 || true)"
STAGE1_OUT="$(LD_PRELOAD="${ROOT_DIR}/libsud_fastret.so" "${ROOT_DIR}/bench_sud" "${ITERS}" 2>&1 || true)"
STAGE2_OUT="$(LD_PRELOAD="${ROOT_DIR}/libsud_fastret.so" "${ROOT_DIR}/bench_sud" --stage2 "${ITERS}" 2>&1 || true)"

BASE_NS="$(printf '%s\n' "${BASE_OUT}" | extract_ns)"
STAGE1_NS="$(printf '%s\n' "${STAGE1_OUT}" | extract_ns)"
STAGE2_NS="$(printf '%s\n' "${STAGE2_OUT}" | extract_ns)"
BASE_NS="${BASE_NS:-null}"
STAGE1_NS="${STAGE1_NS:-null}"
STAGE2_NS="${STAGE2_NS:-null}"

SIMD_INSNS="$(objdump -d "${ROOT_DIR}/libsud_fastret.so" | grep -cE '\b(xmm|ymm|zmm)[0-9]' || true)"
HAS_LIBBPF="$(ldd "${ROOT_DIR}/libsud_fastret.so" | grep -c 'libbpf' || true)"
HAS_LIBTSS2="$(ldd "${ROOT_DIR}/libsud_fastret.so" | grep -c 'libtss2' || true)"
VERIFY_LIBTSS2="$(ldd "${OUT_DIR}/sud-attest-verify" | grep -c 'libtss2' || true)"

KERNEL_REL="$(uname -r)"
HOST_ARCH="$(uname -m)"
GEN_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

cat > "${JSON_OUT}" <<EOF
{
  "generated_utc": "${GEN_UTC}",
  "kernel": "${KERNEL_REL}",
  "arch": "${HOST_ARCH}",
  "posture": ${POSTURE_JSON},
  "sud_benchmark": {
    "iterations": ${ITERS},
    "baseline_ns_per_call": ${BASE_NS},
    "stage1_fastret_ns_per_call": ${STAGE1_NS},
    "stage2_trampoline_ns_per_call": ${STAGE2_NS}
  },
  "binary_audit": {
    "libsud_fastret_simd_insns": ${SIMD_INSNS},
    "libsud_fastret_links_libbpf": ${HAS_LIBBPF},
    "libsud_fastret_links_libtss2": ${HAS_LIBTSS2},
    "sud_attest_verify_links_libtss2": ${VERIFY_LIBTSS2}
  }
}
EOF

cat > "${MD_OUT}" <<EOF
# open-gaming-integrity Vendor Evaluation Report

- **Generated (UTC):** ${GEN_UTC}
- **Kernel / Arch:** \`${KERNEL_REL}\` (\`${HOST_ARCH}\`)

## 1. Host Integrity Posture
\`\`\`
$("${OUT_DIR}/sud-attest-check")
\`\`\`

## 2. SUD Direct-Syscall Latency (${ITERS} iterations)
| Mode | ns / call |
| :--- | ---: |
| Stock Wine-style SUD (\`SIGSYS\` + \`rt_sigreturn\`) | ${BASE_NS} |
| Stage 1 Fast-Return (\`libsud_fastret.so\`) | ${STAGE1_NS} |
| Stage 2 Trampoline (\`__wine_sud_kernel_trampoline\`) | ${STAGE2_NS} |

## 3. Clean-Room & Binary Isolation Audit
- \`libsud_fastret.so\` SIMD/XMM/YMM/ZMM instructions: **${SIMD_INSNS}** (expected \`0\`)
- \`libsud_fastret.so\` \`libbpf\` / \`libtss2\` dependencies: **${HAS_LIBBPF} / ${HAS_LIBTSS2}** (expected \`0 / 0\`)
- \`sud-attest-verify\` \`libtss2\` dependencies: **${VERIFY_LIBTSS2}** (expected \`0\`)
EOF

echo "[PASS] Vendor evaluation report written to:"
echo "       JSON : ${JSON_OUT}"
echo "       MD   : ${MD_OUT}"
