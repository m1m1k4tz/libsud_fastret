#!/usr/bin/env bash
# DT_NEEDED runtime packaging & SHA-256 manifest helper for libsud_fastret.so
# Allows loading libsud_fastret.so natively without LD_PRELOAD or modifying
# upstream Wine/Proton source code.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LIB_NAME="libsud_fastret.so"

usage() {
    cat <<'EOF'
Usage:
  patch_proton_dt_needed.sh --add <target_elf> [--rpath <dir>]
  patch_proton_dt_needed.sh --remove <target_elf>
  patch_proton_dt_needed.sh --verify <target_elf>
  patch_proton_dt_needed.sh --manifest <output_path>

Examples:
  # Patch a Proton wine64-preloader or test binary (replaces LD_PRELOAD):
  ./scripts/patch_proton_dt_needed.sh --add /path/to/wine64-preloader --rpath /usr/local/lib

  # Revert DT_NEEDED cleanly:
  ./scripts/patch_proton_dt_needed.sh --remove /path/to/wine64-preloader

  # Generate SHA-256 runtime manifest:
  ./scripts/patch_proton_dt_needed.sh --manifest build/libsud_fastret.manifest
EOF
}

require_patchelf() {
    if ! command -v patchelf >/dev/null 2>&1; then
        echo "[ERROR] patchelf not found in PATH. Install patchelf first." >&2
        exit 1
    fi
}

cmd_add() {
    local target="$1"
    local rpath="${2:-}"
    require_patchelf
    if [[ ! -f "$target" ]]; then
        echo "[ERROR] Target ELF not found: $target" >&2
        exit 1
    fi

    if patchelf --print-needed "$target" | grep -qxF "$LIB_NAME"; then
        echo "[INFO] $LIB_NAME already present in DT_NEEDED of $target"
    else
        patchelf --add-needed "$LIB_NAME" "$target"
        echo "[PASS] Added DT_NEEDED=$LIB_NAME to $target"
    fi

    if [[ -n "$rpath" ]]; then
        local cur_rpath
        cur_rpath="$(patchelf --print-rpath "$target" 2>/dev/null || true)"
        if [[ -z "$cur_rpath" ]]; then
            patchelf --set-rpath "$rpath" "$target"
        elif [[ ":$cur_rpath:" != *":$rpath:"* ]]; then
            patchelf --set-rpath "$rpath:$cur_rpath" "$target"
        fi
        echo "[PASS] Ensured RPATH includes $rpath on $target"
    fi
}

cmd_remove() {
    local target="$1"
    require_patchelf
    if [[ ! -f "$target" ]]; then
        echo "[ERROR] Target ELF not found: $target" >&2
        exit 1
    fi

    if patchelf --print-needed "$target" | grep -qxF "$LIB_NAME"; then
        patchelf --remove-needed "$LIB_NAME" "$target"
        echo "[PASS] Removed DT_NEEDED=$LIB_NAME from $target"
    else
        echo "[INFO] $LIB_NAME not present in DT_NEEDED of $target"
    fi
}

cmd_verify() {
    local target="$1"
    require_patchelf
    if [[ ! -f "$target" ]]; then
        echo "[ERROR] Target ELF not found: $target" >&2
        exit 1
    fi
    if patchelf --print-needed "$target" | grep -qxF "$LIB_NAME"; then
        echo "[PASS] $target has DT_NEEDED=$LIB_NAME"
        sha256sum "$target"
        return 0
    else
        echo "[FAIL] $target does NOT have DT_NEEDED=$LIB_NAME" >&2
        return 1
    fi
}

cmd_manifest() {
    local out="$1"
    mkdir -p "$(dirname "$out")"

    local eac_commit="uninitialized"
    if [[ -d "$REPO_ROOT/third_party/eac-ebpf/.git" || -f "$REPO_ROOT/third_party/eac-ebpf/.git" ]]; then
        eac_commit="$(git -C "$REPO_ROOT/third_party/eac-ebpf" rev-parse --short=7 HEAD 2>/dev/null || echo unknown)"
    fi

    {
        echo "# libsud_fastret DT_NEEDED Runtime Manifest"
        echo "# Format: <sha256>  <artifact>"
        echo "# eac-ebpf-submodule: $eac_commit"
        for f in \
            "$REPO_ROOT/libsud_fastret.so" \
            "$REPO_ROOT/third_party/eac-ebpf/Kernel/ProcessProtection.bpf.o" \
            "$REPO_ROOT/build/sud-attestd" \
            "$REPO_ROOT/build/sud-attest-check"; do
            if [[ -f "$f" ]]; then
                local rel="${f#"$REPO_ROOT/"}"
                local digest
                digest="$(sha256sum "$f" | awk '{print $1}')"
                printf "%s  %s\n" "$digest" "$rel"
            fi
        done
    } > "$out"

    echo "[PASS] Generated runtime manifest: $out"
    cat "$out"
}

if [[ $# -lt 2 ]]; then
    usage >&2
    exit 2
fi

case "$1" in
    --add)
        TARGET="$2"
        RPATH=""
        shift 2
        while [[ $# -gt 0 ]]; do
            case "$1" in
                --rpath)
                    RPATH="${2:-}"
                    shift 2
                    ;;
                *)
                    echo "[ERROR] Unknown option: $1" >&2
                    usage >&2
                    exit 2
                    ;;
            esac
        done
        cmd_add "$TARGET" "$RPATH"
        ;;
    --remove)
        cmd_remove "$2"
        ;;
    --verify)
        cmd_verify "$2"
        ;;
    --manifest)
        cmd_manifest "$2"
        ;;
    *)
        usage >&2
        exit 2
        ;;
esac
