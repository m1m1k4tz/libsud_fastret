# Vendor Integration & Clean-Room Architecture Guide

This document explains how **anti-cheat vendors** (Epic Games/EAC, BattlEye, EA, Riot, Activision, etc.), **Linux distributions**, and **Wine/Proton ecosystem maintainers** can evaluate, audit, and reuse components of `open-gaming-integrity` while strictly respecting Wine’s clean-room policies and Linux kernel licensing boundaries.

---

## 1. Clean-Room & Ecosystem Boundaries

`open-gaming-integrity` deliberately separates **three independent layers** so no proprietary anti-cheat code ever enters Wine or the Linux kernel, and no GPL-2.0 kernel/BPF code contaminates proprietary vendor user-space SDKs:

1. **Upstream Linux Kernel Primitive (`kernel/0001..0003` — `GPL-2.0-only`):**
   - Adds `PR_SYS_DISPATCH_TRAMPOLINE_ON` (`3`) to `PR_SET_SYSCALL_USER_DISPATCH`.
   - **100% anti-cheat-agnostic:** benefits any x86-64 SUD consumer (Wine/Proton, emulators, binary translators, sandboxes) without embedding game or vendor concepts in the kernel.
2. **Clean-Room User-Space SUD Evaluation Runtime (`src/` — `MIT`):**
   - Decoupled from upstream Wine’s `ntdll.so` source tree (`0` patches to Wine).
   - Evaluates Stage 1 (`SIGSYS` fast-return) and Stage 2 (`PR_SYS_DISPATCH_TRAMPOLINE_ON`) performance and ABI fidelity strictly against public Windows NT syscall conventions.
3. **Out-of-Process Linux Integrity & Attestation Stack (`daemon/`, `tools/`, `include/` — `MIT`; `third_party/eac-ebpf/` — upstream `GPL-2.0-only` / `MIT`):**
   - Keeps `CAP_BPF`, `libbpf`, and `libtss2` strictly outside the game process inside a `systemd`-activated daemon (`sud-attestd`).
   - Reuses Epic Games’ open-source `EpicGames/eac-ebpf` (`v0.1.0`) BPF LSM hooks and `ProcessProtectionEvents.h` (`MIT` license option) verbatim.

---

## 2. Licensing Matrix for Commercial Legal Review

| Path | License | Notes for Commercial Vendors |
| :--- | :--- | :--- |
| `src/`, `include/`, `daemon/`, `tools/`, `scripts/`, `tests/` | **MIT** ([`LICENSE`](../LICENSE)) | Permissive; IPC headers (`include/sud_attest_ipc.h`), posture library (`include/sud_posture.h`), and client logic may be reused or adapted freely. |
| `third_party/eac-ebpf/Kernel/ProcessProtectionEvents.h` | **GPL-2.0-only OR MIT** | Dual-licensed by Epic Games specifically so closed-source user-space anti-cheat clients may include the event ABI under the `MIT` option. |
| `third_party/eac-ebpf/Kernel/*.bpf.c`, `*.bpf.h` | **GPL-2.0-only** | Kernel BPF programs; must remain open-source under GPLv2 when distributed. Keeping BPF loading inside an open-source system service (`sud-attestd`) isolates GPLv2 from proprietary user-space vendor components. |
| `kernel/0001..0003*.patch` | **GPL-2.0-only** (UAPI headers `GPL-2.0 WITH Linux-syscall-note`) | Standard Linux kernel submission licensing. |

---

## 3. Anti-Cheat Compatibility & Syscall Parity Guarantees

Anti-cheat and anti-tamper modules frequently execute direct `syscall` instructions and cross-check timing, register state, and exception behavior. `libsud_fastret.so` enforces the following invariants (verified automatically by `tests/test_userspace_security.c` and `tests/test_correctness.c`):

- **Zero Anti-Debug / Process-Query Spoofing:** Only four pure timing/scheduling syscalls are accelerated (`NtQueryPerformanceCounter`, `NtQuerySystemTime`, `NtDelayExecution`, `NtYieldExecution`). All `NtQueryInformationProcess`, memory, object, and security syscalls delegate untouched to Wine.
- **Zero NTP Clock Skew (`CLOCK_MONOTONIC_RAW` Parity):** `NtQueryPerformanceCounter` prefers `CLOCK_MONOTONIC_RAW` (falling back to `CLOCK_MONOTONIC`) at 10 MHz (100 ns ticks)—matching Wine’s `monotonic_counter()` and `wineserver` tick source so direct-syscall QPC never drifts against `RtlQueryPerformanceCounter` or `GetTickCount64`.
- **`NtQuerySystemTime` Parity:** Uses `CLOCK_REALTIME` with half-up rounding `(ts.tv_nsec + 50) / 100` to match Wine’s FILETIME conversion.
- **Automatic `ProcessInstrumentationCallback` Delegation:** Passively observes `NtSetInformationProcess(NtCurrentProcess(), 0x28, ...)` (both 16-byte `PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION` and 8-byte compact pointer forms) using fault-safe memory reads. Whenever a non-NULL callback is registered, all hot-path syscalls delegate cleanly to Wine so the vendor’s instrumentation callback executes on every syscall return; clearing the callback resumes fast-path execution automatically.
- **Bare-Metal `SYSRETQ` & Fault-Probe Fidelity:**
  - `RCX = return_RIP`, `R11 = saved_RFLAGS`, full `XMM0–15` / `YMM0–15` / `ZMM0–31` / `MXCSR` / `DF` preservation.
  - Fault-safe `__ex_table` reads/writes return `STATUS_ACCESS_VIOLATION` (`0xC0000005`) on `NULL`, unmapped, `PROT_NONE`, read-only, page-straddling, or kernel-range pointers without crashing or triggering the caller’s `SIGSEGV` handler—even if the caller registered `SIGSEGV` with `SA_RESETHAND`.
  - Execute-only (`PROT_EXEC`) syscall stubs are inspected fault-safely via `sud_safe_read_u16`.
  - Single-step `TF` (`0x100`), non-64-bit `CS` (WoW64), and Intel CET User Shadow Stack (`ARCH_SHSTK_SHSTK`) fall back cleanly.

---

## 4. Integrating Host Readiness & Attestation

### A. Pre-Flight Host Posture Check (`sud-attest-check`)
Game launchers or Linux anti-cheat runtimes can invoke `sud-attest-check --json` (or embed header-only [`include/sud_posture.h`](../include/sud_posture.h) directly under MIT) to diagnose all 8 Linux gaming integrity prerequisites and surface distro-specific remediation (`grubby`, `rpm-ostree kargs`, `update-grub`, `sdboot-manage`):

1. UEFI Secure Boot + enrolled `db` keys (`SUD_POSTURE_SECURE_BOOT`)
2. TPM 2.0 (`/dev/tpmrm0`) + TCG binary event log (`SUD_POSTURE_TPM2`)
3. Kernel Lockdown in `integrity` or `confidentiality` (`SUD_POSTURE_LOCKDOWN`)
4. Active LSM list containing `bpf` and `lockdown` (`SUD_POSTURE_LSM_BPF`)
5. Kernel module signature enforcement (`SUD_POSTURE_SIG_ENFORCE`)
6. `kexec` disabled (`SUD_POSTURE_NO_KEXEC`)
7. IOMMU active with `iommu.passthrough=0` (`SUD_POSTURE_IOMMU_STRICT`)
8. Stage 2 SUD trampoline availability (`SUD_POSTURE_SUD_STAGE2`)

### B. Out-of-Process Broker IPC & MIT Client SDK (`include/ogi_client.h`, `build/libogi_client.a`)
- Fixed-size ABI (`sizeof(struct sud_attest_req) == 48`, `sizeof(struct sud_attest_resp) == 64`, `sizeof(struct sud_tpm_quote_bundle) == 336`, `sizeof(struct sud_event_hdr) == 16`, verified via `_Static_assert`).
- **MIT-Licensed Vendor Client SDK (`libogi_client.a`):** Zero-dependency C library (`ogi_register`, `ogi_unregister`, `ogi_status`, `ogi_lock_file_fd`, `ogi_request_quote`, `ogi_subscribe`, `ogi_recv_event`) with a complete ~150-line reference example in [`examples/mock_vendor_ac.c`](../examples/mock_vendor_ac.c) linking zero `libbpf`/`libtss2` libraries.
- **Hardware-Signed Remote `TPM2_Quote` (`SUD_ATTEST_OP_QUOTE`) & Zero-`libtss2` Verifier (`tools/sud-attest-verify.c`):**
  - `sud-attestd` creates a TPM-resident restricted ECDSA-P256 Attestation Key (AK), signs SHA-256 PCRs `0..7` + the server-provided 32-byte nonce via `Esys_Quote`, and returns a self-contained `.ogiq` bundle (`ak_pub | TPMS_ATTEST | sig_r | sig_s | event_log`).
  - `tools/sud-attest-verify` links only OpenSSL `libcrypto` (`EVP_DigestVerify`) to validate `TPMS_ATTEST`, server nonce, PCR digest, and ECDSA-P256 signature—demonstrating backend verification with zero TPM libraries on the game server.
- **Daemon Hardening (`daemon/attestd.c`):**
  - Authenticates callers via `SO_PEERCRED` + race-free `SO_PEERPIDFD`, assigns `SYS_getrandom` CSPRNG cookies, enforces per-UID slot quotas (`--max-per-uid`) and same-UID multi-PID session ownership, locks regular-file FDs passed via `SCM_RIGHTS` into `eac-ebpf` `DenyTags` (`-ETXTBSY`), streams real-time `DenialRecord`/`MappedFileRecord`/`ExecRecord` events to up to 8 concurrent vendor subscribers, and detaches/unloads all eBPF links via `pidfd` on target exit.

---

## 5. Remaining Steps for Production Anti-Cheat Deployment

1. **EK Manufacturer Certificate Chain Verification:** Pair `sud-attestd`'s restricted ECDSA-P256 AK with TPM `MakeCredential`/`ActivateCredential` against vendor-trusted TPM manufacturer EK CA certificates on the remote backend.
2. **Production Socket Access Policy:** Launch `sud-attestd` with `--socket-mode 0660` (dedicated systemd group or Polkit authorization) instead of the local development default `0666`.
3. **Vendor/Distro-Signed Native Packaging (No Local `LD_PRELOAD`/`patchelf`):** Ship runtime libraries inside signed Steam Runtime / Proton / distro packages verified with `fs-verity` or IMA and audited via `eac-ebpf`'s `MappedFileEvents`.
4. **Server-Side Authority:** Combine kernel-level `eac-ebpf` protection + hardware `TPM2_Quote` attestation with server-side gameplay validation and behavioral/statistical anomaly detection.
