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
Game launchers or Linux anti-cheat runtimes can invoke `sud-attest-check --json` (or embed header-only [`include/sud_posture.h`](../include/sud_posture.h) directly under MIT) to diagnose all 8 baseline Linux gaming integrity prerequisites plus 3 advisory kernel hardening sysctls, with distro-specific remediation (`grubby`, `rpm-ostree kargs`, `update-grub`, `sdboot-manage`):

1. UEFI Secure Boot + enrolled `db` keys (`SUD_POSTURE_SECURE_BOOT`)
2. TPM 2.0 (`/dev/tpmrm0`) + TCG binary event log (`SUD_POSTURE_TPM2`)
3. Kernel Lockdown in `integrity` or `confidentiality` (`SUD_POSTURE_LOCKDOWN`)
4. Active LSM list containing `bpf` and `lockdown` (`SUD_POSTURE_LSM_BPF`)
5. Kernel module signature enforcement (`SUD_POSTURE_SIG_ENFORCE`)
6. `kexec` disabled (`SUD_POSTURE_NO_KEXEC`)
7. IOMMU active with `iommu.passthrough=0` (`SUD_POSTURE_IOMMU_STRICT`)
8. Stage 2 SUD trampoline availability (`SUD_POSTURE_SUD_STAGE2`)
9. Advisory hardening (`bits 8..10`): `kernel.perf_event_paranoid >= 2`, `kernel.yama.ptrace_scope >= 1`, `kernel.unprivileged_bpf_disabled >= 1`. `sud-attestd` refreshes posture dynamically on every client request so runtime sysctl changes are never stale.

### B. Out-of-Process Broker IPC, MIT Client/Verifier SDKs & Packaging
- Fixed-size ABI (`sud_attest_req == 48B`, `sud_attest_resp == 64B`, `sud_tpm_quote_bundle == 336B`, `sud_tpm_ek_ak_info == 32B`, `sud_event_hdr == 16B`, verified via `_Static_assert`).
- **MIT-Licensed Vendor Client SDK (`libogi_client.a`, `libogi_client.so.1`, `ogi-client.pc`, C++17 `include/ogi.hpp`):**
  - High-level ergonomic handle `ogi_session_t` (`ogi_session_open`, `ogi_session_lock_path`, `ogi_session_quote`, `ogi_session_poll_event`, `ogi_session_close`) plus low-level C API (`ogi_abi_version`, `ogi_register`, `ogi_register_pidfd`, `ogi_unregister_cookie`, `ogi_status_cookie`, `ogi_lock_file_cookie`, `ogi_subscribe_cookie`, `ogi_request_quote`, `ogi_get_ek_ak`, `ogi_activate_credential`).
  - **Steam `pressure-vessel` / Flatpak Container Safety:** `ogi_session_open()` / `ogi_register_pidfd()` pass a `pidfd` over `SCM_RIGHTS`; `sud-attestd` resolves the true root-namespace TGID from `/proc/self/fdinfo/<pidfd>` and all subsequent calls (`LOCK_FILE`, `STATUS`, `SUBSCRIBE`, `UNREGISTER`) key off the returned CSPRNG `cookie` (`SUD_ATTEST_FLAG_BY_COOKIE`), completely eliminating container PID translation bugs.
- **Complete Zero-`libtss2` Backend Trust Chain (`libogi_verify.a`, `ogi-verify.pc`, Go & Rust bindings under `bindings/`):**
  - `ogi_parse_ek_ak_blob()` + `ogi_verify_ek_cert()` (X.509 CA chain + RSA modulus binding) + `ogi_make_credential()` (pure OpenSSL TPM 2.0 Part 1 KDFa + RSA-2048 OAEP `"IDENTITY\0"` + AES-128-CFB + outerHMAC) pair directly with `ogi_activate_credential()` to prove AK residency inside genuine hardware silicon.
  - `sud-attestd` reuses persistent bare-metal TCG EK handle `0x81010001` when present, reads EK certs from NV `0x01c00002` (RSA) or `0x01c0000a` (ECC), and binds `SHA-256("OGI-QUOTE-V1" || server_nonce || le32(posture_mask) || le32(ebpf_active))` into `TPMS_ATTEST.extraData` (`SUD_QUOTE_FLAG_BOUND_CLAIMS`).
  - `ogi_verify_quote_bundle()` and `ogi_replay_tcg_event_log_ex()` verify signatures, bound claims, SHA-256 `TCG_PCR_EVENT2` PCR 0–7 replay, and extract semantic Secure Boot + Linux kernel command-line (`lockdown=`, `lsm=`, `iommu.passthrough=0`, `module.sig_enforce=1`) boot claims.
  - See [`examples/mock_ac_server.c`](../examples/mock_ac_server.c) for the complete 1-command **EK → `ogi_make_credential` → `ogi_activate_credential` → Bound `TPM2_Quote` → `ogi_verify_quote_bundle`** reference flow.
- **Daemon, `systemd` & Distro Packaging (`daemon/attestd.c`, `CMakeLists.txt`, `packaging/`):**
  - Zero-dependency `Type=notify` (`NOTIFY_SOCKET` `READY=1`), `--json-logs` structured telemetry, default `--max-per-uid 8` (for multi-process Proton + `wineserver` sessions), `SocketGroup=ogi` / `SocketMode=0660`, `make install`, CMake `find_package(OGI)`, and distro templates for Fedora/Bazzite (`.spec`), Arch/CachyOS (`PKGBUILD`), and Ubuntu/Debian (`debian/`).

---

## 5. Proton, `wineserver` & Steam `pressure-vessel` Operational Cookbook

1. **Expose the Daemon Socket to Steam `pressure-vessel` / Flatpak:**
   - Ensure the user is a member of the `ogi` group (`sudo usermod -aG ogi "$USER"`).
   - In Steam launch options / Flatpak overrides, bind-mount `/run/sud-attestd/attest.sock` read-write (e.g., `PRESSURE_VESSEL_FILESYSTEMS_RW=/run/sud-attestd/attest.sock` or `flatpak override --filesystem=/run/sud-attestd/attest.sock`).
   - Always use `ogi_session_open()` (with `pidfd_open`) or `ogi_register_pidfd()` + `*_cookie()` APIs so container-local PIDs never leak into root-namespace eBPF maps.
2. **Cooperating Cleanly with `wineserver`:**
   - Wine's `wineserver` (`server/ptrace.c`) uses `process_vm_readv`/`process_vm_writev`/`ptrace` during Windows process creation and cross-process handle operations.
   - Register the protected game PID **after** Wine process startup completes (inside your native Linux runtime init or game entry point), and also register the session's `wineserver` PID (default `--max-per-uid 8` leaves ample slots) so external cheats cannot hijack Wine handle tables via `wineserver` memory tampering.
3. **Race-Free `MappedFileRecord` & `DenyTags` Verification Pattern:**
   - When your subscriber receives a `MappedFileRecord` (or before loading a game/AC binary), avoid TOCTOU path races by:
     1. Opening the file once (`int fd = open(path, O_RDONLY | O_CLOEXEC)`).
     2. Verifying `fstat(fd, &st)` matches `(ev->Device, ev->Inode)`.
     3. Locking the open descriptor immediately via `ogi_session_lock_fd(sess, fd)` (`-ETXTBSY` blocks any concurrent writer).
     4. Computing SHA-256 or reading the kernel-verified `fs-verity` digest (`FS_IOC_MEASURE_VERITY`) over that same locked `fd`.

---

## 6. Remaining Steps for Production Anti-Cheat Deployment

1. **Pin TPM Manufacturer EK CA Roots on Your Backend:** Pass your trusted TPM manufacturer CA bundle (Intel/AMD/Infineon/Nuvoton/STMicroelectronics) to `ogi_verify_ek_cert()` before issuing `ogi_make_credential()`.
2. **Vendor/Distro-Signed Native Packaging (No Local `LD_PRELOAD`/`patchelf`):** Ship runtime libraries inside signed Steam Runtime / Proton / distro packages verified with `fs-verity` or IMA.
3. **Server-Side Authority:** Combine kernel-level `eac-ebpf` protection + hardware `TPM2_Quote` attestation with server-side gameplay validation and behavioral/statistical anomaly detection.
