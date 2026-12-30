# open-gaming-integrity — Open Linux SUD Acceleration & Process Integrity Reference Stack

An open-source, clean-room Linux x86-64 systems engineering reference stack advancing two complementary pillars of native-class Windows compatibility and game integrity under Wine and Proton:

1. **Low-Latency Syscall User Dispatch (SUD):** An upstream-targeted Linux kernel RFC v5 patch series (`PR_SYS_DISPATCH_TRAMPOLINE_ON`) paired with a decoupled, zero-`rt_sigreturn` user-space runtime (`libsud_fastret.so`) that cuts direct Win64 `syscall` overhead by **21.3×** (`-95.3%`) in live QEMU E2E testing without modifying Wine's `ntdll.so` source tree.
2. **Interoperable Process Protection, Hardware TPM 2.0 Attestation & Vendor SDKs:** An open-source reference integration built directly on Epic Games' upstream [`EpicGames/eac-ebpf`](https://github.com/EpicGames/eac-ebpf) (`v0.1.0` / `4cceae9`) BPF LSM kernel ABI, accompanied by a hardened `systemd`-socket-activated daemon (`sud-attestd`), MIT-licensed client & zero-`libtss2` backend verifier SDKs (`libogi_client.so.1`/`libogi_client.a`, `libogi_verify.a`), cross-distro host posture CLI (`sud-attest-check`), `pkg-config` / `make install` packaging, and one-command vendor evaluation reporting (`make vendor-report`).

> **Non-Bypass & Cross-Vendor Alignment Policy**
> `open-gaming-integrity` is **not** an anti-cheat bypass, stealth injector, or tampering utility. Its goal is to provide auditable, vendor-neutral Linux kernel primitives and open reference tooling that **Linux kernel maintainers (LKML)**, **Valve / Collabora / Wine**, **Linux distributions**, and **anti-cheat vendors (Epic Games / EAC, BattlEye, EA, Riot, etc.)** can inspect, benchmark, and collaborate around—reusing upstream kernel interfaces (SUD, BPF LSM, Lockdown, TPM 2.0) rather than out-of-tree kernel modules or fragmented proprietary hooks.

---

## Cross-Vendor Architecture & Responsibility Boundaries

To align with upstream Linux, Wine clean-room policies, and vendor threat models, the stack keeps each trust boundary strictly separated:

| Layer | Component in This Repo | Long-Term Upstream / Ecosystem Owner | Trust & Coupling Boundary |
| :--- | :--- | :--- | :--- |
| **1. Kernel Primitive** | [`kernel/0001..0003`](kernel/) (`PR_SYS_DISPATCH_TRAMPOLINE_ON`, RFC v5) | Upstream Linux (`kernel/entry/`, `arch/x86/entry/`) | Completely **anti-cheat-agnostic** general-purpose x86-64 SUD performance primitive (benefits Wine/Proton, emulators, sandboxes, binary translators). |
| **2. SUD Runtime** | `libsud_fastret.so` ([`src/`](src/)) | Evaluation runtime today; clean-room ABI reference for Wine / Proton `ntdll` | Built with `-mgeneral-regs-only` (`0` SIMD instructions, `0` `__tls_get_addr` hot-path calls, `0` `libbpf`/`libtss2` links). Accelerates pure timing/scheduling syscalls only; keeps zero vendor code inside Wine. |
| **3. Kernel Process Protection** | [`third_party/eac-ebpf/`](third_party/eac-ebpf/) (verbatim `v0.1.0` submodule) | Upstream [`EpicGames/eac-ebpf`](https://github.com/EpicGames/eac-ebpf) (`GPL-2.0-only` BPF / `MIT` `ProcessProtectionEvents.h`) | Reuses Epic's exact BPF LSM hooks (`ptrace_access_check`, `ptrace_traceme`, `bpf_map`, `file_open`, `file_mprotect`, `mmap_file`, `sched_process_exec`) and ring-buffer ABI verbatim. |
| **4. Host Attestation Service** | [`daemon/attestd.c`](daemon/attestd.c), [`daemon/sud-attestd.{service,socket}`](daemon/), [`daemon/sysusers-ogi.conf`](daemon/sysusers-ogi.conf) | Distro-packaged / vendor-integrated `systemd` service | Runs strictly **out-of-process** (`SocketGroup=ogi`, `SocketMode=0660`) with `CAP_BPF` / TPM2 access; attaches/detaches `eac-ebpf` via `SO_PEERCRED` + `SO_PEERPIDFD` / `SCM_RIGHTS` `pidfd` so privileged libs never enter the game process. |
| **5. Vendor Client & Verifier SDKs** | [`include/ogi_client.h`](include/ogi_client.h), [`include/ogi_verify.h`](include/ogi_verify.h), [`tools/sud-attest-verify.c`](tools/sud-attest-verify.c) | Anti-cheat clients & game backends | Pure **MIT** SDKs: `libogi_client.so.1`/`.a` (zero `libbpf`/`libtss2`) and `libogi_verify.a` (OpenSSL `libcrypto`-only TPM2 quote + TCG event log replay verifier) with `pkg-config` (`ogi-client.pc`, `ogi-verify.pc`). |
| **6. Host Readiness & Reporting** | [`tools/sud-attest-check.c`](tools/sud-attest-check.c), [`scripts/vendor_report.sh`](scripts/vendor_report.sh), [`scripts/patch_proton_dt_needed.sh`](scripts/patch_proton_dt_needed.sh) | Distros (Fedora, Silverblue/Bazzite, SteamOS, Ubuntu, CachyOS) & vendor CI | 8 baseline + 3 advisory posture checks (`--json`), one-command evaluation report (`make vendor-report`), and `DT_NEEDED` + SHA-256 manifest tooling. |

---

## Technical Components

### 1. Stage 2 Linux Kernel RFC v5 Patch Series (`PR_SYS_DISPATCH_TRAMPOLINE_ON`)

An upstream-style 3-patch RFC v5 series for Linux 6.x/7.x x86-64 is maintained under [`kernel/`](kernel/) and verified end-to-end in live QEMU by [`tests/verify_kernel_e2e.sh`](tests/verify_kernel_e2e.sh) (`make verify-kernel`):

1. [`kernel/0001-entry-sud-add-PR_SYS_DISPATCH_TRAMPOLINE_ON-core-plu.patch`](kernel/0001-entry-sud-add-PR_SYS_DISPATCH_TRAMPOLINE_ON-core-plu.patch) — UAPI (`PR_SYS_DISPATCH_TRAMPOLINE_ON = 3`, 48-byte `struct syscall_user_dispatch_trampoline` supporting `EXCLUSIVE`/`INCLUSIVE` modes, plus extensible 48-byte `struct ptrace_sud_config_v2` for CRIU checkpoint/restore while preserving legacy 32-byte `struct ptrace_sud_config`), generic SUD plumbing with `__weak` arch defaults (`-EOPNOTSUPP` on unsupported architectures), and full `clear_syscall_work_syscall_user_dispatch()` cleanup across `fork()`/`clone()` and `execve()`. (`checkpatch.pl --strict`: 0 errors, 0 warnings, 0 checks)
2. [`kernel/0002-x86-entry-implement-SUD-SYSRETQ-trampoline-dispatch.patch`](kernel/0002-x86-entry-implement-SUD-SYSRETQ-trampoline-dispatch.patch) — Out-of-line x86-64 `SYSRETQ` trampoline implementation in `arch/x86/entry/sud.c` (zero header additions to `asm/syscall.h`), enforcing task-aware Intel CET User Shadow Stack (`ARCH_SHSTK_SHSTK` / `shstk_is_enabled()`) rejection/fallback, runtime 4-level/LA57 `TASK_SIZE_MAX` + `__VIRTUAL_MASK` canonical checks, `regs->cs`/`regs->ss` + `TF`/`RF` + `!in_ia32_syscall()` fallback (ABI-agnostic—never misclassifies foreign bit-30 syscall IDs as x32), LAM `untagged_addr()` on both `selector` and `trampoline_tls`, and `syscall_set_nr(current, regs, -1)` after `syscall_rollback()` so pending async signals cannot trigger `-ERESTARTSYS` `RIP -= 2` corruption on `trampoline_rip`.
3. [`kernel/0003-selftests-sud-docs-add-PR_SYS_DISPATCH_TRAMPOLINE_ON.patch`](kernel/0003-selftests-sud-docs-add-PR_SYS_DISPATCH_TRAMPOLINE_ON.patch) — Six new kselftests in `tools/testing/selftests/syscall_user_dispatch/sud_test.c` (`trampoline_bad_param`, `trampoline_ptrace_config`, `trampoline_fork_reset`, `trampoline_execve_reset`, x86-64 `trampoline_dispatch_and_return` with live `XMM0` preservation, and `trampoline_async_signal_no_restart` firing `SA_RESTART` `SIGALRM` under `RAX = -512`) plus `Documentation/admin-guide/syscall-user-dispatch.rst`. (`checkpatch.pl --strict`: 0 errors, 0 warnings, 0 checks)

### 2. Clean-Room SUD Fast-Return Runtime (`libsud_fastret.so`)

Designed as a standalone evaluation runtime (usable via `DT_NEEDED` or `LD_PRELOAD` without patching Wine's `ntdll.so`):

- **Signal & Dispatch Interposition ([`src/sud_fastret.c`](src/sud_fastret.c)):** Captures Wine's per-thread SUD selector pointer into an `initial-exec` TLS slot (zero `__tls_get_addr@plt` in hot paths) for both `PR_SYS_DISPATCH_EXCLUSIVE_ON` (`1`) and `PR_SYS_DISPATCH_INCLUSIVE_ON` (`2`) via `prctl()` and `syscall(SYS_prctl, ...)`. Exports `sigaction` and glibc's strong alias `__sigaction` behind a spinlock-guarded `sigaction_impl` with transparent `oldact` queries, `SIG_DFL`/`SIG_IGN` passthrough, and caller `sa_mask` restoration on fallback.
- **Dynamic PE64 `ntdll.dll` SSN Auto-Discovery ([`src/pe_ssn.c`](src/pe_ssn.c), [`src/pe_ssn.h`](src/pe_ssn.h)):** Lock-free, async-signal-safe lazy scanner parses Wine's mapped 64-bit `ntdll.dll` `IMAGE_EXPORT_DIRECTORY` from `/proc/self/maps` to resolve live syscall numbers (`mov r10, rcx; mov eax, <imm32>`) strictly for the four pure timing/scheduling exports below, falling back to Win10/11 defaults in standalone Linux test harnesses.
- **Fault-Safe Hot-Path Dispatch (Pure Timing & Scheduling Only):** Safely validates user pointers (`safe_read_u64` / `safe_write_u64`) via `__ex_table`-style `SIGSEGV` fixups returning `0xC0000005` (`STATUS_ACCESS_VIOLATION`) on `NULL`, unmapped, `PROT_NONE`, or read-only buffers without crashing. Accelerates only pure timing/scheduling syscalls:
  - `NtQueryPerformanceCounter` (default `0x0031`) via vDSO `CLOCK_MONOTONIC_RAW` (fallback `CLOCK_MONOTONIC`, 10 MHz / 100 ns ticks) matching Wine's `monotonic_counter()` with zero NTP skew.
  - `NtDelayExecution` (default `0x0034`) for non-alertable bounded relative delays (with `EINTR` retry; falls back on alertable, absolute, or `INT64_MIN` / unbounded intervals).
  - `NtYieldExecution` (default `0x0046`) via `sched_yield()`.
  - `NtQuerySystemTime` (default `0x005a`) computing Windows FILETIME (100 ns ticks since 1601-01-01, half-up rounded like Wine) via vDSO `CLOCK_REALTIME`.
  - **Strict Observability & Instrumentation Delegation:** All security-, process-, and debugger-inspection syscalls (explicitly including `NtQueryInformationProcess`), non-SUD `SIGSYS`, `rsp & 0xFFF < 16` guard-page boundaries, single-step `TF` (`0x100`), non-64-bit `CS` (WoW64), and Intel CET Shadow Stack threads delegate untouched to Wine's original `sigsys_handler`. Additionally, `libsud_fastret.so` passively observes `NtSetInformationProcess(NtCurrentProcess(), 0x28, ...)` (`ProcessInstrumentationCallback`) and automatically delegates all traps to Wine whenever an instrumentation callback is installed.
- **Zero-Copy `mcontext_t` + `xrstor64` + Exact AMD64 `SYSRETQ` ABI Fidelity ([`src/trampoline_x86_64.S`](src/trampoline_x86_64.S)):**
  - Compiled with `-mgeneral-regs-only` (`0` `%xmm/%ymm/%zmm` instructions across the shared library), Full RELRO (`-Wl,-z,relro,-z,now`), NX stack, and `0` TEXTREL.
  - **Stage 1 (`SIGSYS` fast-return):** Restores full FPU/AVX/AVX-512 state via `xrstor64` (`fxrstor64` fallback) directly from `mcontext_t.fpregs`, loads GPRs directly from `mcontext_t.gregs[]`, flips `*selector = SYSCALL_DISPATCH_FILTER_BLOCK`, sets `RCX = return_RIP` and `R11 = saved_RFLAGS` to match hardware `SYSRETQ` ABI semantics exactly, and `ret`s without invoking `rt_sigreturn`.
  - **Stage 2 (`PR_SYS_DISPATCH_TRAMPOLINE_ON` arrival):** `__wine_sud_kernel_trampoline` / `__sud_kernel_trampoline` handles direct kernel `SYSRETQ` arrival with zero `SIGSYS` delivery and zero `xsave`/`xrstor` on the hot path; cold syscalls save live FPU/SIMD state via `xsave64`/`fxsave64` before delegating to Wine's `sigsys_handler`.

### 3. `EpicGames/eac-ebpf` Broker, Bound-Claims `TPM2_Quote`, EK/AK Activation & MIT SDKs

- **Verbatim Upstream Submodule (`third_party/eac-ebpf/`, pinned to `v0.1.0` / `4cceae9`):** Built directly via Epic's `Kernel/Makefile` against kernel BTF (`make bpf`), preserving Epic's `GPL-2.0-only` license for `Kernel/*.bpf.c` and the `MIT` option for `Kernel/ProcessProtectionEvents.h`.
- **Hardened Open-Source `systemd` Broker ([`daemon/attestd.c`](daemon/attestd.c), [`daemon/sud-attestd.{service,socket}`](daemon/), [`daemon/sysusers-ogi.conf`](daemon/sysusers-ogi.conf)):**
  - Socket-activated (`Type=notify` via zero-dep `NOTIFY_SOCKET` `READY=1`) on `/run/sud-attestd/attest.sock` (`SocketGroup=ogi`, `SocketMode=0660`), supports `--json-logs`, refreshes host posture dynamically per request, authenticates peers via `SO_PEERCRED` + `SO_PEERPIDFD`, assigns CSPRNG cookies (`SYS_getrandom`), enforces per-UID slot quotas (default `--max-per-uid 8` for multi-process Proton + `wineserver`), supports Steam `pressure-vessel` / Flatpak PID namespaces via `SCM_RIGHTS` `pidfd` + cookie-keyed (`SUD_ATTEST_FLAG_BY_COOKIE`) IPC, and detaches/unloads all eBPF links via `pidfd` on target exit.
  - Attaches Epic's `ProcessProtection` BPF LSM programs, populates `ProtectedTgids` and `ProtectedMapIds`, supports **`SCM_RIGHTS` FD-based `DenyTags` inode locking** (`SUD_ATTEST_OP_LOCK_FILE` → `-ETXTBSY` on external write), streams **UID/PID-isolated** `DenialRecord` / `MappedFileRecord` / `ExecRecord` events to up to 8 concurrent vendor subscribers (`SUD_ATTEST_OP_SUBSCRIBE`), and emits `SUD_EVENT_TYPE_DROPS` whenever ring-buffer drops increment.
  - **Hardware-Signed Bound-Claims `TPM2_Quote` & EK/AK `ActivateCredential`:** Reuses persistent bare-metal TCG EK handle `0x81010001` when present, reads EK X.509 certs from NV `0x01c00002` (RSA) or `0x01c0000a` (ECC), creates/caches a TPM-resident restricted signing ECDSA P-256 AK over `/dev/tpmrm0` (or `swtpm`), binds `SHA-256("OGI-QUOTE-V1" || nonce || posture_mask || ebpf_active)` into `TPMS_ATTEST.extraData` (`SUD_QUOTE_FLAG_BOUND_CLAIMS`) over PCRs `0..7`, and exposes `SUD_ATTEST_OP_GET_EK_AK` + `SUD_ATTEST_OP_ACTIVATE_CRED`.
- **Zero-`libtss2` Backend Verifier Library, CLI & Language Bindings ([`include/ogi_verify.h`](include/ogi_verify.h), [`src/ogi_verify.c`](src/ogi_verify.c), [`bindings/`](bindings/)):**
  - `build/libogi_verify.a` and `build/sud-attest-verify` link only OpenSSL `libcrypto` to implement `ogi_verify_ek_cert()`, pure-OpenSSL TPM 2.0 `ogi_make_credential()`, `ogi_verify_quote_bundle()`, and `ogi_replay_tcg_event_log_ex()` (SHA-256 `TCG_PCR_EVENT2` PCR 0–7 replay + semantic Secure Boot & kernel cmdline claim extraction).
  - Ships **Go (`bindings/go/ogiverify/`)** and **Rust (`bindings/rust/ogi-verify/`)** backend verifier bindings plus an end-to-end **EK → `MakeCredential` → `ActivateCredential` → Bound `TPM2_Quote` → Verify** demo in [`examples/mock_ac_server.c`](examples/mock_ac_server.c).
- **MIT-Licensed Vendor Client SDK & Build/Distro Ecosystem ([`include/ogi_client.h`](include/ogi_client.h), [`include/ogi.hpp`](include/ogi.hpp), [`CMakeLists.txt`](CMakeLists.txt), [`packaging/`](packaging/)):**
  - Ships `build/libogi_client.a`, versioned `build/libogi_client.so.1`, high-level container-safe `ogi_session_t` handle, header-only **C++17 RAII wrapper (`include/ogi.hpp`)**, **CMake `find_package(OGI CONFIG REQUIRED)`**, `pkg-config` (`ogi-client.pc`, `ogi-verify.pc`), GitHub Actions CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)), and distro recipes for Fedora/Bazzite (`.spec`), Arch/CachyOS (`PKGBUILD`), and Ubuntu/Debian (`debian/`).
- **Cross-Distro Host Posture CLI ([`tools/sud-attest-check.c`](tools/sud-attest-check.c), [`include/sud_posture.h`](include/sud_posture.h)):** Evaluates all 8 baseline Linux gaming host integrity requirements + 3 advisory hardening sysctls (`kernel.perf_event_paranoid >= 2`, `kernel.yama.ptrace_scope >= 1`, `kernel.unprivileged_bpf_disabled >= 1`) with `--json`, `--strict`, and distro-aware remediation (`grubby`, `rpm-ostree kargs`, `update-grub`, `sdboot-manage`).
- **Zero-`LD_PRELOAD` Packaging Prototype ([`scripts/patch_proton_dt_needed.sh`](scripts/patch_proton_dt_needed.sh)) & Evaluation Report ([`scripts/vendor_report.sh`](scripts/vendor_report.sh)):** Uses `patchelf --add-needed` / `--remove-needed` + SHA-256 runtime manifests (`build/libsud_fastret.manifest`), and generates `build/vendor-report.{json,md}` via `make vendor-report`.

---

## Path to Cross-Vendor Production Adoption

This repository is an **end-to-end working prototype and interoperability reference** (see [`docs/VENDOR_INTEGRATION.md`](docs/VENDOR_INTEGRATION.md) and [`SECURITY.md`](SECURITY.md) for the full vendor integration guide, Proton/`wineserver`/`pressure-vessel` cookbook, licensing matrix, and threat model). Reaching full production sign-off from Linux kernel maintainers, Valve/Collabora, distros, and anti-cheat vendors requires three remaining ecosystem steps:

1. **Upstream LKML Consumer for `PR_SYS_DISPATCH_TRAMPOLINE_ON`:** Mainline Linux requires an acknowledged upstream userspace consumer before merging permanent `prctl` UAPI. The kernel RFC v5 series is intentionally kept **100% anti-cheat-agnostic** so Wine/Proton maintainers (Valve/Collabora) or other SUD consumers can adopt the ~50-line trampoline glue directly in upstream `ntdll` once reviewed.
2. **Backend TPM Manufacturer EK CA Trust Store:** `libogi_verify.a` implements `ogi_verify_ek_cert()`, `ogi_make_credential()`, and `ogi_verify_quote_bundle()`. Production game backends supply their trusted TPM manufacturer root/intermediate CA bundle (Intel/AMD/Infineon/Nuvoton/STMicroelectronics).
3. **Vendor/Distro-Signed Native Runtime Packaging:** Anti-cheat threat models do not allow end-user binary patching (`LD_PRELOAD` or local `patchelf`) in production. The `DT_NEEDED` + SHA-256 manifest workflow, `CMakeLists.txt`, `make install`, and `packaging/` recipes serve as a bridge toward distribution through signed Steam Runtime / Proton / distro packages verified with `fs-verity`/IMA and audited via `eac-ebpf`'s `MappedFileEvents`.

---

## Build, Test, and Verification (Linux 5.11+ x86_64)

```bash
make all            # Build libsud_fastret.so, bench_sud, correctness & security suites (-Wall -Wextra -Werror)
make bpf            # Build EpicGames/eac-ebpf (v0.1.0 / 4cceae9) against kernel BTF
make daemon         # Build hardened systemd attestation & eBPF broker daemon (build/sud-attestd)
make tools          # Build sud-attest-check, sud-attest-verify, libogi_client.{a,so.1}, libogi_verify.a, .pc files, mock_vendor_ac, mock_ac_server, test_attest_security
make manifest       # Generate SHA-256 DT_NEEDED runtime manifest (build/libsud_fastret.manifest)
make install        # Install headers (incl. ogi.hpp), libs, pkg-config, CLI tools, daemon, and hardened systemd/sysusers units (supports DESTDIR/PREFIX)
make vendor-report  # Generate build/vendor-report.{json,md} (posture, SUD benchmarks, binary isolation audit)
make test           # Run 13-suite correctness tests (baseline + LD_PRELOAD fast-return)
make test-security  # Run 13-suite userspace + 28-test kernel security audits
make test-attest    # Run 7-stage host attestation, 12-suite C broker security audit, swtpm MakeCredential/ActivateCredential/Quote, mock_ac_server & DT_NEEDED tests
make verify         # Full 7-stage host E2E verification (ELF/disasm/RELRO/SIMD audit, strace rt_sigreturn == 0, security)
make verify-kernel  # Patch checkpatch --strict, x86-64 + ARCH=i386 W=1 builds, live QEMU boot (sud_test + security + 4-denial eac-ebpf + process_vm_readv/writev + /dev/tpmrm0 TPM2_Quote + SDK + Stage 2)
make bench          # Run 500,000-call NtQueryPerformanceCounter benchmark
```

`Makefile` and `tests/verify_kernel_e2e.sh` automatically use `ccache`, `ld.lld`, and `CONFIG_KERNEL_LZ4=y` when available for rapid incremental iteration (~15–35s full live QEMU E2E loop once `bzImage` is built).

---

## Benchmark & Verification Results

### Host Benchmark (Linux 6.18.65 x86_64, 500,000 `NtQueryPerformanceCounter` calls)

| Mode | Total Time | Per Syscall | Saved vs Baseline | Speedup |
| :--- | ---: | ---: | ---: | ---: |
| Baseline (`SIGSYS` + `rt_sigreturn`) | 526.23 ms | **1,052.5 ns/call** | — | 1.00× |
| Stage 1 Fast-Return (zero `rt_sigreturn`) | 366.80 ms | **733.6 ns/call** | **318.9 ns/call** (-30.3%) | **1.43×** |
| Stage 2 Trampoline (`__wine_sud_kernel_trampoline` user-space floor, zero `SIGSYS`/`xsave`) | 32.87 ms | **65.7 ns/call** | **986.8 ns/call** (-93.8%) | **16.0×** *(user-space floor)* |

### Live QEMU Patched-Kernel Benchmark (Linux 7.4.0+ x86_64, 20,000 `NtQueryPerformanceCounter` calls)

| Mode | Total Time | Per Syscall | Saved vs Baseline | Speedup |
| :--- | ---: | ---: | ---: | ---: |
| Baseline (`SIGSYS` + `rt_sigreturn`) | 324.81 ms | **16,240.4 ns/call** | — | 1.00× |
| Stage 1 Fast-Return (`LD_PRELOAD`, zero `rt_sigreturn`) | 260.59 ms | **13,029.7 ns/call** | **3,210.7 ns/call** (-19.8%) | **1.25×** |
| **LIVE Stage 2 Kernel `SYSRETQ` Trampoline** (`20,000/20,000` hits) | **15.23 ms** | **761.7 ns/call** | **15,478.7 ns/call** (-95.3%) | **21.3×** |

### Live QEMU Patched-Kernel E2E Results (`make verify-kernel`)

- **Static & Binary Hardening Audits (`make verify` + `make test-attest`):** `0` `%xmm/%ymm/%zmm` instructions across `libsud_fastret.so`, `0` `libbpf`/`libtss2` dependencies in `libsud_fastret.so`, `0` `libtss2` dependencies in `sud-attest-verify` / `libogi_verify.a`, `0` `__tls_get_addr` calls in hot paths, NX stack, Full RELRO + `BIND_NOW`, `0` TEXTREL, and kernel-verified `strace` `rt_sigreturn` reduction **`1150 → 0`**.
- **Compiler Checks:** `x86_64` `W=1` (`kernel/entry/syscall_user_dispatch.o`, `arch/x86/entry/sud.o`, full `bzImage` with `CONFIG_SECCOMP_FILTER=y`, `CONFIG_CROSS_MEMORY_ATTACH=y`, `CONFIG_DEBUG_INFO_BTF=y`, `CONFIG_BPF_LSM=y`, `CONFIG_SECURITY_LOCKDOWN_LSM=y`, `CONFIG_TCG_TPM=y`, `CONFIG_TCG_TIS=y`, `CONFIG_X86_USER_SHADOW_STACK=y`, `CONFIG_X86_5LEVEL=y`, `CONFIG_IA32_EMULATION=y`, `CONFIG_X86_X32_ABI=y`, `CONFIG_CHECKPOINT_RESTORE=y`) and `ARCH=i386` `W=1` (`kernel/entry/syscall_user_dispatch.o`) — **0 errors, 0 warnings**.
- **Upstream Linux kselftest `sud_test` (booted live on patched Linux 7.4.0+ with `lsm=lockdown,bpf lockdown=integrity`):** **`13 / 13` passed (`pass:13 fail:0 skip:0 error:0`)**.
- **Kernel, Userspace & Attestation Broker Security Audits:** 28-test `test_kernel_security` (`warn=0 fail=0`), both Stage 1 + live Stage 2 13-suite `test_userspace_security` (`fail=0`), and 10-suite `test_attest_security` (`fail=0`, covering 8+3 posture invariants, `TCG_PCR_EVENT2` SHA-256 event log replay, malformed IPC fuzz, CSPRNG cookies, `SCM_RIGHTS` `pidfd` registration/rejection, per-UID quotas, `SCM_RIGHTS` file FD validation, subscriber limits, live `SUD_ATTEST_OP_GET_EK_AK`, and live `DenyTags` `-ETXTBSY` + event streaming) passed.
- **Live `/dev/tpmrm0` Hardware Bound-Claims `TPM2_Quote` + OpenSSL Verifier (`swtpm` via QEMU `tpm-tis`):** `sud-attestd` provisioned an ECDSA-P256 restricted AK, signed PCRs `0..7` + bound claims (`claims_bound=yes`) via `Esys_Quote`, and zero-`libtss2` `sud-attest-verify` / `libogi_verify.a` cryptographically verified the quote and rejected both corrupted signatures and forged `posture_mask` headers.
- **Live `EpicGames/eac-ebpf` (All 4 Denial Types + `process_vm_readv`/`writev`) + `libogi_client` SDK + `DT_NEEDED` (zero `LD_PRELOAD`):** Verified `DENIAL type=GAME` (`PTRACE_ATTACH`, `/proc/<pid>/mem`, `process_vm_readv`, and `process_vm_writev` → `EPERM`), `DENIAL type=SERVICE` (`PTRACE_ATTACH` + `process_vm_readv` on `sud-attestd`), `DENIAL type=FILE` (`DenyTags` `O_WRONLY` → `ETXTBSY`, streamed live to vendor subscriber), and `DENIAL type=BPF_MAP` (`BPF_MAP_GET_FD_BY_ID` → `EPERM` on all 8 maps), alongside `mock_vendor_ac` and `DT_NEEDED` Stage 1 & Stage 2 targets (`1,150/1,150` traps, clean eBPF detach/unload with `exec_drops=0 mapped_drops=0`).
- **`libsud_fastret.so` Live Stage 2 Kernel `SYSRETQ` Correctness (`SUD_FASTRET_STAGE2=1`):** **`132,421 / 132,421` live Stage 2 trampoline hits + `151` cold fallbacks** across all 12 live suites (verifying 100% delegation of `NtQueryInformationProcess`).

---

## Environment Variables & Prototype Usage

- `SUD_FASTRET_STATS=1` — Prints SSN source (`ntdll.dll PE exports` vs `Win10/11 defaults`), attestation daemon status, trapped Windows `Nt*` syscall hit counts, and Stage 1/2 fast-return vs. fallback totals on process exit.
- `SUD_FASTRET_ENABLE=0` — Runtime kill-switch forcing all `SIGSYS` traps through Wine's original handler.
- `SUD_FASTRET_STAGE2=1` — Requests `PR_SYS_DISPATCH_TRAMPOLINE_ON` (`3`) kernel dispatch targeting `__wine_sud_kernel_trampoline`, falling back transparently to Stage 1 `SIGSYS` fast-return on stock kernels.
- `SUD_FASTRET_ATTEST=1` — Opt-in constructor IPC handshake to `sud-attestd` (via `SUD_ATTEST_SOCK`, default `/run/sud-attestd/attest.sock`) to register the process under `EpicGames/eac-ebpf` and record host posture.

### Local Evaluation with Wine / Proton

For local benchmarking or profiling (not intended for protected online multiplayer sessions without vendor integration), stage `libsud_fastret.so` inside a path visible to the container/prefix and run:

```bash
SUD_FASTRET_STATS=1 LD_PRELOAD="/path/to/libsud_fastret.so:$LD_PRELOAD" %command%
```

Or check your Linux host's readiness for BPF LSM + Lockdown + TPM 2.0 integrity stacks, or generate a full vendor evaluation report:

```bash
./build/sud-attest-check
./build/sud-attest-check --json
make vendor-report
```

---

## Licensing & Security

- **Userspace runtime, daemon, client & verifier SDKs, CLI, IPC headers, tests, and tooling (`src/`, `include/`, `daemon/`, `tools/`, `scripts/`, `tests/`, `examples/`):** Licensed under the **MIT License** ([`LICENSE`](LICENSE)).
- **Linux kernel RFC patch series (`kernel/`):** `GPL-2.0-only` (UAPI headers `GPL-2.0 WITH Linux-syscall-note`).
- **Upstream `EpicGames/eac-ebpf` submodule (`third_party/eac-ebpf/`):** `GPL-2.0-only` for `Kernel/*.bpf.c`; dual-licensed `GPL-2.0-only OR MIT` for `Kernel/ProcessProtectionEvents.h`.
- **Threat Model & Disclosure:** See [`SECURITY.md`](SECURITY.md) and [`docs/VENDOR_INTEGRATION.md`](docs/VENDOR_INTEGRATION.md).
