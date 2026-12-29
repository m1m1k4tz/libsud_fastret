# open-gaming-integrity — Open Linux SUD Acceleration & Process Integrity Reference Stack

An open-source, clean-room Linux x86-64 systems engineering reference stack advancing two complementary pillars of native-class Windows compatibility and game integrity under Wine and Proton:

1. **Low-Latency Syscall User Dispatch (SUD):** An upstream-targeted Linux kernel RFC v5 patch series (`PR_SYS_DISPATCH_TRAMPOLINE_ON`) paired with a decoupled, zero-`rt_sigreturn` user-space runtime (`libsud_fastret.so`) that cuts direct Win64 `syscall` overhead by up to **21.8×** in live QEMU E2E testing without modifying Wine's `ntdll.so` source tree.
2. **Interoperable Process Protection & Host Attestation:** An open-source reference integration built directly on Epic Games' upstream [`EpicGames/eac-ebpf`](https://github.com/EpicGames/eac-ebpf) (`v0.1.0` / `4cceae9`) BPF LSM kernel ABI, accompanied by a `systemd`-socket-activated daemon (`sud-attestd`), a cross-distro host posture validator (`sud-attest-check`), and signed-manifest `DT_NEEDED` packaging tooling.

> **Non-Bypass & Cross-Vendor Alignment Policy**
> `open-gaming-integrity` is **not** an anti-cheat bypass, stealth injector, or tampering utility. Its goal is to provide auditable, vendor-neutral Linux kernel primitives and open reference tooling that **Linux kernel maintainers (LKML)**, **Valve / Collabora / Wine**, **Linux distributions**, and **anti-cheat vendors (Epic Games / EAC, BattlEye, EA, Riot, etc.)** can inspect, benchmark, and collaborate around—reusing upstream kernel interfaces (SUD, BPF LSM, Lockdown, TPM 2.0) rather than out-of-tree kernel modules or fragmented proprietary hooks.

---

## Cross-Vendor Architecture & Responsibility Boundaries

To align with upstream Linux, Wine clean-room policies, and vendor threat models, the stack keeps each trust boundary strictly separated:

| Layer | Component in This Repo | Long-Term Upstream / Ecosystem Owner | Trust & Coupling Boundary |
| :--- | :--- | :--- | :--- |
| **1. Kernel Primitive** | [`kernel/0001..0003`](kernel/) (`PR_SYS_DISPATCH_TRAMPOLINE_ON`, RFC v5) | Upstream Linux (`kernel/entry/`, `arch/x86/entry/`) | Completely **anti-cheat-agnostic** general-purpose x86-64 SUD performance primitive (benefits Wine/Proton, emulators, sandboxes, binary translators). |
| **2. SUD Runtime** | `libsud_fastret.so` ([`src/`](src/)) | Evaluation runtime today; clean-room ABI reference for Wine / Proton `ntdll` | Built with `-mgeneral-regs-only` (`0` SIMD instructions, `0` `__tls_get_addr` hot-path calls, `0` `libbpf`/`libtss2` links). Accelerates pure timing/scheduling syscalls only; keeps zero vendor code inside Wine. |
| **3. Kernel Process Protection** | [`third_party/eac-ebpf/`](third_party/eac-ebpf/) (verbatim `v0.1.0` submodule) | Upstream [`EpicGames/eac-ebpf`](https://github.com/EpicGames/eac-ebpf) (`GPL-2.0-only` BPF / `MIT` `ProcessProtectionEvents.h`) | Reuses Epic's exact BPF LSM hooks (`ptrace_access_check`, `ptrace_traceme`, `bpf_map`, `file_open`, `bprm_check_security`, `mmap_file`) and ring-buffer ABI verbatim. |
| **4. Host Attestation Service** | [`daemon/attestd.c`](daemon/attestd.c), [`daemon/sud-attestd.{service,socket}`](daemon/) | Distro-packaged / vendor-integrated `systemd` service | Runs strictly **out-of-process** with `CAP_BPF` / TPM2 access; attaches/detaches `eac-ebpf` via `SO_PEERCRED` + `pidfd` so privileged libs never enter the game process. |
| **5. Host Readiness CLI** | [`tools/sud-attest-check.c`](tools/sud-attest-check.c) | Distros (Fedora, Silverblue/Bazzite, SteamOS, Ubuntu, CachyOS) & users | Zero-dependency diagnostic (`--json` + distro-specific remediation for `grubby`, `rpm-ostree kargs`, `update-grub`, `sdboot-manage`). |
| **6. Verified Packaging** | [`scripts/patch_proton_dt_needed.sh`](scripts/patch_proton_dt_needed.sh), `build/libsud_fastret.manifest` | Steam Runtime / Proton / Distro build pipelines | Demonstrates zero-`LD_PRELOAD` loading via `DT_NEEDED` + SHA-256 manifests as a prototyping bridge toward vendor-signed native packaging. |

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

### 3. `EpicGames/eac-ebpf` Broker, Hardware `TPM2_Quote`, Vendor SDK & `DT_NEEDED`

- **Verbatim Upstream Submodule (`third_party/eac-ebpf/`, pinned to `v0.1.0` / `4cceae9`):** Built directly via Epic's `Kernel/Makefile` against kernel BTF (`make bpf`), preserving Epic's `GPL-2.0-only` license for `Kernel/*.bpf.c` and the `MIT` option for `Kernel/ProcessProtectionEvents.h`.
- **Hardened Open-Source `systemd` Broker ([`daemon/attestd.c`](daemon/attestd.c), [`daemon/sud-attestd.service`](daemon/sud-attestd.service), [`daemon/sud-attestd.socket`](daemon/sud-attestd.socket)):**
  - Socket-activated on `/run/sud-attestd/attest.sock`, authenticates peers via `SO_PEERCRED` + `SO_PEERPIDFD`, assigns CSPRNG cookies (`SYS_getrandom`), enforces per-UID slot quotas (`--max-per-uid`, configurable `--socket-mode`) and same-UID multi-PID ownership, and detaches/unloads all eBPF links via `pidfd` on target exit.
  - Attaches Epic's `ProcessProtection` BPF LSM programs, populates `ProtectedTgids` and `ProtectedMapIds`, supports **`SCM_RIGHTS` FD-based `DenyTags` inode locking** (`SUD_ATTEST_OP_LOCK_FILE` → `-ETXTBSY` on external write), and streams real-time `DenialRecord` / `MappedFileRecord` / `ExecRecord` events to up to 8 concurrent vendor subscribers (`SUD_ATTEST_OP_SUBSCRIBE`) while reporting `ExecDropCount`/`MappedFileDropCount`.
  - **Hardware-Signed `TPM2_Quote` Engine (`SUD_ATTEST_OP_QUOTE`):** Creates and caches a TPM-resident restricted signing ECDSA NIST P-256 Attestation Key (`Esys_CreatePrimary` + `Esys_Create` + `Esys_Load`) over `/dev/tpmrm0` (or `--tpm-tcti` / `SUD_TPM_TCTI` for `swtpm`), signs SHA-256 PCRs `0..7` + server nonce via `Esys_Quote`, and emits a self-contained `struct sud_tpm_quote_bundle` (with graceful software fallback in non-TPM VMs).
- **Zero-`libtss2` Remote Verifier ([`tools/sud-attest-verify.c`](tools/sud-attest-verify.c)):** Links only OpenSSL `libcrypto` (`EVP_DigestVerify`) to verify `TPMS_ATTEST` magic/type, server nonce match (`extraData`), SHA-256 PCR digest integrity, and hardware ECDSA-P256-SHA256 signatures (`--require-tpm`, `--json`, `--bundle`, `--self-test-tamper`).
- **MIT-Licensed Vendor Client SDK & Example ([`include/ogi_client.h`](include/ogi_client.h), [`src/ogi_client.c`](src/ogi_client.c), [`examples/mock_vendor_ac.c`](examples/mock_vendor_ac.c)):** Static library `build/libogi_client.a` plus a ~150-line third-party anti-cheat integration example demonstrating live event subscription, process protection, `DenyTags` file locking, and `TPM2_Quote` retrieval with zero `libbpf` or GPL-2.0 coupling.
- **Cross-Distro Host Posture CLI ([`tools/sud-attest-check.c`](tools/sud-attest-check.c), [`include/sud_posture.h`](include/sud_posture.h)):** Evaluates all 8 Linux gaming host integrity requirements (`--json`, `--strict`, and human output) with distro-aware remediation (`grubby` on Fedora Workstation, `rpm-ostree kargs` on Fedora Atomic/Bazzite, `update-grub` on Ubuntu/Debian, `sdboot-manage` on CachyOS/Arch):
  1. UEFI Secure Boot enabled (`/sys/firmware/efi/efivars/SecureBoot-*`) + enrolled CA keys (`db-*`).
  2. TPM 2.0 device (`/dev/tpmrm0`, major version `2`) + TCG binary event log.
  3. Kernel Lockdown (`/sys/kernel/security/lockdown` in `integrity` or `confidentiality`).
  4. Active LSM stack (`/sys/kernel/security/lsm` containing `bpf` and `lockdown`).
  5. Kernel module signature enforcement (`module.sig_enforce=Y`).
  6. Disabled `kexec` (`kernel.kexec_load_disabled=1`).
  7. Active IOMMU with DMA passthrough disabled (`iommu.passthrough=0`).
  8. Stage 2 SUD kernel support (`PR_SYS_DISPATCH_TRAMPOLINE_ON`) vs. Stage 1 fallback.
- **Zero-`LD_PRELOAD` Packaging Prototype ([`scripts/patch_proton_dt_needed.sh`](scripts/patch_proton_dt_needed.sh)):** Uses `patchelf --add-needed` / `--remove-needed` and emits SHA-256 runtime manifests (`build/libsud_fastret.manifest`) to test native `DT_NEEDED` loading without `LD_PRELOAD`.

---

## Path to Cross-Vendor Production Adoption

This repository is an **end-to-end working prototype and interoperability reference** (see [`docs/VENDOR_INTEGRATION.md`](docs/VENDOR_INTEGRATION.md) and [`SECURITY.md`](SECURITY.md) for the full vendor integration guide, licensing matrix, and threat model). Reaching full production sign-off from Linux kernel maintainers, Valve/Collabora, distros, and anti-cheat vendors requires four explicit upstream steps:

1. **Upstream LKML Consumer for `PR_SYS_DISPATCH_TRAMPOLINE_ON`:** Mainline Linux requires an acknowledged upstream userspace consumer before merging permanent `prctl` UAPI. The kernel RFC v5 series is intentionally kept **100% anti-cheat-agnostic** so Wine/Proton maintainers (Valve/Collabora) or other SUD consumers can adopt the ~50-line trampoline glue directly in upstream `ntdll` once reviewed.
2. **Hardware EK/AK Certificate Chain Validation:** `daemon/attestd.c` and `tools/sud-attest-verify.c` now implement full hardware ECDSA-P256 `TPM2_Quote` signing and remote OpenSSL verification (tested live against `swtpm` + QEMU `/dev/tpmrm0`). Production backends should additionally enroll/verify the TPM Endorsement Key (EK) manufacturer certificate chain (`MakeCredential`/`ActivateCredential`) to bind the AK to genuine silicon.
3. **Vendor/Distro-Signed Native Runtime Packaging:** Anti-cheat threat models do not allow end-user binary patching (`LD_PRELOAD` or local `patchelf`) in production. The `DT_NEEDED` + SHA-256 manifest workflow here serves as a test harness for eventual distribution through signed Steam Runtime / Proton builds and `fs-verity`/IMA-measured executables audited via `eac-ebpf`'s `MappedFileEvents`.
4. **Full Anti-Cheat & Instrumentation Observability:** `libsud_fastret.so` strictly limits acceleration to pure timing/scheduling syscalls (`NtQueryPerformanceCounter`, `NtQuerySystemTime`, `NtDelayExecution`, `NtYieldExecution`), matches Wine's `CLOCK_MONOTONIC_RAW` clock source, delegates all `NtQueryInformationProcess` / debugger queries untouched to Wine/kernel truth, and automatically delegates all traps whenever `ProcessInstrumentationCallback` (`0x28`) is active.

---

## Build, Test, and Verification (Linux 5.11+ x86_64)

```bash
make all            # Build libsud_fastret.so, bench_sud, correctness & security suites (-Wall -Wextra -Werror)
make bpf            # Build EpicGames/eac-ebpf (v0.1.0 / 4cceae9) against kernel BTF
make daemon         # Build hardened systemd attestation & eBPF broker daemon (build/sud-attestd)
make tools          # Build sud-attest-check, sud-attest-verify, libogi_client.a, mock_vendor_ac, test_attest_security
make manifest       # Generate SHA-256 DT_NEEDED runtime manifest (build/libsud_fastret.manifest)
make test           # Run 13-suite correctness tests (baseline + LD_PRELOAD fast-return)
make test-security  # Run 13-suite userspace + 28-test kernel security audits
make test-attest    # Run 7-stage host attestation, C broker security audit, swtpm TPM2_Quote, mock_vendor_ac & DT_NEEDED tests
make verify         # Full 7-stage host E2E verification (ELF/disasm/RELRO/SIMD audit, strace rt_sigreturn == 0, security)
make verify-kernel  # Patch checkpatch --strict, x86-64 + ARCH=i386 W=1 builds, live QEMU boot (sud_test + security + 4-denial eac-ebpf + /dev/tpmrm0 TPM2_Quote + SDK + Stage 2)
make bench          # Run 500,000-call NtQueryPerformanceCounter benchmark
```

`Makefile` and `tests/verify_kernel_e2e.sh` automatically use `ccache`, `ld.lld`, and `CONFIG_KERNEL_LZ4=y` when available for rapid incremental iteration (~15–35s full live QEMU E2E loop once `bzImage` is built).

---

## Benchmark & Verification Results

### Host Benchmark (Linux 6.18.65 x86_64, 500,000 `NtQueryPerformanceCounter` calls)

| Mode | Total Time | Per Syscall | Saved vs Baseline | Speedup |
| :--- | ---: | ---: | ---: | ---: |
| Baseline (`SIGSYS` + `rt_sigreturn`) | 1593.32 ms | **3,186.6 ns/call** | — | 1.00× |
| Stage 1 Fast-Return (zero `rt_sigreturn`) | 1068.74 ms | **2,137.5 ns/call** | **1,049.1 ns/call** (-32.9%) | **1.49×** |
| Stage 2 Trampoline (`__wine_sud_kernel_trampoline` user-space floor, zero `SIGSYS`/`xsave`) | 43.68 ms | **87.4 ns/call** | **3,099.2 ns/call** (-97.3%) | **36.5×** *(user-space floor)* |

### Live QEMU Patched-Kernel E2E Results (`make verify-kernel`)

- **Static & Binary Hardening Audits (`make verify` + `make test-attest`):** `0` `%xmm/%ymm/%zmm` instructions across `libsud_fastret.so`, `0` `libbpf`/`libtss2` dependencies in `libsud_fastret.so`, `0` `__tls_get_addr` calls in hot paths, NX stack, Full RELRO + `BIND_NOW`, `0` TEXTREL, and kernel-verified `strace` `rt_sigreturn` reduction **`1150 → 0`**.
- **Compiler Checks:** `x86_64` `W=1` (`kernel/entry/syscall_user_dispatch.o`, `arch/x86/entry/sud.o`, full `bzImage` with `CONFIG_SECCOMP_FILTER=y`, `CONFIG_DEBUG_INFO_BTF=y`, `CONFIG_BPF_LSM=y`, `CONFIG_SECURITY_LOCKDOWN_LSM=y`, `CONFIG_TCG_TPM=y`, `CONFIG_TCG_TIS=y`, `CONFIG_X86_USER_SHADOW_STACK=y`, `CONFIG_X86_5LEVEL=y`, `CONFIG_IA32_EMULATION=y`, `CONFIG_X86_X32_ABI=y`, `CONFIG_CHECKPOINT_RESTORE=y`) and `ARCH=i386` `W=1` (`kernel/entry/syscall_user_dispatch.o`) — **0 errors, 0 warnings**.
- **Upstream Linux kselftest `sud_test` (booted live on patched Linux 7.4.0+ with `lsm=lockdown,bpf lockdown=integrity`):** **`13 / 13` passed (`pass:13 fail:0 skip:0 error:0`)**.
- **Kernel, Userspace & Attestation Broker Security Audits:** 28-test `test_kernel_security` (`warn=0 fail=0`), both Stage 1 + live Stage 2 13-suite `test_userspace_security` (`fail=0`), and `test_attest_security` (`fail=0`, covering malformed IPC fuzz, CSPRNG cookies, per-UID quotas, `SCM_RIGHTS` FD validation, subscriber limits, and live `DenyTags` `-ETXTBSY` + event streaming) passed.
- **Live `/dev/tpmrm0` Hardware `TPM2_Quote` + OpenSSL Verifier (`swtpm` via QEMU `tpm-tis`):** `sud-attestd` provisioned an ECDSA-P256 restricted AK, signed PCRs `0..7` + nonce via `Esys_Quote`, and zero-`libtss2` `sud-attest-verify` cryptographically verified the quote and rejected single-bit nonce/PCR/signature tampering.
- **Live `EpicGames/eac-ebpf` (All 4 Denial Types) + `libogi_client` SDK + `DT_NEEDED` (zero `LD_PRELOAD`):** Verified `DENIAL type=GAME` (`PTRACE_ATTACH` + `/proc/<pid>/mem`), `DENIAL type=SERVICE` (`PTRACE_ATTACH` on `sud-attestd`), `DENIAL type=FILE` (`DenyTags` `O_WRONLY` → `ETXTBSY`, streamed live to vendor subscriber), and `DENIAL type=BPF_MAP` (`BPF_MAP_GET_FD_BY_ID` → `EPERM` on all 8 maps), alongside `mock_vendor_ac` and `DT_NEEDED` Stage 1 & Stage 2 targets (`1,150/1,150` traps, clean eBPF detach/unload with `exec_drops=0 mapped_drops=0`).
- **`libsud_fastret.so` Live Stage 2 Kernel `SYSRETQ` Correctness (`SUD_FASTRET_STAGE2=1`):** **`132,421 / 132,421` live Stage 2 trampoline hits + `151` cold fallbacks** across all 12 live suites (verifying 100% delegation of `NtQueryInformationProcess`).
- **Live QEMU Benchmark (20,000 QPC calls on patched Linux 7.4.0+):** Baseline `15,923.9 ns/call` (`318.48 ms`) → Stage 1 `13,451.3 ns/call` (`269.03 ms`) → **LIVE Stage 2 Kernel `SYSRETQ` `878.1 ns/call` (`17.56 ms`, `20,000/20,000` Stage 2 hits — 18.1× speedup / -94.5% latency)**.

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

Or check your Linux host's readiness for BPF LSM + Lockdown + TPM 2.0 integrity stacks:

```bash
./build/sud-attest-check
./build/sud-attest-check --json
```

---

## Licensing & Security

- **Userspace runtime, daemon, CLI, IPC headers, tests, and tooling (`src/`, `include/`, `daemon/`, `tools/`, `scripts/`, `tests/`):** Licensed under the **MIT License** ([`LICENSE`](LICENSE)).
- **Linux kernel RFC patch series (`kernel/`):** `GPL-2.0-only` (UAPI headers `GPL-2.0 WITH Linux-syscall-note`).
- **Upstream `EpicGames/eac-ebpf` submodule (`third_party/eac-ebpf/`):** `GPL-2.0-only` for `Kernel/*.bpf.c`; dual-licensed `GPL-2.0-only OR MIT` for `Kernel/ProcessProtectionEvents.h`.
- **Threat Model & Disclosure:** See [`SECURITY.md`](SECURITY.md) and [`docs/VENDOR_INTEGRATION.md`](docs/VENDOR_INTEGRATION.md).
