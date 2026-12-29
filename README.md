# libsud-fastret

Zero-`rt_sigreturn` user-space fast-return hook for Linux Syscall User Dispatch (SUD) in Wine 11.5+ and Proton.

Loaded externally via `LD_PRELOAD`, keeping custom optimization logic completely decoupled from upstream Wine's `ntdll.so` source tree.

## Architecture

1. **`prctl`, `syscall`, `sigaction`, and `__sigaction` Interposition (`src/sud_fastret.c`):**
   - Captures Wine's per-thread SUD selector pointer into an `initial-exec` TLS slot (avoiding `__tls_get_addr@plt` in the hot path) for **both** `PR_SYS_DISPATCH_EXCLUSIVE_ON` (`1`) and `PR_SYS_DISPATCH_INCLUSIVE_ON` (`2`), whether registered via `prctl()` or `syscall(SYS_prctl, ...)`.
   - Exports both `sigaction` and glibc's strong alias `__sigaction` (delegating to spinlock-protected `sigaction_impl`) with transparent `oldact`/query handling and `SIG_DFL`/`SIG_IGN` passthrough.
   - Injects `SA_SIGINFO | SA_NODEFER` with an empty kernel `sa_mask` so skipping `rt_sigreturn` never leaks blocked signals onto the calling thread. Caller-requested `sa_mask` signals are restored on the fallback path via `sigprocmask(SIG_BLOCK, ...)`.
2. **Dynamic PE `ntdll.dll` SSN Auto-Discovery (`src/pe_ssn.c`, `src/pe_ssn.h`):**
   - Lock-free, async-signal-safe lazy initializer scans `/proc/self/maps` on the first SUD trap for Wine's mapped 64-bit `ntdll.dll` PE image, parses its `IMAGE_EXPORT_DIRECTORY`, and extracts live syscall numbers (`mov r10, rcx; mov eax, <imm32>`) for all accelerated `Nt*` exports.
   - Automatically falls back to Windows 10/11 defaults when `ntdll.dll` is not mapped (such as standalone Linux tests).
3. **Direct Hot-Path `Nt*` Emulation & Fault-Safe User Memory Access:**
   - Zero-overhead kernel `__ex_table`-style `SIGSEGV` fixup table (`sud_safe_read_u64` / `sud_safe_write_u64` / `sud_safe_write_u32` + chained `fast_sigsegv_handler`) cleanly returns `0xC0000005` (`STATUS_ACCESS_VIOLATION`) on `NULL`, unmapped (`0xdeadbeef`), `PROT_NONE`, or read-only user pointers instead of crashing.
   - Accelerated Windows x64 direct syscalls (all others fall back cleanly to Wine's original `sigsys_handler`):
     - `NtQueryPerformanceCounter` (default `0x0031`) via vDSO `CLOCK_MONOTONIC` (10 MHz / 100 ns ticks).
     - `NtDelayExecution` (default `0x0034`) for non-alertable bounded relative delays (with `EINTR` retry; falls back on alertable, absolute, or `INT64_MIN` / huge negative intervals).
     - `NtYieldExecution` (default `0x0046`) via `sched_yield()`.
     - `NtQuerySystemTime` (default `0x005a`) computing Windows FILETIME (100 ns ticks since 1601-01-01) via vDSO `CLOCK_REALTIME`.
     - `NtQueryInformationProcess` (default `0x0019`) for `NtCurrentProcess()` (`-1`) anti-debug hot classes: `ProcessDebugPort` (`7`), `ProcessDebugObjectHandle` (`0x1e` → `STATUS_PORT_NOT_SET`), and `ProcessDebugFlags` (`0x1f` → `1`).
   - Safety guards fall back cleanly on non-SUD `SIGSYS` (`SI_USER` / null `siginfo`), `rsp & 0xFFF < 16` guard-page boundaries, single-step `TF` (`0x100`), non-64-bit `CS` (WoW64), and auto-disable fast-return if Intel CET Shadow Stack (`ARCH_SHSTK_SHSTK`) is enabled.
4. **Zero-Copy `mcontext_t` + `xrstor64` + Bare-Metal `SYSRETQ` Exit Trampoline (`src/trampoline_x86_64.S`):**
   - Entire shared library compiled with `-mgeneral-regs-only` (0 SIMD/AVX instructions emitted by GCC).
   - Because Linux's `SIGSYS` delivery calls `fpu__clear_user_states()` before entering user space, the Stage 1 exit trampoline runs a single `xrstor64` (with `fxrstor64` fallback) straight from `mcontext_t.fpregs` to restore `x87`, `MXCSR`, `XMM0`–`XMM15`, `YMM0`–`YMM15`, and `ZMM0`–`ZMM31` with zero `memcpy`.
   - Loads GPRs directly from `mcontext_t.gregs[]` (offsets verified via `_Static_assert`), stages saved `RFLAGS` and return `RIP` on the target Windows stack (no Win64 red zone), flips `*selector = SYSCALL_DISPATCH_FILTER_BLOCK`, scrubs `RCX = return_RIP` and `R11 = saved_RFLAGS` (exact bare-metal AMD64 `SYSRETQ` hygiene with zero hook pointer leakage), and `ret`s directly to PE code with zero `rt_sigreturn` syscall.
5. **Stage 2 User-Space Kernel-Arrival Trampoline (`__wine_sud_kernel_trampoline` / `__sud_kernel_trampoline`, `src/sud_trampoline_abi.h`):**
   - Implements the Stage 2 `PR_SYS_DISPATCH_TRAMPOLINE_ON` (`3`) arrival stub directly inside `libsud_fastret.so` (zero changes to Wine's `ntdll.so`).
   - On arrival via kernel `SYSRETQ` (zero `SIGSYS`, zero `xsave`, zero `fpu__clear_user_states()`), `XMM0`–`XMM15` / `YMM0`–`YMM15` / `ZMM0`–`ZMM31` / `MXCSR` remain live in hardware; `-mgeneral-regs-only` `sud_stage2_dispatch` services hot `Nt*` syscalls directly, restores `RFLAGS`, flips `*selector = BLOCK`, scrubs `RCX = saved_rip` and `R11 = saved_rflags`, and `ret`s straight back to PE code.
   - Cold/unhandled syscalls synthesize a minimal `ucontext_t` (`fpregs = NULL`) and delegate transparently to Wine's registered `sigsys_handler`.
   - Enabled via `SUD_FASTRET_STAGE2=1`; transparently falls back to Stage 1 `SIGSYS` fast-return on stock kernels returning `-EINVAL`.

## Build, Test, and Verify (Linux 5.11+ x86_64)

```bash
make all            # Build libsud_fastret.so, bench_sud, and test_correctness (-Wall -Wextra -Werror)
make bpf            # Build EpicGames/eac-ebpf (v0.1.0 / 4cceae9) against kernel BTF
make daemon         # Build open-source systemd attestation & eBPF loader daemon (build/sud-attestd)
make tools          # Build cross-distro pre-flight CLI (build/sud-attest-check)
make manifest       # Generate SHA-256 DT_NEEDED runtime manifest (build/libsud_fastret.manifest)
make test           # Run 13-suite correctness tests (baseline + LD_PRELOAD fast-return)
make test-attest    # Run host attestation, DT_NEEDED (zero LD_PRELOAD), manifest, and IPC tests
make verify         # Full host E2E verification (ELF/disasm audit, kill-switch, stats, strace rt_sigreturn == 0)
make verify-kernel  # Patch checkpatch --strict, x86-64 + ARCH=i386 W=1 builds, live QEMU boot (sud_test + eac-ebpf + DT_NEEDED + Stage 2)
make bench          # Run 500,000-call NtQueryPerformanceCounter benchmark
```

### Runtime Verification Highlights

- **Disassembly audit:** `0` `%xmm/%ymm/%zmm` instructions across all of `libsud_fastret.so`, `0` `libbpf`/`libtss2` links in `libsud_fastret.so`, and `0` `__tls_get_addr` calls in `fast_sigsys_handler`, `sud_fast_return_trampoline`, and `__sud_kernel_trampoline`.
- **13-test correctness suite (`tests/test_correctness.c` + `tests/probe_x86_64.S`):**
  1. `sigaction` / `__sigaction` interposition, transparent `oldact`/query, `SIG_DFL` reset, and zero signal-mask leak.
  2. 10,000 fast-returned traps preserving GPRs, `RSP`, `RFLAGS` (including `DF`), `MXCSR`, and `XMM0`–`XMM15`.
  3. Multi-syscall semantics (`0x0031`, `0x0034`, `0x0046`), `INT64_MIN` overflow-guard fallback, and 100× interleaved `0x0199` fallback persistence.
  4. `SA_ONSTACK` + `PROT_NONE` guard-page boundary fallback.
  5. 4-thread concurrent TLS selector isolation.
  6. 1,000 full 256-bit AVX `YMM0`–`YMM15` (upper+lower lanes) + custom `MXCSR` traps.
  7. Non-SUD `SIGSYS` (`SI_USER`) passthrough.
  8. Bare-metal `SYSRETQ` register hygiene (`RCX == return_RIP`, `R11 == saved_RFLAGS`).
  9. Fault-safe `PROT_NONE` / `0xdeadbeef` / `PROT_READ` pointer handling (`0xC0000005`, 0 `SIGSEGV` crashes).
  10. `PR_SYS_DISPATCH_INCLUSIVE_ON` (`2`) selector capture via both `prctl()` and `syscall(SYS_prctl, ...)`.
  11. `NtQuerySystemTime` (`0x005a`) FILETIME + `NtQueryInformationProcess` (`0x0019` classes `7`, `0x1e`, `0x1f`, length mismatch, and fallback).
  12. Synthetic minimal 64-bit PE `ntdll.dll` export scanning overriding shifted SSNs (`0x0131`, `0x0134`, `0x0146`, `0x015a`, `0x0119`).
  13. Stage 2 `__wine_sud_kernel_trampoline` simulated `SYSRETQ` arrival (10,000 GPR/`XMM0`–`XMM15`/`DF`/`MXCSR`/`RCX`/`R11` + 1,000 256-bit AVX `YMM0`–`YMM15` + cold `0x0199` fallback with `xsave64`/`fxsave64` preservation + `SUD_FASTRET_STAGE2=1` stock-kernel fallback).
- **Kernel `strace` check:** `rt_sigreturn` count drops from `1150` (baseline) to `0` (fast-return) across 1,150 fast-path traps (`1000` QPC + `50` Delay + `100` Yield).

## EpicGames/eac-ebpf Process Protection, Attestation Daemon & `DT_NEEDED` Packaging

- **Vendored Submodule (`third_party/eac-ebpf/`, pinned to `v0.1.0` / `4cceae9`):** Preserves Epic Games' `GPL-2.0-only` license for `Kernel/*.bpf.c` and the `MIT` option for `Kernel/ProcessProtectionEvents.h`. Built directly via Epic's `Kernel/Makefile` against kernel BTF (`make bpf`).
- **Open-Source `systemd` Attestation Daemon (`daemon/attestd.c`, `daemon/sud-attestd.{service,socket}`):** Compiled separately from `libsud_fastret.so` so `libbpf` and `tpm2-tss` never enter the game process. Supports `systemd` socket activation on `/run/sud-attestd/attest.sock`, attaches Epic's `ProcessProtection` BPF LSM hooks on registration, populates `ProtectedTgids` and `ProtectedMapIds`, drains `ProcessProtectionEvents.h` ring buffers (`DenialEvents`, `MappedFileEvents`, `ExecEvents`), computes nonced TPM 2.0 / TCG event log posture digests (with graceful fallback in non-TPM VMs), and detaches/unloads all eBPF links immediately via `pidfd` when the protected process exits.
- **Cross-Distro Pre-Flight CLI (`tools/sud-attest-check.c`, `make tools`):** Zero-dependency CLI supporting human-readable and `--json` output across all 8 EAC Linux v2 host requirements (UEFI Secure Boot + `db`, TPM 2.0 + TCG event log, Kernel Lockdown, `bpf` + `lockdown` LSMs, `module.sig_enforce`, `kexec_load_disabled`, IOMMU `passthrough=0`, and Stage 2 SUD), with distro-specific remediation hints (`grubby` on Fedora Workstation, `rpm-ostree kargs` on Fedora Atomic/Bazzite, `update-grub` on Ubuntu/Debian, `sdboot-manage` on CachyOS/Arch).
- **`DT_NEEDED` Runtime Packaging (`scripts/patch_proton_dt_needed.sh`, `make manifest`):** Uses `patchelf --add-needed libsud_fastret.so` (and `--remove-needed` to revert) plus SHA-256 manifest generation (`build/libsud_fastret.manifest`) so `libsud_fastret.so` loads natively without `LD_PRELOAD` or touching upstream Wine/Proton source code.

## Benchmark (Linux 6.18.65 x86_64, 500,000 `NtQueryPerformanceCounter` calls)

| Mode | Total Time | Per Syscall | Saved vs Baseline | Speedup |
| :--- | ---: | ---: | ---: | ---: |
| Baseline (`SIGSYS` + `rt_sigreturn`) | 1593.32 ms | **3,186.6 ns/call** | — | 1.00× |
| Stage 1 Fast-Return (`LD_PRELOAD`, zero `rt_sigreturn`) | 1068.74 ms | **2,137.5 ns/call** | **1,049.1 ns/call** (-32.9%) | **1.49×** |
| Stage 2 Trampoline (`__wine_sud_kernel_trampoline` user-space floor, zero `SIGSYS`/`xsave`) | 43.68 ms | **87.4 ns/call** | **3,099.2 ns/call** (-97.3%) | **36.5×** *(user-space floor)* |

## Stage 2 Linux Kernel RFC v5 Patch Series (`PR_SYS_DISPATCH_TRAMPOLINE_ON`)

An upstream-style 3-patch RFC v5 series for Linux 6.x/7.x x86-64 is included under [`kernel/`](kernel/) and verified end-to-end by [`tests/verify_kernel_e2e.sh`](tests/verify_kernel_e2e.sh) (`make verify-kernel`):

1. [`kernel/0001-entry-sud-add-PR_SYS_DISPATCH_TRAMPOLINE_ON-core-plu.patch`](kernel/0001-entry-sud-add-PR_SYS_DISPATCH_TRAMPOLINE_ON-core-plu.patch) — UAPI (`PR_SYS_DISPATCH_TRAMPOLINE_ON = 3`, 48-byte `struct syscall_user_dispatch_trampoline` with `EXCLUSIVE`/`INCLUSIVE` `flags`, plus extensible 48-byte `struct ptrace_sud_config_v2` for CRIU checkpoint/restore keeping legacy 32-byte `struct ptrace_sud_config` unchanged), generic SUD plumbing with `__weak` arch defaults (`-EOPNOTSUPP` on unsupported arches), and full `clear_syscall_work_syscall_user_dispatch()` cleanup across both `fork()`/`clone()` and `execve()`. (`checkpatch.pl --strict`: 0 errors, 0 warnings, 0 checks)
2. [`kernel/0002-x86-entry-implement-SUD-SYSRETQ-trampoline-dispatch.patch`](kernel/0002-x86-entry-implement-SUD-SYSRETQ-trampoline-dispatch.patch) — Out-of-line x86-64 `SYSRETQ` trampoline implementation in `arch/x86/entry/sud.c` (zero header additions to `asm/syscall.h`), enforcing task-aware Intel CET User Shadow Stack (`ARCH_SHSTK_SHSTK` / `shstk_is_enabled()`) rejection/fallback, runtime 4-level/LA57 `TASK_SIZE_MAX` + `__VIRTUAL_MASK` bounds, `regs->cs`/`regs->ss` + `TF`/`RF` + `!in_ia32_syscall()` fallback (ABI-agnostic—does not misclassify foreign bit-30 syscall IDs as x32), LAM `untagged_addr()` on both `selector` and `trampoline_tls`, and `syscall_set_nr(current, regs, -1)` after `syscall_rollback()` so pending async signals cannot trigger `-ERESTARTSYS` `RIP -= 2` corruption on `trampoline_rip`.
3. [`kernel/0003-selftests-sud-docs-add-PR_SYS_DISPATCH_TRAMPOLINE_ON.patch`](kernel/0003-selftests-sud-docs-add-PR_SYS_DISPATCH_TRAMPOLINE_ON.patch) — Six new kselftests in `tools/testing/selftests/syscall_user_dispatch/sud_test.c` (`trampoline_bad_param`, `trampoline_ptrace_config`, `trampoline_fork_reset`, `trampoline_execve_reset`, x86-64 `trampoline_dispatch_and_return` with live `XMM0` preservation, and `trampoline_async_signal_no_restart` firing `SA_RESTART` `SIGALRM` under `RAX = -512`) plus `Documentation/admin-guide/syscall-user-dispatch.rst`. (`checkpatch.pl --strict`: 0 errors, 0 warnings, 0 checks)

### Live QEMU Patched-Kernel E2E Results (`make verify-kernel`)

- **Compiler checks:** `x86_64` `W=1` (`kernel/entry/syscall_user_dispatch.o`, `arch/x86/entry/sud.o`, full `bzImage` with `CONFIG_SECCOMP_FILTER=y`, `CONFIG_DEBUG_INFO_BTF=y`, `CONFIG_BPF_LSM=y`, `CONFIG_SECURITY_LOCKDOWN_LSM=y`, `CONFIG_X86_USER_SHADOW_STACK=y`, `CONFIG_X86_5LEVEL=y`, `CONFIG_IA32_EMULATION=y`, `CONFIG_X86_X32_ABI=y`, `CONFIG_CHECKPOINT_RESTORE=y`) and `ARCH=i386` `W=1` (`kernel/entry/syscall_user_dispatch.o`) — **0 errors, 0 warnings**.
- **Upstream Linux kselftest `sud_test` (booted live on patched Linux 7.4.0+ with `lsm=lockdown,bpf lockdown=integrity`):** **`13 / 13` passed (`pass:13 fail:0 skip:0 error:0`)**.
- **Kernel & Userspace Security Audits:** 28-test `test_kernel_security` (`warn=0 fail=0`) and both Stage 1 + live Stage 2 `test_userspace_security` audits (`fail=0`) passed inside QEMU.
- **Live `EpicGames/eac-ebpf` + `sud-attestd` + `DT_NEEDED` (zero `LD_PRELOAD`):** `ProcessProtection.bpf.o` attached cleanly against live kernel BTF, protected both Stage 1 and Stage 2 `DT_NEEDED` targets (`1,150/1,150` fast-return / live Stage 2 `SYSRETQ` traps), blocked external `PTRACE_ATTACH` (`EPERM`) and `/proc/<pid>/mem` (`Permission denied`), emitted `DENIAL type=GAME` events through `ProcessProtectionEvents.h`, and detached/unloaded all eBPF links on process exit.
- **`libsud_fastret.so` live Stage 2 Kernel `SYSRETQ` correctness (`SUD_FASTRET_STAGE2=1`):** **`132,428 / 132,428` live Stage 2 trampoline hits + `147` cold fallbacks** across all 12 live suites.
- **Live QEMU TCG benchmark (20,000 QPC calls on patched Linux 7.4.0+):** Baseline `37,586.3 ns/call` (`751.73 ms`) → Stage 1 `31,736.3 ns/call` (`634.73 ms`) → **LIVE Stage 2 Kernel `SYSRETQ` `1,724.6 ns/call` (`34.49 ms`, `20,000/20,000` Stage 2 hits — 21.8× speedup / -95.4% latency)**.

## Environment Variables

- `SUD_FASTRET_STATS=1` — Prints SSN source (`ntdll.dll PE exports` vs `Win10/11 defaults`), attestation daemon status, trapped Windows `Nt*` syscall hit counts, and Stage 1/2 fast-return vs fallback totals on process exit.
- `SUD_FASTRET_ENABLE=0` — Runtime kill-switch that forces all `SIGSYS` traps through Wine's original handler.
- `SUD_FASTRET_STAGE2=1` — Attempts `PR_SYS_DISPATCH_TRAMPOLINE_ON` (`3`) kernel upgrade targeting `__wine_sud_kernel_trampoline`, falling back transparently to Stage 1 `SIGSYS` fast-return on stock kernels.
- `SUD_FASTRET_ATTEST=1` — Opt-in constructor IPC handshake to `sud-attestd` (via `SUD_ATTEST_SOCK`, default `/run/sud-attestd/attest.sock`) to register the process under `EpicGames/eac-ebpf` and record boot posture.

## Using with Steam / Proton

Place `libsud_fastret.so` inside a path visible to Steam's `pressure-vessel` container (such as the game's install folder or `~/.steam/steam/`) and either patch via `DT_NEEDED` (`scripts/patch_proton_dt_needed.sh --add`) or set Steam Launch Options:

```bash
SUD_FASTRET_STATS=1 LD_PRELOAD="/home/$USER/.steam/steam/libsud_fastret.so:$LD_PRELOAD" %command%
```

Check Steam's `PROTON_LOG=1` output (`~/steam-<appid>.log`) on exit for the `[libsud_fastret]` profile table showing the exact Windows `Nt*` syscall IDs hammered by the game.
