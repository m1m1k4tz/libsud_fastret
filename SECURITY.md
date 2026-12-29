# Security Policy & Threat Model

## Non-Bypass & Anti-Tamper Alignment Policy

`open-gaming-integrity` is a clean-room Linux systems engineering reference stack. It is **not** an anti-cheat bypass, stealth injector, debugger hider, or tampering utility.

- **Strict Observability Delegation:** `libsud_fastret.so` accelerates only pure timing and scheduling syscalls (`NtQueryPerformanceCounter`, `NtQuerySystemTime`, `NtDelayExecution`, `NtYieldExecution`). All process-, memory-, handle-, and debugger-inspection syscalls (explicitly including `NtQueryInformationProcess`) delegate untouched to Wine and Linux kernel truth.
- **Instrumentation Callback Fidelity:** Whenever a title or anti-cheat registers a Windows `ProcessInstrumentationCallback` (`NtSetInformationProcess` class `0x28`), `libsud_fastret.so` passively detects the active callback and delegates all trapped syscalls to Wine so callback delivery is never skipped.
- **Exact Hardware ABI Hygiene:** Both Stage 1 and Stage 2 trampolines preserve full GPR, `RFLAGS`, `MXCSR`, and `XMM`/`YMM`/`ZMM` state, match hardware `SYSRETQ` (`RCX = return_RIP`, `R11 = saved_RFLAGS`), and fall back on single-step `TF`, non-64-bit `CS`, and Intel CET User Shadow Stack (`ARCH_SHSTK_SHSTK`).

---

## Trust Boundaries & Component Threat Model

| Boundary | Privilege Level | Enforced Invariants | Explicit Non-Goals / Out-of-Scope |
| :--- | :--- | :--- | :--- |
| **Linux Kernel RFC v5 (`kernel/`)** | Ring 0 (`kernel/entry/`, `arch/x86/entry/`) | Anti-cheat-agnostic x86-64 `PR_SYS_DISPATCH_TRAMPOLINE_ON` primitive; canonical + LA57 `TASK_SIZE_MAX` validation; LAM untagging; CET SHSTK rejection; `execve`/`fork`/`clone` reset; `ptrace` v2 CRIU zero-leak copy; `SA_RESTART` no-rewind guard (`syscall_set_nr(-1)`). | Does not make policy decisions about games or anti-cheat vendors. |
| **SUD Runtime (`libsud_fastret.so`)** | Unprivileged game process | `-mgeneral-regs-only` (`0` SIMD instructions), Full RELRO + `BIND_NOW`, NX stack, `0` TEXTREL, `__ex_table` fault-safe memory reads/writes (immune to `SA_RESETHAND`), `CLOCK_MONOTONIC_RAW` QPC parity, `SYS_getrandom` nonce, daemon `SO_PEERCRED` UID verification. | Cannot defend against a privileged root attacker or tampered local environment on its own; `LD_PRELOAD` / `patchelf` modes are evaluation harnesses only, not production tamper-resistance. |
| **BPF LSM Module (`third_party/eac-ebpf/`)** | Ring 0 BPF verifier (`GPL-2.0-only`) | Verbatim upstream `EpicGames/eac-ebpf` (`v0.1.0`) hooks blocking unauthorized `ptrace`, `/proc/<pid>/mem`, BPF map tampering, and write-opening tagged executables, while emitting ring-buffer events. | Does not replace Kernel Lockdown (`lockdown=integrity`), Secure Boot, or signed kernels; a compromised Ring-0 kernel can disable any LSM. |
| **Attestation Daemon (`sud-attestd`)** | Privileged system service (`CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN`, `CAP_DAC_READ_SEARCH`) | Runs strictly out-of-process with `NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`; authenticates clients via `SO_PEERCRED` + `SO_PEERPIDFD`; generates CSPRNG cookies; enforces per-UID slot quotas (`--max-per-uid`) and same-UID session ownership; locks files via `SCM_RIGHTS` FD into `DenyTags`; signs PCRs `0..7` + nonce with a TPM-resident ECDSA-P256 restricted AK (`Esys_Quote`); unloads BPF links via `pidfd` on target exit. | Production deployments should restrict socket access (`--socket-mode 0660` + dedicated group/Polkit) and verify TPM Endorsement Key (EK) manufacturer certificate chains (`MakeCredential`/`ActivateCredential`) on the remote backend. |
| **Host Readiness CLI (`sud-attest-check`)** | Unprivileged read-only diagnostic | Inspects sysfs/procfs/efivars/prctl to report host posture (`--json` / human). | Informational only; local CLI output is never a substitute for remote cryptographic attestation. |

---

## Security Verification Suites

Every release is audited against four automated security harnesses:

1. **Binary & Static Hardening (`make verify`):** Export/hidden symbol hygiene, `0` `%xmm/%ymm/%zmm` instructions, `0` hot-path `__tls_get_addr`, NX stack, Full RELRO + `BIND_NOW`, `0` TEXTREL, `0` `libbpf`/`libtss2` links in `libsud_fastret.so`.
2. **Userspace Security Suite (`tests/test_userspace_security.c`):** 13 adversarial tests covering PE64 parser fuzzing & prefix collisions, LA57 pointers, kernel-pointer rejection, page-straddling `__ex_table` faults, `SA_RESETHAND` immunity, execute-only (`PROT_EXEC`) code pages, `sa_mask` isolation, `CLOCK_MONOTONIC_RAW` QPC parity, `ProcessInstrumentationCallback` auto-delegation, and 4-thread concurrent fault stress—verified under both Stage 1 and live Stage 2 QEMU runs.
3. **Kernel Security Suite (`tests/test_kernel_security.c`):** 28 kernel security tests (canonical/LA57 bounds, `put_user` uncatchable `SIGSEGV`, `ptrace` v2 info-leak & wrap checks, `seccomp` composition, `execve`/`clone` reset, `SA_RESTART` async signal checks, `TOCTOU` `mprotect` races, CET SHSTK, LAM) booted live in QEMU with `lsm=lockdown,bpf lockdown=integrity`.
4. **Attestation Broker, TPM2_Quote & 4-Denial-Type eBPF Suite (`tests/test_attest_security.c`, `tools/sud-attest-verify.c`, `tests/probe_tamper.c`):** Malformed IPC fuzzing, CSPRNG cookie entropy, non-root per-UID slot-exhaustion DoS defense, cross-UID PID-1 denial, `SCM_RIGHTS` FD validation, live `DenyTags` `-ETXTBSY` + event streaming, live `/dev/tpmrm0` ECDSA-P256 `TPM2_Quote` verification with negative tamper tests, and all 4 `eac-ebpf` denial types (`GAME`, `SERVICE`, `FILE`, `BPF_MAP`).

---

## Reporting a Vulnerability

If you discover a security vulnerability in `open-gaming-integrity` (such as a kernel crash/privilege escalation in `kernel/*.patch`, a privilege boundary issue in `daemon/attestd.c`, or memory corruption in `src/`):

- **Do not** open a public issue with exploit details before coordinated disclosure.
- Report privately via **GitHub Security Advisories** (`https://github.com/m1m1k4tz/open-gaming-integrity/security/advisories/new`) or email `alexanderjarnold@icloud.com`.
- For vulnerabilities specifically inside the verbatim upstream `third_party/eac-ebpf` submodule, please report directly to Epic Games per `third_party/eac-ebpf/README.md` (`security@epicgames.com` / HackerOne).
