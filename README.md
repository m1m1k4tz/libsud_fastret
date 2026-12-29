# libsud-fastret

Zero-`rt_sigreturn` user-space fast-return hook for Linux Syscall User Dispatch (SUD) in Wine 11.5+ and Proton.

Loaded externally via `LD_PRELOAD`, keeping custom optimization logic completely decoupled from upstream Wine's `ntdll.so` source tree.

## Architecture

1. **`prctl`, `sigaction`, and `__sigaction` Interposition (`src/sud_fastret.c`):**
   - Captures Wine's per-thread SUD selector pointer (`PR_SET_SYSCALL_USER_DISPATCH`) into an `initial-exec` TLS slot (avoiding `__tls_get_addr@plt` in the hot path).
   - Exports both `sigaction` and glibc's strong alias `__sigaction` (delegating to `sigaction_impl`) with transparent `oldact`/query handling and `SIG_DFL`/`SIG_IGN` passthrough.
   - Injects `SA_SIGINFO | SA_NODEFER` with an empty kernel `sa_mask` so skipping `rt_sigreturn` never leaks blocked signals onto the calling thread. Caller-requested `sa_mask` signals are restored on the fallback path via `sigprocmask(SIG_BLOCK, ...)`.
2. **Direct Hot-Path `Nt*` Emulation:**
   - Emulates high-frequency Windows x64 direct syscalls directly in user space and falls back cleanly to Wine's original `sigsys_handler` for cold/wineserver calls:
     - `NtQueryPerformanceCounter` (`0x0031`) via vDSO `CLOCK_MONOTONIC` (10 MHz / 100 ns ticks; returns `STATUS_ACCESS_VIOLATION` on `NULL` counter).
     - `NtDelayExecution` (`0x0034`) for non-alertable bounded relative delays (with `EINTR` retry; falls back on alertable, absolute, or `INT64_MIN` / huge negative intervals).
     - `NtYieldExecution` (`0x0046`) via `sched_yield()`.
   - Safety guards fall back cleanly on non-SUD `SIGSYS` (`SI_USER` / null `siginfo`), `rsp & 0xFFF < 16` guard-page boundaries, single-step `TF` (`0x100`), non-64-bit `CS` (WoW64), and auto-disable fast-return if Intel CET Shadow Stack (`ARCH_SHSTK_SHSTK`) is enabled.
3. **Zero-Copy `mcontext_t` + `xrstor64` Exit Trampoline (`src/trampoline_x86_64.S`):**
   - Compiled with `-mgeneral-regs-only` so C code emits zero SIMD/AVX instructions.
   - Because Linux's `SIGSYS` delivery calls `fpu__clear_user_states()` before entering user space, the trampoline runs a single `xrstor64` (with `fxrstor64` fallback) straight from `mcontext_t.fpregs` to restore `x87`, `MXCSR`, `XMM0`–`XMM15`, `YMM0`–`YMM15`, and `ZMM0`–`ZMM31` with zero `memcpy`.
   - Loads GPRs directly from `mcontext_t.gregs[]` (offsets verified via `_Static_assert`), stages saved `RFLAGS` and return `RIP` on the target Windows stack (no Win64 red zone), flips `*selector = SYSCALL_DISPATCH_FILTER_BLOCK`, and `ret`s directly to PE code with zero `rt_sigreturn` syscall.

## Build, Test, and Verify (Linux 5.11+ x86_64)

```bash
make all      # Build libsud_fastret.so, bench_sud, and test_correctness (-Wall -Wextra -Werror)
make test     # Run correctness suite (baseline + LD_PRELOAD fast-return)
make verify   # Full E2E verification (ELF/disasm audit, kill-switch, stats, strace rt_sigreturn == 0)
make bench    # Run 500,000-call NtQueryPerformanceCounter benchmark
```

### Runtime Verification Highlights

- **Disassembly audit:** `0` `%xmm/%ymm/%zmm` instructions and `0` `__tls_get_addr` calls in `fast_sigsys_handler` and `sud_fast_return_trampoline`.
- **Correctness suite (`tests/test_correctness.c` + `tests/probe_x86_64.S`):** Verifies `sigaction`/`__sigaction` interposition and signal-mask hygiene, 10,000 fast-returned traps preserving GPRs/`RSP`/`RFLAGS` (including `DF`)/`MXCSR`/`XMM0`–`XMM15`, 1,000 full 256-bit AVX `YMM0`–`YMM15` + `MXCSR` traps, multi-syscall semantics + `INT64_MIN` and `0x0199` fallback persistence, `SA_ONSTACK` + `PROT_NONE` guard-page fallback, 4-thread TLS selector isolation, and `SI_USER` `SIGSYS` passthrough across baseline, `LD_PRELOAD`, and `SUD_FASTRET_ENABLE=0` modes.
- **Kernel `strace` check:** `rt_sigreturn` count drops from `1150` (baseline) to `0` (fast-return) across 1,150 fast-path traps (`1000` QPC + `50` Delay + `100` Yield).

## Benchmark (Linux 6.18.65 x86_64, 500,000 `NtQueryPerformanceCounter` calls)

| Mode | Total Time | Per Syscall | Saved vs Baseline | Reduction | Speedup |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Baseline (`SIGSYS` + `rt_sigreturn`) | 1611.59 ms | **3,223.2 ns/call** | — | — | 1.00× |
| Fast-Return (`LD_PRELOAD`, stats off) | 1068.06 ms | **2,136.1 ns/call** | **1,087.1 ns/call** | **33.7%** | **1.51×** |
| Fast-Return (`SUD_FASTRET_STATS=1`) | 1002.85 ms | **2,005.7 ns/call** | **1,217.5 ns/call** | **37.8%** | **1.61×** |

## Environment Variables

- `SUD_FASTRET_STATS=1` — Prints trapped Windows `Nt*` syscall hit counts and fast-return vs fallback totals on process exit.
- `SUD_FASTRET_ENABLE=0` — Runtime kill-switch that forces all `SIGSYS` traps through Wine's original handler.

## Using with Steam / Proton

Place `libsud_fastret.so` inside a path visible to Steam's `pressure-vessel` container (such as the game's install folder or `~/.steam/steam/`) and set Steam Launch Options:

```bash
SUD_FASTRET_STATS=1 LD_PRELOAD="/home/$USER/.steam/steam/libsud_fastret.so:$LD_PRELOAD" %command%
```

Check Steam's `PROTON_LOG=1` output (`~/steam-<appid>.log`) on exit for the `[libsud_fastret]` profile table showing the exact Windows `Nt*` syscall IDs hammered by the game.
