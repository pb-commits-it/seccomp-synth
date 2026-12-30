# `seccomp-synth`

Pure-Rust compiler, 64-bit interval/bitmask static auditor, balanced-BST classic BPF (`sock_filter`) code generator, and cBPF verifier/interpreter for Linux `seccomp(2)` — with zero `libseccomp` C dependency.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/seccomp-synth-plate-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/seccomp-synth-plate.svg">
  <img alt="seccomp-synth architecture pipeline and O(log N) BST vs O(N) linear benchmark plate" src="assets/seccomp-synth-plate.svg" width="100%">
</picture>

## Why This Exists

Hand-authoring Linux `seccomp-bpf` filters or copying stock container JSON profiles routinely fails in subtle kernel-specific ways:

1. **ABI & architecture confusion:** omitting `AUDIT_ARCH` lets `int 0x80` (`AUDIT_ARCH_I386`) invoke different syscall numbers; omitting the `__X32_SYSCALL_BIT` (`0x40000000`) check on `x86_64` bypasses syscall dispatch entirely.
2. **`clone3(2)` pointer indirection:** `seccomp-bpf` can inspect only scalar registers (`args[0..6]`), never user-space memory. `clone(2)` passes `flags` in `arg0`, whereas `clone3(2)` passes `struct clone_args *` as a pointer in `arg0`. Allowing `clone3` silently defeats `CLONE_NEWUSER` checks. `seccomp-synth` flags any `allow` on `clone3` (`SSA011`) and emits `errno(ENOSYS) syscall clone3` so `glibc` falls back cleanly to `clone(2)` where `arg0` is enforced by 64-bit cBPF.
3. **64-bit split & 32-bit kernel truncation:** comparing only `lo32` lets `0x1_0000_0000 | benign` spoof predicates, while writing `arg1 != TIOCSTI` on `ioctl(unsigned int fd, unsigned int cmd, ...)` still allows `0x1_0000_5412`, which Linux truncates to `TIOCSTI` (`0x5412`).
4. **`O(N)` linear chains vs. `O(log2 N)` BST dispatch:** large linear `BPF_JEQ` chains execute `N + 5` instructions for worst-case unconditional syscalls (and `N + 5 + predicate_insns` for predicated syscalls, e.g., `314` instructions at `N = 300` on predicated `getrandom`) and break when conditional jumps exceed `u8::MAX` (`255`).

## Pipeline & Capabilities

| Stage | Module | Guarantee |
|---|---|---|
| **Syscall tables & flags** | `crates/seccomp-synth/src/arch.rs` | Linux 6.8 UAPI syscall tables (`x86_64`: `373` entries through `nr 461`, `aarch64`: `317` entries through `nr 461`; raw numeric syscalls also supported) + arch-aware `O_*` / `PROT_*` / `CLONE_*` / `PR_*` / `ioctl` constants |
| **Trace learner & `.caps` DSL** | `crates/seccomp-synth/src/trace_ingest.rs`, `crates/seccomp-synth/src/dsl.rs` | Streams one or more `strace -f` (`-y`/`-T`, per-stream `<unfinished ...>`/`<... resumed>` stitching), `perf trace`, and Linux `auditd` (`type=SYSCALL` `a0`..`a3` + `type=SECCOMP` `SECCOMP_RET_LOG`-only) logs into minimal hardened `.caps` or OCI JSON policies with balanced disjunctions (capped fail-closed at `128`), safe `socket` domain allowlisting, Moby `0x7E02_0000` `clone` masks, lossless action-checked `--compress-bundles`, and built-in audit self-checks |
| **Canonical Policy IR** | `crates/seccomp-synth/src/ir.rs` | Semantics-preserving NNF normalizer (`CanonicalPolicy`): De Morgan negation pushdown, exact 64-bit `0`/`u64::MAX` & bitmask folding, syntactic complement reduction, fixpoint adjacent same-action coalescing (capped at `512` nodes), and trailing default-action elimination |
| **64-bit Static & Escape-Graph Auditor** | `crates/seccomp-synth/src/audit.rs`, `crates/seccomp-synth/src/audit/graph.rs` | Sound `u64` interval `[lo, hi]` + known-bits (`tnum`) reduced domain with 64-bit disjoint cube subtraction and convex-hull over-approximation above `512` cubes: enforces `16` static audit rules (`SSA001`–`SSA016`, including fail-closed work-budget exhaustion `SSA016` at `1,000,000` cube ops) **plus** `6` composite container escape-graph co-reachability exposure chains (`SEG001`–`SEG006`) with verified 64-bit register witnesses and rich SARIF v2.1.0 output (`runs[0].graphs`, `relatedLocations`, `ruleIndex`, `security-severity`, host-free FNV-1a `partialFingerprints`) |
| **Semantic Diff & Regression Gate** | `crates/seccomp-synth/src/diff.rs` | Exact 64-bit cube-partition comparison directly over raw expanded `.caps` or OCI `.json` rules (`MAX_DIFF_CUBE_OPS = 1,000,000`), permissiveness-lattice classification, self-verified concrete 64-bit witnesses, `SSA*`/`SEG*` audit deltas, SARIF v2.1.0 output (`SDIFF001`/`SDIFF002`), and CI `--fail-on-widening` / `--fail-on-new-findings` exit code `3` fail-closed gate |
| **BST cBPF Codegen, VM & Differential Tester** | `crates/seccomp-synth/src/codegen.rs`, `crates/seccomp-synth/src/vm.rs`, `crates/seccomp-synth/src/vm/equiv.rs` | Hardwired `AUDIT_ARCH` prologue (plus `__X32_SYSCALL_BIT` guard on `x86_64`; `aarch64` checks `AUDIT_ARCH_AARCH64` only) -> `SECCOMP_RET_KILL_PROCESS`, interval-coalescing balanced BST + call-frequency weighted Optimal BST DP, exact 64-bit `(hi32, lo32)` predicates, reverse-order DAG emission with automatic `>255` `BPF_JA` trampolines, strict `BPF_MAXINSNS = 4096` verifier + pure-Rust cBPF interpreter, and multi-arch (`x86_64` + `aarch64`) differential VM equivalence testing (`seccomp-synth verify`: ABI guards, `instruction_pointer` & 64-bit high-word sweeps, seeded `SplitMix64` probes; exit `0` = no counterexample found in `N` probes) |
| **Bidirectional OCI Importer & Emitters** | `crates/seccomp-synth/src/oci.rs`, `crates/seccomp-synth/src/oci/import.rs`, `crates/seccomp-synth/src/format.rs`, `crates/seccomp-synth/src/linux_exec.rs` | Fail-closed Docker/Moby & OCI `LinuxSeccomp` (`seccomp.json`) importer implementing a 6-step `runc`/`libseccomp` precedence pass (`archMap`, `"args": null`, omitted `valueTwo`, legacy `name`, Moby `includes`/`excludes` with `--cap-preset`/`--cap`/`--kernel-version`, `SCMP_ACT_KILL -> KillThread`, zero-panic `index >= 6`), plus raw LE `.bpf`, standalone C header, annotated disassembler, fail-closed OCI JSON export (exits `2` on unrepresentable predicates), and Linux `exec` |

## Quickstart

```bash
# 1. Learn a hardened .caps (or OCI JSON) draft from strace -f, perf trace, or auditd logs, or import an existing Docker/OCI seccomp.json
seccomp-synth learn app1.strace app2.audit --arch x86_64 --name worker --compress-bundles -o worker.caps
seccomp-synth import seccomp.json --arch x86_64 --cap-preset docker-default --canonical -o docker.caps

# 2. Audit a .caps manifest or OCI seccomp.json across SSA001-SSA016 + escape-graph SEG001-SEG006 (SARIF v2.1.0)
seccomp-synth audit worker.caps --format sarif --deny-warnings
seccomp-synth audit seccomp.json --arch x86_64 --cap-preset docker-default --format sarif

# 3. Compile to verified raw cBPF (optionally via --canonical IR), C header, or fail-closed OCI seccomp.json
seccomp-synth compile worker.caps --canonical --format raw-bpf  -o worker.bpf
seccomp-synth compile worker.caps --format c-header -o worker_filter.h
seccomp-synth compile worker.caps --format oci-json -o seccomp.json

# 4. Differentially verify cBPF against .caps or OCI JSON (exit 0 = no counterexample found in N probes)
seccomp-synth verify worker.caps worker.bpf --arch x86_64 --samples 10000
seccomp-synth verify worker.caps --arch x86_64 --all-strategies --format json

# 5. Semantic policy diff & privilege-escalation CI regression gate (exits 0 clean, 1 error, 2 usage, 3 gate tripped)
seccomp-synth diff seccomp.json worker.caps --arch x86_64 --fail-on-widening --fail-on-new-findings --format sarif

# 6. Inspect annotated cBPF disassembly
seccomp-synth disasm worker.bpf

# 7. Execute a workload inside the live Linux seccomp(2) filter
seccomp-synth exec worker.bpf -- python3 -c 'import json; print(json.dumps({"ok": True}))'
```

### Example `.caps` Manifest

```text
policy "http-worker" {
    arch = x86_64;
    default_action = errno(ENOSYS);

    use capability base_runtime;
    use capability stdio;
    use capability read_files;
    use capability threads;
    use capability net_tcp_server;
    use capability safe_tty;
    use capability safe_prctl;
}
```

`base_runtime` and `threads` expand to W^X `mmap`/`mprotect` (`(arg2 & PROT_WRITE) == 0 || (arg2 & PROT_EXEC) == 0`), `errno(ENOSYS) syscall clone3`, and `allow syscall clone where (arg0 & 0x7e020000) == 0` (Moby's full unprivileged namespace mask: `CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET`).

### OCI `seccomp.json` Import Notes, Asymmetries & Divergences

- **Compat-ABI surface (unaudited):** Compat sub-architectures (`SCMP_ARCH_X86`, `SCMP_ARCH_X32`, `SCMP_ARCH_ARM`) are stripped with a warning (or rejected under `--strict-arch`). Their compat-ABI surface (for example i386 `socketcall`/`ipc` multiplexers) is unaudited and blocked by the 64-bit cBPF `AUDIT_ARCH` + `__X32_SYSCALL_BIT` prologue.
- **Documented asymmetries:** (1) Linux 6.8 UAPI syscall tables stop at `nr 461`, so permissive OCI rules naming newer syscalls (`> 461`) are skipped with a warning; (2) `.caps` keyword `kill` maps to `KillProcess`, whereas OCI `SCMP_ACT_KILL` maps to `KillThread` (matching the OCI Runtime Spec & `libseccomp`); (3) audit findings on imported OCI JSON profiles report `line: None`.
- **Fail-closed / harmless divergences from `runc`/Moby/`libseccomp`:** (1) non-empty `architectures`/`archMap` that omit the target arch fail closed with `ArchNotCovered` (empty lists still default to native arch like `runc`); (2) legacy `name` + `names` and `architectures` + `archMap` are merged harmlessly rather than rejected; (3) non-zero `valueTwo` on non-`SCMP_CMP_MASKED_EQ` comparisons is rejected fail-closed.

## Measured Results

All numbers below were measured on `Linux x86_64` (`rustc 1.85.0`, CPU-only; GPU: `not measured`).

### 1. Deterministic Worst-Case Path Length & Multi-Arch Pure-Rust cBPF VM Latency

Exact DAG path lengths (`verify_cbpf`) and Criterion medians (`40` samples, `1 s` warmup, `cargo bench --bench filter_eval --locked -- --sample-size 40 --warm-up-time 1 --measurement-time 2`):

#### `x86_64` (`cbpf_vm_eval`)

| Syscalls (`N`) | Balanced BST `max_path` | Linear `max_path` | Path Reduction | BST VM Latency | Weighted Optimal VM (hot) | Linear VM Latency | VM Speedup (BST / Opt) |
|---:|---:|---:|---:|---:|---:|---:|---:|
| `10` | `9` insns | `15` insns | `1.67×` | `24.1 ns` `[23.5, 24.7]` | `21.5 ns` `[20.0, 23.3]` | `41.3 ns` `[40.6, 42.1]` | `1.72×` / `1.92×` |
| `40` | `11` insns | `45` insns | `4.09×` | `32.6 ns` `[31.6, 34.0]` | `17.7 ns` `[17.1, 18.4]` | `152.1 ns` `[151.5, 153.0]` | `4.66×` / `8.58×` |
| `80` | `12` insns | `85` insns | **`7.08×`** | **`33.0 ns`** `[32.5, 33.5]` | **`17.5 ns`** `[17.0, 18.1]` | `342.7 ns` `[317.0, 376.0]` | **`10.38×`** / **`19.58×`** |
| `160` | `13` insns | `165` insns | **`12.69×`** | **`39.6 ns`** `[38.8, 40.5]` | **`20.0 ns`** `[19.1, 20.8]` | `610.1 ns` `[588.0, 638.2]` | **`15.39×`** / **`30.55×`** |
| `300` | `15` insns | `305` insns | **`20.33×`** | **`46.3 ns`** `[44.8, 48.0]` | **`26.3 ns`** `[24.5, 28.6]` | `1,174.4 ns` `[1109.3, 1266.5]` | **`25.37×`** / **`44.70×`** |

*(Weighted Optimal BST executes `7` instructions on hot syscalls for `N = 10..160` and `8` instructions at `N = 300`.)*

#### `aarch64` (`cbpf_vm_eval_aarch64`)

| Syscalls (`N`) | Balanced BST `max_path` | Linear `max_path` | Path Reduction | BST VM Latency | Weighted Optimal VM (hot) | Linear VM Latency | VM Speedup (BST / Opt) |
|---:|---:|---:|---:|---:|---:|---:|---:|
| `10` | `8` insns | `14` insns | `1.75×` | `29.2 ns` `[27.4, 31.4]` | `18.5 ns` `[17.9, 19.1]` | `45.2 ns` `[44.2, 46.5]` | `1.55×` / `2.44×` |
| `40` | `10` insns | `44` insns | `4.40×` | `32.0 ns` `[31.1, 32.9]` | `14.0 ns` `[13.5, 14.7]` | `147.2 ns` `[145.6, 148.8]` | `4.61×` / `10.49×` |
| `80` | `11` insns | `84` insns | **`7.64×`** | **`31.1 ns`** `[30.7, 31.5]` | **`14.2 ns`** `[13.5, 15.1]` | `276.4 ns` `[272.8, 280.3]` | **`8.89×`** / **`19.44×`** |
| `160` | `12` insns | `164` insns | **`13.67×`** | **`41.8 ns`** `[37.5, 45.9]` | **`18.2 ns`** `[18.1, 18.3]` | `510.6 ns` `[506.3, 515.3]` | **`12.21×`** / **`28.06×`** |
| `300` | `14` insns | `304` insns | **`21.71×`** | **`36.5 ns`** `[35.9, 37.2]` | **`13.9 ns`** `[13.4, 14.6]` | `936.3 ns` `[924.7, 948.4]` | **`25.66×`** / **`67.28×`** |

*(Because `aarch64` has no x32 ABI prologue check, Weighted Optimal BST executes `6` instructions on hot syscalls for `N = 10..160` and `7` instructions at `N = 300`.)*

### 2. v0.2 Pipeline & DoS Work-Budget Benchmarks

| Benchmark | Observed Median | 95% CI |
|---|---:|---:|
| `v02_pipeline/oci_import_canonicalize_compile` | `22.5 µs` | `[21.9 µs, 23.3 µs]` |
| `v02_pipeline/escape_graph_audit` (`SSA001`–`SSA016` + `SEG001`–`SEG006`) | `63.1 µs` | `[61.3 µs, 64.9 µs]` |
| `v02_pipeline/semantic_policy_diff_300` (`300` syscalls + audit delta) | `574.8 µs` | `[555.1 µs, 594.1 µs]` |
| `v02_pipeline/trace_learn_10k_events` (`10,000` strace events + audit self-check) | `3.18 ms` | `[3.00 ms, 3.42 ms]` |
| `dos_budget_bounds/audit_100x500_disjoint` (`MAX_AUDIT_CUBE_OPS = 1,000,000`) | `11.39 ms` | `[11.12 ms, 11.70 ms]` |
| `dos_budget_bounds/audit_200_cartesian` (`MAX_AUDIT_CUBE_OPS = 1,000,000`) | `383.2 ms` | `[357.8 ms, 407.3 ms]` |
| `dos_budget_bounds/compile_oversized_short_circuit` (`BPF_MAXINSNS = 4096`) | `731.6 µs` | `[718.5 µs, 744.0 µs]` |

### 3. Live Linux Kernel `seccomp(2)` Overhead (`n = 200,000 × 15` interleaved trials)

On Linux `5.11+`, `kernel/seccomp.c` builds a per-filter constant-action bitmap (`seccomp_cache`) for **unconditional** syscalls whose filter path never reads `seccomp_data.args[]`. Predicated syscalls bypass that bitmap and execute the kernel cBPF JIT on every call. All 5 profiles below were measured with 1 discarded warmup round followed by 15 round-robin interleaved trials (`cargo run --release --locked --example measure_report`), reporting exact deterministic executed cBPF `steps` alongside median, IQR `[p25, p75]`, and `[min, max]`:

| Profile | Executed cBPF `steps` (`pread64` / `getrandom`) | `getpid` (unconditional, bitmap-cached) | `pread64` (`arg2 <= 65536`, JIT) | Tail `getrandom` (`nr = 318`, JIT) |
|---|---:|---:|---:|---:|
| Baseline (no filter) | `0` / `0` | `57.2 ns` · IQR `[51.0, 104.5]` · `[45.2, 156.4]` | `204.5 ns` · IQR `[160.3, 324.3]` · `[134.7, 665.8]` | `217.4 ns` · IQR `[200.1, 400.2]` · `[137.6, 586.0]` |
| `N = 80` Balanced BST | `17` / `21` | `79.4 ns` · IQR `[71.4, 137.0]` · `[56.0, 215.8]` | `244.2 ns` · IQR `[192.9, 414.2]` · `[148.1, 627.1]` | `224.8 ns` · IQR `[193.4, 244.9]` · `[167.3, 528.3]` |
| `N = 80` Linear | `17` / `94` | `87.1 ns` · IQR `[74.6, 127.7]` · `[72.3, 178.1]` | `240.5 ns` · IQR `[219.6, 313.5]` · `[168.7, 633.3]` | `261.7 ns` · IQR `[243.4, 333.3]` · `[177.9, 522.6]` |
| `N = 300` Balanced BST | `12` / `16` | `85.0 ns` · IQR `[72.0, 165.4]` · `[53.4, 274.7]` | `285.1 ns` · IQR `[214.2, 347.3]` · `[156.5, 497.0]` | `247.4 ns` · IQR `[218.3, 331.8]` · `[180.0, 465.6]` |
| `N = 300` Linear | `29` / `314` | `74.8 ns` · IQR `[72.0, 186.5]` · `[63.2, 246.7]` | `279.4 ns` · IQR `[223.1, 368.0]` · `[187.8, 733.0]` | `307.8 ns` · IQR `[258.0, 398.7]` · `[185.2, 884.6]` |

**Measurement honesty note:**
- Unconditional syscalls (`getpid`) hit the Linux `5.11+` `seccomp_cache` bitmap and do not execute the dispatch tree per call.
- Predicated syscalls (`pread64`, `getrandom`) bypass `seccomp_cache` and deterministically execute the exact `O(log2 N)` vs `O(N)` cBPF step counts shown above (`21` vs `94` steps at `N = 80`; `16` vs `314` steps at `N = 300`). Dense `N = 300` BST has fewer tail steps (`16`) than sparse `N = 80` BST (`21`) because interval coalescing merges contiguous unconditional `allow` syscall numbers below `nr = 318` into fewer BST leaves.
- Under the native `x86_64` kernel BPF JIT, syscall entry/exit, mitigation barriers, and the kernel syscall body (`pread64` / `getrandom`) dominate small per-instruction BPF deltas; consequently, the live-kernel BST and Linear latency IQRs overlap and are reported transparently rather than claimed as a statistically separated wall-clock speedup. The deterministic scaling proof is Section 1 (`verify_cbpf` DAG `max_path` and pure-Rust cBPF VM evaluation).

### 4. Verification & Live Kernel Escape Proof

- **Canonical IR & multi-arch differential testing (`crates/seccomp-synth/tests/canonical_ir.rs`, `cbpf_equivalence.rs`):** `10,000` random `(PolicyAst, SeccompData)` canonical-IR equivalence/idempotence/round-trip cases, `50,000` random cBPF equivalence cases, `256` full-range (`0..=461`) `x86_64` + `aarch64` multi-strategy differential cases, `7 / 7` non-kill-default fault-injection mutants (including `hi32` drop, `JGE -> JGT`, `AUDIT_ARCH_AARCH64`/`__X32_SYSCALL_BIT` bypass, `aarch64` `clone=220` corruption, `instruction_pointer` backdoor, and `SECCOMP_RET_TRACE` ABI-guard failure) caught with exact `ProbeCategory`, plus the `60`-syscall `BPF_JA` trampoline test (`>300` insns, `stats.ja_trampolines > 0`).
- **Live Linux kernel enforcement (`crates/seccomp-synth-cli/tests/linux_escape_runner.rs`):** `11 / 11` forked probes blocked (`ptrace`, `mount`, `bpf`, `io_uring_setup`, `userfaultfd`, `clone3 -> ENOSYS`, `clone(CLONE_NEWUSER)`, `unshare(CLONE_NEWUSER)`, `ioctl(TIOCSTI)` and `0x1_0000_5412`, `mmap`/`mprotect(PROT_WRITE|PROT_EXEC)`, and `__X32_SYSCALL_BIT -> SIGSYS`), while sandboxed `python3` multi-threading (`clone3 -> ENOSYS -> clone(2)`) and a loopback `127.0.0.1` HTTP server succeed.

## Reproduce Everything

```bash
./scripts/verify.sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked --release
cargo test --test linux_escape_runner --locked --release -- --nocapture
cargo run --release --locked --example measure_report
cargo bench --bench filter_eval --locked -- --quick
```

## License

MIT (`Copyright (c) 2026 pb-commits-it`). See [`LICENSE`](LICENSE).
