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

### 1. Deterministic Worst-Case Path Length & Pure-Rust cBPF VM Latency

Exact DAG path lengths (`verify_cbpf`) and Criterion `cbpf_vm_eval` medians (`40` samples, `1 s` warmup, `cargo bench --bench filter_eval --locked -- cbpf_vm_eval --sample-size 40 --warm-up-time 1 --measurement-time 2`):

| Syscalls (`N`) | Balanced BST `max_path` | Linear `max_path` | Path Reduction | BST VM Latency | Weighted Optimal VM (hot) | Linear VM Latency | VM Speedup (BST / Opt) |
|---:|---:|---:|---:|---:|---:|---:|---:|
| `10` | `9` insns | `15` insns | `1.67×` | `31.9 ns` `[29.8, 34.4]` | `28.0 ns` `[25.4, 31.0]` | `53.9 ns` `[51.1, 57.5]` | `1.69×` / `1.93×` |
| `40` | `11` insns | `45` insns | `4.09×` | `34.9 ns` `[34.3, 35.4]` | `23.5 ns` `[22.6, 24.6]` | `164.7 ns` `[158.3, 172.1]` | `4.72×` / `7.00×` |
| `80` | `12` insns | `85` insns | **`7.08×`** | **`38.9 ns`** `[38.0, 39.7]` | **`22.6 ns`** `[22.0, 23.4]` | `379.0 ns` `[344.6, 410.4]` | **`9.75×`** / **`16.74×`** |
| `160` | `13` insns | `165` insns | **`12.69×`** | **`71.4 ns`** `[59.9, 84.5]` | **`23.5 ns`** `[22.3, 24.8]` | `612.5 ns` `[577.7, 652.5]` | **`8.58×`** / **`26.10×`** |
| `300` | `15` insns | `305` insns | **`20.33×`** | **`47.3 ns`** `[46.9, 47.8]` | **`24.4 ns`** `[23.9, 25.2]` | `1,134.9 ns` `[1081.5, 1190.8]` | **`23.98×`** / **`46.44×`** |

*(Weighted Optimal BST executes `7` instructions on hot syscalls for `N = 10..160` and `8` instructions at `N = 300`.)*

### 2. Live Linux Kernel `seccomp(2)` Overhead (`n = 200,000 × 15` interleaved trials)

On Linux `5.11+`, `kernel/seccomp.c` builds a per-filter constant-action bitmap (`seccomp_cache`) for **unconditional** syscalls whose filter path never reads `seccomp_data.args[]`. Predicated syscalls bypass that bitmap and execute the kernel cBPF JIT on every call. All 5 profiles below were measured with 1 discarded warmup round followed by 15 round-robin interleaved trials (`cargo run --release --locked --example measure_report`), reporting exact deterministic executed cBPF `steps` alongside median, IQR `[p25, p75]`, and `[min, max]`:

| Profile | Executed cBPF `steps` (`pread64` / `getrandom`) | `getpid` (unconditional, bitmap-cached) | `pread64` (`arg2 <= 65536`, JIT) | Tail `getrandom` (`nr = 318`, JIT) |
|---|---:|---:|---:|---:|
| Baseline (no filter) | `0` / `0` | `76.6 ns` · IQR `[58.0, 104.1]` · `[50.5, 146.2]` | `250.3 ns` · IQR `[208.5, 302.1]` · `[174.9, 575.0]` | `222.5 ns` · IQR `[197.6, 292.6]` · `[182.1, 509.0]` |
| `N = 80` Balanced BST | `17` / `21` | `104.7 ns` · IQR `[80.7, 150.7]` · `[67.0, 163.2]` | `266.3 ns` · IQR `[228.4, 319.5]` · `[184.4, 585.6]` | `332.2 ns` · IQR `[227.9, 416.4]` · `[219.4, 451.6]` |
| `N = 80` Linear | `17` / `94` | `125.3 ns` · IQR `[86.4, 143.6]` · `[65.6, 199.8]` | `367.3 ns` · IQR `[254.4, 437.8]` · `[221.4, 576.6]` | `289.2 ns` · IQR `[252.6, 424.3]` · `[226.1, 483.5]` |
| `N = 300` Balanced BST | `12` / `16` | `137.2 ns` · IQR `[104.7, 163.3]` · `[92.9, 208.2]` | `302.6 ns` · IQR `[271.6, 472.5]` · `[212.2, 544.9]` | `319.1 ns` · IQR `[233.4, 417.8]` · `[194.9, 942.4]` |
| `N = 300` Linear | `29` / `314` | `141.0 ns` · IQR `[107.2, 155.8]` · `[72.7, 208.7]` | `379.1 ns` · IQR `[260.5, 427.8]` · `[213.2, 498.6]` | `317.5 ns` · IQR `[288.6, 413.3]` · `[254.2, 573.3]` |

**Measurement honesty note:**
- Unconditional syscalls (`getpid`) hit the Linux `5.11+` `seccomp_cache` bitmap and do not execute the dispatch tree per call.
- Predicated syscalls (`pread64`, `getrandom`) bypass `seccomp_cache` and deterministically execute the exact `O(log2 N)` vs `O(N)` cBPF step counts shown above (`21` vs `94` steps at `N = 80`; `16` vs `314` steps at `N = 300`). Dense `N = 300` BST has fewer tail steps (`16`) than sparse `N = 80` BST (`21`) because interval coalescing merges contiguous unconditional `allow` syscall numbers below `nr = 318` into fewer BST leaves.
- Under the native `x86_64` kernel BPF JIT, syscall entry/exit, mitigation barriers, and the kernel syscall body (`pread64` / `getrandom`) dominate small per-instruction BPF deltas; consequently, the live-kernel BST and Linear latency IQRs overlap and are reported transparently rather than claimed as a statistically separated wall-clock speedup. The deterministic scaling proof is Section 1 (`verify_cbpf` DAG `max_path` and pure-Rust cBPF VM evaluation).

### 3. Verification & Live Kernel Escape Proof

- **Differential equivalence (`crates/seccomp-synth/tests/cbpf_equivalence.rs`):** `50,000 / 50,000` `proptest` `(PolicyAst, SeccompData)` pairs (`cbpf_matches_reference_spec_over_50000_random_pairs`, `0..16` rules of depth `2`) match `reference_spec_eval` (`0` mismatches), covering `0x1_0000_0000` high-word spoofing, `AUDIT_ARCH_I386`, and `__X32_SYSCALL_BIT`. Separately, the deterministic `60`-syscall equivalence test (`inserts_bpf_ja_trampolines_above_255_insns_and_bounds_bst_depth`) proves `>255` `BPF_JA` trampolines (`>300` insns, `stats.ja_trampolines > 0`, `120` pass/fail probes).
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
