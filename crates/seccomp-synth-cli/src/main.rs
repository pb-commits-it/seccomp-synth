use std::ffi::OsString;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use seccomp_synth::arch::{errno_value, Arch};
use seccomp_synth::audit::audit_policy;
use seccomp_synth::codegen::{
    compile_bpf_with_options, CompileError, CompileOptions, DispatchStrategy,
};
use seccomp_synth::diff::{diff_policies, DiffOptions};
use seccomp_synth::dsl::{parse_caps, PolicyAst, SeccompAction, MAX_CAPS_BYTES};
use seccomp_synth::format::{decode_raw_bpf, disassemble_cbpf, emit_c_header, encode_raw_bpf};
use seccomp_synth::ir::normalize_policy;
use seccomp_synth::linux_exec::exec_under_filter;
use seccomp_synth::oci::{
    compile_oci_json, import_oci_json, CapPreset, OciImportOptions, MAX_OCI_JSON_BYTES,
};
use seccomp_synth::trace_ingest::{learn_from_traces, LearnOptions};
use seccomp_synth::vm::equiv::{
    check_all_strategies_equivalent, check_equivalence, strategy_reports_to_json,
    EquivalenceOptions, EvalTarget, MAX_EQUIV_SAMPLES,
};
use seccomp_synth::{CanonicalPolicy, SockFilter, BPF_MAXINSNS};

#[derive(Debug, Parser)]
#[command(
    name = "seccomp-synth",
    version,
    about = "Compile syscall traces, .caps manifests, and Docker/OCI seccomp.json profiles to seccomp-bpf"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Clone, Args)]
struct OciImportCliArgs {
    /// Capability preset for evaluating Moby includes/excludes.caps.
    #[arg(long, value_enum, default_value_t = CapPresetArg::Unprivileged)]
    cap_preset: CapPresetArg,
    /// Additional Linux capability granted atop --cap-preset (repeatable, e.g. --cap CAP_SYS_ADMIN).
    #[arg(long = "cap")]
    caps: Vec<String>,
    /// Target Linux kernel major.minor for Moby minKernel evaluation (use 'none' to unset).
    #[arg(long, default_value = "6.8")]
    kernel_version: String,
    /// Fail closed if profile declares compat sub-architectures (X86/X32/ARM).
    #[arg(long)]
    strict_arch: bool,
    /// Fail closed on unknown syscall names (even in permissive rules).
    #[arg(long)]
    strict_syscalls: bool,
    /// Fail closed on unknown JSON keys and unresolved minKernel conditions.
    #[arg(long)]
    strict: bool,
}

impl OciImportCliArgs {
    fn to_options(
        &self,
        arch: Arch,
        name: Option<String>,
    ) -> Result<OciImportOptions, (u8, String)> {
        let kernel_version = parse_cli_kernel_version(&self.kernel_version)?;
        let mut opts = OciImportOptions::new(arch);
        opts.policy_name = name;
        opts.cap_preset = self.cap_preset.into();
        opts.extra_caps = self.caps.iter().cloned().collect();
        opts.kernel_version = kernel_version;
        opts.strict_arch = self.strict_arch;
        opts.strict_syscalls = self.strict_syscalls;
        opts.strict_schema = self.strict;
        Ok(opts)
    }
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Import a Docker/Moby or OCI seccomp.json profile into a hardened .caps manifest.
    Import {
        /// Path to OCI/Docker seccomp.json file.
        oci_json: PathBuf,
        /// Target 64-bit Linux architecture (x86_64 or aarch64).
        #[arg(long, default_value = "x86_64")]
        arch: Arch,
        /// Optional policy name for the .caps header.
        #[arg(long)]
        name: Option<String>,
        #[command(flatten)]
        import_opts: OciImportCliArgs,
        /// Emit canonical IR-normalized .caps output.
        #[arg(long)]
        canonical: bool,
        /// Output .caps path (writes to stdout if omitted).
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Synthesize a minimal hardened .caps or OCI JSON policy from strace -f, perf trace, or auditd logs.
    Learn {
        /// One or more trace log paths (use '-' to read from stdin).
        #[arg(required = true)]
        traces: Vec<PathBuf>,
        /// Target Linux architecture (x86_64 or aarch64).
        #[arg(long, default_value = "x86_64")]
        arch: Arch,
        /// Optional policy name for the .caps header.
        #[arg(long)]
        name: Option<String>,
        /// Blocking fallback default_action (e.g. errno(ENOSYS), errno(EPERM), kill_process, trap).
        #[arg(long, default_value = "errno(ENOSYS)")]
        default_action: String,
        /// Output policy format (caps or oci-json).
        #[arg(long, value_enum, default_value_t = LearnFormat::Caps)]
        format: LearnFormat,
        /// Losslessly compress exact matching built-in capability bundles (action- and predicate-checked).
        #[arg(long)]
        compress_bundles: bool,
        /// Omit socket fail-closed if ANY observed socket call had an unparsed domain.
        #[arg(long)]
        strict_socket: bool,
        /// Write structured JSON learning & audit summary report to this path.
        #[arg(long)]
        report_json: Option<PathBuf>,
        /// Output policy path (writes to stdout if omitted).
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Statically verify a .caps manifest or OCI seccomp.json across SSA001-SSA016 and escape-graph SEG001-SEG006.
    Audit {
        /// Path to .caps policy manifest or OCI seccomp.json profile.
        policy: PathBuf,
        /// Input policy format (auto detects .json extension or leading '{').
        #[arg(long, value_enum, default_value_t = InputFormatArg::Auto)]
        input_format: InputFormatArg,
        /// Target Linux architecture when importing OCI seccomp.json.
        #[arg(long, default_value = "x86_64")]
        arch: Arch,
        #[command(flatten)]
        import_opts: OciImportCliArgs,
        /// Report format.
        #[arg(long, value_enum, default_value_t = AuditFormat::Text)]
        format: AuditFormat,
        /// Treat SSA001/SSA002 warnings as non-zero exit failures.
        #[arg(long)]
        deny_warnings: bool,
    },
    /// Compile a .caps manifest or OCI seccomp.json to raw cBPF, C header, or fail-closed OCI seccomp.json.
    Compile {
        /// Path to .caps policy manifest or OCI seccomp.json profile.
        policy: PathBuf,
        /// Input policy format (auto detects .json extension or leading '{').
        #[arg(long, value_enum, default_value_t = InputFormatArg::Auto)]
        input_format: InputFormatArg,
        /// Target Linux architecture when importing OCI seccomp.json.
        #[arg(long, default_value = "x86_64")]
        arch: Arch,
        #[command(flatten)]
        import_opts: OciImportCliArgs,
        /// Output artifact format.
        #[arg(long, value_enum, default_value_t = CompileFormat::RawBpf)]
        format: CompileFormat,
        /// Syscall BST dispatch strategy (raw-bpf / c-header).
        #[arg(long, value_enum, default_value_t = StrategyArg::Auto)]
        strategy: StrategyArg,
        /// Normalize the policy through the canonical IR before compiling.
        #[arg(long)]
        canonical: bool,
        /// C identifier prefix for --format c-header.
        #[arg(long, default_value = "seccomp_filter")]
        symbol: String,
        /// Output file path (writes to stdout if omitted).
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Differentially test equivalence across .bpf, .caps, and OCI seccomp.json targets.
    Verify {
        /// Left-hand target (.bpf, .caps, or OCI .json).
        lhs: PathBuf,
        /// Right-hand target (.bpf, .caps, or OCI .json); omit when using --all-strategies.
        rhs: Option<PathBuf>,
        /// Target 64-bit Linux architecture (x86_64 or aarch64).
        #[arg(long, default_value = "x86_64")]
        arch: Arch,
        /// Compile lhs policy under BalancedBst, WeightedOptimalBst, and Linear and verify all three.
        #[arg(long)]
        all_strategies: bool,
        /// Number of seeded random probes (max 1_000_000).
        #[arg(long, default_value_t = 10_000)]
        samples: usize,
        /// Deterministic 64-bit PRNG seed (decimal or 0x-prefixed hex).
        #[arg(long, default_value = "0x5ecc000200000001")]
        seed: String,
        /// Output format (text or json).
        #[arg(long, value_enum, default_value_t = VerifyFormat::Text)]
        format: VerifyFormat,
        #[command(flatten)]
        import_opts: OciImportCliArgs,
    },
    /// Exact 64-bit semantic policy diff & privilege-escalation regression gate (exits 3 on gate fail).
    Diff {
        /// Baseline policy (.caps or OCI seccomp.json).
        base: PathBuf,
        /// Candidate/head policy (.caps or OCI seccomp.json).
        head: PathBuf,
        /// Input policy format (auto detects .json extension or leading '{' per file).
        #[arg(long, value_enum, default_value_t = InputFormatArg::Auto)]
        input_format: InputFormatArg,
        /// Target 64-bit Linux architecture when importing OCI seccomp.json.
        #[arg(long, default_value = "x86_64")]
        arch: Arch,
        #[command(flatten)]
        import_opts: OciImportCliArgs,
        /// Output report format (text, json, or sarif).
        #[arg(long, value_enum, default_value_t = AuditFormat::Text)]
        format: AuditFormat,
        /// Exit 3 if head widens execution (or if diff soundness is degraded).
        #[arg(long)]
        fail_on_widening: bool,
        /// Exit 3 if head introduces any new High or Critical SSA*/SEG* audit finding.
        #[arg(long)]
        fail_on_new_findings: bool,
        /// Treat EnforcementWeakened transitions (e.g. kill_process -> errno, log -> allow) as widening.
        #[arg(long)]
        strict_actions: bool,
    },
    /// Verify and disassemble a raw sock_filter binary file.
    Disasm {
        /// Path to raw .bpf file.
        bpf: PathBuf,
    },
    /// Install a verified raw sock_filter via PR_SET_NO_NEW_PRIVS + seccomp(2) and exec a command (Linux).
    Exec {
        /// Path to raw .bpf file.
        bpf: PathBuf,
        /// Command and arguments to execute under the installed filter.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<OsString>,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum InputFormatArg {
    Auto,
    Caps,
    OciJson,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CapPresetArg {
    Unprivileged,
    DockerDefault,
}

impl From<CapPresetArg> for CapPreset {
    fn from(value: CapPresetArg) -> Self {
        match value {
            CapPresetArg::Unprivileged => Self::Unprivileged,
            CapPresetArg::DockerDefault => Self::DockerDefault,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum LearnFormat {
    Caps,
    OciJson,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum VerifyFormat {
    Text,
    Json,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum AuditFormat {
    Text,
    Json,
    Sarif,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CompileFormat {
    RawBpf,
    CHeader,
    OciJson,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum StrategyArg {
    Auto,
    Bst,
    WeightedBst,
    Linear,
}

impl From<StrategyArg> for DispatchStrategy {
    fn from(value: StrategyArg) -> Self {
        match value {
            StrategyArg::Auto => Self::Auto,
            StrategyArg::Bst => Self::BalancedBst,
            StrategyArg::WeightedBst => Self::WeightedOptimalBst,
            StrategyArg::Linear => Self::Linear,
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err((code, msg)) => {
            eprintln!("error: {msg}");
            ExitCode::from(code)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, (u8, String)> {
    match cli.cmd {
        Cmd::Import {
            oci_json,
            arch,
            name,
            import_opts,
            canonical,
            output,
        } => {
            let src = read_text_bounded(&oci_json, MAX_OCI_JSON_BYTES)?;
            let opts = import_opts.to_options(arch, name)?;
            let imported = import_oci_json(&src, &opts).map_err(|e| (1, e.to_string()))?;
            emit_oci_import_diagnostics(&imported.effective_caps, &imported.warnings);
            let rendered = if canonical {
                imported.canonical.to_caps_string()
            } else {
                imported.policy.to_caps_string()
            };
            write_output(output.as_deref(), rendered.as_bytes())?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Learn {
            traces,
            arch,
            name,
            default_action,
            format,
            compress_bundles,
            strict_socket,
            report_json,
            output,
        } => {
            let parsed_default = parse_cli_action(&default_action)?;
            let mut opts = LearnOptions::new(arch)
                .with_default_action(parsed_default)
                .with_compress_bundles(compress_bundles)
                .with_strict_socket(strict_socket);
            if let Some(n) = name {
                opts = opts.with_name(n);
            }

            let mut readers: Vec<Box<dyn BufRead>> = Vec::with_capacity(traces.len());
            for trace_path in &traces {
                if trace_path == Path::new("-") {
                    readers.push(Box::new(BufReader::new(io::stdin())));
                } else {
                    let file = File::open(trace_path)
                        .map_err(|e| (1, format!("cannot open '{}': {e}", trace_path.display())))?;
                    readers.push(Box::new(BufReader::new(file)));
                }
            }

            let learned = learn_from_traces(readers, opts).map_err(|e| (1, e.to_string()))?;
            for w in &learned.warnings {
                eprintln!("warning: {w}");
            }
            if let Some(ref rpath) = report_json {
                let summary = learned.summary_json().map_err(|e| (1, e.to_string()))?;
                write_output(Some(rpath), summary.as_bytes())?;
            }
            match format {
                LearnFormat::Caps => {
                    write_output(
                        output.as_deref(),
                        learned.policy.to_caps_string().as_bytes(),
                    )?;
                }
                LearnFormat::OciJson => {
                    let json = compile_oci_json(&learned.policy).map_err(map_compile_err)?;
                    write_output(output.as_deref(), json.as_bytes())?;
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Audit {
            policy,
            input_format,
            arch,
            import_opts,
            format,
            deny_warnings,
        } => {
            let ast = load_policy_input(&policy, input_format, arch, &import_opts)?;
            let report = audit_policy(&ast).map_err(|e| (1, e.to_string()))?;
            let rendered = match format {
                AuditFormat::Text => report.to_text(),
                AuditFormat::Json => report.to_json().map_err(|e| (1, e.to_string()))?,
                AuditFormat::Sarif => report
                    .to_sarif_json(&normalize_sarif_uri(&policy))
                    .map_err(|e| (1, e.to_string()))?,
            };
            write_output(None, rendered.as_bytes())?;
            let fail = report.has_errors() || (deny_warnings && report.has_any());
            Ok(if fail {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }
        Cmd::Compile {
            policy,
            input_format,
            arch,
            import_opts,
            format,
            strategy,
            canonical,
            symbol,
            output,
        } => {
            let ast = load_policy_input(&policy, input_format, arch, &import_opts)?;
            let compile_opts =
                CompileOptions::with_strategy(strategy.into()).with_normalize(canonical);
            match format {
                CompileFormat::RawBpf => {
                    let insns =
                        compile_bpf_with_options(&ast, compile_opts).map_err(map_compile_err)?;
                    let bytes = encode_raw_bpf(&insns).map_err(|e| (1, e.to_string()))?;
                    write_output(output.as_deref(), &bytes)?;
                }
                CompileFormat::CHeader => {
                    let insns =
                        compile_bpf_with_options(&ast, compile_opts).map_err(map_compile_err)?;
                    let hdr = emit_c_header(&insns, &symbol).map_err(|e| (1, e.to_string()))?;
                    write_output(output.as_deref(), hdr.as_bytes())?;
                }
                CompileFormat::OciJson => {
                    let target = if canonical {
                        normalize_policy(&ast)
                            .map_err(|e| (1, e.to_string()))?
                            .to_policy_ast()
                    } else {
                        ast
                    };
                    let json = compile_oci_json(&target).map_err(map_compile_err)?;
                    write_output(output.as_deref(), json.as_bytes())?;
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Verify {
            lhs,
            rhs,
            arch,
            all_strategies,
            samples,
            seed,
            format,
            import_opts,
        } => {
            if samples > MAX_EQUIV_SAMPLES {
                return Err((
                    2,
                    format!("--samples {samples} exceeds maximum {MAX_EQUIV_SAMPLES}"),
                ));
            }
            let seed_val = parse_u64_arg(&seed)?;
            let opts = EquivalenceOptions {
                arch,
                seed: seed_val,
                random_samples: samples,
                require_abi_guards: true,
            };

            if all_strategies {
                if rhs.is_some() {
                    return Err((
                        2,
                        "cannot pass [rhs] together with --all-strategies".to_string(),
                    ));
                }
                let loaded = load_verify_target(&lhs, arch, &import_opts)?;
                let policy = match loaded {
                    LoadedVerifyTarget::Policy(p) => p,
                    LoadedVerifyTarget::Canonical(c) => c.to_policy_ast(),
                    LoadedVerifyTarget::Cbpf(_) => {
                        return Err((
                            2,
                            "--all-strategies requires a .caps or OCI .json policy as <lhs>"
                                .to_string(),
                        ));
                    }
                };
                let reports = check_all_strategies_equivalent(&policy, opts)
                    .map_err(|e| (1, e.to_string()))?;
                let all_ok = reports
                    .iter()
                    .all(|(_, r)| r.no_counterexample_found && r.abi_guards_verified);
                let rendered = match format {
                    VerifyFormat::Text => {
                        let mut out = String::new();
                        for (strat, rep) in &reports {
                            out.push_str(&format!("[{strat:?}] {}", rep.to_text()));
                        }
                        out
                    }
                    VerifyFormat::Json => strategy_reports_to_json(policy.arch, &reports)
                        .map_err(|e| (1, e.to_string()))?,
                };
                write_output(None, rendered.as_bytes())?;
                return Ok(if all_ok {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                });
            }

            let rhs_path = rhs.ok_or_else(|| {
                (
                    2,
                    "missing [rhs] target (provide both <lhs> <rhs> or pass --all-strategies)"
                        .to_string(),
                )
            })?;
            let loaded_lhs = load_verify_target(&lhs, arch, &import_opts)?;
            let loaded_rhs = load_verify_target(&rhs_path, arch, &import_opts)?;
            let rep = check_equivalence(
                loaded_lhs.as_eval_target(),
                loaded_rhs.as_eval_target(),
                opts,
            )
            .map_err(|e| (1, e.to_string()))?;
            let passed = rep.no_counterexample_found && rep.abi_guards_verified;
            let rendered = match format {
                VerifyFormat::Text => rep.to_text(),
                VerifyFormat::Json => rep.to_json().map_err(|e| (1, e.to_string()))?,
            };
            write_output(None, rendered.as_bytes())?;
            Ok(if passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        Cmd::Diff {
            base,
            head,
            input_format,
            arch,
            import_opts,
            format,
            fail_on_widening,
            fail_on_new_findings,
            strict_actions,
        } => {
            let base_ast = load_policy_input(&base, input_format, arch, &import_opts)?;
            let head_ast = load_policy_input(&head, input_format, arch, &import_opts)?;
            let report = diff_policies(&base_ast, &head_ast, DiffOptions::default())
                .map_err(|e| (1, e.to_string()))?;
            let rendered = match format {
                AuditFormat::Text => report.to_text(),
                AuditFormat::Json => report.to_json().map_err(|e| (1, e.to_string()))?,
                AuditFormat::Sarif => report
                    .to_sarif_json(&normalize_sarif_uri(&base), &normalize_sarif_uri(&head))
                    .map_err(|e| (1, e.to_string()))?,
            };
            write_output(None, rendered.as_bytes())?;
            let gate_tripped = (fail_on_widening && report.has_widening(strict_actions))
                || (fail_on_new_findings && report.has_new_high_or_critical_findings());
            Ok(if gate_tripped {
                ExitCode::from(3)
            } else {
                ExitCode::SUCCESS
            })
        }
        Cmd::Disasm { bpf } => {
            let bytes = read_bytes_bounded(&bpf, BPF_MAXINSNS * 8)?;
            let insns = decode_raw_bpf(&bytes).map_err(|e| (1, e.to_string()))?;
            let text = disassemble_cbpf(&insns).map_err(|e| (1, e.to_string()))?;
            write_output(None, text.as_bytes())?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Exec { bpf, command } => {
            let bytes = read_bytes_bounded(&bpf, BPF_MAXINSNS * 8)?;
            let insns = decode_raw_bpf(&bytes).map_err(|e| (1, e.to_string()))?;
            let (program, args) = command
                .split_first()
                .ok_or_else(|| (1, "missing command after '--'".to_string()))?;
            exec_under_filter(&insns, program, args).map_err(|e| (1, e.to_string()))?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

enum LoadedVerifyTarget {
    Cbpf(Vec<SockFilter>),
    Policy(PolicyAst),
    Canonical(CanonicalPolicy),
}

impl LoadedVerifyTarget {
    fn as_eval_target(&self) -> EvalTarget<'_> {
        match self {
            Self::Cbpf(insns) => EvalTarget::Cbpf(insns),
            Self::Policy(ast) => EvalTarget::Policy(ast),
            Self::Canonical(canon) => EvalTarget::Canonical(canon),
        }
    }
}

fn load_verify_target(
    path: &Path,
    arch: Arch,
    import_opts: &OciImportCliArgs,
) -> Result<LoadedVerifyTarget, (u8, String)> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    if ext.as_deref() == Some("bpf") {
        let bytes = read_bytes_bounded(path, BPF_MAXINSNS * 8)?;
        let insns = decode_raw_bpf(&bytes).map_err(|e| (1, e.to_string()))?;
        return Ok(LoadedVerifyTarget::Cbpf(insns));
    }
    let max_bytes = MAX_CAPS_BYTES.max(MAX_OCI_JSON_BYTES);
    let src = read_text_bounded(path, max_bytes)?;
    let is_json = ext.as_deref() == Some("json") || src.trim_start().starts_with('{');
    if is_json {
        let opts = import_opts.to_options(arch, None)?;
        let imported = import_oci_json(&src, &opts).map_err(|e| (1, e.to_string()))?;
        emit_oci_import_diagnostics(&imported.effective_caps, &imported.warnings);
        Ok(LoadedVerifyTarget::Canonical(imported.canonical))
    } else {
        let ast = parse_caps(&src).map_err(|e| (1, e.to_string()))?;
        Ok(LoadedVerifyTarget::Policy(ast))
    }
}

fn parse_cli_action(raw: &str) -> Result<SeccompAction, (u8, String)> {
    let s = raw.trim();
    match s {
        "allow" => Ok(SeccompAction::Allow),
        "log" => Ok(SeccompAction::Log),
        "deny" => Ok(SeccompAction::Errno(1)),
        "trap" => Ok(SeccompAction::Trap),
        "kill_process" | "kill" => Ok(SeccompAction::KillProcess),
        "kill_thread" => Ok(SeccompAction::KillThread),
        _ => {
            if let Some(inner) = s.strip_prefix("errno(").and_then(|t| t.strip_suffix(')')) {
                let code_str = inner.trim();
                let code = if let Some(v) = errno_value(code_str) {
                    v
                } else {
                    code_str.parse::<u16>().map_err(|_| {
                        (
                            2,
                            format!("invalid errno '{code_str}' in --default-action '{raw}'"),
                        )
                    })?
                };
                Ok(SeccompAction::Errno(code))
            } else {
                Err((
                    2,
                    format!(
                        "unknown --default-action '{raw}' (expected errno(ENOSYS), errno(EPERM), trap, kill_process, or kill_thread)"
                    ),
                ))
            }
        }
    }
}

fn parse_u64_arg(raw: &str) -> Result<u64, (u8, String)> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
            .map_err(|_| (2, format!("invalid hex integer '{raw}' for --seed")))
    } else {
        s.parse::<u64>()
            .map_err(|_| (2, format!("invalid integer '{raw}' for --seed")))
    }
}

fn normalize_sarif_uri(path: &Path) -> String {
    if path.is_absolute() {
        return path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "policy.caps".to_string());
    }
    let raw = path.to_string_lossy().replace('\\', "/");
    let stripped = raw.strip_prefix("./").unwrap_or(&raw);
    if stripped.is_empty() {
        "policy.caps".to_string()
    } else {
        stripped.to_string()
    }
}

fn load_policy_input(
    path: &Path,
    format: InputFormatArg,
    arch: Arch,
    import_opts: &OciImportCliArgs,
) -> Result<PolicyAst, (u8, String)> {
    let max_bytes = MAX_CAPS_BYTES.max(MAX_OCI_JSON_BYTES);
    let src = read_text_bounded(path, max_bytes)?;
    let is_json = match format {
        InputFormatArg::Caps => false,
        InputFormatArg::OciJson => true,
        InputFormatArg::Auto => {
            let ext_json = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("json"));
            ext_json || src.trim_start().starts_with('{')
        }
    };
    if is_json {
        let opts = import_opts.to_options(arch, None)?;
        let imported = import_oci_json(&src, &opts).map_err(|e| (1, e.to_string()))?;
        emit_oci_import_diagnostics(&imported.effective_caps, &imported.warnings);
        Ok(imported.policy)
    } else {
        parse_caps(&src).map_err(|e| (1, e.to_string()))
    }
}

fn emit_oci_import_diagnostics(
    effective_caps: &std::collections::BTreeSet<String>,
    warnings: &[seccomp_synth::oci::OciImportWarning],
) {
    if effective_caps.is_empty() {
        eprintln!("info: OCI import effective_caps=[] (unprivileged)");
    } else {
        let joined: Vec<&str> = effective_caps.iter().map(String::as_str).collect();
        eprintln!("info: OCI import effective_caps=[{}]", joined.join(", "));
    }
    for w in warnings {
        eprintln!("warning: {w}");
    }
}

fn parse_cli_kernel_version(raw: &str) -> Result<Option<(u32, u32)>, (u8, String)> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("none") || trimmed.is_empty() {
        return Ok(None);
    }
    let mut parts = trimmed.split('.');
    let major = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| {
            (
                2,
                format!("invalid --kernel-version '{raw}' (expected '<major>.<minor>' or 'none')"),
            )
        })?;
    let minor = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| {
            (
                2,
                format!("invalid --kernel-version '{raw}' (expected '<major>.<minor>' or 'none')"),
            )
        })?;
    if let Some(patch) = parts.next() {
        if patch.parse::<u32>().is_err() || parts.next().is_some() {
            return Err((
                2,
                format!("invalid --kernel-version '{raw}' (expected '<major>.<minor>' or 'none')"),
            ));
        }
    }
    Ok(Some((major, minor)))
}

fn map_compile_err(err: CompileError) -> (u8, String) {
    match err {
        CompileError::UnsupportedInOciFormat { .. } => (2, err.to_string()),
        other => (1, other.to_string()),
    }
}

fn read_bytes_bounded(path: &Path, max: usize) -> Result<Vec<u8>, (u8, String)> {
    let file =
        File::open(path).map_err(|e| (1, format!("cannot open '{}': {e}", path.display())))?;
    let mut buf = Vec::new();
    file.take((max + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| (1, format!("cannot read '{}': {e}", path.display())))?;
    if buf.len() > max {
        return Err((
            1,
            format!("'{}' exceeds size limit ({max} bytes)", path.display()),
        ));
    }
    Ok(buf)
}

fn read_text_bounded(path: &Path, max: usize) -> Result<String, (u8, String)> {
    let bytes = read_bytes_bounded(path, max)?;
    String::from_utf8(bytes)
        .map_err(|e| (1, format!("'{}' is not valid UTF-8: {e}", path.display())))
}

fn write_output(path: Option<&Path>, data: &[u8]) -> Result<(), (u8, String)> {
    match path {
        Some(p) => {
            std::fs::write(p, data).map_err(|e| (1, format!("cannot write '{}': {e}", p.display())))
        }
        None => io::stdout()
            .write_all(data)
            .map_err(|e| (1, format!("stdout error: {e}"))),
    }
}
