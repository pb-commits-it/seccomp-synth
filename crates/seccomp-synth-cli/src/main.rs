use std::ffi::OsString;
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use seccomp_synth::arch::Arch;
use seccomp_synth::audit::audit_policy;
use seccomp_synth::codegen::{
    compile_bpf_with_options, CompileError, CompileOptions, DispatchStrategy,
};
use seccomp_synth::dsl::{parse_caps, PolicyAst, MAX_CAPS_BYTES};
use seccomp_synth::format::{decode_raw_bpf, disassemble_cbpf, emit_c_header, encode_raw_bpf};
use seccomp_synth::ir::normalize_policy;
use seccomp_synth::linux_exec::exec_under_filter;
use seccomp_synth::oci::{
    compile_oci_json, import_oci_json, CapPreset, OciImportOptions, MAX_OCI_JSON_BYTES,
};
use seccomp_synth::trace_ingest::{learn_from_trace, LearnOptions};
use seccomp_synth::BPF_MAXINSNS;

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
    /// Synthesize a minimal hardened .caps policy from a strace -f or perf trace log.
    Learn {
        /// Path to strace or perf trace log file.
        trace: PathBuf,
        /// Target Linux architecture (x86_64 or aarch64).
        #[arg(long, default_value = "x86_64")]
        arch: Arch,
        /// Optional policy name for the .caps header.
        #[arg(long)]
        name: Option<String>,
        /// Output .caps path (writes to stdout if omitted).
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Statically verify a .caps manifest or OCI seccomp.json across all 16 rules (SSA001-SSA016).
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
            trace,
            arch,
            name,
            output,
        } => {
            let file = File::open(&trace)
                .map_err(|e| (1, format!("cannot open '{}': {e}", trace.display())))?;
            let mut opts = LearnOptions::new(arch);
            if let Some(n) = name {
                opts = opts.with_name(n);
            }
            let learned =
                learn_from_trace(BufReader::new(file), opts).map_err(|e| (1, e.to_string()))?;
            for w in &learned.warnings {
                eprintln!("warning: {w}");
            }
            write_output(
                output.as_deref(),
                learned.policy.to_caps_string().as_bytes(),
            )?;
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
                    .to_sarif_json(&policy.display().to_string())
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
