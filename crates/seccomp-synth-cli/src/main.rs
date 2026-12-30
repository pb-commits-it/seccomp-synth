use std::ffi::OsString;
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use seccomp_synth::arch::Arch;
use seccomp_synth::audit::audit_policy;
use seccomp_synth::codegen::{
    compile_bpf_with_options, CompileError, CompileOptions, DispatchStrategy,
};
use seccomp_synth::dsl::{parse_caps, MAX_CAPS_BYTES};
use seccomp_synth::format::{decode_raw_bpf, disassemble_cbpf, emit_c_header, encode_raw_bpf};
use seccomp_synth::ir::normalize_policy;
use seccomp_synth::linux_exec::exec_under_filter;
use seccomp_synth::oci::compile_oci_json;
use seccomp_synth::trace_ingest::{learn_from_trace, LearnOptions};
use seccomp_synth::BPF_MAXINSNS;

#[derive(Debug, Parser)]
#[command(
    name = "seccomp-synth",
    version,
    about = "Compile syscall traces and .caps capability manifests to seccomp-bpf"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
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
    /// Statically verify a .caps manifest across all 16 rules (SSA001-SSA016).
    Audit {
        /// Path to .caps policy manifest.
        policy: PathBuf,
        /// Report format.
        #[arg(long, value_enum, default_value_t = AuditFormat::Text)]
        format: AuditFormat,
        /// Treat SSA001/SSA002 warnings as non-zero exit failures.
        #[arg(long)]
        deny_warnings: bool,
    },
    /// Compile a .caps manifest to raw cBPF, C header, or fail-closed OCI seccomp.json.
    Compile {
        /// Path to .caps policy manifest.
        policy: PathBuf,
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
            format,
            deny_warnings,
        } => {
            let src = read_text_bounded(&policy, MAX_CAPS_BYTES)?;
            let ast = parse_caps(&src).map_err(|e| (1, e.to_string()))?;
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
            format,
            strategy,
            canonical,
            symbol,
            output,
        } => {
            let src = read_text_bounded(&policy, MAX_CAPS_BYTES)?;
            let ast = parse_caps(&src).map_err(|e| (1, e.to_string()))?;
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
