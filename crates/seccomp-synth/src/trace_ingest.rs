//! Streaming multi-trace `strace -f`, `perf trace`, and Linux `auditd` (`type=SYSCALL` /
//! `type=SECCOMP`) log parser synthesizing minimal hardened `.caps` drafts.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::BufRead;

use serde::Serialize;
use thiserror::Error;

use crate::arch::{flag_value, syscall_name, syscall_number, Arch};
use crate::audit::domain::{ArgSet, MAX_AUDIT_CUBE_OPS};
use crate::audit::expr::expr_to_argset_budgeted;
use crate::audit::{audit_policy, AuditReport};
use crate::dsl::{
    safe_clone_predicate, wx_safe_predicate, ArgCmp, ArgExpr, CmpOp, PolicyAst, PolicyRule,
    RuleOrigin, SeccompAction, CAPABILITY_NAMES, SECCOMP_RET_LOG,
};

/// Maximum bytes read from a single trace line (`64 KiB`).
pub const MAX_TRACE_LINE_BYTES: usize = 64 * 1024;
/// Maximum distinct learned scalar values allowed per predicated syscall (`ioctl`, `prctl`,
/// `socket`) before failing closed by omitting the rule with a warning.
pub const MAX_LEARNED_DISJUNCTS: usize = 128;
/// Maximum concurrent unfinished PIDs tracked during `<unfinished ...>` stitching per stream.
const MAX_PENDING_PIDS: usize = 16_384;

/// Moby full unprivileged namespace creation mask for `clone(2)`.
const MOBY_CLONE_NS_MASK: u64 = 0x7E02_0000;
/// Moby namespace creation mask + `CLONE_NEWTIME` (`0x80`) for `unshare(2)`.
const MOBY_UNSHARE_NS_MASK: u64 = 0x7E02_0080;

const SAFE_SOCKET_DOMAINS: &[u64] = &[1, 2, 10]; // AF_UNIX, AF_INET, AF_INET6

/// Configuration options for syscall trace learning.
#[derive(Clone, Debug)]
pub struct LearnOptions {
    /// Target Linux architecture for syscall number lookup.
    pub arch: Arch,
    /// Optional policy name emitted in the `.caps` header.
    pub policy_name: Option<String>,
    /// Fallback action for unmentioned syscalls (defaults to `errno(ENOSYS)`; must be blocking).
    pub default_action: SeccompAction,
    /// When `true`, losslessly factors out matching built-in capability bundles (`use capability ...`)
    /// verified on `(action, syscall, predicate)` so compression never widens or narrows semantics.
    pub compress_bundles: bool,
    /// When `true`, omits `socket` fail-closed if ANY observed `socket` call had an unparsed domain.
    pub strict_socket: bool,
}

impl LearnOptions {
    /// Creates default learning options (`errno(ENOSYS)` fallback for glibc/runtime probes).
    pub fn new(arch: Arch) -> Self {
        Self {
            arch,
            policy_name: None,
            default_action: SeccompAction::Errno(38),
            compress_bundles: false,
            strict_socket: false,
        }
    }

    /// Sets the emitted policy name.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.policy_name = Some(name.into());
        self
    }

    /// Sets the blocking fallback `default_action` (`Allow` and `Log` are rejected fail-closed).
    pub fn with_default_action(mut self, action: SeccompAction) -> Self {
        self.default_action = action;
        self
    }

    /// Enables or disables lossless action-checked capability-bundle compression.
    pub fn with_compress_bundles(mut self, compress: bool) -> Self {
        self.compress_bundles = compress;
        self
    }

    /// Enables or disables strict fail-closed omission of `socket` on any unparsed domain.
    pub fn with_strict_socket(mut self, strict: bool) -> Self {
        self.strict_socket = strict;
        self
    }
}

/// Errors encountered while ingesting syscall trace logs.
#[derive(Debug, Error)]
pub enum TraceError {
    /// Underlying I/O error.
    #[error("failed to read trace stream: {0}")]
    Io(#[from] std::io::Error),
    /// A single trace line exceeded [`MAX_TRACE_LINE_BYTES`].
    #[error("trace line {line} exceeded {max} byte limit")]
    LineTooLong {
        /// 1-based line number.
        line: usize,
        /// Configured cap.
        max: usize,
    },
    /// Caller requested a permissive fallback action (`allow` or `log`), violating fail-closed synthesis.
    #[error("permissive default_action '{action}' is forbidden for trace learning (use a blocking action such as errno(ENOSYS), errno(EPERM), trap, or kill_process)")]
    PermissiveDefaultAction {
        /// Rejected permissive action.
        action: SeccompAction,
    },
}

/// Result of parsing one or more `strace -f`, `perf trace`, or `auditd` logs.
#[derive(Clone, Debug)]
pub struct LearnedTrace {
    /// Synthesized minimal `.caps` policy AST with frequency weights.
    pub policy: PolicyAst,
    /// Total syscall events parsed (including stitched unfinished/resumed pairs).
    pub parsed_events: usize,
    /// Syscall names seen in the log(s) that do not exist on `options.arch`.
    pub unknown_syscalls: BTreeSet<String>,
    /// Warnings emitted when dangerous, unparseable, or capped syscalls were narrowed/excluded fail-closed.
    pub warnings: Vec<String>,
    /// Built-in static audit self-check of the synthesized policy (zero High/Critical findings).
    pub audit_report: AuditReport,
}

impl LearnedTrace {
    /// Serializes a structured JSON summary (`--report-json`) containing event counts,
    /// compressed bundles, warnings, unknown syscalls, and the built-in `audit_report`.
    pub fn summary_json(&self) -> Result<String, serde_json::Error> {
        #[derive(Serialize)]
        struct Summary<'a> {
            arch: Arch,
            default_action: SeccompAction,
            parsed_events: usize,
            capabilities: &'a [String],
            explicit_rules: usize,
            unknown_syscalls: &'a BTreeSet<String>,
            warnings: &'a [String],
            audit_report: &'a AuditReport,
        }
        let doc = Summary {
            arch: self.policy.arch,
            default_action: self.policy.default_action,
            parsed_events: self.parsed_events,
            capabilities: &self.policy.capabilities,
            explicit_rules: self.policy.rules.len(),
            unknown_syscalls: &self.unknown_syscalls,
            warnings: &self.warnings,
            audit_report: &self.audit_report,
        };
        serde_json::to_string_pretty(&doc)
    }
}

/// Streams a single `strace -f`, `perf trace`, or `auditd` log and synthesizes a hardened `.caps` policy.
pub fn learn_from_trace<R: BufRead>(
    reader: R,
    options: LearnOptions,
) -> Result<LearnedTrace, TraceError> {
    learn_from_traces(std::iter::once(reader), options)
}

/// Streams one or more `strace -f`, `perf trace`, or `auditd` logs (flushing unfinished PID state
/// between streams so distinct files never mis-stitch) and synthesizes a hardened `.caps` policy.
pub fn learn_from_traces<I, R>(
    readers: I,
    options: LearnOptions,
) -> Result<LearnedTrace, TraceError>
where
    I: IntoIterator<Item = R>,
    R: BufRead,
{
    if options.default_action.permits_execution() {
        return Err(TraceError::PermissiveDefaultAction {
            action: options.default_action,
        });
    }

    let mut state = TraceState::default();
    for mut reader in readers {
        ingest_single_stream(&mut reader, options.arch, &mut state)?;
    }

    let (mut policy, mut warnings) = synthesize_policy(&options, &state);
    if options.compress_bundles {
        compress_policy_bundles(&mut policy);
    }
    let audit_report = audit_policy(&policy).unwrap_or_else(|e| {
        warnings.push(format!("internal audit self-check warning: {e}"));
        AuditReport {
            arch: policy.arch,
            rules_analyzed: policy.rules.len(),
            findings: Vec::new(),
            escape_graph: Default::default(),
        }
    });

    Ok(LearnedTrace {
        policy,
        parsed_events: state.parsed_events,
        unknown_syscalls: state.unknown,
        warnings,
        audit_report,
    })
}

#[derive(Default)]
struct TraceState {
    counts: BTreeMap<String, u64>,
    unknown: BTreeSet<String>,
    parsed_events: usize,
    mmap_saw_wx: bool,
    mprotect_saw_wx: bool,
    pkey_mprotect_saw_wx: bool,
    clone_saw_ns_flags: bool,
    unshare_saw_ns_flags: bool,
    ioctl_cmds: BTreeSet<u64>,
    ioctl_unparsed: bool,
    ioctl_overflow: bool,
    prctl_opts: BTreeSet<u64>,
    prctl_unparsed: bool,
    prctl_overflow: bool,
    socket_domains: BTreeSet<u64>,
    socket_excluded_domains: BTreeSet<u64>,
    socket_unparsed: bool,
    socket_overflow: bool,
    auditd_wrong_arch_skipped: usize,
    auditd_malformed_skipped: usize,
    auditd_non_log_seccomp_skipped: usize,
}

impl TraceState {
    fn insert_capped(set: &mut BTreeSet<u64>, overflow: &mut bool, val: u64) {
        if *overflow || set.contains(&val) {
            return;
        }
        if set.len() >= MAX_LEARNED_DISJUNCTS {
            *overflow = true;
        } else {
            set.insert(val);
        }
    }

    fn record_numeric_args(
        &mut self,
        arch: Arch,
        name: &str,
        a0: Option<u64>,
        a1: Option<u64>,
        a2: Option<u64>,
    ) {
        if syscall_number(arch, name).is_none() {
            self.unknown.insert(name.to_string());
            return;
        }
        *self.counts.entry(name.to_string()).or_insert(0) += 1;
        match name {
            "mmap" => {
                if let Some(prot) = a2 {
                    if (prot & 0x6) == 0x6 {
                        self.mmap_saw_wx = true;
                    }
                }
            }
            "mprotect" => {
                if let Some(prot) = a2 {
                    if (prot & 0x6) == 0x6 {
                        self.mprotect_saw_wx = true;
                    }
                }
            }
            "pkey_mprotect" => {
                if let Some(prot) = a2 {
                    if (prot & 0x6) == 0x6 {
                        self.pkey_mprotect_saw_wx = true;
                    }
                }
            }
            "clone" => {
                if let Some(flags) = a0 {
                    if (flags & MOBY_CLONE_NS_MASK) != 0 {
                        self.clone_saw_ns_flags = true;
                    }
                }
            }
            "unshare" => {
                if let Some(flags) = a0 {
                    if (flags & MOBY_UNSHARE_NS_MASK) != 0 {
                        self.unshare_saw_ns_flags = true;
                    }
                }
            }
            "ioctl" => {
                if let Some(val) = a1 {
                    let lo = val as u32;
                    if lo != 0x5412 && lo != 0x541c {
                        Self::insert_capped(&mut self.ioctl_cmds, &mut self.ioctl_overflow, val);
                    }
                } else {
                    self.ioctl_unparsed = true;
                }
            }
            "prctl" => {
                if let Some(val) = a0 {
                    Self::insert_capped(&mut self.prctl_opts, &mut self.prctl_overflow, val);
                } else {
                    self.prctl_unparsed = true;
                }
            }
            "socket" => {
                if let Some(dom) = a0 {
                    if SAFE_SOCKET_DOMAINS.contains(&dom) {
                        Self::insert_capped(
                            &mut self.socket_domains,
                            &mut self.socket_overflow,
                            dom,
                        );
                    } else {
                        self.socket_excluded_domains.insert(dom);
                    }
                } else {
                    self.socket_unparsed = true;
                }
            }
            _ => {}
        }
    }

    fn record_text_event(&mut self, arch: Arch, name: &str, args: &str) {
        let a0 = nth_arg(args, 0).and_then(|s| parse_flag_expr(arch, name, 0, s));
        let a1 = nth_arg(args, 1).and_then(|s| parse_flag_expr(arch, name, 1, s));
        let a2 = nth_arg(args, 2).and_then(|s| parse_flag_expr(arch, name, 2, s));
        self.record_numeric_args(arch, name, a0, a1, a2);
    }
}

fn ingest_single_stream<R: BufRead>(
    reader: &mut R,
    arch: Arch,
    state: &mut TraceState,
) -> Result<(), TraceError> {
    let mut pending: HashMap<u32, (String, String)> = HashMap::new();
    let mut buf = Vec::new();
    let mut line_no = 0usize;

    loop {
        buf.clear();
        let n = read_bounded_line(reader, &mut buf, MAX_TRACE_LINE_BYTES, line_no + 1)?;
        if n == 0 {
            break;
        }
        line_no += 1;
        let line = String::from_utf8_lossy(&buf);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("---") || trimmed.starts_with("+++") {
            continue;
        }

        // Check Linux auditd records strictly anchored to line start (with optional `node=<host>`).
        if let Some((kind, audit_body)) = match_auditd_record(trimmed) {
            match kind {
                AuditdRecordKind::Syscall => ingest_auditd_syscall(arch, audit_body, state),
                AuditdRecordKind::Seccomp => ingest_auditd_seccomp(arch, audit_body, state),
            }
            continue;
        }

        let (pid, rest) = strip_pid_and_timestamp(trimmed);
        if let Some(resumed) = rest.strip_prefix("<...") {
            if let Some((name, after)) = parse_resumed(resumed) {
                if let Some((_, mut prefix)) = pending.remove(&pid) {
                    prefix.push_str(after);
                    state.record_text_event(arch, &name, &prefix);
                    state.parsed_events += 1;
                } else if after.contains(',') || !after.trim().is_empty() {
                    // Orphan resumed line from another stream or truncated start: do not fabricate
                    // safe args for arg-checked syscalls; only count if it carries full call context
                    // (for ioctl/prctl/socket, mark unparsed fail-closed if we ever saw its name).
                    if !matches!(name.as_str(), "ioctl" | "prctl" | "socket") {
                        state.record_text_event(arch, &name, after);
                        state.parsed_events += 1;
                    }
                }
            }
            continue;
        }

        if let Some((name, args_part)) = parse_call_prefix(rest) {
            let cleaned_part = strip_trailing_duration(args_part);
            if let Some(unfinished_args) = cleaned_part.strip_suffix("<unfinished ...>") {
                if pending.len() < MAX_PENDING_PIDS {
                    pending.insert(pid, (name, unfinished_args.trim().to_string()));
                }
                continue;
            }
            let args = extract_args_before_return(cleaned_part);
            state.record_text_event(arch, &name, args);
            state.parsed_events += 1;
        }
    }

    // Flush any unfinished entries for THIS stream only (prevents cross-file PID mis-stitching).
    for (_, (name, args)) in pending {
        state.record_text_event(arch, &name, &args);
        state.parsed_events += 1;
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AuditdRecordKind {
    Syscall,
    Seccomp,
}

/// Recognizes Linux `auditd` `type=SYSCALL` / `type=SECCOMP` lines strictly anchored at line
/// start, optionally preceded by a single `node=<host> ` prefix. Never matches substrings inside
/// traced program buffers.
fn match_auditd_record(trimmed: &str) -> Option<(AuditdRecordKind, &str)> {
    let rest = if let Some(after_node) = trimmed.strip_prefix("node=") {
        let (node_name, tail) = after_node.split_once(char::is_whitespace)?;
        if node_name.is_empty()
            || !node_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
        {
            return None;
        }
        tail.trim_start()
    } else {
        trimmed
    };

    if rest.starts_with("type=SYSCALL ") {
        Some((AuditdRecordKind::Syscall, rest))
    } else if rest.starts_with("type=SECCOMP ") {
        Some((AuditdRecordKind::Seccomp, rest))
    } else {
        None
    }
}

/// Splits an `auditd` record on ASCII whitespace outside double-quoted values so fields like
/// `comm="foo syscall=250"` stay single tokens and cannot spoof `syscall=` / `arch=` / `code=`.
fn split_auditd_tokens(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        let mut in_quotes = false;
        let mut esc = false;
        while i < bytes.len() {
            let b = bytes[i];
            if in_quotes {
                if esc {
                    esc = false;
                } else if b == b'\\' {
                    esc = true;
                } else if b == b'"' {
                    in_quotes = false;
                }
            } else if b == b'"' {
                in_quotes = true;
            } else if b.is_ascii_whitespace() {
                break;
            }
            i += 1;
        }
        out.push(&line[start..i]);
    }
    out
}

fn ingest_auditd_syscall(arch: Arch, line: &str, state: &mut TraceState) {
    let mut rec_arch: Option<u32> = None;
    let mut rec_nr: Option<u32> = None;
    let mut a0: Option<u64> = None;
    let mut a1: Option<u64> = None;
    let mut a2: Option<u64> = None;
    let mut a3: Option<u64> = None;

    for tok in split_auditd_tokens(line) {
        if let Some(val) = tok.strip_prefix("arch=") {
            if rec_arch.is_none() {
                rec_arch = parse_hex_u32(val);
            }
        } else if let Some(val) = tok.strip_prefix("syscall=") {
            if rec_nr.is_none() {
                rec_nr = val.parse::<u32>().ok();
            }
        } else if let Some(val) = tok.strip_prefix("a0=") {
            if a0.is_none() {
                a0 = parse_hex_u64(val);
            }
        } else if let Some(val) = tok.strip_prefix("a1=") {
            if a1.is_none() {
                a1 = parse_hex_u64(val);
            }
        } else if let Some(val) = tok.strip_prefix("a2=") {
            if a2.is_none() {
                a2 = parse_hex_u64(val);
            }
        } else if let Some(val) = tok.strip_prefix("a3=") {
            if a3.is_none() {
                a3 = parse_hex_u64(val);
            }
        }
    }
    let _ = a3; // Linux audit_log_exit emits only a0..a3 (never a4/a5).

    let (Some(ra), Some(nr)) = (rec_arch, rec_nr) else {
        state.auditd_malformed_skipped += 1;
        return;
    };
    if ra != arch.audit_arch() {
        state.auditd_wrong_arch_skipped += 1;
        return;
    }
    let Some(name) = syscall_name(arch, nr) else {
        state.unknown.insert(format!("nr_{nr}"));
        return;
    };
    state.record_numeric_args(arch, name, a0, a1, a2);
    state.parsed_events += 1;
}

fn ingest_auditd_seccomp(arch: Arch, line: &str, state: &mut TraceState) {
    let mut rec_arch: Option<u32> = None;
    let mut rec_nr: Option<u32> = None;
    let mut rec_code: Option<u32> = None;

    for tok in split_auditd_tokens(line) {
        if let Some(val) = tok.strip_prefix("arch=") {
            if rec_arch.is_none() {
                rec_arch = parse_hex_u32(val);
            }
        } else if let Some(val) = tok.strip_prefix("syscall=") {
            if rec_nr.is_none() {
                rec_nr = val.parse::<u32>().ok();
            }
        } else if let Some(val) = tok.strip_prefix("code=") {
            if rec_code.is_none() {
                rec_code = parse_hex_u32(val);
            }
        }
    }

    let (Some(ra), Some(nr), Some(code)) = (rec_arch, rec_nr, rec_code) else {
        state.auditd_malformed_skipped += 1;
        return;
    };
    if ra != arch.audit_arch() {
        state.auditd_wrong_arch_skipped += 1;
        return;
    }
    // Fail closed: learn ONLY from SECCOMP_RET_LOG (0x7ffc0000); ignore blocked KILL/ERRNO/TRAP.
    if code != SECCOMP_RET_LOG {
        state.auditd_non_log_seccomp_skipped += 1;
        return;
    }
    let Some(name) = syscall_name(arch, nr) else {
        state.unknown.insert(format!("nr_{nr}"));
        return;
    };
    // type=SECCOMP carries zero register args -> pass None for a0..a2 so ioctl/prctl/socket fail closed.
    state.record_numeric_args(arch, name, None, None, None);
    state.parsed_events += 1;
}

fn parse_hex_u32(raw: &str) -> Option<u32> {
    let clean = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    u32::from_str_radix(clean, 16).ok()
}

fn parse_hex_u64(raw: &str) -> Option<u64> {
    let clean = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    u64::from_str_radix(clean, 16).ok()
}

const NEVER_AUTO_ALLOW: &[&str] = &[
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    "bpf",
    "perf_event_open",
    "ptrace",
    "process_vm_writev",
    "mount",
    "pivot_root",
    "fsopen",
    "fsmount",
    "move_mount",
    "open_tree",
    "fsconfig",
    "fspick",
    "mount_setattr",
    "setns",
    "userfaultfd",
    "open_by_handle_at",
    "kexec_load",
    "kexec_file_load",
    "init_module",
    "finit_module",
    "delete_module",
];

fn synthesize_policy(options: &LearnOptions, state: &TraceState) -> (PolicyAst, Vec<String>) {
    let mut rules = Vec::new();
    let mut weights = BTreeMap::new();
    let mut warnings = Vec::new();
    let saw_clone_family =
        state.counts.contains_key("clone") || state.counts.contains_key("clone3");

    if state.auditd_wrong_arch_skipped > 0 {
        warnings.push(format!(
            "skipped {} auditd record(s) with non-matching AUDIT_ARCH (expected {})",
            state.auditd_wrong_arch_skipped, options.arch
        ));
    }
    if state.auditd_malformed_skipped > 0 {
        warnings.push(format!(
            "skipped {} malformed auditd record(s) missing required arch=/syscall=/code= fields",
            state.auditd_malformed_skipped
        ));
    }
    if state.auditd_non_log_seccomp_skipped > 0 {
        warnings.push(format!(
            "ignored {} auditd SECCOMP record(s) with non-SECCOMP_RET_LOG action (blocked probes never poison allowlist)",
            state.auditd_non_log_seccomp_skipped
        ));
    }

    for (name, &count) in &state.counts {
        let Some(nr) = syscall_number(options.arch, name) else {
            continue;
        };
        if name == "clone3" || name == "clone" {
            weights.insert(nr, count);
            continue;
        }
        if NEVER_AUTO_ALLOW.contains(&name.as_str()) {
            warnings.push(format!(
                "excluded high-risk syscall '{name}' from learned policy; review before allowing"
            ));
            continue;
        }
        let predicate = match name.as_str() {
            "mmap" => {
                if state.mmap_saw_wx {
                    warnings.push("trace observed PROT_WRITE|PROT_EXEC mmap; emitted W^X predicate fail-closed".into());
                }
                Some(wx_safe_predicate())
            }
            "mprotect" => {
                if state.mprotect_saw_wx {
                    warnings.push("trace observed PROT_WRITE|PROT_EXEC mprotect; emitted W^X predicate fail-closed".into());
                }
                Some(wx_safe_predicate())
            }
            "pkey_mprotect" => {
                if state.pkey_mprotect_saw_wx {
                    warnings.push("trace observed PROT_WRITE|PROT_EXEC pkey_mprotect; emitted W^X predicate fail-closed".into());
                }
                Some(wx_safe_predicate())
            }
            "unshare" => {
                if state.unshare_saw_ns_flags {
                    warnings.push("trace observed unshare with restricted namespace flags; emitted Moby 0x7E020080 mask fail-closed".into());
                }
                Some(ArgExpr::MaskedEq {
                    arg: 0,
                    mask: MOBY_UNSHARE_NS_MASK,
                    value: 0,
                })
            }
            "ioctl" => {
                if state.ioctl_overflow {
                    warnings.push(format!(
                        "omitted ioctl rule fail-closed: distinct commands exceeded MAX_LEARNED_DISJUNCTS ({MAX_LEARNED_DISJUNCTS})"
                    ));
                    continue;
                }
                if state.ioctl_unparsed {
                    warnings.push("unparsed ioctl command(s) excluded fail-closed".into());
                }
                if state.ioctl_cmds.is_empty() {
                    warnings
                        .push("omitted ioctl rule: no safe parsed ioctl commands observed".into());
                    continue;
                }
                build_eq_disjunction(1, &state.ioctl_cmds)
            }
            "prctl" => {
                if state.prctl_overflow {
                    warnings.push(format!(
                        "omitted prctl rule fail-closed: distinct options exceeded MAX_LEARNED_DISJUNCTS ({MAX_LEARNED_DISJUNCTS})"
                    ));
                    continue;
                }
                if state.prctl_unparsed {
                    warnings.push("unparsed prctl option(s) excluded fail-closed".into());
                }
                if state.prctl_opts.is_empty() {
                    warnings.push("omitted prctl rule: no parsed prctl options observed".into());
                    continue;
                }
                build_eq_disjunction(0, &state.prctl_opts)
            }
            "socket" => {
                if !state.socket_excluded_domains.is_empty() {
                    let excluded: Vec<String> = state
                        .socket_excluded_domains
                        .iter()
                        .map(|&d| socket_domain_label(d))
                        .collect();
                    warnings.push(format!(
                        "excluded non-standard/privileged socket domain(s) [{}] fail-closed",
                        excluded.join(", ")
                    ));
                }
                if state.socket_overflow {
                    warnings.push(format!(
                        "omitted socket rule fail-closed: distinct domains exceeded MAX_LEARNED_DISJUNCTS ({MAX_LEARNED_DISJUNCTS})"
                    ));
                    continue;
                }
                if state.socket_unparsed {
                    warnings.push("unparsed socket domain(s) excluded fail-closed".into());
                    if options.strict_socket {
                        warnings.push(
                            "omitted socket rule fail-closed under strict_socket due to unparsed domain"
                                .into(),
                        );
                        continue;
                    }
                }
                if state.socket_domains.is_empty() {
                    warnings.push(
                        "omitted socket rule fail-closed: no safe socket domains (AF_UNIX/AF_INET/AF_INET6) observed"
                            .into(),
                    );
                    continue;
                }
                build_eq_disjunction(0, &state.socket_domains)
            }
            _ => None,
        };
        weights.insert(nr, count);
        rules.push(PolicyRule {
            action: SeccompAction::Allow,
            syscall: nr,
            syscall_name: name.clone(),
            predicate,
            origin: RuleOrigin::User { line: 1 },
        });
    }

    if saw_clone_family {
        if state.clone_saw_ns_flags {
            warnings.push("trace observed clone with restricted namespace flags; emitted Moby 0x7E020000 mask fail-closed".into());
        }
        // Emit ENOSYS on clone3 so glibc falls back cleanly to clone(2) with inspectable flags.
        if let Some(nr) = syscall_number(options.arch, "clone3") {
            rules.push(PolicyRule {
                action: SeccompAction::Errno(38),
                syscall: nr,
                syscall_name: "clone3".to_string(),
                predicate: None,
                origin: RuleOrigin::User { line: 1 },
            });
        }
        if let Some(nr) = syscall_number(options.arch, "clone") {
            rules.push(PolicyRule {
                action: SeccompAction::Allow,
                syscall: nr,
                syscall_name: "clone".to_string(),
                predicate: Some(safe_clone_predicate()),
                origin: RuleOrigin::User { line: 1 },
            });
        }
    }

    rules.sort_by_key(|r| r.syscall);
    let ast = PolicyAst {
        name: options.policy_name.clone(),
        arch: options.arch,
        default_action: options.default_action,
        capabilities: Vec::new(),
        rules,
        weights,
    };
    (ast, warnings)
}

fn socket_domain_label(dom: u64) -> String {
    match dom {
        16 => "AF_NETLINK(16)".into(),
        17 => "AF_PACKET(17)".into(),
        40 => "AF_VSOCK(40)".into(),
        other => format!("AF_{other}"),
    }
}

/// Losslessly factors out built-in capability bundles ONLY when every rule in the bundle matches
/// an existing learned rule on `(action, syscall)` with an equal-or-broader learned predicate
/// (`br_set \ learned_set == empty`), then drops only learned rules completely covered by the
/// selected bundle(s). Never widens or narrows policy semantics.
fn compress_policy_bundles(policy: &mut PolicyAst) {
    let mut learned_by_nr: BTreeMap<u32, (SeccompAction, ArgSet)> = BTreeMap::new();
    let mut budget = MAX_AUDIT_CUBE_OPS;

    for rule in &policy.rules {
        let Some(set) = predicate_to_exact_argset(rule.predicate.as_ref(), &mut budget) else {
            return;
        };
        if learned_by_nr.contains_key(&rule.syscall) {
            return;
        }
        learned_by_nr.insert(rule.syscall, (rule.action, set));
    }

    let mut chosen_caps: Vec<String> = Vec::new();
    let mut covered_by_bundles: BTreeMap<u32, (SeccompAction, ArgSet)> = BTreeMap::new();

    for &cap in CAPABILITY_NAMES {
        let probe_ast = PolicyAst {
            name: None,
            arch: policy.arch,
            default_action: policy.default_action,
            capabilities: vec![cap.to_string()],
            rules: Vec::new(),
            weights: BTreeMap::new(),
        };
        let Ok(bundle_rules) = probe_ast.expand_capabilities() else {
            continue;
        };
        if bundle_rules.is_empty() {
            continue;
        }

        let mut bundle_sets: Vec<(u32, SeccompAction, ArgSet)> =
            Vec::with_capacity(bundle_rules.len());
        let mut all_matched = true;
        for br in &bundle_rules {
            let Some((l_act, l_set)) = learned_by_nr.get(&br.syscall) else {
                all_matched = false;
                break;
            };
            if *l_act != br.action {
                all_matched = false;
                break;
            }
            let Some(br_set) = predicate_to_exact_argset(br.predicate.as_ref(), &mut budget) else {
                all_matched = false;
                break;
            };
            // Ensure bundle rule does NOT widen beyond learned rule: br_set \ l_set == empty!
            match br_set.subtract_budgeted(l_set, &mut budget) {
                Some(rem) if rem.is_empty() && !rem.truncated => {
                    bundle_sets.push((br.syscall, br.action, br_set));
                }
                _ => {
                    all_matched = false;
                    break;
                }
            }
        }

        if all_matched {
            chosen_caps.push(cap.to_string());
            for (nr, act, bset) in bundle_sets {
                match covered_by_bundles.entry(nr) {
                    std::collections::btree_map::Entry::Vacant(v) => {
                        v.insert((act, bset));
                    }
                    std::collections::btree_map::Entry::Occupied(mut o) => {
                        if o.get().0 == act {
                            if let Some(u) = o.get().1.clone().union_budgeted(bset, &mut budget) {
                                o.get_mut().1 = u;
                            }
                        }
                    }
                }
            }
        }
    }

    if chosen_caps.is_empty() {
        return;
    }

    // Retain any learned rule NOT completely covered by the selected bundles (`l_set \ b_set != empty`).
    let mut remaining_rules = Vec::new();
    for rule in std::mem::take(&mut policy.rules) {
        let mut drop_rule = false;
        if let (Some((l_act, l_set)), Some((b_act, b_set))) = (
            learned_by_nr.get(&rule.syscall),
            covered_by_bundles.get(&rule.syscall),
        ) {
            if l_act == b_act {
                if let Some(rem) = l_set.subtract_budgeted(b_set, &mut budget) {
                    if rem.is_empty() && !rem.truncated {
                        drop_rule = true;
                    }
                }
            }
        }
        if !drop_rule {
            remaining_rules.push(rule);
        }
    }
    policy.capabilities = chosen_caps;
    policy.rules = remaining_rules;
}

fn predicate_to_exact_argset(pred: Option<&ArgExpr>, budget: &mut usize) -> Option<ArgSet> {
    match pred {
        None => Some(ArgSet::top()),
        Some(expr) => {
            let set = expr_to_argset_budgeted(expr, budget)?;
            (!set.truncated).then_some(set)
        }
    }
}

/// Builds a **balanced** binary `Or` tree over `vals` (depth `<= ceil(log2(K))`) so rendered
/// `.caps` policies always re-parse cleanly within `MAX_EXPR_DEPTH`.
fn build_eq_disjunction(arg: u8, vals: &BTreeSet<u64>) -> Option<ArgExpr> {
    let mut items: Vec<ArgExpr> = vals
        .iter()
        .copied()
        .map(|value| {
            ArgExpr::Cmp(ArgCmp {
                arg,
                op: CmpOp::Eq,
                value,
            })
        })
        .collect();
    if items.is_empty() {
        return None;
    }
    while items.len() > 1 {
        let mut next = Vec::with_capacity(items.len().div_ceil(2));
        let mut iter = items.into_iter();
        while let Some(a) = iter.next() {
            match iter.next() {
                Some(b) => next.push(ArgExpr::Or(Box::new(a), Box::new(b))),
                None => next.push(a),
            }
        }
        items = next;
    }
    items.pop()
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max: usize,
    line_no: usize,
) -> Result<usize, TraceError> {
    let mut total = 0usize;
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            return Ok(total);
        }
        if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            if total + take > max {
                return Err(TraceError::LineTooLong { line: line_no, max });
            }
            buf.extend_from_slice(&avail[..take]);
            reader.consume(take);
            return Ok(total + take);
        }
        let len = avail.len();
        if total + len > max {
            return Err(TraceError::LineTooLong { line: line_no, max });
        }
        buf.extend_from_slice(avail);
        reader.consume(len);
        total += len;
    }
}

fn strip_pid_and_timestamp(s: &str) -> (u32, &str) {
    let mut rest = s;
    let mut pid = 0u32;

    // Strictly anchored `perf trace` format: `0.000 ( 0.012 ms): comm/9001 openat(...) = 3`
    if let Some((p, call)) = parse_perf_trace_prefix(rest) {
        return (p, call);
    }

    if let Some(after_bracket) = rest.strip_prefix("[pid ") {
        if let Some((p, tail)) = after_bracket.split_once(']') {
            if let Ok(parsed) = p.trim().parse::<u32>() {
                pid = parsed;
                rest = tail.trim_start();
            }
        }
    } else if let Some((first, tail)) = rest.split_once(char::is_whitespace) {
        if first.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(parsed) = first.parse::<u32>() {
                pid = parsed;
                rest = tail.trim_start();
            }
        }
    }

    // Optional strace timestamp token (`HH:MM:SS.usec` or `1234.567890`).
    if let Some((tok, tail)) = rest.split_once(char::is_whitespace) {
        let looks_like_ts = tok
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b':' || b == b'.')
            && (tok.contains(':') || tok.contains('.'));
        if looks_like_ts {
            rest = tail.trim_start();
        }
    }
    (pid, rest)
}

/// Strictly anchored `perf trace` prefix parser requiring leading `<float> (<float> ms): <comm>/<pid> `
/// (or empty duration parentheses `<float> (   ): <comm>/<pid> `) so traced I/O buffers cannot spoof
/// `perf trace` headers.
fn parse_perf_trace_prefix(s: &str) -> Option<(u32, &str)> {
    let (ts, after_ts) = s.split_once(char::is_whitespace)?;
    if !is_decimal_float(ts, true) {
        return None;
    }
    let after_lparen = after_ts.trim_start().strip_prefix('(')?;
    let (inside, after_colon) = after_lparen.split_once("): ")?;
    let inside_trimmed = inside.trim();
    if !inside_trimmed.is_empty() {
        let dur = inside_trimmed.strip_suffix("ms")?.trim();
        if !is_decimal_float(dur, false) {
            return None;
        }
    }
    let after_colon = after_colon.trim_start();
    let (comm_pid, call) = after_colon.split_once(char::is_whitespace)?;
    let (_, pid_s) = comm_pid.rsplit_once('/')?;
    let pid = pid_s.parse::<u32>().ok()?;
    Some((pid, call.trim_start()))
}

fn is_decimal_float(s: &str, require_dot: bool) -> bool {
    if s.is_empty() {
        return false;
    }
    let mut dots = 0usize;
    let mut digits_before = 0usize;
    let mut digits_after = 0usize;
    for b in s.bytes() {
        if b == b'.' {
            dots += 1;
            if dots > 1 {
                return false;
            }
        } else if b.is_ascii_digit() {
            if dots == 0 {
                digits_before += 1;
            } else {
                digits_after += 1;
            }
        } else {
            return false;
        }
    }
    if require_dot {
        dots == 1 && digits_before > 0 && digits_after > 0
    } else if dots == 1 {
        digits_before > 0 && digits_after > 0
    } else {
        digits_before > 0
    }
}

fn strip_trailing_duration(s: &str) -> &str {
    let trimmed = s.trim_end();
    if let Some(open) = trimmed.rfind('<') {
        let tail = &trimmed[open..];
        if tail.ends_with('>')
            && tail != "<unfinished ...>"
            && tail[1..tail.len() - 1]
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'.')
        {
            return trimmed[..open].trim_end();
        }
    }
    trimmed
}

fn parse_resumed(s: &str) -> Option<(String, &str)> {
    let trimmed = s.trim_start();
    let (name, rest) = trimmed.split_once(char::is_whitespace)?;
    let (_, after) = rest.split_once("resumed>")?;
    Some((
        name.to_string(),
        extract_args_before_return(strip_trailing_duration(after)),
    ))
}

fn parse_call_prefix(s: &str) -> Option<(String, &str)> {
    let open = s.find('(')?;
    let name = &s[..open];
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return None;
    }
    Some((name.to_string(), &s[open + 1..]))
}

fn extract_args_before_return(s: &str) -> &str {
    s.rsplit_once(") =").map_or(s, |(a, _)| a)
}

fn nth_arg(args: &str, idx: usize) -> Option<&str> {
    let mut cur = 0usize;
    let mut start = 0usize;
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for (i, b) in args.bytes().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b',' if depth == 0 => {
                if cur == idx {
                    return Some(args[start..i].trim());
                }
                cur += 1;
                start = i + 1;
            }
            _ => {}
        }
    }
    (cur == idx).then(|| args[start..].trim())
}

/// Context-aware bitwise flag/integer parser handling `strace -y` fd paths (`3</etc/hosts>`),
/// inline `/* ... */` comments, `perf trace` parameter labels (`prot: READ|WRITE`),
/// per-`(syscall, arg_idx)` short aliases, `flag_value`, hex (`0x`), octal (`0...`), and decimal.
/// Returns `None` if ANY `|`-separated token fails to parse.
fn parse_flag_expr(arch: Arch, syscall: &str, arg_idx: usize, raw: &str) -> Option<u64> {
    let without_comment = raw.split("/*").next()?.trim();
    let without_label = without_comment
        .split_once(": ")
        .map_or(without_comment, |(_, v)| v.trim());
    // Strip strace -y fd annotation: `3</dev/tty0>` -> `3`
    let cleaned = if let Some(lt) = without_label.find('<') {
        if without_label.ends_with('>') && !without_label[..lt].is_empty() {
            without_label[..lt].trim()
        } else {
            without_label
        }
    } else {
        without_label
    };
    if cleaned.is_empty() {
        return None;
    }

    let mut acc = 0u64;
    for part in cleaned.split('|') {
        let tok = part.trim();
        if tok.is_empty() {
            return None;
        }
        let val = parse_single_flag_or_int(arch, syscall, arg_idx, tok)?;
        acc |= val;
    }
    Some(acc)
}

fn parse_single_flag_or_int(arch: Arch, syscall: &str, arg_idx: usize, tok: &str) -> Option<u64> {
    // Per-(syscall, arg_idx) context aliases (e.g. perf trace short names & PF_* socket families).
    if let Some(v) = context_flag_alias(arch, syscall, arg_idx, tok) {
        return Some(v);
    }
    if let Some(v) = flag_value(arch, tok) {
        return Some(v);
    }
    if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).ok();
    }
    if tok.len() > 1 && tok.starts_with('0') && tok.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return u64::from_str_radix(&tok[1..], 8).ok();
    }
    tok.parse::<u64>().ok()
}

fn context_flag_alias(arch: Arch, syscall: &str, arg_idx: usize, tok: &str) -> Option<u64> {
    match (syscall, arg_idx) {
        ("mmap" | "mprotect" | "pkey_mprotect", 2) => match tok {
            "NONE" => Some(0x0),
            "READ" => Some(0x1),
            "WRITE" => Some(0x2),
            "EXEC" => Some(0x4),
            _ => None,
        },
        ("socket", 0) => match tok {
            "UNIX" | "LOCAL" | "PF_UNIX" | "PF_LOCAL" => Some(1),
            "INET" | "PF_INET" => Some(2),
            "INET6" | "PF_INET6" => Some(10),
            "NETLINK" | "PF_NETLINK" => Some(16),
            "PACKET" | "PF_PACKET" => Some(17),
            "VSOCK" | "PF_VSOCK" => Some(40),
            _ => None,
        },
        ("openat" | "open", _) => match tok {
            "RDONLY" => flag_value(arch, "O_RDONLY"),
            "WRONLY" => flag_value(arch, "O_WRONLY"),
            "RDWR" => flag_value(arch, "O_RDWR"),
            "CREAT" => flag_value(arch, "O_CREAT"),
            "EXCL" => flag_value(arch, "O_EXCL"),
            "TRUNC" => flag_value(arch, "O_TRUNC"),
            "APPEND" => flag_value(arch, "O_APPEND"),
            "NONBLOCK" => flag_value(arch, "O_NONBLOCK"),
            "CLOEXEC" => flag_value(arch, "O_CLOEXEC"),
            "DIRECTORY" => flag_value(arch, "O_DIRECTORY"),
            "NOFOLLOW" => flag_value(arch, "O_NOFOLLOW"),
            _ => None,
        },
        _ => None,
    }
}
