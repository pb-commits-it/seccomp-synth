//! Streaming `strace -f` and `perf trace` log parser synthesizing minimal hardened `.caps` drafts.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::BufRead;

use thiserror::Error;

use crate::arch::{flag_value, syscall_number, Arch};
use crate::dsl::{
    wx_safe_predicate, ArgCmp, ArgExpr, CmpOp, PolicyAst, PolicyRule, RuleOrigin, SeccompAction,
};

/// Maximum bytes read from a single trace line (`64 KiB`).
pub const MAX_TRACE_LINE_BYTES: usize = 64 * 1024;
/// Maximum concurrent unfinished PIDs tracked during `<unfinished ...>` stitching.
const MAX_PENDING_PIDS: usize = 16_384;

/// Configuration options for syscall trace learning.
#[derive(Clone, Debug)]
pub struct LearnOptions {
    /// Target Linux architecture for syscall number lookup.
    pub arch: Arch,
    /// Optional policy name emitted in the `.caps` header.
    pub policy_name: Option<String>,
    /// Fallback action for unmentioned syscalls (defaults to `errno(ENOSYS)`).
    pub default_action: SeccompAction,
}

impl LearnOptions {
    /// Creates default learning options (`errno(ENOSYS)` fallback for glibc/runtime probes).
    pub fn new(arch: Arch) -> Self {
        Self {
            arch,
            policy_name: None,
            default_action: SeccompAction::Errno(38),
        }
    }

    /// Sets the emitted policy name.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.policy_name = Some(name.into());
        self
    }
}

/// Errors encountered while ingesting a syscall trace log.
#[derive(Debug, Error)]
pub enum TraceError {
    /// Underlying I/O error.
    #[error("failed to read trace stream: {0}")]
    Io(#[from] std::io::Error),
    /// A single trace line exceeded `MAX_TRACE_LINE_BYTES`.
    #[error("trace line {line} exceeded {max} byte limit")]
    LineTooLong {
        /// 1-based line number.
        line: usize,
        /// Configured cap.
        max: usize,
    },
}

/// Result of parsing a `strace -f` or `perf trace` log.
#[derive(Clone, Debug)]
pub struct LearnedTrace {
    /// Synthesized minimal `.caps` policy AST with frequency weights.
    pub policy: PolicyAst,
    /// Total syscall events parsed (including stitched unfinished/resumed pairs).
    pub parsed_events: usize,
    /// Syscall names seen in the log that do not exist on `options.arch`.
    pub unknown_syscalls: BTreeSet<String>,
    /// Warnings emitted when dangerous or unparseable syscalls were excluded fail-closed.
    pub warnings: Vec<String>,
}

/// Streams a `strace -f` or `perf trace` log and synthesizes a hardened `.caps` policy.
pub fn learn_from_trace<R: BufRead>(
    mut reader: R,
    options: LearnOptions,
) -> Result<LearnedTrace, TraceError> {
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut unknown = BTreeSet::new();
    let mut pending: HashMap<u32, (String, String)> = HashMap::new();
    let mut mmap_saw_wx = false;
    let mut mprotect_saw_wx = false;
    let mut pkey_mprotect_saw_wx = false;
    let mut ioctl_cmds: BTreeSet<u64> = BTreeSet::new();
    let mut ioctl_unparsed = false;
    let mut prctl_opts: BTreeSet<u64> = BTreeSet::new();
    let mut prctl_unparsed = false;
    let mut parsed_events = 0usize;

    let mut buf = Vec::new();
    let mut line_no = 0usize;
    loop {
        buf.clear();
        let n = read_bounded_line(&mut reader, &mut buf, MAX_TRACE_LINE_BYTES, line_no + 1)?;
        if n == 0 {
            break;
        }
        line_no += 1;
        let line = String::from_utf8_lossy(&buf);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("---") || trimmed.starts_with("+++") {
            continue;
        }

        let (pid, rest) = strip_pid_and_timestamp(trimmed);
        if let Some(resumed) = rest.strip_prefix("<...") {
            if let Some((name, after)) = parse_resumed(resumed) {
                let args = pending
                    .remove(&pid)
                    .map(|(_, mut prefix)| {
                        prefix.push_str(after);
                        prefix
                    })
                    .unwrap_or_else(|| after.to_string());
                record_event(
                    options.arch,
                    &name,
                    &args,
                    &mut counts,
                    &mut unknown,
                    &mut mmap_saw_wx,
                    &mut mprotect_saw_wx,
                    &mut pkey_mprotect_saw_wx,
                    &mut ioctl_cmds,
                    &mut ioctl_unparsed,
                    &mut prctl_opts,
                    &mut prctl_unparsed,
                );
                parsed_events += 1;
            }
            continue;
        }

        if let Some((name, args_part)) = parse_call_prefix(rest) {
            if let Some(unfinished_args) = args_part.strip_suffix("<unfinished ...>") {
                if pending.len() < MAX_PENDING_PIDS {
                    pending.insert(pid, (name, unfinished_args.trim().to_string()));
                }
                continue;
            }
            let args = extract_args_before_return(args_part);
            record_event(
                options.arch,
                &name,
                args,
                &mut counts,
                &mut unknown,
                &mut mmap_saw_wx,
                &mut mprotect_saw_wx,
                &mut pkey_mprotect_saw_wx,
                &mut ioctl_cmds,
                &mut ioctl_unparsed,
                &mut prctl_opts,
                &mut prctl_unparsed,
            );
            parsed_events += 1;
        }
    }

    // Flush any unfinished entries that never received a resumed line.
    for (_, (name, args)) in pending {
        record_event(
            options.arch,
            &name,
            &args,
            &mut counts,
            &mut unknown,
            &mut mmap_saw_wx,
            &mut mprotect_saw_wx,
            &mut pkey_mprotect_saw_wx,
            &mut ioctl_cmds,
            &mut ioctl_unparsed,
            &mut prctl_opts,
            &mut prctl_unparsed,
        );
        parsed_events += 1;
    }

    let (policy, warnings) = synthesize_policy(
        &options,
        &counts,
        mmap_saw_wx,
        mprotect_saw_wx,
        pkey_mprotect_saw_wx,
        &ioctl_cmds,
        ioctl_unparsed,
        &prctl_opts,
        prctl_unparsed,
    );
    Ok(LearnedTrace {
        policy,
        parsed_events,
        unknown_syscalls: unknown,
        warnings,
    })
}

#[allow(clippy::too_many_arguments)]
fn record_event(
    arch: Arch,
    name: &str,
    args: &str,
    counts: &mut BTreeMap<String, u64>,
    unknown: &mut BTreeSet<String>,
    mmap_saw_wx: &mut bool,
    mprotect_saw_wx: &mut bool,
    pkey_mprotect_saw_wx: &mut bool,
    ioctl_cmds: &mut BTreeSet<u64>,
    ioctl_unparsed: &mut bool,
    prctl_opts: &mut BTreeSet<u64>,
    prctl_unparsed: &mut bool,
) {
    if syscall_number(arch, name).is_none() {
        unknown.insert(name.to_string());
        return;
    }
    *counts.entry(name.to_string()).or_insert(0) += 1;
    match name {
        "mmap" => {
            if let Some(arg2) = nth_arg(args, 2) {
                if arg2.contains("PROT_WRITE") && arg2.contains("PROT_EXEC") {
                    *mmap_saw_wx = true;
                }
            }
        }
        "mprotect" => {
            if let Some(arg2) = nth_arg(args, 2) {
                if arg2.contains("PROT_WRITE") && arg2.contains("PROT_EXEC") {
                    *mprotect_saw_wx = true;
                }
            }
        }
        "pkey_mprotect" => {
            if let Some(arg2) = nth_arg(args, 2) {
                if arg2.contains("PROT_WRITE") && arg2.contains("PROT_EXEC") {
                    *pkey_mprotect_saw_wx = true;
                }
            }
        }
        "ioctl" => {
            if let Some(val) = nth_arg(args, 1).and_then(|a| parse_flag_or_int(arch, a)) {
                let lo = val as u32;
                if lo != 0x5412 && lo != 0x541c {
                    ioctl_cmds.insert(val);
                }
            } else {
                *ioctl_unparsed = true;
            }
        }
        "prctl" => {
            if let Some(val) = nth_arg(args, 0).and_then(|a| parse_flag_or_int(arch, a)) {
                prctl_opts.insert(val);
            } else {
                *prctl_unparsed = true;
            }
        }
        _ => {}
    }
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

#[allow(clippy::too_many_arguments)]
fn synthesize_policy(
    options: &LearnOptions,
    counts: &BTreeMap<String, u64>,
    mmap_saw_wx: bool,
    mprotect_saw_wx: bool,
    pkey_mprotect_saw_wx: bool,
    ioctl_cmds: &BTreeSet<u64>,
    ioctl_unparsed: bool,
    prctl_opts: &BTreeSet<u64>,
    prctl_unparsed: bool,
) -> (PolicyAst, Vec<String>) {
    let mut rules = Vec::new();
    let mut weights = BTreeMap::new();
    let mut warnings = Vec::new();
    let saw_clone_family = counts.contains_key("clone") || counts.contains_key("clone3");

    for (name, &count) in counts {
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
                if mmap_saw_wx {
                    warnings.push("trace observed PROT_WRITE|PROT_EXEC mmap; emitted W^X predicate fail-closed".into());
                }
                Some(wx_safe_predicate())
            }
            "mprotect" => {
                if mprotect_saw_wx {
                    warnings.push("trace observed PROT_WRITE|PROT_EXEC mprotect; emitted W^X predicate fail-closed".into());
                }
                Some(wx_safe_predicate())
            }
            "pkey_mprotect" => {
                if pkey_mprotect_saw_wx {
                    warnings.push("trace observed PROT_WRITE|PROT_EXEC pkey_mprotect; emitted W^X predicate fail-closed".into());
                }
                Some(wx_safe_predicate())
            }
            "unshare" => Some(ArgExpr::MaskedEq {
                arg: 0,
                mask: 0x1000_0000,
                value: 0,
            }),
            "ioctl" => {
                if ioctl_unparsed {
                    warnings.push("unparsed ioctl command(s) excluded fail-closed".into());
                }
                if ioctl_cmds.is_empty() {
                    warnings
                        .push("omitted ioctl rule: no safe parsed ioctl commands observed".into());
                    continue;
                }
                build_eq_disjunction(1, ioctl_cmds)
            }
            "prctl" => {
                if prctl_unparsed {
                    warnings.push("unparsed prctl option(s) excluded fail-closed".into());
                }
                if prctl_opts.is_empty() {
                    warnings.push("omitted prctl rule: no parsed prctl options observed".into());
                    continue;
                }
                build_eq_disjunction(0, prctl_opts)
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
                predicate: Some(ArgExpr::MaskedEq {
                    arg: 0,
                    mask: 0x1000_0000,
                    value: 0,
                }),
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

fn build_eq_disjunction(arg: u8, vals: &BTreeSet<u64>) -> Option<ArgExpr> {
    let mut iter = vals.iter().copied();
    let first = iter.next()?;
    let mut expr = ArgExpr::Cmp(ArgCmp {
        arg,
        op: CmpOp::Eq,
        value: first,
    });
    for v in iter {
        expr = ArgExpr::Or(
            Box::new(expr),
            Box::new(ArgExpr::Cmp(ArgCmp {
                arg,
                op: CmpOp::Eq,
                value: v,
            })),
        );
    }
    Some(expr)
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

    // `perf trace` format: `0.000 ( 0.012 ms): comm/9001 openat(...) = 3`
    if let Some(colon_idx) = rest.find("): ") {
        let prefix = &rest[..colon_idx];
        if prefix.contains('(') && prefix.contains("ms") {
            let after_colon = rest[colon_idx + 3..].trim_start();
            if let Some((comm_pid, call)) = after_colon.split_once(char::is_whitespace) {
                if let Some((_, pid_s)) = comm_pid.rsplit_once('/') {
                    if let Ok(p) = pid_s.parse::<u32>() {
                        return (p, call.trim_start());
                    }
                }
            }
        }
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

fn parse_resumed(s: &str) -> Option<(String, &str)> {
    let trimmed = s.trim_start();
    let (name, rest) = trimmed.split_once(char::is_whitespace)?;
    let (_, after) = rest.split_once("resumed>")?;
    Some((name.to_string(), extract_args_before_return(after)))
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

fn parse_flag_or_int(arch: Arch, raw: &str) -> Option<u64> {
    let clean = raw.split("/*").next()?.trim();
    let clean = clean.split_once(": ").map_or(clean, |(_, v)| v.trim());
    if let Some(v) = flag_value(arch, clean) {
        return Some(v);
    }
    if let Some(hex) = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
    {
        return u64::from_str_radix(hex, 16).ok();
    }
    clean.parse::<u64>().ok()
}
