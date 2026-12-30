//! `.caps` capability manifest AST, parser, deterministic formatter, and capability expansion.

mod bundles;
mod lexer;
mod parser;

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::arch::{errno_name, syscall_name, Arch};

pub use self::bundles::{
    is_known_capability, safe_clone_predicate, wx_safe_predicate, CAPABILITY_NAMES,
};

/// Maximum accepted `.caps` source length (`4 MiB`).
pub const MAX_CAPS_BYTES: usize = 4 * 1024 * 1024;

/// Maximum nesting depth for `.caps` boolean and constant expressions.
pub const MAX_EXPR_DEPTH: usize = 64;

/// Maximum AST nodes permitted in a single rule's `where` predicate (prevents stack/DoS blowup).
pub const MAX_EXPR_NODES: usize = 2048;

/// Maximum number of explicit rules in a single `.caps` policy.
pub const MAX_RULES: usize = 4096;

/// Linux `SECCOMP_RET_*` return action constants.
pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
/// Kill only the invoking thread (`SECCOMP_RET_KILL_THREAD`).
pub const SECCOMP_RET_KILL_THREAD: u32 = 0x0000_0000;
/// Raise `SIGSYS` (`SECCOMP_RET_TRAP`).
pub const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
/// Fail syscall with `errno` encoded in low 16 bits (`SECCOMP_RET_ERRNO`).
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
/// Allow after kernel audit log (`SECCOMP_RET_LOG`).
pub const SECCOMP_RET_LOG: u32 = 0x7ffc_0000;
/// Allow syscall unconditionally (`SECCOMP_RET_ALLOW`).
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

/// Errors produced while lexing, parsing, or expanding a `.caps` manifest.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DslError {
    /// Input exceeded `MAX_CAPS_BYTES`.
    #[error("policy input too large: {bytes} bytes exceeds limit of {max} bytes")]
    InputTooLarge {
        /// Observed size in bytes.
        bytes: usize,
        /// Configured cap.
        max: usize,
    },
    /// Lexical or grammatical syntax error.
    #[error("syntax error on line {line}: {message}")]
    Syntax {
        /// 1-based line number.
        line: usize,
        /// Human-readable error message.
        message: String,
    },
    /// Expression exceeded `MAX_EXPR_DEPTH`.
    #[error("expression nesting depth exceeded limit ({max}) on line {line}")]
    ExpressionTooDeep {
        /// 1-based line number.
        line: usize,
        /// Configured cap.
        max: usize,
    },
    /// Policy declared too many rules.
    #[error("rule count {count} exceeds limit of {max}")]
    TooManyRules {
        /// Observed rule count.
        count: usize,
        /// Configured cap.
        max: usize,
    },
    /// Syscall name does not exist on the target architecture.
    #[error("unknown syscall '{name}' for architecture {arch} on line {line}")]
    UnknownSyscall {
        /// 1-based line number.
        line: usize,
        /// Target architecture.
        arch: Arch,
        /// Unrecognized syscall name.
        name: String,
    },
    /// Capability bundle name is not built in.
    #[error("unknown capability bundle '{name}' on line {line}")]
    UnknownCapability {
        /// 1-based line number.
        line: usize,
        /// Unrecognized capability name.
        name: String,
    },
}

/// Seccomp filter action returned by a rule or policy fallback.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeccompAction {
    /// Permit the syscall (`SECCOMP_RET_ALLOW`).
    Allow,
    /// Reject with the given Linux errno (`SECCOMP_RET_ERRNO | code`).
    Errno(u16),
    /// Reject and send `SIGSYS` (`SECCOMP_RET_TRAP`).
    Trap,
    /// Terminate the entire process (`SECCOMP_RET_KILL_PROCESS`).
    KillProcess,
    /// Terminate the invoking thread (`SECCOMP_RET_KILL_THREAD`).
    KillThread,
    /// Log and permit (`SECCOMP_RET_LOG`).
    Log,
}

impl SeccompAction {
    /// Encodes the action as a Linux `SECCOMP_RET_*` 32-bit immediate.
    pub const fn to_ret_u32(self) -> u32 {
        match self {
            Self::Allow => SECCOMP_RET_ALLOW,
            Self::Errno(e) => SECCOMP_RET_ERRNO | (e as u32),
            Self::Trap => SECCOMP_RET_TRAP,
            Self::KillProcess => SECCOMP_RET_KILL_PROCESS,
            Self::KillThread => SECCOMP_RET_KILL_THREAD,
            Self::Log => SECCOMP_RET_LOG,
        }
    }

    /// Returns `true` if this action allows the syscall to execute in the kernel.
    pub const fn permits_execution(self) -> bool {
        matches!(self, Self::Allow | Self::Log)
    }
}

impl fmt::Display for SeccompAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Allow => f.write_str("allow"),
            Self::Errno(e) => match errno_name(e) {
                Some(name) => write!(f, "errno({name})"),
                None => write!(f, "errno({e})"),
            },
            Self::Trap => f.write_str("trap"),
            Self::KillProcess => f.write_str("kill_process"),
            Self::KillThread => f.write_str("kill_thread"),
            Self::Log => f.write_str("log"),
        }
    }
}

/// 64-bit unsigned scalar comparison operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CmpOp {
    /// `==`
    Eq,
    /// `!=`
    Ne,
    /// `<`
    Lt,
    /// `<=`
    Le,
    /// `>`
    Gt,
    /// `>=`
    Ge,
}

impl fmt::Display for CmpOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
        })
    }
}

/// Scalar 64-bit comparison against syscall register `args[arg]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ArgCmp {
    /// Argument index (`0..=5`).
    pub arg: u8,
    /// Unsigned 64-bit comparison operator.
    pub op: CmpOp,
    /// 64-bit immediate operand.
    pub value: u64,
}

/// Arbitrary boolean expression over 64-bit syscall register arguments `arg0..arg5`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ArgExpr {
    /// Scalar 64-bit comparison (`argN <op> val`).
    Cmp(ArgCmp),
    /// Masked equality (`(argN & mask) == value`).
    MaskedEq {
        /// Argument index (`0..=5`).
        arg: u8,
        /// 64-bit bitmask.
        mask: u64,
        /// Expected masked value.
        value: u64,
    },
    /// Masked inequality (`(argN & mask) != value`).
    MaskedNe {
        /// Argument index (`0..=5`).
        arg: u8,
        /// 64-bit bitmask.
        mask: u64,
        /// Disallowed masked value.
        value: u64,
    },
    /// Logical conjunction (`a && b`).
    And(Box<ArgExpr>, Box<ArgExpr>),
    /// Logical disjunction (`a || b`).
    Or(Box<ArgExpr>, Box<ArgExpr>),
    /// Logical negation (`!a`).
    Not(Box<ArgExpr>),
}

impl ArgExpr {
    /// Evaluates the predicate on the 6 scalar syscall register arguments.
    pub fn eval(&self, args: &[u64; 6]) -> bool {
        match self {
            Self::Cmp(c) => {
                let v = args[c.arg as usize];
                match c.op {
                    CmpOp::Eq => v == c.value,
                    CmpOp::Ne => v != c.value,
                    CmpOp::Lt => v < c.value,
                    CmpOp::Le => v <= c.value,
                    CmpOp::Gt => v > c.value,
                    CmpOp::Ge => v >= c.value,
                }
            }
            Self::MaskedEq { arg, mask, value } => (args[*arg as usize] & *mask) == *value,
            Self::MaskedNe { arg, mask, value } => (args[*arg as usize] & *mask) != *value,
            Self::And(a, b) => a.eval(args) && b.eval(args),
            Self::Or(a, b) => a.eval(args) || b.eval(args),
            Self::Not(inner) => !inner.eval(args),
        }
    }
}

impl ArgExpr {
    /// Precedence-aware, flat-associative formatting helper so wide `&&` / `||` chains
    /// emit without redundant nested parentheses and re-parse within `MAX_EXPR_DEPTH`.
    fn fmt_with_prec(&self, f: &mut fmt::Formatter<'_>, parent_prec: u8) -> fmt::Result {
        match self {
            Self::Cmp(c) => write!(f, "arg{} {} {:#x}", c.arg, c.op, c.value),
            Self::MaskedEq { arg, mask, value } => {
                write!(f, "(arg{arg} & {mask:#x}) == {value:#x}")
            }
            Self::MaskedNe { arg, mask, value } => {
                write!(f, "(arg{arg} & {mask:#x}) != {value:#x}")
            }
            Self::Not(inner) => write!(f, "!({inner})"),
            Self::And(a, b) => {
                let wrap = parent_prec > 1;
                if wrap {
                    f.write_str("(")?;
                }
                a.fmt_with_prec(f, 1)?;
                f.write_str(" && ")?;
                b.fmt_with_prec(f, 1)?;
                if wrap {
                    f.write_str(")")?;
                }
                Ok(())
            }
            Self::Or(a, b) => {
                let wrap = parent_prec > 0;
                if wrap {
                    f.write_str("(")?;
                }
                a.fmt_with_prec(f, 0)?;
                f.write_str(" || ")?;
                b.fmt_with_prec(f, 0)?;
                if wrap {
                    f.write_str(")")?;
                }
                Ok(())
            }
        }
    }
}

impl fmt::Display for ArgExpr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.fmt_with_prec(f, 0)
    }
}

/// Source provenance of a policy rule (for static audit diagnostics and SARIF lines).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuleOrigin {
    /// Written directly by the user at 1-based line `line`.
    User {
        /// 1-based source line number.
        line: usize,
    },
    /// Expanded from a named built-in capability bundle.
    Capability(String),
}

/// A single ordered syscall policy rule.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PolicyRule {
    /// Action taken if syscall number and predicate match.
    pub action: SeccompAction,
    /// Target architecture syscall number.
    pub syscall: u32,
    /// Human-readable syscall name.
    pub syscall_name: String,
    /// Optional 64-bit argument predicate (`None` matches all arguments).
    pub predicate: Option<ArgExpr>,
    /// Rule origin for diagnostics.
    pub origin: RuleOrigin,
}

/// Parsed `.caps` security policy AST.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyAst {
    /// Optional policy identifier.
    pub name: Option<String>,
    /// Target Linux architecture.
    pub arch: Arch,
    /// Action returned when no rule matches (arch/x32 mismatch always kills process).
    pub default_action: SeccompAction,
    /// Declared built-in capability bundles (expanded before user rules).
    pub capabilities: Vec<String>,
    /// Ordered explicit syscall rules (first-match-wins).
    pub rules: Vec<PolicyRule>,
    /// Optional call-frequency weights per syscall number (for Optimal BST DP).
    pub weights: BTreeMap<u32, u64>,
}

impl PolicyAst {
    /// Expands capability bundles (deduplicating overlaps between bundles) followed by
    /// all explicit user rules in original declaration order.
    pub fn expand_capabilities(&self) -> Result<Vec<PolicyRule>, DslError> {
        let mut expanded = Vec::new();
        let mut seen_bundle_rules = HashSet::new();
        for cap in &self.capabilities {
            let bundle = bundles::expand_bundle(self.arch, cap).ok_or_else(|| {
                DslError::UnknownCapability {
                    line: 1,
                    name: cap.clone(),
                }
            })?;
            for rule in bundle {
                let key = (rule.action, rule.syscall, rule.predicate.clone());
                if seen_bundle_rules.insert(key) {
                    expanded.push(rule);
                }
            }
        }
        expanded.extend(self.rules.iter().cloned());
        Ok(expanded)
    }

    /// Formats the policy canonically as a deterministic `.caps` document.
    pub fn to_caps_string(&self) -> String {
        let mut out = String::new();
        let header = escape_caps_str(self.name.as_deref().unwrap_or("seccomp-policy"));
        out.push_str(&format!("policy \"{header}\" {{\n"));
        out.push_str(&format!("    arch = {};\n", self.arch));
        out.push_str(&format!("    default_action = {};\n", self.default_action));
        for cap in &self.capabilities {
            out.push_str(&format!("    use capability {cap};\n"));
        }
        for rule in &self.rules {
            let target = match syscall_name(self.arch, rule.syscall) {
                Some(name) => name.to_string(),
                None => rule.syscall.to_string(),
            };
            match &rule.predicate {
                Some(pred) => out.push_str(&format!(
                    "    {} syscall {} where {};\n",
                    rule.action, target, pred
                )),
                None => out.push_str(&format!("    {} syscall {};\n", rule.action, target)),
            }
        }
        for (&nr, &w) in &self.weights {
            let name = syscall_name(self.arch, nr)
                .map(str::to_string)
                .unwrap_or_else(|| nr.to_string());
            out.push_str(&format!("    weight syscall {name} = {w};\n"));
        }
        out.push_str("}\n");
        out
    }
}

/// Parses a `.caps` capability manifest into a validated [`PolicyAst`].
pub fn parse_caps(input: &str) -> Result<PolicyAst, DslError> {
    let tokens = lexer::tokenize(input)?;
    let mut parser = parser::Parser::new(tokens);
    parser.parse_policy()
}

fn escape_caps_str(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c if (c as u32) < 0x20 || c == '\x7f' => out.push('_'),
            c => out.push(c),
        }
    }
    out
}
