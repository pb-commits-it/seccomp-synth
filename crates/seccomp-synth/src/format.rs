//! Raw binary `sock_filter`, C header emitter, and human-readable cBPF disassembler.

use thiserror::Error;

use crate::arch::{AUDIT_ARCH_AARCH64, AUDIT_ARCH_X86_64};
use crate::dsl::{
    SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO, SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD,
    SECCOMP_RET_LOG, SECCOMP_RET_TRAP,
};
use crate::vm::opcodes::*;
use crate::vm::{verify_cbpf, VerifyError};
use crate::{SockFilter, BPF_MAXINSNS};

/// Errors produced when encoding, decoding, or emitting formatted cBPF artifacts.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FormatError {
    /// Raw BPF byte slice is empty, misaligned, or exceeds `BPF_MAXINSNS * 8` bytes.
    #[error("invalid raw BPF binary length {bytes} (must be 8..={} and a multiple of 8)", BPF_MAXINSNS * 8)]
    InvalidRawLength {
        /// Observed byte length.
        bytes: usize,
    },
    /// C identifier supplied to `emit_c_header` contains unsafe or invalid characters.
    #[error("invalid C symbol identifier '{symbol}' (expected [A-Za-z_][A-Za-z0-9_]*, len <= 64)")]
    InvalidCSymbol {
        /// Rejected identifier.
        symbol: String,
    },
    /// Underlying cBPF verification failed.
    #[error(transparent)]
    Verify(#[from] VerifyError),
}

/// Encodes verified `SockFilter` instructions into raw 8-byte little-endian binary format.
pub fn encode_raw_bpf(insns: &[SockFilter]) -> Result<Vec<u8>, FormatError> {
    verify_cbpf(insns)?;
    let mut out = Vec::with_capacity(insns.len() * 8);
    for insn in insns {
        out.extend_from_slice(&insn.code.to_le_bytes());
        out.push(insn.jt);
        out.push(insn.jf);
        out.extend_from_slice(&insn.k.to_le_bytes());
    }
    Ok(out)
}

/// Decodes and strictly verifies a raw 8-byte little-endian `sock_filter` binary blob.
pub fn decode_raw_bpf(bytes: &[u8]) -> Result<Vec<SockFilter>, FormatError> {
    if bytes.is_empty() || bytes.len() % 8 != 0 || bytes.len() > BPF_MAXINSNS * 8 {
        return Err(FormatError::InvalidRawLength { bytes: bytes.len() });
    }
    let mut insns = Vec::with_capacity(bytes.len() / 8);
    for chunk in bytes.chunks_exact(8) {
        insns.push(SockFilter {
            code: u16::from_le_bytes([chunk[0], chunk[1]]),
            jt: chunk[2],
            jf: chunk[3],
            k: u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
        });
    }
    verify_cbpf(&insns)?;
    Ok(insns)
}

/// Emits a standalone C header defining `static const struct sock_filter <symbol>_insns[]`
/// and `static const struct sock_fprog <symbol>_prog`.
pub fn emit_c_header(insns: &[SockFilter], symbol: &str) -> Result<String, FormatError> {
    if !is_valid_c_ident(symbol) {
        return Err(FormatError::InvalidCSymbol {
            symbol: symbol.to_string(),
        });
    }
    let stats = verify_cbpf(insns)?;
    let mut out = String::new();
    out.push_str("#pragma once\n");
    out.push_str("#include <linux/filter.h>\n");
    out.push_str("#include <stddef.h>\n\n");
    out.push_str(&format!(
        "/* seccomp-synth cBPF: {} insns, worst-case path {} insns, {} JA trampolines */\n",
        stats.insn_count, stats.max_path_len, stats.ja_trampolines
    ));
    out.push_str(&format!(
        "static const struct sock_filter {symbol}_insns[] = {{\n"
    ));
    for (pc, insn) in insns.iter().enumerate() {
        out.push_str(&format!(
            "    /* {:04} */ {{ {:#06x}u, {:3}u, {:3}u, {:#010x}u }},\n",
            pc, insn.code, insn.jt, insn.jf, insn.k
        ));
    }
    out.push_str("};\n\n");
    out.push_str(&format!(
        "static const struct sock_fprog {symbol}_prog = {{\n    .len = (unsigned short)(sizeof({symbol}_insns) / sizeof({symbol}_insns[0])),\n    .filter = (struct sock_filter *){symbol}_insns,\n}};\n"
    ));
    Ok(out)
}

/// Produces an annotated human-readable disassembly of a verified cBPF filter.
pub fn disassemble_cbpf(insns: &[SockFilter]) -> Result<String, FormatError> {
    let stats = verify_cbpf(insns)?;
    let mut out = format!(
        "; insns={} reachable={} min_path={} max_path={} ja_trampolines={}\n",
        stats.insn_count,
        stats.reachable_insns,
        stats.min_path_len,
        stats.max_path_len,
        stats.ja_trampolines
    );
    out.push_str("PC    CODE    JT   JF   K           MNEMONIC\n");
    for (pc, insn) in insns.iter().enumerate() {
        let mnemonic = format_mnemonic(pc, *insn);
        out.push_str(&format!(
            "{pc:04}  {:#06x}  {:3}  {:3}  {:#010x}  {mnemonic}\n",
            insn.code, insn.jt, insn.jf, insn.k
        ));
    }
    Ok(out)
}

fn is_valid_c_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn format_mnemonic(pc: usize, insn: SockFilter) -> String {
    let c = insn.code;
    if c == (BPF_LD | BPF_W | BPF_ABS) {
        return format!("ld [{}] ; {}", insn.k, seccomp_field_label(insn.k));
    }
    if c == (BPF_RET | BPF_K) {
        return format!("ret {}", ret_label(insn.k));
    }
    if c == (BPF_RET | BPF_A) {
        return "ret A".into();
    }
    if c == (BPF_JMP | BPF_JA) {
        let tgt = pc + 1 + insn.k as usize;
        return format!("ja -> {tgt:04}");
    }
    if (c & 0x07) == BPF_JMP {
        let op = match c & 0xf0 {
            BPF_JEQ => "jeq",
            BPF_JGT => "jgt",
            BPF_JGE => "jge",
            BPF_JSET => "jset",
            _ => "jmp",
        };
        let t = pc + 1 + insn.jt as usize;
        let f = pc + 1 + insn.jf as usize;
        let imm = match insn.k {
            AUDIT_ARCH_X86_64 => "AUDIT_ARCH_X86_64".into(),
            AUDIT_ARCH_AARCH64 => "AUDIT_ARCH_AARCH64".into(),
            k => format!("{k:#x}"),
        };
        return format!("{op} {imm}, true->{t:04}, false->{f:04}");
    }
    if (c & 0x07) == BPF_ALU {
        let op = match c & 0xf0 {
            BPF_AND => "and",
            BPF_OR => "or",
            BPF_XOR => "xor",
            BPF_ADD => "add",
            BPF_SUB => "sub",
            BPF_MUL => "mul",
            BPF_DIV => "div",
            BPF_MOD => "mod",
            BPF_LSH => "lsh",
            BPF_RSH => "rsh",
            BPF_NEG => "neg",
            _ => "alu",
        };
        return format!("{op} {:#x}", insn.k);
    }
    format!("op({c:#06x}) {:#x}", insn.k)
}

fn seccomp_field_label(off: u32) -> String {
    match off {
        0 => "seccomp_data.nr".into(),
        4 => "seccomp_data.arch".into(),
        8 => "seccomp_data.ip.lo32".into(),
        12 => "seccomp_data.ip.hi32".into(),
        16..=60 => {
            let idx = (off - 16) / 8;
            let half = if (off - 16) % 8 == 0 { "lo32" } else { "hi32" };
            format!("seccomp_data.args[{idx}].{half}")
        }
        _ => format!("offset {off}"),
    }
}

fn ret_label(k: u32) -> String {
    match k {
        SECCOMP_RET_KILL_PROCESS => "SECCOMP_RET_KILL_PROCESS".into(),
        SECCOMP_RET_KILL_THREAD => "SECCOMP_RET_KILL_THREAD".into(),
        SECCOMP_RET_TRAP => "SECCOMP_RET_TRAP".into(),
        SECCOMP_RET_LOG => "SECCOMP_RET_LOG".into(),
        SECCOMP_RET_ALLOW => "SECCOMP_RET_ALLOW".into(),
        v if (v & 0xffff_0000) == SECCOMP_RET_ERRNO => {
            format!("SECCOMP_RET_ERRNO({})", v & 0xffff)
        }
        v => format!("{v:#010x}"),
    }
}
