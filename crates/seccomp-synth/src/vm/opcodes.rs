//! Linux classic BPF (cBPF) instruction class, size, mode, and operation constants.

// Instruction classes (bits 0..3)
/// Load into accumulator `A`.
pub const BPF_LD: u16 = 0x00;
/// Load into index register `X`.
pub const BPF_LDX: u16 = 0x01;
/// Store accumulator `A` to scratch memory `M[k]`.
pub const BPF_ST: u16 = 0x02;
/// Store index register `X` to scratch memory `M[k]`.
pub const BPF_STX: u16 = 0x03;
/// Arithmetic/logic unit operation on `A`.
pub const BPF_ALU: u16 = 0x04;
/// Jump / branch operation.
pub const BPF_JMP: u16 = 0x05;
/// Return value from filter.
pub const BPF_RET: u16 = 0x06;
/// Miscellaneous register transfer (`TAX` / `TXA`).
pub const BPF_MISC: u16 = 0x07;

// Load sizes (bits 3..5)
/// 32-bit word load.
pub const BPF_W: u16 = 0x00;

// Load modes (bits 5..8)
/// Load immediate `k`.
pub const BPF_IMM: u16 = 0x00;
/// Load from absolute byte offset `k` in `struct seccomp_data`.
pub const BPF_ABS: u16 = 0x20;
/// Load from scratch memory `M[k]`.
pub const BPF_MEM: u16 = 0x60;
/// Load length of `struct seccomp_data` (64).
pub const BPF_LEN: u16 = 0x80;

// ALU / JMP source (bit 3)
/// Immediate operand `k`.
pub const BPF_K: u16 = 0x00;
/// Index register `X` operand.
pub const BPF_X: u16 = 0x08;
/// Return accumulator `A` (`BPF_RET | BPF_A`).
pub const BPF_A: u16 = 0x10;

// ALU ops (bits 4..8)
/// `A = A + src`
pub const BPF_ADD: u16 = 0x00;
/// `A = A - src`
pub const BPF_SUB: u16 = 0x10;
/// `A = A * src`
pub const BPF_MUL: u16 = 0x20;
/// `A = A / src`
pub const BPF_DIV: u16 = 0x30;
/// `A = A | src`
pub const BPF_OR: u16 = 0x40;
/// `A = A & src`
pub const BPF_AND: u16 = 0x50;
/// `A = A << src`
pub const BPF_LSH: u16 = 0x60;
/// `A = A >> src`
pub const BPF_RSH: u16 = 0x70;
/// `A = -A`
pub const BPF_NEG: u16 = 0x80;
/// `A = A % src`
pub const BPF_MOD: u16 = 0x90;
/// `A = A ^ src`
pub const BPF_XOR: u16 = 0xa0;

// JMP ops (bits 4..8)
/// Unconditional forward jump `pc += 1 + k`.
pub const BPF_JA: u16 = 0x00;
/// Jump `jt` if `A == src` else `jf`.
pub const BPF_JEQ: u16 = 0x10;
/// Jump `jt` if `A > src` (unsigned) else `jf`.
pub const BPF_JGT: u16 = 0x20;
/// Jump `jt` if `A >= src` (unsigned) else `jf`.
pub const BPF_JGE: u16 = 0x30;
/// Jump `jt` if `(A & src) != 0` else `jf`.
pub const BPF_JSET: u16 = 0x40;

// MISC ops
/// `X = A`
pub const BPF_TAX: u16 = 0x00;
/// `A = X`
pub const BPF_TXA: u16 = 0x80;

/// Byte length of `struct seccomp_data`.
pub const SECCOMP_DATA_LEN: u32 = 64;
/// Number of scratch memory words (`M[0..16]`).
pub const BPF_MEMWORDS: u32 = 16;
