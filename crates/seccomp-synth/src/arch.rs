//! Linux 6.8 UAPI `x86_64` and `aarch64` syscall tables (`nr 0..=461`), `AUDIT_ARCH_*` constants, and flags.

mod aarch64;
mod flags;
mod x86_64;

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

pub use self::flags::{errno_name, errno_value, flag_value};

/// Linux `AUDIT_ARCH_X86_64` (`EM_X86_64 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`).
pub const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;

/// Linux `AUDIT_ARCH_AARCH64` (`EM_AARCH64 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`).
pub const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;

/// Linux `AUDIT_ARCH_I386` (rejected by x86_64 prologue to block `int 0x80` confusion).
pub const AUDIT_ARCH_I386: u32 = 0x4000_0003;

/// Linux `AUDIT_ARCH_ARM` (32-bit compat ARM, rejected by 64-bit `aarch64` prologue).
pub const AUDIT_ARCH_ARM: u32 = 0x4000_0028;

/// Linux x86_64 `__X32_SYSCALL_BIT` (bit 30; any `nr >= 0x4000_0000` is rejected on x86_64).
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// Supported Linux target architectures for `seccomp-bpf` synthesis.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Arch {
    /// 64-bit x86 (`AUDIT_ARCH_X86_64 = 0xc000_003e`).
    X86_64,
    /// 64-bit ARM (`AUDIT_ARCH_AARCH64 = 0xc000_00b7`).
    Aarch64,
}

impl Arch {
    /// Returns the Linux `AUDIT_ARCH_*` constant for this target architecture.
    pub const fn audit_arch(self) -> u32 {
        match self {
            Self::X86_64 => AUDIT_ARCH_X86_64,
            Self::Aarch64 => AUDIT_ARCH_AARCH64,
        }
    }

    /// Returns the OCI `LinuxSeccomp` architecture token (`SCMP_ARCH_*`).
    pub const fn oci_arch(self) -> &'static str {
        match self {
            Self::X86_64 => "SCMP_ARCH_X86_64",
            Self::Aarch64 => "SCMP_ARCH_AARCH64",
        }
    }

    /// Returns the canonical lowercase identifier used in `.caps` files and CLI flags.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }

    /// Returns whether this architecture requires the `__X32_SYSCALL_BIT` prologue guard.
    pub const fn has_x32_abi(self) -> bool {
        matches!(self, Self::X86_64)
    }

    /// Returns foreign and 32-bit compat `AUDIT_ARCH_*` constants that filters targeting
    /// `self` must unconditionally kill.
    pub const fn compat_audit_arches(self) -> &'static [u32] {
        match self {
            Self::X86_64 => &[AUDIT_ARCH_I386, AUDIT_ARCH_ARM, AUDIT_ARCH_AARCH64],
            Self::Aarch64 => &[AUDIT_ARCH_ARM, AUDIT_ARCH_I386, AUDIT_ARCH_X86_64],
        }
    }
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Arch {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "x86_64" | "amd64" => Ok(Self::X86_64),
            "aarch64" | "arm64" => Ok(Self::Aarch64),
            other => Err(format!(
                "unsupported architecture '{other}' (expected 'x86_64' or 'aarch64')"
            )),
        }
    }
}

/// Returns the sorted Linux 6.8 UAPI `(number, name)` syscall table (`nr 0..=461`) for `arch`.
pub fn all_syscalls(arch: Arch) -> &'static [(u32, &'static str)] {
    match arch {
        Arch::X86_64 => x86_64::SYSCALLS_X86_64,
        Arch::Aarch64 => aarch64::SYSCALLS_AARCH64,
    }
}

/// Looks up the syscall number for `name` on `arch`.
pub fn syscall_number(arch: Arch, name: &str) -> Option<u32> {
    if arch == Arch::Aarch64 && name == "fstatat" {
        return Some(79);
    }
    all_syscalls(arch)
        .iter()
        .find(|&&(_, n)| n == name)
        .map(|&(nr, _)| nr)
}

/// Looks up the canonical syscall name for `nr` on `arch` via binary search.
pub fn syscall_name(arch: Arch, nr: u32) -> Option<&'static str> {
    let table = all_syscalls(arch);
    table
        .binary_search_by_key(&nr, |&(num, _)| num)
        .ok()
        .map(|idx| table[idx].1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_are_strictly_sorted_and_unique() {
        for arch in [Arch::X86_64, Arch::Aarch64] {
            let tbl = all_syscalls(arch);
            assert!(tbl.len() > 300);
            for w in tbl.windows(2) {
                assert!(w[0].0 < w[1].0, "table not strictly sorted for {arch}");
            }
            for &(nr, name) in tbl {
                assert_eq!(syscall_number(arch, name), Some(nr));
                assert_eq!(syscall_name(arch, nr), Some(name));
            }
        }
    }
}
