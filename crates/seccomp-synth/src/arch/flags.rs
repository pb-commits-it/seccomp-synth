//! Linux flag and errno constants for `.caps` predicates and `strace` ingestion.

use super::Arch;

/// Look up a named Linux flag constant for a target architecture.
///
/// Accounts for architecture-specific `O_*` divergences (`O_DIRECTORY`, `O_NOFOLLOW`,
/// `O_DIRECT`, `O_LARGEFILE`) between `x86_64` and `aarch64`.
pub fn flag_value(arch: Arch, name: &str) -> Option<u64> {
    match name {
        // Memory protection flags (PROT_*)
        "PROT_NONE" => Some(0x0),
        "PROT_READ" => Some(0x1),
        "PROT_WRITE" => Some(0x2),
        "PROT_EXEC" => Some(0x4),

        // mmap flags (MAP_*)
        "MAP_SHARED" => Some(0x01),
        "MAP_PRIVATE" => Some(0x02),
        "MAP_SHARED_VALIDATE" => Some(0x03),
        "MAP_FIXED" => Some(0x10),
        "MAP_ANONYMOUS" | "MAP_ANON" => Some(0x20),
        "MAP_DENYWRITE" => Some(0x0800),
        "MAP_NORESERVE" => Some(0x4000),
        "MAP_STACK" => Some(0x20000),
        "MAP_FIXED_NOREPLACE" => Some(0x10_0000),

        // clone(2) / unshare(2) namespace & thread flags (CLONE_*)
        "CLONE_NEWTIME" => Some(0x0000_0080),
        "CLONE_VM" => Some(0x0000_0100),
        "CLONE_FS" => Some(0x0000_0200),
        "CLONE_FILES" => Some(0x0000_0400),
        "CLONE_SIGHAND" => Some(0x0000_0800),
        "CLONE_PIDFD" => Some(0x0000_1000),
        "CLONE_PTRACE" => Some(0x0000_2000),
        "CLONE_VFORK" => Some(0x0000_4000),
        "CLONE_PARENT" => Some(0x0000_8000),
        "CLONE_THREAD" => Some(0x0001_0000),
        "CLONE_NEWNS" => Some(0x0002_0000),
        "CLONE_SYSVSEM" => Some(0x0004_0000),
        "CLONE_SETTLS" => Some(0x0008_0000),
        "CLONE_PARENT_SETTID" => Some(0x0010_0000),
        "CLONE_CHILD_CLEARTID" => Some(0x0020_0000),
        "CLONE_UNTRACED" => Some(0x0080_0000),
        "CLONE_CHILD_SETTID" => Some(0x0100_0000),
        "CLONE_NEWCGROUP" => Some(0x0200_0000),
        "CLONE_NEWUTS" => Some(0x0400_0000),
        "CLONE_NEWIPC" => Some(0x0800_0000),
        "CLONE_NEWUSER" => Some(0x1000_0000),
        "CLONE_NEWPID" => Some(0x2000_0000),
        "CLONE_NEWNET" => Some(0x4000_0000),
        "CLONE_IO" => Some(0x8000_0000),
        "CLONE_CLEAR_SIGHAND" => Some(0x1_0000_0000),
        "CLONE_INTO_CGROUP" => Some(0x2_0000_0000),

        // open(2) / openat(2) flags (O_*) — arch-aware
        "O_RDONLY" => Some(0o0),
        "O_WRONLY" => Some(0o1),
        "O_RDWR" => Some(0o2),
        "O_ACCMODE" => Some(0o3),
        "O_CREAT" => Some(0o100),
        "O_EXCL" => Some(0o200),
        "O_NOCTTY" => Some(0o400),
        "O_TRUNC" => Some(0o1_000),
        "O_APPEND" => Some(0o2_000),
        "O_NONBLOCK" | "O_NDELAY" => Some(0o4_000),
        "O_DSYNC" => Some(0o10_000),
        "O_SYNC" => Some(0o4_010_000),
        "O_CLOEXEC" => Some(0o2_000_000),
        "O_PATH" => Some(0o10_000_000),
        "O_DIRECT" => Some(match arch {
            Arch::X86_64 => 0o40_000,
            Arch::Aarch64 => 0o200_000,
        }),
        "O_LARGEFILE" => Some(match arch {
            Arch::X86_64 => 0o100_000,
            Arch::Aarch64 => 0o400_000,
        }),
        "O_DIRECTORY" => Some(match arch {
            Arch::X86_64 => 0o200_000,
            Arch::Aarch64 => 0o40_000,
        }),
        "O_NOFOLLOW" => Some(match arch {
            Arch::X86_64 => 0o400_000,
            Arch::Aarch64 => 0o100_000,
        }),
        "O_TMPFILE" => Some(match arch {
            Arch::X86_64 => 0o20_200_000,
            Arch::Aarch64 => 0o20_040_000,
        }),

        // ioctl(2) terminal & socket commands
        "TCGETS" => Some(0x5401),
        "TCSETS" => Some(0x5402),
        "TCSETSW" => Some(0x5403),
        "TCSETSF" => Some(0x5404),
        "TIOCGPGRP" => Some(0x540f),
        "TIOCSPGRP" => Some(0x5410),
        "TIOCSTI" => Some(0x5412),
        "TIOCGWINSZ" => Some(0x5413),
        "TIOCSWINSZ" => Some(0x5414),
        "FIONREAD" => Some(0x541b),
        "TIOCLINUX" => Some(0x541c),
        "FIONBIO" => Some(0x5421),
        "FIOCLEX" => Some(0x5451),
        "FIONCLEX" => Some(0x5450),

        // prctl(2) options (PR_*)
        "PR_SET_PDEATHSIG" => Some(1),
        "PR_GET_PDEATHSIG" => Some(2),
        "PR_GET_DUMPABLE" => Some(3),
        "PR_SET_DUMPABLE" => Some(4),
        "PR_GET_KEEPCAPS" => Some(7),
        "PR_SET_KEEPCAPS" => Some(8),
        "PR_SET_NAME" => Some(15),
        "PR_GET_NAME" => Some(16),
        "PR_GET_SECCOMP" => Some(21),
        "PR_SET_SECCOMP" => Some(22),
        "PR_CAPBSET_READ" => Some(23),
        "PR_CAPBSET_DROP" => Some(24),
        "PR_SET_MM" => Some(35),
        "PR_SET_CHILD_SUBREAPER" => Some(36),
        "PR_SET_NO_NEW_PRIVS" => Some(38),
        "PR_GET_NO_NEW_PRIVS" => Some(39),
        "PR_SET_THP_DISABLE" => Some(41),
        "PR_CAP_AMBIENT" => Some(47),

        // Socket domains & types
        "AF_UNIX" | "AF_LOCAL" => Some(1),
        "AF_INET" => Some(2),
        "AF_INET6" => Some(10),
        "AF_NETLINK" => Some(16),
        "AF_PACKET" => Some(17),
        "AF_VSOCK" => Some(40),
        "SOCK_STREAM" => Some(1),
        "SOCK_DGRAM" => Some(2),
        "SOCK_RAW" => Some(3),
        "SOCK_NONBLOCK" => Some(0o4_000),
        "SOCK_CLOEXEC" => Some(0o2_000_000),

        // Signals commonly seen with clone(2)
        "SIGCHLD" => Some(17),
        _ => None,
    }
}

/// Look up a Linux errno constant by name.
pub fn errno_value(name: &str) -> Option<u16> {
    match name {
        "EPERM" => Some(1),
        "ENOENT" => Some(2),
        "ESRCH" => Some(3),
        "EINTR" => Some(4),
        "EIO" => Some(5),
        "EBADF" => Some(9),
        "EAGAIN" | "EWOULDBLOCK" => Some(11),
        "ENOMEM" => Some(12),
        "EACCES" => Some(13),
        "EFAULT" => Some(14),
        "EBUSY" => Some(16),
        "EINVAL" => Some(22),
        "ENOSYS" => Some(38),
        "EOPNOTSUPP" | "ENOTSUP" => Some(95),
        _ => None,
    }
}

/// Canonical errno name for common seccomp return codes.
pub fn errno_name(code: u16) -> Option<&'static str> {
    match code {
        1 => Some("EPERM"),
        2 => Some("ENOENT"),
        11 => Some("EAGAIN"),
        13 => Some("EACCES"),
        22 => Some("EINVAL"),
        38 => Some("ENOSYS"),
        95 => Some("EOPNOTSUPP"),
        _ => None,
    }
}
