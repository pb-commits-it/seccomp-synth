//! Built-in hardened capability bundles with arch-aware syscall expansion.

use crate::arch::{syscall_number, Arch};

use super::{ArgCmp, ArgExpr, CmpOp, PolicyRule, RuleOrigin, SeccompAction};

/// All recognized built-in capability bundle names.
pub const CAPABILITY_NAMES: &[&str] = &[
    "base_runtime",
    "stdio",
    "read_files",
    "write_files",
    "threads",
    "net_tcp_server",
    "net_tcp_client",
    "safe_tty",
    "safe_prctl",
    "process_exec",
];

/// Returns `true` if `name` is a built-in capability bundle.
pub fn is_known_capability(name: &str) -> bool {
    CAPABILITY_NAMES.contains(&name)
}

/// W^X predicate: disallow simultaneous `PROT_WRITE | PROT_EXEC` on `arg2`.
pub fn wx_safe_predicate() -> ArgExpr {
    ArgExpr::Or(
        Box::new(ArgExpr::MaskedEq {
            arg: 2,
            mask: 0x2,
            value: 0,
        }),
        Box::new(ArgExpr::MaskedEq {
            arg: 2,
            mask: 0x4,
            value: 0,
        }),
    )
}

/// Safe `clone(2)` predicate forbidding unprivileged namespace creation
/// (`CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET` = `0x7E02_0000`, matching Moby's default mask).
pub fn safe_clone_predicate() -> ArgExpr {
    // CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET
    let mask = 0x0002_0000
        | 0x0200_0000
        | 0x0400_0000
        | 0x0800_0000
        | 0x1000_0000
        | 0x2000_0000
        | 0x4000_0000;
    ArgExpr::MaskedEq {
        arg: 0,
        mask,
        value: 0,
    }
}

/// Expand a named capability bundle into concrete `PolicyRule`s for `arch`.
pub(super) fn expand_bundle(arch: Arch, cap: &str) -> Option<Vec<PolicyRule>> {
    let origin = RuleOrigin::Capability(cap.to_string());
    let mut out = Vec::new();
    let mut allow_names = |names: &[&str]| {
        for &name in names {
            if let Some(nr) = syscall_number(arch, name) {
                out.push(PolicyRule {
                    action: SeccompAction::Allow,
                    syscall: nr,
                    syscall_name: name.to_string(),
                    predicate: None,
                    origin: origin.clone(),
                });
            }
        }
    };

    match cap {
        "base_runtime" => {
            allow_names(&[
                "exit",
                "exit_group",
                "brk",
                "munmap",
                "mremap",
                "madvise",
                "rt_sigaction",
                "rt_sigprocmask",
                "rt_sigreturn",
                "sigaltstack",
                "getpid",
                "gettid",
                "getuid",
                "geteuid",
                "getgid",
                "getegid",
                "getppid",
                "clock_gettime",
                "clock_getres",
                "gettimeofday",
                "nanosleep",
                "clock_nanosleep",
                "getrandom",
                "futex",
                "set_tid_address",
                "set_robust_list",
                "rseq",
                "sched_yield",
                "sched_getaffinity",
                "prlimit64",
                "uname",
                "sysinfo",
                "arch_prctl",
                "restart_syscall",
            ]);
            for name in ["mmap", "mprotect"] {
                if let Some(nr) = syscall_number(arch, name) {
                    out.push(PolicyRule {
                        action: SeccompAction::Allow,
                        syscall: nr,
                        syscall_name: name.to_string(),
                        predicate: Some(wx_safe_predicate()),
                        origin: origin.clone(),
                    });
                }
            }
            // Return ENOSYS for clone3 so glibc falls back to clone(2) where flags are inspectable.
            if let Some(nr) = syscall_number(arch, "clone3") {
                out.push(PolicyRule {
                    action: SeccompAction::Errno(38),
                    syscall: nr,
                    syscall_name: "clone3".to_string(),
                    predicate: None,
                    origin: origin.clone(),
                });
            }
        }
        "stdio" => {
            allow_names(&[
                "read",
                "write",
                "readv",
                "writev",
                "pread64",
                "pwrite64",
                "close",
                "fstat",
                "lseek",
                "dup",
                "dup2",
                "dup3",
                "fcntl",
                "pipe",
                "pipe2",
                "poll",
                "ppoll",
                "epoll_create1",
                "epoll_ctl",
                "epoll_wait",
                "epoll_pwait",
                "eventfd2",
            ]);
        }
        "read_files" => {
            allow_names(&[
                "openat",
                "newfstatat",
                "statx",
                "faccessat",
                "faccessat2",
                "readlinkat",
                "getdents64",
                "getcwd",
                "fstatfs",
                "statfs",
                "access",
                "stat",
                "lstat",
                "open",
                "readlink",
            ]);
        }
        "write_files" => {
            allow_names(&[
                "mkdirat",
                "unlinkat",
                "renameat",
                "renameat2",
                "fchmodat",
                "ftruncate",
                "fsync",
                "fdatasync",
                "umask",
            ]);
        }
        "threads" => {
            allow_names(&["tgkill", "tkill", "membarrier"]);
            if let Some(nr) = syscall_number(arch, "clone3") {
                out.push(PolicyRule {
                    action: SeccompAction::Errno(38),
                    syscall: nr,
                    syscall_name: "clone3".to_string(),
                    predicate: None,
                    origin: origin.clone(),
                });
            }
            if let Some(nr) = syscall_number(arch, "clone") {
                out.push(PolicyRule {
                    action: SeccompAction::Allow,
                    syscall: nr,
                    syscall_name: "clone".to_string(),
                    predicate: Some(safe_clone_predicate()),
                    origin: origin.clone(),
                });
            }
        }
        "net_tcp_server" => {
            allow_names(&[
                "socket",
                "bind",
                "listen",
                "accept",
                "accept4",
                "getsockname",
                "getpeername",
                "setsockopt",
                "getsockopt",
                "sendto",
                "recvfrom",
                "sendmsg",
                "recvmsg",
                "shutdown",
                "select",
                "pselect6",
            ]);
        }
        "net_tcp_client" => {
            allow_names(&[
                "socket",
                "connect",
                "getsockname",
                "getpeername",
                "setsockopt",
                "getsockopt",
                "sendto",
                "recvfrom",
                "sendmsg",
                "recvmsg",
                "shutdown",
            ]);
        }
        "safe_tty" => {
            if let Some(nr) = syscall_number(arch, "ioctl") {
                // TCGETS | TIOCGWINSZ | FIONBIO
                let pred = ArgExpr::Or(
                    Box::new(ArgExpr::Or(
                        Box::new(ArgExpr::Cmp(ArgCmp {
                            arg: 1,
                            op: CmpOp::Eq,
                            value: 0x5401,
                        })),
                        Box::new(ArgExpr::Cmp(ArgCmp {
                            arg: 1,
                            op: CmpOp::Eq,
                            value: 0x5413,
                        })),
                    )),
                    Box::new(ArgExpr::Cmp(ArgCmp {
                        arg: 1,
                        op: CmpOp::Eq,
                        value: 0x5421,
                    })),
                );
                out.push(PolicyRule {
                    action: SeccompAction::Allow,
                    syscall: nr,
                    syscall_name: "ioctl".to_string(),
                    predicate: Some(pred),
                    origin,
                });
            }
        }
        "safe_prctl" => {
            if let Some(nr) = syscall_number(arch, "prctl") {
                // PR_SET_NAME (15) | PR_GET_NAME (16) | PR_SET_NO_NEW_PRIVS (38)
                let pred = ArgExpr::Or(
                    Box::new(ArgExpr::Or(
                        Box::new(ArgExpr::Cmp(ArgCmp {
                            arg: 0,
                            op: CmpOp::Eq,
                            value: 15,
                        })),
                        Box::new(ArgExpr::Cmp(ArgCmp {
                            arg: 0,
                            op: CmpOp::Eq,
                            value: 16,
                        })),
                    )),
                    Box::new(ArgExpr::Cmp(ArgCmp {
                        arg: 0,
                        op: CmpOp::Eq,
                        value: 38,
                    })),
                );
                out.push(PolicyRule {
                    action: SeccompAction::Allow,
                    syscall: nr,
                    syscall_name: "prctl".to_string(),
                    predicate: Some(pred),
                    origin,
                });
            }
        }
        "process_exec" => {
            allow_names(&["execve", "wait4", "waitid", "getrusage", "vfork"]);
        }
        _ => return None,
    }
    Some(out)
}
