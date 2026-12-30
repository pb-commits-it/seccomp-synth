//! Linux kernel `prctl(PR_SET_NO_NEW_PRIVS)` + `seccomp(SECCOMP_SET_MODE_FILTER)` installer.

use std::ffi::{OsStr, OsString};
use std::io;

use thiserror::Error;

use crate::vm::{verify_cbpf, VerifyError};
use crate::SockFilter;

/// Errors returned while installing a `seccomp-bpf` filter or executing a sandboxed command.
#[derive(Debug, Error)]
pub enum ExecError {
    /// Filter failed pure-Rust `verify_cbpf` preflight before any kernel call.
    #[error("cBPF verification failed before kernel install: {0}")]
    Verify(#[from] VerifyError),
    /// `prctl(PR_SET_NO_NEW_PRIVS, 1)` failed.
    #[error("prctl(PR_SET_NO_NEW_PRIVS, 1) failed: {0}")]
    Prctl(io::Error),
    /// `seccomp(SECCOMP_SET_MODE_FILTER)` failed.
    #[error("seccomp(SECCOMP_SET_MODE_FILTER) failed: {0}")]
    Seccomp(io::Error),
    /// `execvp` failed after installing the filter.
    #[error("failed to exec target command: {0}")]
    Exec(io::Error),
    /// Live kernel seccomp enforcement is only supported on Linux.
    #[error("live seccomp(2) execution is only supported on Linux")]
    UnsupportedPlatform,
}

/// Verifies `insns` and installs the `sock_filter` program into the current Linux thread via
/// `PR_SET_NO_NEW_PRIVS` + `SECCOMP_SET_MODE_FILTER`.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn install_seccomp_filter(insns: &[SockFilter]) -> Result<(), ExecError> {
    const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;

    verify_cbpf(insns)?;
    let len = u16::try_from(insns.len()).map_err(|_| {
        ExecError::Verify(VerifyError::ExceedsMaxInsns {
            len: insns.len(),
            max: crate::BPF_MAXINSNS,
        })
    })?;

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    // SAFETY: `PR_SET_NO_NEW_PRIVS` with arg2=1 requires no pointer arguments and is
    // strictly monotonic for the calling thread; variadic args passed as explicit `c_ulong`.
    let pr = unsafe {
        libc::prctl(
            libc::PR_SET_NO_NEW_PRIVS,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if pr != 0 {
        return Err(ExecError::Prctl(io::Error::last_os_error()));
    }

    let prog = SockFprog {
        len,
        filter: insns.as_ptr(),
    };
    // SAFETY: `prog.filter` points to `insns` of length `prog.len` (verified <= 4096) and
    // remains alive for the synchronous duration of the `SYS_seccomp` kernel copy.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            0usize,
            &prog as *const SockFprog,
        )
    };
    if rc != 0 {
        return Err(ExecError::Seccomp(io::Error::last_os_error()));
    }
    Ok(())
}

/// Stub on non-Linux platforms returning [`ExecError::UnsupportedPlatform`].
#[cfg(not(target_os = "linux"))]
pub fn install_seccomp_filter(insns: &[SockFilter]) -> Result<(), ExecError> {
    verify_cbpf(insns)?;
    Err(ExecError::UnsupportedPlatform)
}

/// Installs `insns` into the current process and replaces it with `program args...`.
///
/// Note: on Linux, once installed, the filter governs the subsequent `execve(2)` call itself,
/// so runnable policies must permit `execve` (or be installed after startup in-process).
#[cfg(target_os = "linux")]
pub fn exec_under_filter(
    insns: &[SockFilter],
    program: &OsStr,
    args: &[OsString],
) -> Result<(), ExecError> {
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    install_seccomp_filter(insns)?;
    let err = Command::new(program).args(args).exec();
    Err(ExecError::Exec(err))
}

/// Stub on non-Linux platforms returning [`ExecError::UnsupportedPlatform`].
#[cfg(not(target_os = "linux"))]
pub fn exec_under_filter(
    insns: &[SockFilter],
    _program: &OsStr,
    _args: &[OsString],
) -> Result<(), ExecError> {
    verify_cbpf(insns)?;
    Err(ExecError::UnsupportedPlatform)
}
