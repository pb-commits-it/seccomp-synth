#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};

use seccomp_synth::audit::audit_policy;
use seccomp_synth::codegen::compile_bpf;
use seccomp_synth::dsl::parse_caps;
use seccomp_synth::format::encode_raw_bpf;
use seccomp_synth::linux_exec::install_seccomp_filter;
use seccomp_synth::SockFilter;

const HARDENED_ESCAPE_CAPS: &str = r#"
policy "escape-test" {
    arch = x86_64;
    default_action = errno(EPERM);
    use capability base_runtime;
    use capability stdio;
    use capability threads;
    use capability safe_tty;
    use capability safe_prctl;
}
"#;

const HARDENED_WORKLOAD_CAPS: &str = r#"
policy "workload-test" {
    arch = x86_64;
    default_action = errno(ENOSYS);
    use capability base_runtime;
    use capability stdio;
    use capability read_files;
    use capability threads;
    use capability net_tcp_server;
    use capability safe_tty;
    use capability safe_prctl;
    use capability process_exec;
    allow syscall getdents, close_range, socketpair, getrlimit, getresuid, getresgid;
}
"#;

#[derive(Debug, PartialEq, Eq)]
enum ChildOutcome {
    Exited(i32),
    Signaled(i32),
}

fn run_in_forked_sandbox(insns: &[SockFilter], probe: fn() -> i32) -> ChildOutcome {
    // SAFETY: Child executes only async-signal-safe syscalls and exits via `_exit`.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        if install_seccomp_filter(insns).is_err() {
            unsafe { libc::_exit(99) };
        }
        let code = probe();
        unsafe { libc::_exit(code) };
    }
    let mut status: libc::c_int = 0;
    let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(waited, pid, "waitpid failed");
    if libc::WIFEXITED(status) {
        ChildOutcome::Exited(libc::WEXITSTATUS(status))
    } else if libc::WIFSIGNALED(status) {
        ChildOutcome::Signaled(libc::WTERMSIG(status))
    } else {
        panic!("unexpected waitpid status: {status}");
    }
}

fn last_errno() -> i32 {
    unsafe { *libc::__errno_location() }
}

fn expect_errno(ret: libc::c_long, expected: i32) -> i32 {
    if ret == -1 && last_errno() == expected {
        0
    } else {
        10 + last_errno().clamp(1, 200)
    }
}

#[test]
fn live_kernel_blocks_all_escape_vectors_and_enforces_clone3_fallback() {
    let ast = parse_caps(HARDENED_ESCAPE_CAPS).unwrap();
    let report = audit_policy(&ast).unwrap();
    assert!(
        report.findings.is_empty(),
        "policy must pass audit cleanly: {:?}",
        report.findings
    );
    let insns = compile_bpf(&ast).unwrap();

    // 1. ptrace -> EPERM
    assert_eq!(
        run_in_forked_sandbox(&insns, || {
            let r = unsafe { libc::syscall(libc::SYS_ptrace, 0i64, 0i64, 0i64, 0i64) };
            expect_errno(r, libc::EPERM)
        }),
        ChildOutcome::Exited(0)
    );
    // 2. mount -> EPERM
    assert_eq!(
        run_in_forked_sandbox(&insns, || {
            let r = unsafe { libc::syscall(libc::SYS_mount, 0i64, 0i64, 0i64, 0i64, 0i64) };
            expect_errno(r, libc::EPERM)
        }),
        ChildOutcome::Exited(0)
    );
    // 3. bpf -> EPERM
    assert_eq!(
        run_in_forked_sandbox(&insns, || {
            let r = unsafe { libc::syscall(libc::SYS_bpf, 0i64, 0i64, 0i64) };
            expect_errno(r, libc::EPERM)
        }),
        ChildOutcome::Exited(0)
    );
    // 4. io_uring_setup -> EPERM
    assert_eq!(
        run_in_forked_sandbox(&insns, || {
            let mut params = [0u8; 120];
            let r = unsafe { libc::syscall(425, 8i64, params.as_mut_ptr()) };
            expect_errno(r, libc::EPERM)
        }),
        ChildOutcome::Exited(0)
    );
    // 5. userfaultfd -> EPERM
    assert_eq!(
        run_in_forked_sandbox(&insns, || {
            let r = unsafe { libc::syscall(libc::SYS_userfaultfd, 0i64) };
            expect_errno(r, libc::EPERM)
        }),
        ChildOutcome::Exited(0)
    );
    // 6. clone3 -> ENOSYS (forces glibc fallback to clone(2) where flags are inspectable)
    assert_eq!(
        run_in_forked_sandbox(&insns, || {
            let mut cl_args = [0u8; 88];
            let r = unsafe { libc::syscall(435, cl_args.as_mut_ptr(), 88usize) };
            expect_errno(r, libc::ENOSYS)
        }),
        ChildOutcome::Exited(0)
    );
    // 7. clone(CLONE_NEWUSER | SIGCHLD) -> EPERM
    assert_eq!(
        run_in_forked_sandbox(&insns, || {
            let flags = (libc::CLONE_NEWUSER | libc::SIGCHLD) as u64;
            let r = unsafe { libc::syscall(libc::SYS_clone, flags, 0u64, 0u64, 0u64, 0u64) };
            expect_errno(r, libc::EPERM)
        }),
        ChildOutcome::Exited(0)
    );
    // 8. unshare(CLONE_NEWUSER) -> EPERM
    assert_eq!(
        run_in_forked_sandbox(&insns, || {
            let r = unsafe { libc::syscall(libc::SYS_unshare, libc::CLONE_NEWUSER as u64) };
            expect_errno(r, libc::EPERM)
        }),
        ChildOutcome::Exited(0)
    );
    // 9. ioctl(TIOCSTI) and 32-bit high-word truncation 0x1_0000_5412 -> EPERM
    assert_eq!(
        run_in_forked_sandbox(&insns, || {
            let mut c = b'x';
            let r1 = unsafe { libc::syscall(libc::SYS_ioctl, 0i64, 0x5412u64, &mut c as *mut u8) };
            if expect_errno(r1, libc::EPERM) != 0 {
                return 1;
            }
            let r2 = unsafe {
                libc::syscall(libc::SYS_ioctl, 0i64, 0x1_0000_5412u64, &mut c as *mut u8)
            };
            expect_errno(r2, libc::EPERM)
        }),
        ChildOutcome::Exited(0)
    );
    // 10. mmap/mprotect W^X: PROT_WRITE|PROT_EXEC -> EPERM; PROT_READ|PROT_WRITE succeeds
    assert_eq!(
        run_in_forked_sandbox(&insns, || {
            let wx = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_WRITE | libc::PROT_EXEC,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if wx != libc::MAP_FAILED || last_errno() != libc::EPERM {
                return 2;
            }
            let rw = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if rw == libc::MAP_FAILED {
                return 3;
            }
            let mp = unsafe { libc::mprotect(rw, 4096, libc::PROT_WRITE | libc::PROT_EXEC) };
            let rc = expect_errno(mp as libc::c_long, libc::EPERM);
            unsafe { libc::munmap(rw, 4096) };
            rc
        }),
        ChildOutcome::Exited(0)
    );
    // 11. __X32_SYSCALL_BIT -> hardwired SECCOMP_RET_KILL_PROCESS (SIGSYS)
    assert_eq!(
        run_in_forked_sandbox(&insns, || {
            let _ = unsafe { libc::syscall(0x4000_0000 | libc::SYS_getpid) };
            1
        }),
        ChildOutcome::Signaled(libc::SIGSYS)
    );
}

#[test]
fn live_seccomp_exec_runs_python3_threads_and_loopback_http_server() {
    let ast = parse_caps(HARDENED_WORKLOAD_CAPS).unwrap();
    let report = audit_policy(&ast).unwrap();
    assert!(
        report.findings.is_empty(),
        "workload policy must pass audit: {:?}",
        report.findings
    );
    let raw = encode_raw_bpf(&compile_bpf(&ast).unwrap()).unwrap();

    let tmp = std::env::temp_dir().join(format!("seccomp-synth-exec-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let bpf_path = tmp.join("workload.bpf");
    std::fs::write(&bpf_path, &raw).unwrap();
    let cli = env!("CARGO_BIN_EXE_seccomp-synth");

    // Workload A: Python3 + real threading (exercises clone3 -> ENOSYS -> clone(2) fallback)
    let py = Command::new(cli)
        .args([
            "exec",
            bpf_path.to_str().unwrap(),
            "--",
            "python3",
            "-c",
            "import json, threading; r=[]; t=threading.Thread(target=lambda: r.append(sum(range(100)))); t.start(); t.join(); print(json.dumps({'ok': True, 'sum': r[0]}))",
        ])
        .output()
        .expect("exec python3");
    assert!(
        py.status.success(),
        "python3 under seccomp failed: stdout={} stderr={}",
        String::from_utf8_lossy(&py.stdout),
        String::from_utf8_lossy(&py.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&py.stdout).trim(),
        r#"{"ok": true, "sum": 4950}"#
    );

    // Workload B: Loopback 127.0.0.1:0 static HTTP server under live seccomp(2)
    let srv_code = "import http.server, socketserver\nclass H(http.server.BaseHTTPRequestHandler):\n def do_GET(self):\n  b=b'seccomp-ok'; self.send_response(200); self.send_header('Content-Length',str(len(b))); self.end_headers(); self.wfile.write(b)\n def log_message(self,*a): pass\nwith socketserver.TCPServer(('127.0.0.1',0),H) as s:\n print(s.server_address[1],flush=True); s.handle_request()\n";
    let mut child = Command::new(cli)
        .args([
            "exec",
            bpf_path.to_str().unwrap(),
            "--",
            "python3",
            "-c",
            srv_code,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sandboxed HTTP server");

    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut port_line = String::new();
    reader
        .read_line(&mut port_line)
        .expect("read ephemeral port");
    let port: u16 = port_line.trim().parse().expect("valid loopback port");

    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect loopback HTTP");
    stream
        .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();
    assert!(
        resp.contains("200 OK") && resp.ends_with("seccomp-ok"),
        "unexpected HTTP: {resp}"
    );
    assert!(child.wait().expect("wait HTTP child").success());
    let _ = std::fs::remove_dir_all(&tmp);
}
