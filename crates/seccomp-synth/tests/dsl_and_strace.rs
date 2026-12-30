use std::io::Cursor;

use seccomp_synth::arch::{all_syscalls, flag_value, syscall_name, syscall_number, Arch};
use seccomp_synth::dsl::{parse_caps, ArgCmp, ArgExpr, CmpOp, SeccompAction};
use seccomp_synth::trace_ingest::{learn_from_trace, LearnOptions};

const PYTHON3_STRACE_FIXTURE: &str = r#"
3308760 execve("/usr/bin/python3", ["python3", "-c", "print(1)"], 0x7fff /* 49 vars */) = 0
3308760 brk(NULL)                       = 0x2ab58000
3308760 mmap(NULL, 8192, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) = 0x779403be9000
3308760 openat(AT_FDCWD, "/etc/ld.so.cache", O_RDONLY|O_CLOEXEC) = 3
3308760 fstat(3, {st_mode=S_IFREG|0644, st_size=68584, ...}) = 0
3308760 mmap(NULL, 68584, PROT_READ, MAP_PRIVATE, 3, 0) = 0x779403bd8000
3308760 close(3)                        = 0
3308760 read(3, "\177ELF...", 832)      = 832
3308760 mmap(0x779403aff000, 520192, PROT_READ|PROT_EXEC, MAP_PRIVATE|MAP_FIXED, 3, 0x10000) = 0x779403aff000
3308760 mprotect(0x779403bd6000, 4096, PROT_READ) = 0
3308760 newfstatat(AT_FDCWD, "/usr/lib/python3.12", {st_mode=S_IFDIR|0755}, 0) = 0
3308760 ioctl(1, TCGETS, 0x7fff1234)    = 0
3308760 ioctl(1, TIOCGWINSZ, 0x7fff1234) = 0
3308760 prctl(PR_SET_NAME, "python3")   = 0
3308760 clone3({flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD, ...}, 88) = 3308761
[pid 3308760] futex(0x7fff0000, FUTEX_WAIT_BITSET_PRIVATE, 2, NULL <unfinished ...>
[pid 3308761] getpid()                  = 3308760
[pid 3308761] write(1, "1\n", 2)        = 2
[pid 3308760] <... futex resumed>)      = 0
--- SIGCHLD {si_signo=SIGCHLD} ---
[pid 3308761] exit(0)                   = ?
+++ exited with 0 +++
"#;

const NGINX_STRACE_FIXTURE: &str = r#"
[pid 4100] 10:15:01.001234 socket(AF_INET, SOCK_STREAM|SOCK_NONBLOCK, IPPROTO_IP) = 6
[pid 4100] 10:15:01.001300 setsockopt(6, SOL_SOCKET, SO_REUSEADDR, [1], 4) = 0
[pid 4100] 10:15:01.001400 bind(6, {sa_family=AF_INET, sin_port=htons(8080)}, 16) = 0
[pid 4100] 10:15:01.001500 listen(6, 511) = 0
[pid 4100] 10:15:01.001600 epoll_create1(EPOLL_CLOEXEC) = 7
[pid 4100] 10:15:01.001700 epoll_ctl(7, EPOLL_CTL_ADD, 6, {events=EPOLLIN}) = 0
[pid 4100] 10:15:01.001800 epoll_wait(7, [{events=EPOLLIN}], 512, -1) = 1
[pid 4100] 10:15:01.001900 accept4(6, {sa_family=AF_INET}, [16], SOCK_NONBLOCK) = 8
[pid 4100] 10:15:01.002000 recvfrom(8, "GET / HTTP/1.1\r\n", 1024, 0, NULL, NULL) = 16
[pid 4100] 10:15:01.002100 openat(AT_FDCWD, "/srv/www/index.html", O_RDONLY|O_NONBLOCK) = 9
[pid 4100] 10:15:01.002200 pread64(9, "<html>ok</html>", 15, 0) = 15
[pid 4100] 10:15:01.002300 writev(8, [{iov_base="HTTP/1.1 200 OK\r\n", iov_len=17}], 1) = 17
[pid 4100] 10:15:01.002400 close(9)     = 0
[pid 4100] 10:15:01.002500 close(8)     = 0
"#;

const PERF_TRACE_FIXTURE: &str = r#"
     0.000 ( 0.012 ms): worker/9001 openat(dfd: CWD, filename: "/etc/hosts", flags: RDONLY|CLOEXEC) = 3
     0.018 ( 0.004 ms): worker/9001 read(fd: 3, buf: 0x7fff, count: 4096) = 128
     0.024 ( 0.003 ms): worker/9001 close(fd: 3) = 0
     0.030 ( 0.002 ms): worker/9001 exit_group(error_code: 0) = ?
"#;

#[test]
fn linux_68_syscall_tables_cover_x86_64_and_aarch64() {
    assert_eq!(Arch::X86_64.audit_arch(), 0xc000_003e);
    assert_eq!(Arch::Aarch64.audit_arch(), 0xc000_00b7);

    // Core + Linux 6.8 UAPI syscalls (nr 0..=461) on x86_64
    let x86_tbl = all_syscalls(Arch::X86_64);
    assert_eq!(x86_tbl.len(), 373);
    assert_eq!(x86_tbl.last().map(|&(nr, _)| nr), Some(461));
    assert_eq!(syscall_number(Arch::X86_64, "read"), Some(0));
    assert_eq!(syscall_number(Arch::X86_64, "mmap"), Some(9));
    assert_eq!(syscall_number(Arch::X86_64, "ioctl"), Some(16));
    assert_eq!(syscall_number(Arch::X86_64, "clone"), Some(56));
    assert_eq!(syscall_number(Arch::X86_64, "io_uring_setup"), Some(425));
    assert_eq!(syscall_number(Arch::X86_64, "clone3"), Some(435));
    assert_eq!(syscall_number(Arch::X86_64, "lsm_list_modules"), Some(461));
    assert_eq!(syscall_name(Arch::X86_64, 425), Some("io_uring_setup"));

    // Core + Linux 6.8 UAPI syscalls (nr 0..=461) on aarch64
    let arm_tbl = all_syscalls(Arch::Aarch64);
    assert_eq!(arm_tbl.len(), 317);
    assert_eq!(arm_tbl.last().map(|&(nr, _)| nr), Some(461));
    assert_eq!(syscall_number(Arch::Aarch64, "ioctl"), Some(29));
    assert_eq!(syscall_number(Arch::Aarch64, "openat"), Some(56));
    assert_eq!(syscall_number(Arch::Aarch64, "read"), Some(63));
    assert_eq!(syscall_number(Arch::Aarch64, "newfstatat"), Some(79));
    assert_eq!(syscall_number(Arch::Aarch64, "fstat"), Some(80));
    assert_eq!(syscall_number(Arch::Aarch64, "clone"), Some(220));
    assert_eq!(syscall_number(Arch::Aarch64, "mmap"), Some(222));
    assert_eq!(syscall_number(Arch::Aarch64, "io_uring_setup"), Some(425));
    assert_eq!(syscall_number(Arch::Aarch64, "clone3"), Some(435));
    assert_eq!(syscall_number(Arch::Aarch64, "lsm_list_modules"), Some(461));
    assert_eq!(syscall_name(Arch::Aarch64, 222), Some("mmap"));

    // Arch-aware flag constants (O_DIRECTORY / O_NOFOLLOW differ on x86_64 vs aarch64)
    assert_eq!(flag_value(Arch::X86_64, "PROT_WRITE"), Some(0x2));
    assert_eq!(flag_value(Arch::X86_64, "PROT_EXEC"), Some(0x4));
    assert_eq!(flag_value(Arch::X86_64, "CLONE_NEWUSER"), Some(0x1000_0000));
    assert_eq!(flag_value(Arch::X86_64, "TIOCSTI"), Some(0x5412));
    assert_eq!(flag_value(Arch::X86_64, "O_DIRECTORY"), Some(0o200_000));
    assert_eq!(flag_value(Arch::Aarch64, "O_DIRECTORY"), Some(0o40_000));
    assert_eq!(flag_value(Arch::X86_64, "O_NOFOLLOW"), Some(0o400_000));
    assert_eq!(flag_value(Arch::Aarch64, "O_NOFOLLOW"), Some(0o100_000));
}

#[test]
fn caps_parser_round_trips_capabilities_and_64bit_predicates() {
    let src = r#"
        policy "worker" {
            arch = x86_64;
            default_action = errno(ENOSYS);

            use capability base_runtime;
            use capability stdio;

            allow syscall mmap where (arg2 & PROT_WRITE) == 0 || (arg2 & PROT_EXEC) == 0;
            allow syscall ioctl where arg1 == TCGETS || arg1 == 0x5413;
            deny syscall read where arg2 > 0x100000000;
            weight syscall read = 42;
        }
    "#;

    let ast = parse_caps(src).expect("valid .caps policy");
    assert_eq!(ast.name.as_deref(), Some("worker"));
    assert_eq!(ast.arch, Arch::X86_64);
    assert_eq!(ast.default_action, SeccompAction::Errno(38));
    assert_eq!(ast.capabilities, vec!["base_runtime", "stdio"]);
    assert_eq!(ast.rules.len(), 3);
    assert_eq!(
        ast.rules[2].predicate,
        Some(ArgExpr::Cmp(ArgCmp {
            arg: 2,
            op: CmpOp::Gt,
            value: 0x1_0000_0000,
        }))
    );
    assert_eq!(ast.weights.get(&0), Some(&42));

    let rendered = ast.to_caps_string();
    let reparsed = parse_caps(&rendered).expect("round-trip .caps must parse cleanly");
    assert_eq!(ast.arch, reparsed.arch);
    assert_eq!(ast.default_action, reparsed.default_action);
    assert_eq!(ast.capabilities, reparsed.capabilities);
    assert_eq!(ast.rules.len(), reparsed.rules.len());
    assert_eq!(ast.weights, reparsed.weights);
    for (a, b) in ast.rules.iter().zip(reparsed.rules.iter()) {
        assert_eq!(a.action, b.action);
        assert_eq!(a.syscall, b.syscall);
        assert_eq!(a.predicate, b.predicate);
    }

    // Expanded capability bundles include clone3 -> ENOSYS so glibc falls back to clone(2).
    let expanded = ast.expand_capabilities().expect("capabilities expand");
    let clone3_nr = syscall_number(Arch::X86_64, "clone3").unwrap();
    assert!(expanded
        .iter()
        .any(|r| r.syscall == clone3_nr && r.action == SeccompAction::Errno(38)));
}

#[test]
fn strace_and_perf_trace_learn_deterministic_hardened_caps() {
    let py = learn_from_trace(
        Cursor::new(PYTHON3_STRACE_FIXTURE),
        LearnOptions::new(Arch::X86_64).with_name("python3-app"),
    )
    .expect("python3 strace parses");

    assert_eq!(py.parsed_events, 19);
    let futex_nr = syscall_number(Arch::X86_64, "futex").unwrap();
    assert_eq!(py.policy.weights.get(&futex_nr), Some(&1));
    assert_eq!(py.policy.default_action, SeccompAction::Errno(38));

    // clone3 observed -> synthesized policy emits ENOSYS on clone3 and safe clone rule
    let clone3_nr = syscall_number(Arch::X86_64, "clone3").unwrap();
    let clone_nr = syscall_number(Arch::X86_64, "clone").unwrap();
    assert!(py
        .policy
        .rules
        .iter()
        .any(|r| r.syscall == clone3_nr && r.action == SeccompAction::Errno(38)));
    assert!(py.policy.rules.iter().any(|r| r.syscall == clone_nr
        && r.action == SeccompAction::Allow
        && r.predicate.is_some()));

    // mmap observed without W|X -> synthesized W^X predicate
    let mmap_nr = syscall_number(Arch::X86_64, "mmap").unwrap();
    let mmap_rule = py
        .policy
        .rules
        .iter()
        .find(|r| r.syscall == mmap_nr)
        .expect("mmap rule synthesized");
    assert!(mmap_rule.predicate.is_some());

    // Round-trip learned policy through .caps serializer & parser deterministically
    let caps_text = py.policy.to_caps_string();
    let roundtrip = parse_caps(&caps_text).expect("learned .caps parses");
    assert_eq!(roundtrip.to_caps_string(), caps_text);

    // nginx fixture with [pid N] + timestamps
    let nginx = learn_from_trace(
        Cursor::new(NGINX_STRACE_FIXTURE),
        LearnOptions::new(Arch::X86_64).with_name("nginx-worker"),
    )
    .expect("nginx strace parses");
    assert_eq!(nginx.parsed_events, 14);
    let close_nr = syscall_number(Arch::X86_64, "close").unwrap();
    assert_eq!(nginx.policy.weights.get(&close_nr), Some(&2));

    // perf trace fixture
    let perf = learn_from_trace(
        Cursor::new(PERF_TRACE_FIXTURE),
        LearnOptions::new(Arch::Aarch64).with_name("perf-worker"),
    )
    .expect("perf trace parses");
    assert_eq!(perf.parsed_events, 4);
    assert_eq!(perf.policy.arch, Arch::Aarch64);

    // Regression: unnamed numeric syscalls round-trip through to_caps_string numerically.
    let num_ast = parse_caps("arch = x86_64\ndefault_action = errno(EPERM)\nallow syscall 336\n")
        .expect("numeric syscall parses");
    let num_rt = parse_caps(&num_ast.to_caps_string()).expect("numeric syscall round-trips");
    assert_eq!(num_rt.rules[0].syscall, 336);
}

/// Defect 5.1 (Red -> Green): numeric hex/octal and `perf trace` W^X calls must emit W^X warnings
/// while still enforcing `wx_safe_predicate()`.
#[test]
fn numeric_and_perf_wx_emit_warning() {
    let hex_log = "100 mmap(NULL, 4096, 0x6, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) = 0x1000\n\
                   100 mprotect(0x1000, 4096, 07) = 0\n";
    let learned_hex =
        learn_from_trace(Cursor::new(hex_log), LearnOptions::new(Arch::X86_64)).unwrap();
    assert!(
        learned_hex
            .warnings
            .iter()
            .any(|w| w.contains("mmap") && w.contains("W^X")),
        "expected mmap W^X warning on 0x6, got {:?}",
        learned_hex.warnings
    );
    assert!(
        learned_hex
            .warnings
            .iter()
            .any(|w| w.contains("mprotect") && w.contains("W^X")),
        "expected mprotect W^X warning on octal 07, got {:?}",
        learned_hex.warnings
    );
    assert!(!learned_hex.audit_report.has_errors());

    let perf_wx = "     0.010 ( 0.004 ms): jit/1234 mmap(addr: 0, len: 4096, prot: READ|WRITE|EXEC, flags: PRIVATE|ANONYMOUS, fd: -1, off: 0) = 0x7000\n";
    let learned_perf =
        learn_from_trace(Cursor::new(perf_wx), LearnOptions::new(Arch::X86_64)).unwrap();
    assert!(
        learned_perf
            .warnings
            .iter()
            .any(|w| w.contains("mmap") && w.contains("W^X")),
        "expected perf trace W^X warning on READ|WRITE|EXEC, got {:?}",
        learned_perf.warnings
    );
}

/// Defect 5.2 / Probe C (Red -> Green): balanced disjunction + `MAX_LEARNED_DISJUNCTS = 128` cap.
#[test]
fn reparse_25_distinct_ioctl_cmds() {
    use seccomp_synth::trace_ingest::MAX_LEARNED_DISJUNCTS;
    assert_eq!(MAX_LEARNED_DISJUNCTS, 128);

    // 25 distinct ioctl commands -> must synthesize balanced tree and re-parse cleanly!
    let mut log25 = String::new();
    for i in 0..25u64 {
        log25.push_str(&format!(
            "100 ioctl(3</dev/tty0>, {:#x}, 0x7fff) = 0 <0.000012>\n",
            0x6100 + i
        ));
    }
    let learned25 = learn_from_trace(Cursor::new(log25), LearnOptions::new(Arch::X86_64)).unwrap();
    let caps25 = learned25.policy.to_caps_string();
    let reparsed25 = parse_caps(&caps25).expect("25-command ioctl .caps must re-parse cleanly");
    assert_eq!(reparsed25.rules.len(), 1);
    assert!(!learned25.audit_report.has_errors());

    // 128 distinct ioctl commands -> still within MAX_LEARNED_DISJUNCTS, re-parses cleanly!
    let mut log128 = String::new();
    for i in 0..128u64 {
        log128.push_str(&format!("100 ioctl(3, {:#x}, 0) = 0\n", 0x6200 + i));
    }
    let learned128 =
        learn_from_trace(Cursor::new(log128), LearnOptions::new(Arch::X86_64)).unwrap();
    assert!(learned128
        .policy
        .rules
        .iter()
        .any(|r| r.syscall_name == "ioctl"));
    parse_caps(&learned128.policy.to_caps_string()).expect("128-command ioctl .caps re-parses");

    // 129 distinct ioctl commands -> exceeds MAX_LEARNED_DISJUNCTS, fails closed by omitting ioctl with warning!
    let mut log129 = String::new();
    for i in 0..129u64 {
        log129.push_str(&format!("100 ioctl(3, {:#x}, 0) = 0\n", 0x6200 + i));
    }
    let learned129 =
        learn_from_trace(Cursor::new(log129), LearnOptions::new(Arch::X86_64)).unwrap();
    assert!(
        !learned129
            .policy
            .rules
            .iter()
            .any(|r| r.syscall_name == "ioctl"),
        "129 distinct ioctl commands must fail closed by omitting ioctl"
    );
    assert!(learned129
        .warnings
        .iter()
        .any(|w| w.contains("ioctl") && w.contains("128")));
}

#[test]
fn auditd_seccomp_log_only_and_syscall_a0_a3() {
    use seccomp_synth::dsl::safe_clone_predicate;
    use seccomp_synth::trace_ingest::{learn_from_traces, TraceError};

    // Verify upgraded Moby clone namespace mask (0x7E02_0000).
    assert_eq!(
        safe_clone_predicate(),
        ArgExpr::MaskedEq {
            arg: 0,
            mask: 0x7E02_0000,
            value: 0,
        }
    );

    // Permissive default_action rejected upfront!
    let bad_opts = LearnOptions::new(Arch::X86_64).with_default_action(SeccompAction::Allow);
    assert!(matches!(
        learn_from_trace(Cursor::new("100 read(0, \"x\", 1) = 1\n"), bad_opts),
        Err(TraceError::PermissiveDefaultAction { .. })
    ));

    // auditd SYSCALL (a0..a3 hex) + SECCOMP (learn ONLY code=0x7ffc0000, ignore KILL/ERRNO,
    // fail-closed on ioctl/prctl/socket seen ONLY in SECCOMP with zero register args!).
    let auditd_log = r#"
type=SYSCALL msg=audit(1700000000.001:1): arch=c000003e syscall=0 success=yes exit=16 a0=3 a1=7fff a2=1000 a3=0 comm="app"
type=SYSCALL msg=audit(1700000000.002:2): arch=c000003e syscall=9 success=yes exit=4096 a0=0 a1=1000 a2=7 a3=22 comm="app"
type=SYSCALL msg=audit(1700000000.003:3): arch=c000003e syscall=16 success=yes exit=0 a0=1 a1=5401 a2=7fff a3=0 comm="app"
type=SYSCALL msg=audit(1700000000.004:4): arch=c000003e syscall=41 success=yes exit=4 a0=2 a1=1 a2=0 a3=0 comm="app"
type=SYSCALL msg=audit(1700000000.005:5): arch=c000003e syscall=41 success=yes exit=5 a0=11 a1=3 a2=0 a3=0 comm="app"
type=SYSCALL msg=audit(1700000000.006:6): arch=c00000b7 syscall=63 success=yes exit=1 a0=0 a1=0 a2=1 a3=0 comm="wrong-arch"
type=SECCOMP msg=audit(1700000000.007:7): auid=1000 uid=1000 arch=c000003e syscall=39 compat=0 ip=0x7fff code=0x7ffc0000
type=SECCOMP msg=audit(1700000000.008:8): auid=1000 uid=1000 arch=c000003e syscall=101 compat=0 ip=0x7fff code=0x80000000
type=SECCOMP msg=audit(1700000000.009:9): auid=1000 uid=1000 arch=c000003e syscall=157 compat=0 ip=0x7fff code=0x7ffc0000
"#;
    let learned =
        learn_from_trace(Cursor::new(auditd_log), LearnOptions::new(Arch::X86_64)).unwrap();
    // read(0), mmap(9), ioctl(16, TCGETS), socket(41, AF_INET only; AF_PACKET=0x11 excluded!), getpid(39) learned.
    assert!(learned
        .policy
        .rules
        .iter()
        .any(|r| r.syscall_name == "read"));
    assert!(learned
        .policy
        .rules
        .iter()
        .any(|r| r.syscall_name == "getpid"));
    assert!(learned
        .policy
        .rules
        .iter()
        .any(|r| r.syscall_name == "ioctl"));
    // socket only allows AF_INET (2), NOT AF_PACKET (17)!
    let sock_rule = learned
        .policy
        .rules
        .iter()
        .find(|r| r.syscall_name == "socket")
        .expect("safe AF_INET socket synthesized");
    assert_eq!(
        sock_rule.predicate,
        Some(ArgExpr::Cmp(ArgCmp {
            arg: 0,
            op: CmpOp::Eq,
            value: 2
        }))
    );
    // ptrace (code=0x80000000) ignored; prctl (157) seen ONLY via SECCOMP (no args) -> omitted fail-closed!
    assert!(!learned
        .policy
        .rules
        .iter()
        .any(|r| r.syscall_name == "ptrace"));
    assert!(!learned
        .policy
        .rules
        .iter()
        .any(|r| r.syscall_name == "prctl"));
    assert!(learned.warnings.iter().any(|w| w.contains("W^X")));
    assert!(learned
        .warnings
        .iter()
        .any(|w| w.contains("AF_PACKET") || w.contains("socket")));
    assert!(learned.warnings.iter().any(|w| w.contains("SECCOMP")));
    assert!(!learned.audit_report.has_errors());

    // Multi-trace merge: separate streams with same PID 100 must NOT mis-stitch unfinished calls!
    let stream_a = "100 read(3, <unfinished ...>\n100 write(1, \"ok\", 2) = 2\n";
    let stream_b = "100 <... ioctl resumed>, 0x7fff) = 0\n100 close(3) = 0\n";
    let merged = learn_from_traces(
        [Cursor::new(stream_a), Cursor::new(stream_b)],
        LearnOptions::new(Arch::X86_64),
    )
    .unwrap();
    assert!(merged.policy.rules.iter().any(|r| r.syscall_name == "read"));
    assert!(merged
        .policy
        .rules
        .iter()
        .any(|r| r.syscall_name == "write"));
    assert!(merged
        .policy
        .rules
        .iter()
        .any(|r| r.syscall_name == "close"));
    assert!(!merged
        .policy
        .rules
        .iter()
        .any(|r| r.syscall_name == "ioctl"));
}

#[test]
fn bundle_compression_action_checked() {
    use seccomp_synth::ir::normalize_policy;

    // A trace containing all syscalls of `safe_tty` (TCGETS, TIOCGWINSZ, FIONBIO) and `threads`
    // (tgkill, tkill, membarrier, clone3 -> ENOSYS + clone safe mask).
    let log = r#"
100 ioctl(1, TCGETS, 0x7fff) = 0
100 ioctl(1, TIOCGWINSZ, 0x7fff) = 0
100 ioctl(1, FIONBIO, 0x7fff) = 0
100 tgkill(100, 100, 0) = 0
100 tkill(100, 0) = 0
100 membarrier(0, 0) = 0
100 clone3({flags=CLONE_THREAD}, 88) = 101
100 read(0, "a", 1) = 1
"#;
    let raw = learn_from_trace(Cursor::new(log), LearnOptions::new(Arch::X86_64)).unwrap();
    let comp = learn_from_trace(
        Cursor::new(log),
        LearnOptions::new(Arch::X86_64).with_compress_bundles(true),
    )
    .unwrap();

    assert!(comp.policy.capabilities.contains(&"safe_tty".to_string()));
    assert!(comp.policy.capabilities.contains(&"threads".to_string()));
    assert!(
        comp.policy.rules.len() < raw.policy.rules.len(),
        "bundle compression should shrink explicit rules"
    );
    // Compression MUST be 100% lossless (identical CanonicalPolicy semantics!).
    let raw_canon = normalize_policy(&raw.policy).unwrap();
    let comp_canon = normalize_policy(&comp.policy).unwrap();
    assert!(
        comp_canon.semantic_eq(&raw_canon),
        "bundle compression altered policy semantics!"
    );
    assert!(!comp.audit_report.has_errors());
}

/// Regression: traced program I/O buffers containing auditd or perf-trace-shaped strings must
/// never hijack line classification or inject syscalls, and auditd records lacking `arch=` must
/// fail closed with a counted warning.
#[test]
fn rejects_injected_auditd_and_perf_payloads_in_strace_buffers_and_missing_arch() {
    // 1. Exact 4-line strace buffer-injection payload attempting to inject `keyctl` (250) and
    //    `add_key` (248) while suppressing `write`.
    let auditd_injection = r#"100 read(3, "ok", 2) = 2
100 write(1, "log: type=SYSCALL syscall=250 a0=1 ", 34) = 34
100 write(1, "x type=SYSCALL arch=c000003e syscall=248 ", 40) = 40
100 exit_group(0) = ?
"#;
    let res = learn_from_trace(
        Cursor::new(auditd_injection),
        LearnOptions::new(Arch::X86_64),
    )
    .unwrap();
    let names: Vec<&str> = res
        .policy
        .rules
        .iter()
        .map(|r| r.syscall_name.as_str())
        .collect();
    assert!(
        names.contains(&"read") && names.contains(&"write") && names.contains(&"exit_group"),
        "expected read/write/exit_group to be preserved, got {names:?}"
    );
    assert!(
        !names.contains(&"keyctl") && !names.contains(&"add_key"),
        "injected auditd payload inside write() buffer must not be learned: {names:?}"
    );
    assert_eq!(res.parsed_events, 4);

    // 2. SECCOMP auditd payload and perf-trace-shaped payloads inside write() buffers.
    let mixed_injection = concat!(
        "100 write(1, \"x type=SECCOMP arch=c000003e syscall=250 code=0x7ffc0000 \", 60) = 60\n",
        "100 write(1, \"a (0.1 ms): x/1 add_key(1) \", 27) = 27\n",
        "1234.567890 write(1, \"a (0.1 ms): x/1 request_key(1) \", 31) = 31\n",
        "100 12:34:56.789 read(3, \"0.010 ( 0.002 ms): spoof/1 personality(0) \", 42) = 42\n",
    );
    let res2 = learn_from_trace(
        Cursor::new(mixed_injection),
        LearnOptions::new(Arch::X86_64),
    )
    .unwrap();
    let names2: Vec<&str> = res2
        .policy
        .rules
        .iter()
        .map(|r| r.syscall_name.as_str())
        .collect();
    assert_eq!(names2, vec!["read", "write"]);
    assert_eq!(res2.parsed_events, 4);

    // 3. Valid `node=<name> type=SYSCALL` prefix is accepted; auditd records missing `arch=`
    //    (or missing `code=` for SECCOMP) are rejected fail-closed with a counted warning.
    let auditd_strict = concat!(
        "node=worker-01 type=SYSCALL msg=audit(1700000000.001:1): arch=c000003e syscall=0 a0=3 a1=7fff a2=100 a3=0 comm=\"app\"\n",
        "node=worker-01 type=SECCOMP msg=audit(1700000000.002:2): arch=c000003e syscall=39 code=0x7ffc0000\n",
        "type=SYSCALL msg=audit(1700000000.003:3): syscall=250 a0=1\n",
        "type=SECCOMP msg=audit(1700000000.004:4): syscall=248 code=0x7ffc0000\n",
        "type=SECCOMP msg=audit(1700000000.005:5): arch=c000003e syscall=249\n",
        "type=SYSCALL msg=audit(1700000000.006:6): arch=c000003e syscall=1 a0=1 a1=7fff a2=4 a3=0 comm=\"x syscall=250\"\n",
    );
    let res3 =
        learn_from_trace(Cursor::new(auditd_strict), LearnOptions::new(Arch::X86_64)).unwrap();
    let names3: Vec<&str> = res3
        .policy
        .rules
        .iter()
        .map(|r| r.syscall_name.as_str())
        .collect();
    assert_eq!(names3, vec!["read", "write", "getpid"]);
    assert!(
        !names3.contains(&"keyctl")
            && !names3.contains(&"add_key")
            && !names3.contains(&"request_key"),
        "malformed auditd records missing arch=/code= or quoted comm must not inject syscalls: {names3:?}"
    );
    assert!(
        res3.warnings
            .iter()
            .any(|w| w.contains("3") && w.contains("auditd")),
        "expected counted warning for 3 malformed auditd records, got {:?}",
        res3.warnings
    );
}
