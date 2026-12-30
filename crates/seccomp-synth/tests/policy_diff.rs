use seccomp_synth::arch::{all_syscalls, Arch};
use seccomp_synth::diff::{diff_policies, ChangeKind, DiffError, DiffOptions, MAX_DIFF_CUBE_OPS};
use seccomp_synth::dsl::parse_caps;
use seccomp_synth::oci::{import_oci_json, CapPreset, OciImportOptions};
use seccomp_synth::vm::reference_spec_eval;
use seccomp_synth::SeccompData;

#[test]
fn semantically_equivalent_rewrites_produce_zero_diff() {
    // 1. W^X masked inequality vs De Morgan masked disjunction
    let base1 = parse_caps(
        "arch = x86_64\ndefault_action = errno(EPERM)\nallow syscall mmap where (arg2 & 0x6) != 0x6\n",
    )
    .unwrap();
    let head1 = parse_caps(
        "arch = x86_64\ndefault_action = errno(EPERM)\nallow syscall mmap where (arg2 & 0x2) == 0 || (arg2 & 0x4) == 0\n",
    )
    .unwrap();
    let rep1 = diff_policies(&base1, &head1, DiffOptions::default()).unwrap();
    assert!(
        rep1.syscall_diffs.is_empty(),
        "expected 0 diff, got {:?}",
        rep1.syscall_diffs
    );
    assert!(rep1.default_action_change.is_none());
    assert!(!rep1.has_widening(true));
    assert!(!rep1.soundness_degraded);

    // 2. Ordered deny-then-allow vs constrained allow
    let base2 = parse_caps(
        "arch = x86_64\ndefault_action = errno(EPERM)\ndeny syscall read where arg2 > 4096\nallow syscall read\n",
    )
    .unwrap();
    let head2 = parse_caps(
        "arch = x86_64\ndefault_action = errno(EPERM)\nallow syscall read where arg2 <= 4096\n",
    )
    .unwrap();
    let rep2 = diff_policies(&base2, &head2, DiffOptions::default()).unwrap();
    assert!(rep2.syscall_diffs.is_empty());
    assert!(!rep2.has_widening(true));

    // 3. Capability bundle vs manual expanded rules
    let base3 =
        parse_caps("arch = x86_64\ndefault_action = errno(ENOSYS)\nuse capability safe_tty\n")
            .unwrap();
    let head3 = parse_caps(
        "arch = x86_64\ndefault_action = errno(ENOSYS)\nallow syscall ioctl where arg1 == 0x5401 || arg1 == 0x5413 || arg1 == 0x5421\n",
    )
    .unwrap();
    let rep3 = diff_policies(&base3, &head3, DiffOptions::default()).unwrap();
    assert!(rep3.syscall_diffs.is_empty());
}

#[test]
fn detects_64bit_high_word_and_clone_mask_widenings_with_verified_witnesses() {
    // 1. High-word spoofing widening: arg1 == TCGETS -> (arg1 & 0xffffffff) == TCGETS
    let base = parse_caps(
        "arch = x86_64\ndefault_action = errno(EPERM)\nallow syscall ioctl where arg1 == 0x5401\n",
    )
    .unwrap();
    let head = parse_caps(
        "arch = x86_64\ndefault_action = errno(EPERM)\nallow syscall ioctl where (arg1 & 0xffffffff) == 0x5401\n",
    )
    .unwrap();
    let rep = diff_policies(&base, &head, DiffOptions::default()).unwrap();
    assert!(rep.has_widening(false));
    assert_eq!(rep.syscall_diffs.len(), 1);
    let tr = &rep.syscall_diffs[0].transitions[0];
    assert_eq!(tr.kind, ChangeKind::ExecutionWidened);
    let w = tr.witness_args.expect("verified witness required");
    assert_eq!(w[1] & 0xffff_ffff, 0x5401);
    assert_ne!(w[1] >> 32, 0, "witness must spoof high 32 bits: {w:#x?}");
    let p = SeccompData {
        nr: 16,
        arch: Arch::X86_64.audit_arch(),
        instruction_pointer: 0,
        args: w,
    };
    assert_eq!(
        reference_spec_eval(&base, &p).unwrap(),
        tr.from.to_ret_u32()
    );
    assert_eq!(reference_spec_eval(&head, &p).unwrap(), tr.to.to_ret_u32());

    // 2. Moby clone mask (0x7E02_0000) -> narrower mask (0x7002_0000): witness sets CLONE_NEWCGROUP/UTS/IPC!
    let moby_clone = parse_caps(
        "arch = x86_64\ndefault_action = errno(ENOSYS)\nallow syscall clone where (arg0 & 0x7E020000) == 0\n",
    )
    .unwrap();
    let old_clone = parse_caps(
        "arch = x86_64\ndefault_action = errno(ENOSYS)\nallow syscall clone where (arg0 & 0x70020000) == 0\n",
    )
    .unwrap();
    let rep_clone = diff_policies(&moby_clone, &old_clone, DiffOptions::default()).unwrap();
    assert!(rep_clone.has_widening(false));
    let w_clone = rep_clone.syscall_diffs[0].transitions[0]
        .witness_args
        .expect("verified clone witness");
    assert_ne!(w_clone[0] & 0x0E00_0000, 0);

    // 3. Adding mount alongside unshare(CLONE_NEWUSER) introduces new SEG001 finding!
    let base_seg =
        parse_caps("arch = x86_64\ndefault_action = errno(EPERM)\nallow syscall unshare\n")
            .unwrap();
    let head_seg = parse_caps(
        "arch = x86_64\ndefault_action = errno(EPERM)\nallow syscall unshare\nallow syscall mount\n",
    )
    .unwrap();
    let rep_seg = diff_policies(&base_seg, &head_seg, DiffOptions::default()).unwrap();
    assert!(rep_seg.has_widening(false));
    assert!(rep_seg.has_new_high_or_critical_findings());
    assert!(rep_seg
        .new_audit_findings
        .iter()
        .any(|f| f.rule_id == "SEG001"));
    let sarif: serde_json::Value =
        serde_json::from_str(&rep_seg.to_sarif_json("base.caps", "head.caps").unwrap()).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert!(results.iter().any(|r| r["ruleId"] == "SDIFF001"));
    assert!(results.iter().any(|r| r["ruleId"] == "SEG001"));
}

/// F8 alignment: synthetic Docker-default profile (including Moby `socket(arg0 != 40)` AF_VSOCK
/// restriction and `clone(0x7E02_0000)`) compared against:
/// 1. Hardened `.caps` with safe `socket(AF_INET || AF_INET6)` -> clean tightening (`has_widening == false`)!
/// 2. `.caps` with unconditional `net_tcp_server` (`socket`) -> catches real `AF_VSOCK` widening (`arg0 = 40`)!
#[test]
fn docker_default_to_hardened_tightening_and_af_vsock_widening_f8() {
    let docker_json = r#"{
        "defaultAction": "SCMP_ACT_ERRNO",
        "defaultErrnoRet": 1,
        "architectures": ["SCMP_ARCH_X86_64"],
        "syscalls": [
            {
                "names": [
                    "exit", "exit_group", "brk", "munmap", "mremap", "madvise",
                    "rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "sigaltstack",
                    "getpid", "gettid", "getuid", "geteuid", "getgid", "getegid", "getppid",
                    "clock_gettime", "clock_getres", "gettimeofday", "nanosleep",
                    "clock_nanosleep", "getrandom", "futex", "set_tid_address",
                    "set_robust_list", "rseq", "sched_yield", "sched_getaffinity",
                    "prlimit64", "uname", "sysinfo", "arch_prctl", "restart_syscall",
                    "mmap", "mprotect", "ioctl", "prctl",
                    "read", "write", "readv", "writev", "pread64", "pwrite64", "close",
                    "fstat", "lseek", "dup", "dup2", "dup3", "fcntl", "pipe", "pipe2",
                    "poll", "ppoll", "epoll_create1", "epoll_ctl", "epoll_wait",
                    "epoll_pwait", "eventfd2",
                    "tgkill", "tkill", "membarrier",
                    "bind", "listen", "accept", "accept4", "getsockname", "getpeername",
                    "setsockopt", "getsockopt", "sendto", "recvfrom", "sendmsg",
                    "recvmsg", "shutdown", "select", "pselect6"
                ],
                "action": "SCMP_ACT_ALLOW"
            },
            {
                "names": ["clone3"],
                "action": "SCMP_ACT_ERRNO",
                "errnoRet": 38
            },
            {
                "names": ["clone"],
                "action": "SCMP_ACT_ALLOW",
                "args": [{ "index": 0, "value": 2114060288, "valueTwo": 0, "op": "SCMP_CMP_MASKED_EQ" }]
            },
            {
                "names": ["socket"],
                "action": "SCMP_ACT_ALLOW",
                "args": [{ "index": 0, "value": 40, "op": "SCMP_CMP_NE" }]
            }
        ]
    }"#;
    let mut opts = OciImportOptions::new(Arch::X86_64);
    opts.cap_preset = CapPreset::DockerDefault;
    let docker = import_oci_json(docker_json, &opts).unwrap();

    // 1. Hardened policy with explicit AF_INET/AF_INET6 socket allowlist -> strictly tighter!
    let hardened = parse_caps(
        r#"
        policy "hardened-worker" {
            arch = x86_64;
            default_action = errno(EPERM);
            use capability base_runtime;
            use capability stdio;
            use capability threads;
            use capability safe_tty;
            use capability safe_prctl;
            allow syscall socket where arg0 == AF_INET || arg0 == AF_INET6;
        }
    "#,
    )
    .unwrap();
    let rep_tight = diff_policies(&docker.policy, &hardened, DiffOptions::default()).unwrap();
    assert!(
        !rep_tight.has_widening(false),
        "hardened policy unexpectedly widened Docker profile: {:?}",
        rep_tight.syscall_diffs
    );
    assert!(
        rep_tight
            .resolved_audit_findings
            .iter()
            .any(|f| f.rule_id == "SSA013"),
        "expected resolved SSA013"
    );
    assert!(
        rep_tight
            .resolved_audit_findings
            .iter()
            .any(|f| f.rule_id == "SSA014"),
        "expected resolved SSA014"
    );

    // 2. Policy using unconditional `net_tcp_server` (allows socket(AF_VSOCK=40)) -> real ExecutionWidened!
    let widened_vsock = parse_caps(
        r#"
        policy "uncond-socket" {
            arch = x86_64;
            default_action = errno(EPERM);
            use capability base_runtime;
            use capability stdio;
            use capability threads;
            use capability net_tcp_server;
            use capability safe_tty;
            use capability safe_prctl;
        }
    "#,
    )
    .unwrap();
    let rep_vsock = diff_policies(&docker.policy, &widened_vsock, DiffOptions::default()).unwrap();
    assert!(rep_vsock.has_widening(false));
    let sock_diff = rep_vsock
        .syscall_diffs
        .iter()
        .find(|d| d.syscall_name == "socket")
        .expect("socket AF_VSOCK widening");
    let vsock_tr = sock_diff
        .transitions
        .iter()
        .find(|t| t.kind == ChangeKind::ExecutionWidened)
        .expect("ExecutionWidened transition on socket");
    assert_eq!(vsock_tr.witness_args.unwrap()[0], 40);
}

#[test]
fn default_action_widening_fallback_dos_budget_and_arch_mismatch() {
    // 1. Arch mismatch rejected cleanly.
    let x86 = parse_caps("arch = x86_64\ndefault_action = errno(EPERM)\n").unwrap();
    let arm = parse_caps("arch = aarch64\ndefault_action = errno(EPERM)\n").unwrap();
    assert!(matches!(
        diff_policies(&x86, &arm, DiffOptions::default()),
        Err(DiffError::ArchMismatch { .. })
    ));

    // 2. Default-action widening when ALL Linux 6.8 UAPI syscalls are explicitly ruled -> falls back to nr_462!
    let mut base_all = String::from("arch = x86_64\ndefault_action = errno(EPERM)\n");
    let mut head_all = String::from("arch = x86_64\ndefault_action = allow\n");
    for &(nr, _) in all_syscalls(Arch::X86_64) {
        base_all.push_str(&format!("deny syscall {nr}\n"));
        head_all.push_str(&format!("deny syscall {nr}\n"));
    }
    let p_base = parse_caps(&base_all).unwrap();
    let p_head = parse_caps(&head_all).unwrap();
    let rep_def = diff_policies(&p_base, &p_head, DiffOptions::default()).unwrap();
    assert!(rep_def.has_widening(false));
    let dc = rep_def.default_action_change.expect("default action diff");
    assert_eq!(dc.kind, ChangeKind::ExecutionWidened);
    assert_eq!(dc.representative_nr, 462);
    assert_eq!(dc.representative_syscall, "nr_462");

    // 3. DoS stress test (100 x 500 disjoint rules) hits MAX_DIFF_CUBE_OPS -> soundness_degraded = true -> fail closed!
    let mut dos = String::from("arch = x86_64\ndefault_action = errno(EPERM)\n");
    for r in 0..100u64 {
        dos.push_str("allow syscall read where ");
        for k in 0..500u64 {
            if k > 0 {
                dos.push_str(" || ");
            }
            dos.push_str(&format!("arg0 == {}", r * 1000 + k));
        }
        dos.push('\n');
    }
    let dos_ast = parse_caps(&dos).unwrap();
    let rep_dos = diff_policies(&dos_ast, &dos_ast, DiffOptions::default()).unwrap();
    assert!(rep_dos.cube_ops <= MAX_DIFF_CUBE_OPS);
    assert!(
        rep_dos.soundness_degraded,
        "100x500 stress must degrade soundness"
    );
    assert!(
        rep_dos.has_widening(false),
        "soundness_degraded must fail closed!"
    );
    let sarif: serde_json::Value =
        serde_json::from_str(&rep_dos.to_sarif_json("a.caps", "b.caps").unwrap()).unwrap();
    assert!(sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["ruleId"] == "SDIFF002"));
}
