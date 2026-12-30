use std::io::Cursor;

use seccomp_synth::arch::Arch;
use seccomp_synth::audit::domain::{U64Domain, MAX_AUDIT_CUBE_OPS};
use seccomp_synth::audit::{audit_policy, audit_policy_with_stats, AuditSeverity};
use seccomp_synth::codegen::CompileError;
use seccomp_synth::dsl::parse_caps;
use seccomp_synth::oci::compile_oci_json;
use seccomp_synth::trace_ingest::{learn_from_trace, LearnOptions};
use seccomp_synth::vm::opcodes::{BPF_ALU, BPF_K, BPF_LD, BPF_MEM, BPF_MOD, BPF_RET, BPF_ST};
use seccomp_synth::vm::verify_cbpf;
use seccomp_synth::{SockFilter, BPF_MAXINSNS};

#[test]
fn regression_auditor_sound_above_max_cubes_and_64bit_masks() {
    // Regression: >512 disjuncts followed by TIOCSTI must still trigger SSA013 (never under-approximate).
    let mut terms = Vec::with_capacity(601);
    for i in 0..600u64 {
        terms.push(format!("arg1 == {:#x}", 0x6000 + i));
    }
    terms.push("arg1 == 0x5412".to_string());
    let caps = format!(
        "arch = x86_64\ndefault_action = errno(EPERM)\nallow syscall ioctl where {}\n",
        terms.join(" || ")
    );
    let ast = parse_caps(&caps).expect("601-term policy parses");
    let report = audit_policy(&ast).expect("audit succeeds");
    assert!(
        report.findings.iter().any(|f| f.rule_id == "SSA013"),
        "expected SSA013 on 601-term TIOCSTI disjunction, got {:?}",
        report.findings
    );

    // Regression: 64-bit mask (>32 bits set) negation must not drop residual values like 0x2_0000_5412.
    let mask_caps = "arch = x86_64\ndefault_action = errno(EPERM)\nallow syscall ioctl where !((arg1 & 0xAAAAAAAAFFFFFFFF) == 0x5412) && arg1 <= 0x5555555500005412\n";
    let ast2 = parse_caps(mask_caps).unwrap();
    let rep2 = audit_policy(&ast2).unwrap();
    assert!(
        rep2.findings.iter().any(|f| f.rule_id == "SSA013"),
        "expected SSA013 on >32-bit masked negation allowing 0x2_0000_5412, got {:?}",
        rep2.findings
    );

    // Direct domain check: U64Domain::TOP.subtract(other) covers 0x2_0000_5412.
    let mut other = U64Domain {
        lo: 0,
        hi: u64::MAX,
        must_be_one: 0x5412,
        must_be_zero: 0xAAAA_AAAA_FFFF_FFFFu64 & !0x5412,
    };
    assert!(other.reduce());
    let pieces = U64Domain::TOP.subtract(other);
    let probe = U64Domain::point(0x2_0000_5412);
    assert!(
        pieces.iter().any(|p| p.intersect(probe).is_some()),
        "subtract residual must contain 0x2_0000_5412"
    );
}

#[test]
fn regression_parser_rejects_huge_flat_or_chain_without_stack_overflow() {
    let mut src = String::from(
        "arch = x86_64\ndefault_action = errno(EPERM)\nallow syscall read where arg0 == 0",
    );
    for i in 1..20_000u64 {
        src.push_str(&format!(" || arg0 == {i}"));
    }
    src.push('\n');
    let res = parse_caps(&src);
    assert!(
        res.is_err(),
        "20,000-term predicate must fail closed without stack overflow"
    );
}

#[test]
fn regression_trace_learner_fails_closed_on_tiocsti_unparsed_and_dangerous_syscalls() {
    // Only TIOCSTI observed -> must NOT emit unconditional `allow syscall ioctl`.
    let log = "100 ioctl(0, TIOCSTI, \"x\") = 0\n100 ioctl(0, UNKNOWN_IOCTL_CMD, 0) = 0\n100 prctl(UNKNOWN_PR_OPT, 0) = 0\n100 unshare(CLONE_NEWUSER) = 0\n100 ptrace(PTRACE_TRACEME, 0, 0, 0) = 0\n100 pkey_mprotect(0x1000, 4096, PROT_READ|PROT_WRITE, 0) = 0\n";
    let learned = learn_from_trace(Cursor::new(log), LearnOptions::new(Arch::X86_64)).unwrap();

    // Audit on the learned policy must have ZERO High/Critical findings!
    let report = audit_policy(&learned.policy).unwrap();
    assert!(
        !report.has_errors(),
        "learned hardened policy should not fail closed with errors: {:?}",
        report.findings
    );
    assert!(!learned
        .policy
        .rules
        .iter()
        .any(|r| r.syscall_name == "ioctl"));
    assert!(!learned
        .policy
        .rules
        .iter()
        .any(|r| r.syscall_name == "prctl"));
    assert!(!learned
        .policy
        .rules
        .iter()
        .any(|r| r.syscall_name == "ptrace"));
}

#[test]
fn regression_verify_cbpf_matches_kernel_mod_and_uninit_scratch_rejection() {
    // BPF_ALU | BPF_MOD | BPF_K rejected by Linux seccomp_check_filter.
    let mod_prog = [
        SockFilter {
            code: BPF_ALU | BPF_MOD | BPF_K,
            jt: 0,
            jf: 0,
            k: 2,
        },
        SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: 0x7fff_0000,
        },
    ];
    assert!(verify_cbpf(&mod_prog).is_err(), "BPF_MOD must be rejected");

    // Uninitialized M[0] read rejected by Linux check_load_and_stores.
    let uninit_prog = [
        SockFilter {
            code: BPF_LD | BPF_MEM,
            jt: 0,
            jf: 0,
            k: 0,
        },
        SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: 0x7fff_0000,
        },
    ];
    assert!(
        verify_cbpf(&uninit_prog).is_err(),
        "uninitialized M[0] read must be rejected"
    );

    // Initialized M[0] store then load succeeds.
    let init_prog = [
        SockFilter {
            code: BPF_ST,
            jt: 0,
            jf: 0,
            k: 0,
        },
        SockFilter {
            code: BPF_LD | BPF_MEM,
            jt: 0,
            jf: 0,
            k: 0,
        },
        SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: 0x7fff_0000,
        },
    ];
    assert!(
        verify_cbpf(&init_prog).is_ok(),
        "initialized M[0] read must succeed"
    );
}

#[test]
fn regression_additional_escape_vectors_name_escaping_and_oci_neg_and_cap() {
    for (rule, id) in [
        ("allow syscall pkey_mprotect", "SSA014"),
        ("allow syscall process_vm_writev", "SSA005"),
        ("allow syscall setns", "SSA006"),
        ("allow syscall open_tree", "SSA006"),
        ("allow syscall mount_setattr", "SSA006"),
        ("allow syscall perf_event_open", "SSA004"),
        ("allow syscall ioctl where arg1 == TIOCLINUX", "SSA013"),
    ] {
        let ast = parse_caps(&format!(
            "arch = x86_64\ndefault_action = errno(EPERM)\n{rule}\n"
        ))
        .unwrap();
        let rep = audit_policy(&ast).unwrap();
        assert!(
            rep.findings.iter().any(|f| f.rule_id == id),
            "expected {id} for '{rule}', got {:?}",
            rep.findings
        );
    }

    // Policy name escaping prevents .caps injection / round-trip breakage.
    let mut ast =
        parse_caps("arch = x86_64\ndefault_action = errno(EPERM)\nallow syscall getpid\n").unwrap();
    ast.name = Some("bad\"name\nallow syscall ptrace;".into());
    let rendered = ast.to_caps_string();
    let reparsed = parse_caps(&rendered).expect("escaped policy name must round-trip safely");
    assert_eq!(reparsed.rules.len(), 1, "name must not inject extra rules");

    // Negated And chain exceeding MAX_OCI_DNF_CLAUSES (64) must fail closed.
    let mut terms = Vec::new();
    for i in 0..70u64 {
        terms.push(format!("arg0 != {i}"));
    }
    let big_neg_and = format!(
        "arch = x86_64\ndefault_action = errno(EPERM)\nallow syscall read where !({})\n",
        terms.join(" && ")
    );
    let ast_oci = parse_caps(&big_neg_and).unwrap();
    assert!(matches!(
        compile_oci_json(&ast_oci),
        Err(CompileError::UnsupportedInOciFormat { .. })
    ));
}

#[test]
fn clean_small_policy_reports_bounded_audit_stats_without_exhaustion() {
    let caps = r#"
        arch = x86_64
        default_action = errno(EPERM)
        allow syscall read where arg2 <= 4096
        allow syscall write where arg2 <= 4096
        allow syscall exit_group
    "#;
    let ast = parse_caps(caps).expect("clean policy parses");
    let (report, stats) = audit_policy_with_stats(&ast).expect("audit succeeds");
    assert!(report.findings.is_empty(), "expected 0 findings");
    assert!(
        !stats.budget_exhausted,
        "clean policy must not exhaust budget"
    );
    assert!(
        stats.cube_ops < MAX_AUDIT_CUBE_OPS,
        "clean policy cube_ops {} must be well below MAX_AUDIT_CUBE_OPS ({MAX_AUDIT_CUBE_OPS})",
        stats.cube_ops
    );
}

#[test]
fn regression_auditor_work_budget_prevents_quadratic_cpu_dos_and_fails_closed() {
    // 100 rules x 500 disjoint read disjuncts (~0.85 MB) + trailing TIOCSTI ioctl rule:
    // must deterministically cap cube ops at MAX_AUDIT_CUBE_OPS, emit HIGH SSA016
    // (never false PASS), AND still catch SSA013!
    let mut src = String::from("arch = x86_64\ndefault_action = errno(EPERM)\n");
    for r in 0..100u64 {
        src.push_str("allow syscall read where ");
        for k in 0..500u64 {
            if k > 0 {
                src.push_str(" || ");
            }
            src.push_str(&format!("arg0 == {}", r * 1000 + k));
        }
        src.push('\n');
    }
    src.push_str("allow syscall ioctl where arg1 == 0x5412\n");

    let ast = parse_caps(&src).expect("large multi-rule policy parses");
    let (report, stats) = audit_policy_with_stats(&ast).expect("audit completes within budget");
    assert!(
        stats.cube_ops <= MAX_AUDIT_CUBE_OPS,
        "cube_ops {} exceeded MAX_AUDIT_CUBE_OPS ({MAX_AUDIT_CUBE_OPS})",
        stats.cube_ops
    );
    assert!(
        stats.budget_exhausted,
        "100x500 disjoint policy must exhaust deterministic work budget"
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "SSA016" && f.severity == AuditSeverity::High),
        "expected HIGH SSA016 on budget exhaustion, got {:?}",
        report.findings
    );
    assert!(
        report.findings.iter().any(|f| f.rule_id == "SSA013"),
        "expected SSA013 still detected under sound fallback"
    );
    assert!(report.has_errors());

    // Excluded dangerous syscalls do not emit spurious weights; pkey_mprotect warning is isolated.
    let log = "100 ptrace(PTRACE_TRACEME, 0, 0, 0) = 0\n100 mprotect(0x1000, 4096, PROT_WRITE|PROT_EXEC) = 0\n100 pkey_mprotect(0x1000, 4096, PROT_READ, 0) = 0\n";
    let learned = learn_from_trace(Cursor::new(log), LearnOptions::new(Arch::X86_64)).unwrap();
    let ptrace_nr = seccomp_synth::arch::syscall_number(Arch::X86_64, "ptrace").unwrap();
    assert!(!learned.policy.weights.contains_key(&ptrace_nr));
    assert!(!learned.warnings.iter().any(|w| w.contains("pkey_mprotect")));

    // Regression: Cartesian-product (OR && OR) across hundreds of rules must NOT hang audit or compile!
    let mut cart = String::from("arch = x86_64\ndefault_action = kill_process\n");
    let group0: String = (0..25)
        .map(|i| format!("arg0>={i}"))
        .collect::<Vec<_>>()
        .join("||");
    let group1: String = (0..25)
        .map(|i| format!("arg1>={i}"))
        .collect::<Vec<_>>()
        .join("||");
    let group2: String = (0..25)
        .map(|i| format!("arg2>={i}"))
        .collect::<Vec<_>>()
        .join("||");
    for _ in 0..200 {
        cart.push_str(&format!(
            "allow syscall write where (({group0})&&({group1}))&&({group2})\n"
        ));
    }
    cart.push_str("allow syscall ioctl where arg1 == 0x5412\n");
    let cart_ast = parse_caps(&cart).expect("cartesian stress policy parses");
    let (cart_rep, cart_stats) =
        audit_policy_with_stats(&cart_ast).expect("cartesian audit completes within budget");
    assert!(
        cart_stats.cube_ops <= MAX_AUDIT_CUBE_OPS,
        "cartesian cube_ops {} exceeded MAX_AUDIT_CUBE_OPS ({MAX_AUDIT_CUBE_OPS})",
        cart_stats.cube_ops
    );
    assert!(
        cart_stats.budget_exhausted,
        "200-rule Cartesian policy must exhaust deterministic work budget"
    );
    assert!(cart_rep
        .findings
        .iter()
        .any(|f| f.rule_id == "SSA016" && f.severity == AuditSeverity::High));
    assert!(cart_rep.findings.iter().any(|f| f.rule_id == "SSA013"));
    assert!(cart_rep.has_errors());

    let comp_res = seccomp_synth::compile_bpf(&cart_ast);
    assert!(
        matches!(
            comp_res,
            Err(CompileError::ExceedsMaxInsns { len, max })
                if max == BPF_MAXINSNS && len <= BPF_MAXINSNS + 16
        ),
        "expected deterministic BPF_MAXINSNS short-circuit (len <= BPF_MAXINSNS + 16), got {comp_res:?}"
    );
}
