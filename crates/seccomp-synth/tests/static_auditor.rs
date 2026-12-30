use seccomp_synth::audit::{audit_policy, AuditSeverity};
use seccomp_synth::dsl::parse_caps;

fn rule_ids(caps: &str) -> Vec<String> {
    let ast = parse_caps(caps).expect("policy parses");
    let report = audit_policy(&ast).expect("audit succeeds");
    report.findings.into_iter().map(|f| f.rule_id).collect()
}

#[test]
fn detects_dead_and_partially_shadowed_rules_with_64bit_intervals() {
    let dead_caps = r#"
        arch = x86_64
        default_action = errno(EPERM)
        allow syscall read
        deny syscall read where arg2 > 4096
    "#;
    let ids = rule_ids(dead_caps);
    assert!(
        ids.contains(&"SSA001".to_string()),
        "expected SSA001, got {ids:?}"
    );

    let partial_caps = r#"
        arch = x86_64
        default_action = errno(EPERM)
        allow syscall read where arg2 <= 4096
        deny syscall read where arg2 >= 2048
    "#;
    let ids = rule_ids(partial_caps);
    assert!(
        ids.contains(&"SSA002".to_string()),
        "expected SSA002, got {ids:?}"
    );

    // Contradictory known-bits + interval predicate is dead (SSA001).
    let unsat_bits = r#"
        arch = x86_64
        default_action = errno(EPERM)
        allow syscall read where arg2 >= 16 && arg2 <= 31 && (arg2 & 0x10) == 0
    "#;
    let ids = rule_ids(unsat_bits);
    assert!(
        ids.contains(&"SSA001".to_string()),
        "expected SSA001 for unsat tnum+interval"
    );

    // Intentional narrower deny before broader allow is NOT flagged as SSA002.
    let deny_then_allow = r#"
        arch = x86_64
        default_action = errno(EPERM)
        deny syscall read where arg2 > 4096
        allow syscall read
    "#;
    let ids = rule_ids(deny_then_allow);
    assert!(
        ids.is_empty(),
        "expected clean deny-then-allow, got {ids:?}"
    );
}

#[test]
fn detects_all_13_kernel_escape_vectors_including_clone3_and_truncation() {
    let cases = [
        ("allow syscall io_uring_setup", "SSA003"),
        ("allow syscall io_uring_enter", "SSA003"),
        ("allow syscall bpf", "SSA004"),
        ("allow syscall ptrace", "SSA005"),
        ("allow syscall mount", "SSA006"),
        ("allow syscall pivot_root", "SSA006"),
        ("allow syscall userfaultfd", "SSA007"),
        ("allow syscall open_by_handle_at", "SSA008"),
        ("allow syscall kexec_load", "SSA009"),
        ("allow syscall init_module", "SSA010"),
        ("allow syscall finit_module", "SSA010"),
        ("allow syscall clone", "SSA011"),
        // clone3 passes a user-space struct pointer in arg0; any allow rule triggers SSA011.
        ("allow syscall clone3 where arg1 == 88", "SSA011"),
        ("allow syscall unshare", "SSA012"),
        ("allow syscall ioctl", "SSA013"),
        // 32-bit kernel truncation bypass: arg1 != TIOCSTI still allows 0x1_0000_5412!
        ("allow syscall ioctl where arg1 != TIOCSTI", "SSA013"),
        ("allow syscall mmap", "SSA014"),
        ("allow syscall mprotect", "SSA014"),
        ("allow syscall prctl", "SSA015"),
    ];

    for (rule_line, expected_id) in cases {
        let src = format!("arch = x86_64\ndefault_action = errno(EPERM)\n{rule_line}\n");
        let ids = rule_ids(&src);
        assert!(
            ids.contains(&expected_id.to_string()),
            "rule '{rule_line}' expected {expected_id}, got {ids:?}"
        );
    }
}

#[test]
fn hardened_capability_bundles_pass_audit_cleanly_and_emit_sarif() {
    let safe_caps = r#"
        policy "hardened-web" {
            arch = x86_64;
            default_action = errno(ENOSYS);
            use capability base_runtime;
            use capability stdio;
            use capability read_files;
            use capability threads;
            use capability net_tcp_server;
            use capability safe_tty;
            use capability safe_prctl;
        }
    "#;
    let ast = parse_caps(safe_caps).expect("hardened policy parses");
    let report = audit_policy(&ast).expect("audit succeeds");
    assert!(
        report.findings.is_empty(),
        "hardened bundles should have 0 findings, got: {:?}",
        report.findings
    );

    // Verify SARIF v2.1.0 schema output on a policy with findings.
    let risky = parse_caps(
        "arch = x86_64\ndefault_action = errno(EPERM)\nallow syscall mmap\nallow syscall ioctl\n",
    )
    .unwrap();
    let risky_report = audit_policy(&risky).unwrap();
    assert!(risky_report
        .findings
        .iter()
        .any(|f| f.severity >= AuditSeverity::High));
    let sarif_json = risky_report
        .to_sarif_json("app.caps")
        .expect("sarif serializes");
    let v: serde_json::Value = serde_json::from_str(&sarif_json).expect("valid json");
    assert_eq!(v["version"], "2.1.0");
    assert_eq!(v["runs"][0]["tool"]["driver"]["name"], "seccomp-synth");
    assert!(v["runs"][0]["results"].as_array().unwrap().len() >= 2);
}
