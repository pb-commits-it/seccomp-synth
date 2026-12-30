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

#[test]
fn escape_graph_all_six_rules_deny_and_default_allow() {
    use seccomp_synth::arch::{syscall_number, Arch};
    use seccomp_synth::audit::{audit_policy_with_stats, ESCAPE_GRAPH_RULE_IDS};
    use seccomp_synth::dsl::{SECCOMP_RET_ALLOW, SECCOMP_RET_LOG};
    use seccomp_synth::oci::{import_oci_json, OciImportOptions};
    use seccomp_synth::vm::reference_spec_eval;
    use seccomp_synth::SeccompData;

    assert_eq!(
        ESCAPE_GRAPH_RULE_IDS,
        ["SEG001", "SEG002", "SEG003", "SEG004", "SEG005", "SEG006"]
    );

    // 1. All 10 built-in hardened capability bundles yield 0 SSA*, 0 SEG*, and empty escape_graph.
    let all_hardened = parse_caps(
        r#"
        policy "all-bundles" {
            arch = x86_64;
            default_action = errno(ENOSYS);
            use capability base_runtime;
            use capability stdio;
            use capability read_files;
            use capability write_files;
            use capability threads;
            use capability net_tcp_server;
            use capability net_tcp_client;
            use capability safe_tty;
            use capability safe_prctl;
            use capability process_exec;
        }
    "#,
    )
    .unwrap();
    let clean_rep = audit_policy(&all_hardened).unwrap();
    assert!(clean_rep.findings.is_empty());
    assert!(clean_rep.escape_graph.nodes.is_empty());
    assert!(clean_rep.escape_graph.edges.is_empty());
    assert!(clean_rep.escape_graph.chains.is_empty());

    // 2. Deny-default targeted policies for all 6 SEG001..SEG006 + witness verification against reference_spec_eval.
    let deny_cases = [
        ("SEG001", "allow syscall unshare\nallow syscall mount\n"),
        ("SEG002", "allow syscall userfaultfd\nallow syscall bpf\n"),
        ("SEG003", "allow syscall io_uring_setup\nallow syscall mmap where (arg2 & 0x2) == 0 || (arg2 & 0x4) == 0\n"),
        ("SEG004", "allow syscall open_by_handle_at\nallow syscall read\n"),
        ("SEG005", "allow syscall ptrace\nallow syscall clone where (arg0 & CLONE_NEWUSER) == 0\n"),
        ("SEG006", "allow syscall bpf\nallow syscall perf_event_open\n"),
    ];
    for (seg_id, rules) in deny_cases {
        let pol = parse_caps(&format!(
            "arch = x86_64\ndefault_action = errno(EPERM)\n{rules}"
        ))
        .unwrap();
        let rep = audit_policy(&pol).unwrap();
        let seg_finding = rep
            .findings
            .iter()
            .find(|f| f.rule_id == seg_id)
            .unwrap_or_else(|| panic!("expected {seg_id}, got {:?}", rep.findings));
        assert_eq!(seg_finding.severity, AuditSeverity::Critical);
        assert!(
            !seg_finding.chain_path.is_empty(),
            "{seg_id} should populate chain_path"
        );
        assert!(
            rep.escape_graph.chains.iter().any(|c| c.rule_id == seg_id),
            "escape_graph missing chain {seg_id}"
        );

        // Every emitted witness_args MUST satisfy reference_spec_eval permitting execution!
        for f in &rep.findings {
            if let (Some(args), Some(sc_name)) = (f.witness_args, f.syscall.as_deref()) {
                let nr = syscall_number(pol.arch, sc_name).unwrap();
                let probe = SeccompData {
                    nr: nr as i32,
                    arch: pol.arch.audit_arch(),
                    instruction_pointer: 0,
                    args,
                };
                let ret = reference_spec_eval(&pol, &probe).unwrap();
                assert!(
                    ret == SECCOMP_RET_ALLOW || ret == SECCOMP_RET_LOG,
                    "bogus witness for {} on {sc_name}: args={args:?} returned {ret:#x}",
                    f.rule_id
                );
            }
        }
    }

    // 3. Permissive defaults (`allow` and `log`) MUST fire all 6 SEG001..SEG006!
    for default_act in ["allow", "log"] {
        // Explicitly deny mount and unshare to verify SEG004 still fires via openat/read/name_to_handle_at aux syscalls!
        let pol = parse_caps(&format!(
            "arch = x86_64\ndefault_action = {default_act}\ndeny syscall mount\ndeny syscall unshare\n"
        ))
        .unwrap();
        let rep = audit_policy(&pol).unwrap();
        for seg_id in ESCAPE_GRAPH_RULE_IDS {
            assert!(
                rep.findings.iter().any(|f| f.rule_id == seg_id),
                "default_action={default_act} missed {seg_id}; got {:?}",
                rep.findings.iter().map(|f| &f.rule_id).collect::<Vec<_>>()
            );
        }
    }

    // 4. SSA016 work-budget exhaustion activates SEG* soundly with possibly_overapprox=true and
    //    witness_args=None when shadowed!
    let mut dos_src = String::from("arch = x86_64\ndefault_action = errno(EPERM)\n");
    for r in 0..100u64 {
        dos_src.push_str("allow syscall read where ");
        for k in 0..500u64 {
            if k > 0 {
                dos_src.push_str(" || ");
            }
            dos_src.push_str(&format!("arg0 == {}", r * 1000 + k));
        }
        dos_src.push('\n');
    }
    // Earlier deny shadows trailing allow on open_by_handle_at, but budget is already exhausted!
    dos_src.push_str("deny syscall open_by_handle_at\n");
    dos_src.push_str("allow syscall open_by_handle_at\n");
    let dos_ast = parse_caps(&dos_src).unwrap();
    let (dos_rep, dos_stats) = audit_policy_with_stats(&dos_ast).unwrap();
    assert!(dos_stats.budget_exhausted);
    assert!(dos_rep.findings.iter().any(|f| f.rule_id == "SSA016"));
    let seg4 = dos_rep
        .findings
        .iter()
        .find(|f| f.rule_id == "SEG004")
        .expect("SEG004 must activate soundly under SSA016 fallback");
    assert_eq!(
        seg4.witness_args, None,
        "shadowed rule under SSA016 must NOT emit a bogus witness"
    );
    assert!(dos_rep
        .escape_graph
        .chains
        .iter()
        .any(|c| c.rule_id == "SEG004" && c.possibly_overapprox));

    // 5. Rich SARIF 2.1.0 output: graphs, relatedLocations, ruleIndex, host-free deterministic
    //    partialFingerprints, security-severity, and witnessArgs.
    let seg_pol = parse_caps(
        "arch = x86_64\ndefault_action = errno(EPERM)\nallow syscall unshare\nallow syscall mount\n",
    )
    .unwrap();
    let seg_rep = audit_policy(&seg_pol).unwrap();
    let sarif_a: serde_json::Value =
        serde_json::from_str(&seg_rep.to_sarif_json("dir/policy.caps").unwrap()).unwrap();
    let sarif_b: serde_json::Value =
        serde_json::from_str(&seg_rep.to_sarif_json("/tmp/other/policy.caps").unwrap()).unwrap();
    assert_eq!(sarif_a["version"], "2.1.0");
    assert!(sarif_a["runs"][0]["graphs"].as_array().unwrap().len() == 1);
    let results_a = sarif_a["runs"][0]["results"].as_array().unwrap();
    let results_b = sarif_b["runs"][0]["results"].as_array().unwrap();
    let seg_res_a = results_a.iter().find(|r| r["ruleId"] == "SEG001").unwrap();
    let seg_res_b = results_b.iter().find(|r| r["ruleId"] == "SEG001").unwrap();
    assert!(seg_res_a["ruleIndex"].is_u64());
    assert!(!seg_res_a["relatedLocations"].as_array().unwrap().is_empty());
    let fp_a = seg_res_a["partialFingerprints"]["seccompSynthFinding/v1"]
        .as_str()
        .unwrap();
    let fp_b = seg_res_b["partialFingerprints"]["seccompSynthFinding/v1"]
        .as_str()
        .unwrap();
    assert_eq!(fp_a.len(), 16);
    assert_eq!(
        fp_a, fp_b,
        "partialFingerprints must be host-path-independent"
    );
    let rules_arr = sarif_a["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    assert!(rules_arr
        .iter()
        .all(|r| r["properties"]["security-severity"].is_string()));

    // 6. Direct OCI seccomp.json auditing triggers SEG001 on both x86_64 and aarch64.
    for arch in [Arch::X86_64, Arch::Aarch64] {
        let oci = format!(
            r#"{{
                "defaultAction": "SCMP_ACT_ERRNO",
                "architectures": ["{}"],
                "syscalls": [
                    {{ "names": ["unshare", "mount"], "action": "SCMP_ACT_ALLOW" }}
                ]
            }}"#,
            arch.oci_arch()
        );
        let imp = import_oci_json(&oci, &OciImportOptions::new(arch)).unwrap();
        let rep = audit_policy(&imp.policy).unwrap();
        assert!(
            rep.findings.iter().any(|f| f.rule_id == "SEG001"),
            "OCI audit missed SEG001 on {arch}"
        );
    }
}
