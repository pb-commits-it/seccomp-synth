use std::process::Command;

use seccomp_synth::arch::Arch;
use seccomp_synth::codegen::CompileError;
use seccomp_synth::dsl::parse_caps;
use seccomp_synth::format::{decode_raw_bpf, disassemble_cbpf, emit_c_header, encode_raw_bpf};
use seccomp_synth::oci::{compile_oci_json, compile_oci_seccomp, eval_oci_seccomp};
use seccomp_synth::vm::{eval_cbpf, reference_spec_eval};
use seccomp_synth::SeccompData;

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_seccomp-synth")
}

#[test]
fn oci_emitter_lowers_dnf_losslessly_and_fails_closed_on_unrepresentable_predicates() {
    let valid = parse_caps(
        r#"
        policy "oci-worker" {
            arch = x86_64;
            default_action = errno(EPERM);
            use capability base_runtime;
            use capability stdio;
            use capability safe_tty;
            use capability safe_prctl;
        }
    "#,
    )
    .unwrap();

    let oci = compile_oci_seccomp(&valid).expect("hardened DNF policy lowers to OCI JSON");
    assert_eq!(oci.architectures, vec!["SCMP_ARCH_X86_64"]);
    assert!(!oci.architectures.iter().any(|a| a.contains("X32")));
    assert_eq!(oci.default_action, "SCMP_ACT_ERRNO");
    assert_eq!(oci.default_errno_ret, Some(1));

    // Verify lossless equivalence on mmap (W^X DNF), clone3 (ENOSYS), ioctl (TCGETS vs TIOCSTI), ptrace (denied).
    let probes = [
        SeccompData {
            nr: 9,
            arch: Arch::X86_64.audit_arch(),
            instruction_pointer: 0,
            args: [0, 4096, 3, 0x22, 0, 0],
        }, // RW -> allow
        SeccompData {
            nr: 9,
            arch: Arch::X86_64.audit_arch(),
            instruction_pointer: 0,
            args: [0, 4096, 5, 0x22, 0, 0],
        }, // RX -> allow
        SeccompData {
            nr: 9,
            arch: Arch::X86_64.audit_arch(),
            instruction_pointer: 0,
            args: [0, 4096, 6, 0x22, 0, 0],
        }, // WX -> deny
        SeccompData {
            nr: 435,
            arch: Arch::X86_64.audit_arch(),
            instruction_pointer: 0,
            args: [0; 6],
        }, // clone3 -> ENOSYS
        SeccompData {
            nr: 16,
            arch: Arch::X86_64.audit_arch(),
            instruction_pointer: 0,
            args: [1, 0x5401, 0, 0, 0, 0],
        }, // TCGETS -> allow
        SeccompData {
            nr: 16,
            arch: Arch::X86_64.audit_arch(),
            instruction_pointer: 0,
            args: [1, 0x5412, 0, 0, 0, 0],
        }, // TIOCSTI -> deny
        SeccompData {
            nr: 101,
            arch: Arch::X86_64.audit_arch(),
            instruction_pointer: 0,
            args: [0; 6],
        }, // ptrace -> EPERM
    ];
    for probe in probes {
        let got = eval_oci_seccomp(&oci, Arch::X86_64, &probe);
        let expected = reference_spec_eval(&valid, &probe).unwrap();
        assert_eq!(got, expected, "OCI mismatch on probe {probe:?}");
    }

    // Fail-closed #1: two comparisons on the same arg index in one conjunction.
    let same_idx = parse_caps(
        "arch = x86_64\ndefault_action = errno(EPERM)\nallow syscall read where arg2 >= 64 && arg2 <= 4096\n",
    )
    .unwrap();
    assert!(matches!(
        compile_oci_json(&same_idx),
        Err(CompileError::UnsupportedInOciFormat { .. })
    ));

    // Fail-closed #2: masked inequality (no SCMP_CMP_MASKED_NE in OCI spec).
    let masked_ne = parse_caps(
        "arch = x86_64\ndefault_action = errno(EPERM)\nallow syscall mmap where (arg2 & 0x6) != 0x6\n",
    )
    .unwrap();
    assert!(matches!(
        compile_oci_json(&masked_ne),
        Err(CompileError::UnsupportedInOciFormat { .. })
    ));

    // Fail-closed #3: ordered mixed-action rules on the same syscall.
    let mixed = parse_caps(
        "arch = x86_64\ndefault_action = errno(EPERM)\ndeny syscall read where arg2 > 4096\nallow syscall read\n",
    )
    .unwrap();
    assert!(matches!(
        compile_oci_json(&mixed),
        Err(CompileError::UnsupportedInOciFormat { .. })
    ));
}

#[test]
fn raw_bpf_c_header_disasm_and_cli_end_to_end() {
    let tmp = std::env::temp_dir().join(format!("seccomp-synth-cli-test-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();

    let trace_path = tmp.join("app.strace");
    std::fs::write(
        &trace_path,
        "100 read(3, \"hi\", 2) = 2\n100 write(1, \"hi\", 2) = 2\n100 mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) = 0x1000\n100 exit_group(0) = ?\n",
    )
    .unwrap();

    let caps_path = tmp.join("app.caps");
    let learn_out = Command::new(cli_bin())
        .args([
            "learn",
            trace_path.to_str().unwrap(),
            "--arch",
            "x86_64",
            "-o",
            caps_path.to_str().unwrap(),
        ])
        .output()
        .expect("run learn");
    assert!(learn_out.status.success(), "learn failed: {:?}", learn_out);

    let audit_out = Command::new(cli_bin())
        .args([
            "audit",
            caps_path.to_str().unwrap(),
            "--format",
            "sarif",
            "--deny-warnings",
        ])
        .output()
        .expect("run audit");
    assert!(
        audit_out.status.success(),
        "audit failed: {}",
        String::from_utf8_lossy(&audit_out.stderr)
    );
    let sarif: serde_json::Value = serde_json::from_slice(&audit_out.stdout).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 0);

    let bpf_path = tmp.join("app.bpf");
    let comp_bpf = Command::new(cli_bin())
        .args([
            "compile",
            caps_path.to_str().unwrap(),
            "--format",
            "raw-bpf",
            "-o",
            bpf_path.to_str().unwrap(),
        ])
        .output()
        .expect("run compile raw-bpf");
    assert!(comp_bpf.status.success());

    let raw = std::fs::read(&bpf_path).unwrap();
    let decoded = decode_raw_bpf(&raw).unwrap();
    assert_eq!(encode_raw_bpf(&decoded).unwrap(), raw);
    let hdr = emit_c_header(&decoded, "app_filter").unwrap();
    assert!(hdr.contains("static const struct sock_filter app_filter_insns[]"));
    let dis = disassemble_cbpf(&decoded).unwrap();
    assert!(dis.contains("seccomp_data.arch") && dis.contains("SECCOMP_RET_KILL_PROCESS"));

    let dis_out = Command::new(cli_bin())
        .args(["disasm", bpf_path.to_str().unwrap()])
        .output()
        .expect("run disasm");
    assert!(dis_out.status.success());
    assert!(String::from_utf8_lossy(&dis_out.stdout).contains("AUDIT_ARCH_X86_64"));

    // Verify CLI exits with code 2 when predicates cannot be lowered losslessly to OCI JSON.
    let bad_oci_caps = tmp.join("bad_oci.caps");
    std::fs::write(
        &bad_oci_caps,
        "arch = x86_64\ndefault_action = errno(EPERM)\nallow syscall read where arg2 >= 1 && arg2 <= 10\n",
    )
    .unwrap();
    let bad_oci = Command::new(cli_bin())
        .args([
            "compile",
            bad_oci_caps.to_str().unwrap(),
            "--format",
            "oci-json",
        ])
        .output()
        .expect("run compile oci-json");
    assert_eq!(
        bad_oci.status.code(),
        Some(2),
        "expected exit 2 on unsupported OCI predicate"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn compile_canonical_flag_reduces_redundant_insns_and_keeps_v01_oci_golden_identical() {
    let tmp = std::env::temp_dir().join(format!("seccomp-synth-canon-test-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();

    let redundant_caps = r#"
        policy "redundant" {
            arch = x86_64;
            default_action = errno(EPERM);
            allow syscall read where arg0 < 0;
            allow syscall write where arg0 >= 0 && arg1 <= 0xffffffffffffffff;
            allow syscall write where arg2 == 99;
            deny syscall close where arg0 == 5;
            allow syscall getpid where (arg0 & 0) == 0;
        }
    "#;
    let caps_path = tmp.join("redundant.caps");
    let raw_bpf_path = tmp.join("raw.bpf");
    let canon_bpf_path = tmp.join("canon.bpf");
    std::fs::write(&caps_path, redundant_caps).unwrap();

    let raw_out = Command::new(cli_bin())
        .args([
            "compile",
            caps_path.to_str().unwrap(),
            "--format",
            "raw-bpf",
            "-o",
            raw_bpf_path.to_str().unwrap(),
        ])
        .output()
        .expect("run raw compile");
    assert!(raw_out.status.success());

    let canon_out = Command::new(cli_bin())
        .args([
            "compile",
            caps_path.to_str().unwrap(),
            "--canonical",
            "--format",
            "raw-bpf",
            "-o",
            canon_bpf_path.to_str().unwrap(),
        ])
        .output()
        .expect("run canonical compile");
    assert!(canon_out.status.success());

    let raw_insns = decode_raw_bpf(&std::fs::read(&raw_bpf_path).unwrap()).unwrap();
    let canon_insns = decode_raw_bpf(&std::fs::read(&canon_bpf_path).unwrap()).unwrap();
    assert!(
        canon_insns.len() < raw_insns.len(),
        "expected --canonical to shrink redundant filter ({} vs {})",
        canon_insns.len(),
        raw_insns.len()
    );

    for nr in [0i32, 1, 3, 39, 60] {
        let probe = SeccompData {
            nr,
            arch: Arch::X86_64.audit_arch(),
            instruction_pointer: 0,
            args: [5, 10, 99, 0, 0, 0],
        };
        assert_eq!(
            eval_cbpf(&canon_insns, &probe).unwrap(),
            eval_cbpf(&raw_insns, &probe).unwrap()
        );
    }

    // C1-d: Default compile_oci_json (without --canonical) preserves exact v0.1 JSON layout.
    let golden_ast = parse_caps(
        r#"
        arch = x86_64
        default_action = errno(EPERM)
        allow syscall getpid
        allow syscall ioctl where arg1 == 0x5401
    "#,
    )
    .unwrap();
    let oci_json = compile_oci_json(&golden_ast).unwrap();
    let expected_golden = "{\n  \"defaultAction\": \"SCMP_ACT_ERRNO\",\n  \"defaultErrnoRet\": 1,\n  \"architectures\": [\n    \"SCMP_ARCH_X86_64\"\n  ],\n  \"syscalls\": [\n    {\n      \"names\": [\n        \"getpid\"\n      ],\n      \"action\": \"SCMP_ACT_ALLOW\"\n    },\n    {\n      \"names\": [\n        \"ioctl\"\n      ],\n      \"action\": \"SCMP_ACT_ALLOW\",\n      \"args\": [\n        {\n          \"index\": 1,\n          \"value\": 21505,\n          \"valueTwo\": 0,\n          \"op\": \"SCMP_CMP_EQ\"\n        }\n      ]\n    }\n  ]\n}";
    assert_eq!(oci_json, expected_golden);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cli_import_audit_and_compile_oci_json_end_to_end() {
    let tmp =
        std::env::temp_dir().join(format!("seccomp-synth-oci-cli-test-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();

    let oci_path = tmp.join("profile.json");
    let oci_json = r#"{
        "defaultAction": "SCMP_ACT_ERRNO",
        "defaultErrnoRet": 1,
        "archMap": [
            { "architecture": "SCMP_ARCH_X86_64", "subArchitectures": ["SCMP_ARCH_X86", "SCMP_ARCH_X32"] }
        ],
        "syscalls": [
            { "names": ["read", "write", "exit_group"], "action": "SCMP_ACT_ALLOW", "args": null },
            { "names": ["ioctl"], "action": "SCMP_ACT_ALLOW" },
            { "names": ["mount"], "action": "SCMP_ACT_ALLOW", "includes": { "caps": ["CAP_SYS_ADMIN"] } }
        ]
    }"#;
    std::fs::write(&oci_path, oci_json).unwrap();

    // 1. import -> .caps
    let caps_out = tmp.join("imported.caps");
    let imp = Command::new(cli_bin())
        .args([
            "import",
            oci_path.to_str().unwrap(),
            "--arch",
            "x86_64",
            "--name",
            "docker-sample",
            "--canonical",
            "-o",
            caps_out.to_str().unwrap(),
        ])
        .output()
        .expect("run import");
    assert!(imp.status.success(), "import failed: {:?}", imp);
    let imp_stderr = String::from_utf8_lossy(&imp.stderr);
    assert!(imp_stderr.contains("effective_caps=[]"));
    assert!(imp_stderr.contains("SCMP_ARCH_X32"));
    let imported_text = std::fs::read_to_string(&caps_out).unwrap();
    assert!(parse_caps(&imported_text).is_ok());

    // 2. audit directly on profile.json catches SSA013 (unfiltered ioctl) and exits 1!
    let aud = Command::new(cli_bin())
        .args([
            "audit",
            oci_path.to_str().unwrap(),
            "--arch",
            "x86_64",
            "--format",
            "json",
        ])
        .output()
        .expect("run audit on json");
    assert_eq!(aud.status.code(), Some(1));
    let report_json: serde_json::Value = serde_json::from_slice(&aud.stdout).unwrap();
    let findings = report_json["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f["rule_id"] == "SSA013"));
    // Unprivileged preset excludes mount -> no SSA006!
    assert!(!findings.iter().any(|f| f["rule_id"] == "SSA006"));

    // With --cap CAP_SYS_ADMIN, mount is included -> SSA006 fires!
    let aud_admin = Command::new(cli_bin())
        .args([
            "audit",
            oci_path.to_str().unwrap(),
            "--arch",
            "x86_64",
            "--cap",
            "CAP_SYS_ADMIN",
            "--format",
            "json",
        ])
        .output()
        .expect("run audit with CAP_SYS_ADMIN");
    assert_eq!(aud_admin.status.code(), Some(1));
    let admin_json: serde_json::Value = serde_json::from_slice(&aud_admin.stdout).unwrap();
    assert!(admin_json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rule_id"] == "SSA006"));

    // 3. compile directly on profile.json -> verified raw cBPF!
    let bpf_out = tmp.join("from_oci.bpf");
    let comp = Command::new(cli_bin())
        .args([
            "compile",
            oci_path.to_str().unwrap(),
            "--arch",
            "x86_64",
            "--format",
            "raw-bpf",
            "-o",
            bpf_out.to_str().unwrap(),
        ])
        .output()
        .expect("run compile on json");
    assert!(comp.status.success(), "compile json failed: {:?}", comp);
    let insns = decode_raw_bpf(&std::fs::read(&bpf_out).unwrap()).unwrap();
    let read_probe = SeccompData {
        nr: 0,
        arch: Arch::X86_64.audit_arch(),
        instruction_pointer: 0,
        args: [0; 6],
    };
    assert_eq!(eval_cbpf(&insns, &read_probe).unwrap(), 0x7fff_0000);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cli_verify_multi_arch_pass_fail_import_flags_and_invalid_json() {
    let tmp = std::env::temp_dir().join(format!(
        "seccomp-synth-verify-cli-test-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&tmp).unwrap();

    for arch_str in ["x86_64", "aarch64"] {
        let caps_path = tmp.join(format!("pol_{arch_str}.caps"));
        let bpf_path = tmp.join(format!("pol_{arch_str}.bpf"));
        std::fs::write(
            &caps_path,
            format!(
                "arch = {arch_str}\ndefault_action = errno(ENOSYS)\nallow syscall read\nallow syscall clone where (arg0 & CLONE_NEWUSER) == 0\n"
            ),
        )
        .unwrap();

        let comp = Command::new(cli_bin())
            .args([
                "compile",
                caps_path.to_str().unwrap(),
                "--format",
                "raw-bpf",
                "-o",
                bpf_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(comp.status.success());

        // Pairwise text verify
        let ver_txt = Command::new(cli_bin())
            .args([
                "verify",
                caps_path.to_str().unwrap(),
                bpf_path.to_str().unwrap(),
                "--arch",
                arch_str,
                "--samples",
                "500",
                "--seed",
                "0x1234",
            ])
            .output()
            .unwrap();
        assert!(ver_txt.status.success(), "verify failed: {:?}", ver_txt);
        let stdout_txt = String::from_utf8_lossy(&ver_txt.stdout);
        assert!(
            stdout_txt.contains("PASS: no counterexample found in")
                && stdout_txt.contains("ABI guards verified"),
            "unexpected verify output: {stdout_txt}"
        );

        // --all-strategies JSON verify
        let ver_all = Command::new(cli_bin())
            .args([
                "verify",
                caps_path.to_str().unwrap(),
                "--arch",
                arch_str,
                "--all-strategies",
                "--samples",
                "250",
                "--format",
                "json",
            ])
            .output()
            .unwrap();
        assert!(ver_all.status.success());
        let v: serde_json::Value = serde_json::from_slice(&ver_all.stdout).unwrap();
        assert_eq!(v["all_passed"], true);
        assert_eq!(v["strategies"].as_array().unwrap().len(), 3);
    }

    // F5: verify supports --cap-preset / --cap / --kernel-version matching compile!
    let moby_json_path = tmp.join("moby.json");
    let moby_bpf_path = tmp.join("moby_admin.bpf");
    std::fs::write(
        &moby_json_path,
        r#"{
            "defaultAction": "SCMP_ACT_ERRNO",
            "architectures": ["SCMP_ARCH_X86_64"],
            "syscalls": [
                { "names": ["read"], "action": "SCMP_ACT_ALLOW" },
                { "names": ["mount"], "action": "SCMP_ACT_ALLOW", "includes": { "caps": ["CAP_SYS_ADMIN"] } }
            ]
        }"#,
    )
    .unwrap();
    let comp_admin = Command::new(cli_bin())
        .args([
            "compile",
            moby_json_path.to_str().unwrap(),
            "--arch",
            "x86_64",
            "--cap",
            "CAP_SYS_ADMIN",
            "--format",
            "raw-bpf",
            "-o",
            moby_bpf_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(comp_admin.status.success());

    // With matching --cap CAP_SYS_ADMIN -> PASS (exit 0)
    let ver_match = Command::new(cli_bin())
        .args([
            "verify",
            moby_json_path.to_str().unwrap(),
            moby_bpf_path.to_str().unwrap(),
            "--arch",
            "x86_64",
            "--cap",
            "CAP_SYS_ADMIN",
            "--samples",
            "200",
        ])
        .output()
        .unwrap();
    assert!(ver_match.status.success());

    // Without --cap CAP_SYS_ADMIN -> FAIL (exit 1, counterexample on mount!)
    let ver_mismatch = Command::new(cli_bin())
        .args([
            "verify",
            moby_json_path.to_str().unwrap(),
            moby_bpf_path.to_str().unwrap(),
            "--arch",
            "x86_64",
            "--samples",
            "200",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(ver_mismatch.status.code(), Some(1));
    let mv: serde_json::Value = serde_json::from_slice(&ver_mismatch.stdout).unwrap();
    assert_eq!(mv["no_counterexample_found"], false);
    assert!(mv["mismatch"].is_object());

    // Invalid OCI JSON (args[].index = 6) fails closed with exit 1 (zero panic!).
    let bad_json_path = tmp.join("bad_idx6.json");
    std::fs::write(
        &bad_json_path,
        r#"{
            "defaultAction": "SCMP_ACT_ERRNO",
            "architectures": ["SCMP_ARCH_X86_64"],
            "syscalls": [{
                "names": ["read"],
                "action": "SCMP_ACT_ALLOW",
                "args": [{ "index": 6, "value": 1, "op": "SCMP_CMP_EQ" }]
            }]
        }"#,
    )
    .unwrap();
    let bad_ver = Command::new(cli_bin())
        .args([
            "verify",
            bad_json_path.to_str().unwrap(),
            moby_bpf_path.to_str().unwrap(),
            "--arch",
            "x86_64",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_ver.status.code(), Some(1));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cli_learn_v02_multi_trace_oci_json_bundle_compression_and_permissive_rejection() {
    let tmp = std::env::temp_dir().join(format!(
        "seccomp-synth-learn-v02-test-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&tmp).unwrap();

    let t1 = tmp.join("t1.strace");
    let t2 = tmp.join("t2.audit");
    std::fs::write(
        &t1,
        "100 ioctl(1, TCGETS, 0x7fff) = 0\n\
         100 ioctl(1, TIOCGWINSZ, 0x7fff) = 0\n\
         100 ioctl(1, FIONBIO, 0x7fff) = 0\n\
         100 socket(AF_INET, SOCK_STREAM, 0) = 4\n",
    )
    .unwrap();
    std::fs::write(
        &t2,
        "type=SYSCALL msg=audit(1700000000.001:1): arch=c000003e syscall=0 success=yes exit=1 a0=0 a1=0 a2=1 a3=0\n\
         type=SECCOMP msg=audit(1700000000.002:2): arch=c000003e syscall=39 code=0x7ffc0000\n",
    )
    .unwrap();

    // 1. Multi-trace learn with --compress-bundles and --report-json -> .caps
    let caps_out = tmp.join("compressed.caps");
    let report_out = tmp.join("learn_report.json");
    let l1 = Command::new(cli_bin())
        .args([
            "learn",
            t1.to_str().unwrap(),
            t2.to_str().unwrap(),
            "--arch",
            "x86_64",
            "--compress-bundles",
            "--report-json",
            report_out.to_str().unwrap(),
            "-o",
            caps_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(l1.status.success(), "multi-trace learn failed: {:?}", l1);
    let caps_text = std::fs::read_to_string(&caps_out).unwrap();
    assert!(caps_text.contains("use capability safe_tty;"));
    let report_v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&report_out).unwrap()).unwrap();
    assert_eq!(report_v["parsed_events"], 6);
    assert_eq!(
        report_v["audit_report"]["findings"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // 2. Direct --format oci-json export
    let oci_out = tmp.join("learned.json");
    let l2 = Command::new(cli_bin())
        .args([
            "learn",
            t1.to_str().unwrap(),
            t2.to_str().unwrap(),
            "--arch",
            "x86_64",
            "--format",
            "oci-json",
            "-o",
            oci_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        l2.status.success(),
        "learn --format oci-json failed: {:?}",
        l2
    );
    let oci_v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&oci_out).unwrap()).unwrap();
    assert_eq!(oci_v["defaultAction"], "SCMP_ACT_ERRNO");
    assert_eq!(oci_v["defaultErrnoRet"], 38);

    // 3. Permissive --default-action allow MUST fail closed with exit 1!
    let bad_def = Command::new(cli_bin())
        .args([
            "learn",
            t1.to_str().unwrap(),
            "--arch",
            "x86_64",
            "--default-action",
            "allow",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_def.status.code(), Some(1));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cli_diff_regression_gate_exit_codes_and_cross_format_oci_vs_caps() {
    let tmp = std::env::temp_dir().join(format!(
        "seccomp-synth-diff-cli-test-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&tmp).unwrap();

    let base_json = tmp.join("base.json");
    let tight_caps = tmp.join("tight.caps");
    let wide_caps = tmp.join("wide.caps");
    std::fs::write(
        &base_json,
        r#"{
            "defaultAction": "SCMP_ACT_ERRNO",
            "defaultErrnoRet": 1,
            "architectures": ["SCMP_ARCH_X86_64"],
            "syscalls": [
                { "names": ["read", "write", "ioctl"], "action": "SCMP_ACT_ALLOW" },
                { "names": ["socket"], "action": "SCMP_ACT_ALLOW", "args": [{ "index": 0, "value": 40, "op": "SCMP_CMP_NE" }] }
            ]
        }"#,
    )
    .unwrap();
    std::fs::write(
        &tight_caps,
        "arch = x86_64\ndefault_action = errno(EPERM)\nallow syscall read\nallow syscall write\nallow syscall ioctl where arg1 == TCGETS\nallow syscall socket where arg0 == AF_INET\n",
    )
    .unwrap();
    std::fs::write(
        &wide_caps,
        "arch = x86_64\ndefault_action = errno(EPERM)\nallow syscall read\nallow syscall write\nallow syscall ioctl\nallow syscall socket\nallow syscall unshare\nallow syscall mount\n",
    )
    .unwrap();

    // 1. Tightened .caps vs baseline .json -> exit 0!
    let pass_out = Command::new(cli_bin())
        .args([
            "diff",
            base_json.to_str().unwrap(),
            tight_caps.to_str().unwrap(),
            "--arch",
            "x86_64",
            "--fail-on-widening",
            "--fail-on-new-findings",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        pass_out.status.code(),
        Some(0),
        "tightened diff should exit 0: {:?}",
        pass_out
    );
    let pass_v: serde_json::Value = serde_json::from_slice(&pass_out.stdout).unwrap();
    assert!(pass_v["resolved_audit_findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rule_id"] == "SSA013"));

    // 2. Widened .caps (unconditional socket allowing AF_VSOCK=40 + unshare + mount -> SEG001) -> exit 3!
    let fail_out = Command::new(cli_bin())
        .args([
            "diff",
            base_json.to_str().unwrap(),
            wide_caps.to_str().unwrap(),
            "--arch",
            "x86_64",
            "--fail-on-widening",
            "--fail-on-new-findings",
            "--format",
            "sarif",
        ])
        .output()
        .unwrap();
    assert_eq!(
        fail_out.status.code(),
        Some(3),
        "widened diff should exit 3: {:?}",
        fail_out
    );
    let sarif: serde_json::Value = serde_json::from_slice(&fail_out.stdout).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert!(results.iter().any(|r| r["ruleId"] == "SDIFF001"));
    assert!(results.iter().any(|r| r["ruleId"] == "SEG001"));

    let _ = std::fs::remove_dir_all(&tmp);
}
