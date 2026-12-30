use std::process::Command;

use seccomp_synth::arch::Arch;
use seccomp_synth::codegen::CompileError;
use seccomp_synth::dsl::parse_caps;
use seccomp_synth::format::{decode_raw_bpf, disassemble_cbpf, emit_c_header, encode_raw_bpf};
use seccomp_synth::oci::{compile_oci_json, compile_oci_seccomp, eval_oci_seccomp};
use seccomp_synth::vm::reference_spec_eval;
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
