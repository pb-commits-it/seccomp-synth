use seccomp_synth::arch::{syscall_number, Arch};
use seccomp_synth::audit::audit_policy;
use seccomp_synth::codegen::{compile_bpf, compile_canonical_bpf, CompileOptions};
use seccomp_synth::dsl::{
    parse_caps, SeccompAction, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO, SECCOMP_RET_KILL_PROCESS,
    SECCOMP_RET_KILL_THREAD,
};
use seccomp_synth::ir::normalize_policy;
use seccomp_synth::oci::{
    compile_oci_json, compile_oci_seccomp, eval_oci_seccomp, eval_oci_seccomp_checked,
    import_oci_json, import_oci_seccomp, CapPreset, OciImportError, OciImportOptions,
    OciImportWarning, OciSeccomp, MAX_OCI_JSON_BYTES,
};
use seccomp_synth::vm::eval_cbpf;
use seccomp_synth::SeccompData;

fn probe(arch: Arch, nr: u32, args: [u64; 6]) -> SeccompData {
    SeccompData {
        nr: nr as i32,
        arch: arch.audit_arch(),
        instruction_pointer: 0x7fff_0000_1234,
        args,
    }
}

/// Defect 2.1 (Red -> Green): omitted `valueTwo` in OCI `args[]` must default to `0`.
#[test]
fn imports_omitted_value_two() {
    let json = r#"{
        "defaultAction": "SCMP_ACT_ERRNO",
        "architectures": ["SCMP_ARCH_X86_64"],
        "syscalls": [{
            "names": ["ioctl"],
            "action": "SCMP_ACT_ALLOW",
            "args": [{ "index": 1, "value": 21505, "op": "SCMP_CMP_EQ" }]
        }]
    }"#;
    let spec: OciSeccomp = serde_json::from_str(json).expect("omitted valueTwo deserializes");
    assert_eq!(spec.syscalls[0].args[0].value_two, 0);

    let imported = import_oci_json(json, &OciImportOptions::new(Arch::X86_64))
        .expect("omitted valueTwo imports cleanly");
    let ioctl_nr = syscall_number(Arch::X86_64, "ioctl").unwrap();
    assert_eq!(
        imported
            .canonical
            .eval(&probe(Arch::X86_64, ioctl_nr, [1, 0x5401, 0, 0, 0, 0])),
        SECCOMP_RET_ALLOW
    );
    assert_eq!(
        imported
            .canonical
            .eval(&probe(Arch::X86_64, ioctl_nr, [1, 0x5412, 0, 0, 0, 0])),
        SECCOMP_RET_ERRNO | 1
    );
}

/// Defect 2.2 (Red -> Green): Docker/Moby `"args": null` must deserialize as empty `args`.
#[test]
fn imports_null_args_array() {
    let json = r#"{
        "defaultAction": "SCMP_ACT_ERRNO",
        "architectures": ["SCMP_ARCH_X86_64"],
        "syscalls": [{
            "names": ["getpid"],
            "action": "SCMP_ACT_ALLOW",
            "args": null
        }]
    }"#;
    let spec: OciSeccomp = serde_json::from_str(json).expect("null args deserializes");
    assert!(spec.syscalls[0].args.is_empty());

    let imported = import_oci_json(json, &OciImportOptions::new(Arch::X86_64))
        .expect("null args imports cleanly");
    let getpid_nr = syscall_number(Arch::X86_64, "getpid").unwrap();
    assert_eq!(
        imported
            .canonical
            .eval(&probe(Arch::X86_64, getpid_nr, [0; 6])),
        SECCOMP_RET_ALLOW
    );
}

/// Defect 2.3 (Red -> Green): OCI `SCMP_ACT_KILL` maps to `KillThread` (`0x0000_0000`),
/// while `SCMP_ACT_KILL_PROCESS` maps to `KillProcess` (`0x8000_0000`).
#[test]
fn scmp_act_kill_maps_to_kill_thread() {
    let json = r#"{
        "defaultAction": "SCMP_ACT_ALLOW",
        "architectures": ["SCMP_ARCH_X86_64"],
        "syscalls": [
            { "names": ["ptrace"], "action": "SCMP_ACT_KILL" },
            { "names": ["bpf"], "action": "SCMP_ACT_KILL_PROCESS" }
        ]
    }"#;
    let spec: OciSeccomp = serde_json::from_str(json).unwrap();
    let ptrace_nr = syscall_number(Arch::X86_64, "ptrace").unwrap();
    let bpf_nr = syscall_number(Arch::X86_64, "bpf").unwrap();

    assert_eq!(
        eval_oci_seccomp(&spec, Arch::X86_64, &probe(Arch::X86_64, ptrace_nr, [0; 6])),
        SECCOMP_RET_KILL_THREAD
    );
    assert_eq!(
        eval_oci_seccomp(&spec, Arch::X86_64, &probe(Arch::X86_64, bpf_nr, [0; 6])),
        SECCOMP_RET_KILL_PROCESS
    );
    let imported = import_oci_json(json, &OciImportOptions::new(Arch::X86_64)).unwrap();
    assert_eq!(
        imported.canonical.syscalls[&ptrace_nr][0].action,
        SeccompAction::KillThread
    );
    assert_eq!(
        imported.canonical.syscalls[&bpf_nr][0].action,
        SeccompAction::KillProcess
    );
}

/// Defect 2.4 (Red -> Green): Moby `includes`/`excludes` (`caps`, `arches`, `minKernel`)
/// evaluation with `CapPreset::Unprivileged` vs `CapPreset::DockerDefault` vs `--cap`.
#[test]
fn evaluates_moby_includes_excludes() {
    let json = r#"{
        "defaultAction": "SCMP_ACT_ERRNO",
        "defaultErrnoRet": 1,
        "archMap": [
            { "architecture": "SCMP_ARCH_X86_64", "subArchitectures": ["SCMP_ARCH_X86", "SCMP_ARCH_X32"] },
            { "architecture": "SCMP_ARCH_AARCH64", "subArchitectures": ["SCMP_ARCH_ARM"] }
        ],
        "syscalls": [
            {
                "names": ["mount"],
                "action": "SCMP_ACT_ALLOW",
                "includes": { "caps": ["CAP_SYS_ADMIN"] }
            },
            {
                "names": ["chroot"],
                "action": "SCMP_ACT_ALLOW",
                "includes": { "caps": ["CAP_SYS_CHROOT"] }
            },
            {
                "names": ["clone"],
                "action": "SCMP_ACT_ALLOW",
                "args": [{ "index": 0, "value": 2114060288, "valueTwo": 0, "op": "SCMP_CMP_MASKED_EQ" }],
                "excludes": { "caps": ["CAP_SYS_ADMIN"], "arches": ["s390x"] }
            },
            {
                "names": ["clone"],
                "action": "SCMP_ACT_ALLOW",
                "includes": { "caps": ["CAP_SYS_ADMIN"] }
            },
            {
                "names": ["clone3"],
                "action": "SCMP_ACT_ERRNO",
                "errnoRet": 38,
                "includes": { "minKernel": "5.3" }
            },
            {
                "names": ["arch_prctl"],
                "action": "SCMP_ACT_ALLOW",
                "includes": { "arches": ["amd64"] }
            }
        ]
    }"#;

    let mount_nr = syscall_number(Arch::X86_64, "mount").unwrap();
    let chroot_nr = syscall_number(Arch::X86_64, "chroot").unwrap();
    let clone3_nr = syscall_number(Arch::X86_64, "clone3").unwrap();
    let arch_prctl_nr = syscall_number(Arch::X86_64, "arch_prctl").unwrap();

    // Unprivileged preset: neither mount nor chroot allowed; compat sub-arches stripped with warning.
    let unpriv = import_oci_json(json, &OciImportOptions::new(Arch::X86_64)).unwrap();
    assert!(unpriv.effective_caps.is_empty());
    assert_eq!(
        unpriv
            .canonical
            .eval(&probe(Arch::X86_64, mount_nr, [0; 6])),
        SECCOMP_RET_ERRNO | 1
    );
    assert_eq!(
        unpriv
            .canonical
            .eval(&probe(Arch::X86_64, chroot_nr, [0; 6])),
        SECCOMP_RET_ERRNO | 1
    );
    assert_eq!(
        unpriv
            .canonical
            .eval(&probe(Arch::X86_64, clone3_nr, [0; 6])),
        SECCOMP_RET_ERRNO | 38
    );
    assert_eq!(
        unpriv
            .canonical
            .eval(&probe(Arch::X86_64, arch_prctl_nr, [0; 6])),
        SECCOMP_RET_ALLOW
    );
    assert!(unpriv.warnings.iter().any(|w| matches!(
        w,
        OciImportWarning::StrippedCompatSubArch { sub_arch } if sub_arch == "SCMP_ARCH_X32"
    )));

    // DockerDefault preset: chroot allowed (CAP_SYS_CHROOT), mount still denied!
    let mut docker_opts = OciImportOptions::new(Arch::X86_64);
    docker_opts.cap_preset = CapPreset::DockerDefault;
    let docker = import_oci_json(json, &docker_opts).unwrap();
    assert!(docker.effective_caps.contains("CAP_SYS_CHROOT"));
    assert_eq!(
        docker
            .canonical
            .eval(&probe(Arch::X86_64, chroot_nr, [0; 6])),
        SECCOMP_RET_ALLOW
    );
    assert_eq!(
        docker
            .canonical
            .eval(&probe(Arch::X86_64, mount_nr, [0; 6])),
        SECCOMP_RET_ERRNO | 1
    );

    // Adding CAP_SYS_ADMIN unlocks mount and unconditional clone!
    let mut admin_opts = OciImportOptions::new(Arch::X86_64);
    admin_opts.extra_caps.insert("CAP_SYS_ADMIN".into());
    let admin = import_oci_json(json, &admin_opts).unwrap();
    assert_eq!(
        admin.canonical.eval(&probe(Arch::X86_64, mount_nr, [0; 6])),
        SECCOMP_RET_ALLOW
    );

    // aarch64: arch_prctl excluded by includes.arches=["amd64"], SCMP_ARCH_ARM stripped with warning.
    let arm = import_oci_json(json, &OciImportOptions::new(Arch::Aarch64)).unwrap();
    assert!(arm.warnings.iter().any(|w| matches!(
        w,
        OciImportWarning::StrippedCompatSubArch { sub_arch } if sub_arch == "SCMP_ARCH_ARM"
    )));

    // Action-aware minKernel when kernel_version = None:
    // 1. Permissive rule with minKernel under restrictive default -> skipped with warning.
    let perm_mk = r#"{
        "defaultAction": "SCMP_ACT_ERRNO",
        "architectures": ["SCMP_ARCH_X86_64"],
        "syscalls": [{
            "names": ["getpid"],
            "action": "SCMP_ACT_ALLOW",
            "includes": { "minKernel": "5.10" }
        }]
    }"#;
    let mut no_kv = OciImportOptions::new(Arch::X86_64);
    no_kv.kernel_version = None;
    let perm_res = import_oci_json(perm_mk, &no_kv).unwrap();
    assert!(perm_res
        .warnings
        .iter()
        .any(|w| matches!(w, OciImportWarning::SkippedUnresolvedMinKernel { .. })));

    // 2. Strict schema rejects unresolved minKernel even on permissive rule.
    let mut strict_no_kv = no_kv.clone();
    strict_no_kv.strict_schema = true;
    assert!(matches!(
        import_oci_json(perm_mk, &strict_no_kv),
        Err(OciImportError::UnresolvedKernelCondition { .. })
    ));

    // 3. Restrictive rule with minKernel under permissive default -> ALWAYS fail closed!
    let deny_mk = r#"{
        "defaultAction": "SCMP_ACT_ALLOW",
        "architectures": ["SCMP_ARCH_X86_64"],
        "syscalls": [{
            "names": ["ptrace"],
            "action": "SCMP_ACT_ERRNO",
            "includes": { "minKernel": "5.10" }
        }]
    }"#;
    assert!(matches!(
        import_oci_json(deny_mk, &no_kv),
        Err(OciImportError::UnresolvedKernelCondition { .. })
    ));
}

/// Defect 2.5 (Red -> Green): Independent upstream `runc`/`libseccomp` precedence verdicts.
#[test]
fn runc_libseccomp_precedence_and_empty_arches() {
    let ioctl_nr = syscall_number(Arch::X86_64, "ioctl").unwrap();
    let read_nr = syscall_number(Arch::X86_64, "read").unwrap();

    // 1. Default-action rule before ALLOW rule for ioctl -> runc matchCall skips default-action rule,
    //    so ioctl(TCGETS) MUST be ALLOWED!
    let default_before_allow = r#"{
        "defaultAction": "SCMP_ACT_ERRNO",
        "defaultErrnoRet": 1,
        "architectures": ["SCMP_ARCH_X86_64"],
        "syscalls": [
            { "names": ["ioctl"], "action": "SCMP_ACT_ERRNO", "errnoRet": 1 },
            { "names": ["ioctl"], "action": "SCMP_ACT_ALLOW", "args": [
                { "index": 1, "value": 21505, "op": "SCMP_CMP_EQ" }
            ]}
        ]
    }"#;
    let imp1 = import_oci_json(default_before_allow, &OciImportOptions::new(Arch::X86_64)).unwrap();
    assert!(imp1
        .warnings
        .iter()
        .any(|w| matches!(w, OciImportWarning::SkippedDefaultActionRule { .. })));
    assert_eq!(
        imp1.canonical
            .eval(&probe(Arch::X86_64, ioctl_nr, [1, 0x5401, 0, 0, 0, 0])),
        SECCOMP_RET_ALLOW
    );

    // 2. Conditional ERRNO(EPERM) on arg1 == TIOCSTI followed by unconditional ALLOW for ioctl:
    //    libseccomp rule DB lets unconditional ALLOW subsume conditional ERRNO regardless of order!
    //    Must emit UnconditionalSubsumedConditional warning AND audit_policy must catch SSA013!
    let cond_then_uncond = r#"{
        "defaultAction": "SCMP_ACT_KILL_PROCESS",
        "architectures": ["SCMP_ARCH_X86_64"],
        "syscalls": [
            {
                "names": ["ioctl"],
                "action": "SCMP_ACT_ERRNO",
                "errnoRet": 1,
                "args": [{ "index": 1, "value": 21522, "op": "SCMP_CMP_EQ" }]
            },
            {
                "names": ["ioctl"],
                "action": "SCMP_ACT_ALLOW"
            }
        ]
    }"#;
    let imp2 = import_oci_json(cond_then_uncond, &OciImportOptions::new(Arch::X86_64)).unwrap();
    assert!(imp2.warnings.iter().any(|w| matches!(
        w,
        OciImportWarning::UnconditionalSubsumedConditional { syscall, .. } if syscall == "ioctl"
    )));
    assert_eq!(
        imp2.canonical
            .eval(&probe(Arch::X86_64, ioctl_nr, [1, 0x5412, 0, 0, 0, 0])),
        SECCOMP_RET_ALLOW
    );
    let report = audit_policy(&imp2.policy).unwrap();
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "SSA013" && f.line.is_none()),
        "expected SSA013 with line: None on imported OCI profile, got {:?}",
        report.findings
    );

    // 3. Empty architectures: [] -> defaults to native arch (matching runc), so read is ALLOWED!
    let empty_arches = r#"{
        "defaultAction": "SCMP_ACT_ERRNO",
        "architectures": [],
        "syscalls": [{ "names": ["read"], "action": "SCMP_ACT_ALLOW" }]
    }"#;
    let imp3 = import_oci_json(empty_arches, &OciImportOptions::new(Arch::X86_64)).unwrap();
    assert_eq!(
        imp3.canonical.eval(&probe(Arch::X86_64, read_nr, [0; 6])),
        SECCOMP_RET_ALLOW
    );
    let spec3: OciSeccomp = serde_json::from_str(empty_arches).unwrap();
    assert_eq!(
        eval_oci_seccomp(&spec3, Arch::X86_64, &probe(Arch::X86_64, read_nr, [0; 6])),
        SECCOMP_RET_ALLOW
    );

    // 4a. Overlapping mixed-action conditional rules -> fail closed AmbiguousPrecedence!
    let overlap = r#"{
        "defaultAction": "SCMP_ACT_KILL_PROCESS",
        "architectures": ["SCMP_ARCH_X86_64"],
        "syscalls": [
            { "names": ["read"], "action": "SCMP_ACT_ALLOW", "args": [{ "index": 2, "value": 4096, "op": "SCMP_CMP_LE" }] },
            { "names": ["read"], "action": "SCMP_ACT_ERRNO", "errnoRet": 1, "args": [{ "index": 2, "value": 1024, "op": "SCMP_CMP_GE" }] }
        ]
    }"#;
    assert!(matches!(
        import_oci_json(overlap, &OciImportOptions::new(Arch::X86_64)),
        Err(OciImportError::AmbiguousPrecedence { .. })
    ));

    // 4b. Provably disjoint mixed-action conditional rules -> succeeds!
    let disjoint = r#"{
        "defaultAction": "SCMP_ACT_KILL_PROCESS",
        "architectures": ["SCMP_ARCH_X86_64"],
        "syscalls": [
            { "names": ["read"], "action": "SCMP_ACT_ALLOW", "args": [{ "index": 2, "value": 1024, "op": "SCMP_CMP_LE" }] },
            { "names": ["read"], "action": "SCMP_ACT_ERRNO", "errnoRet": 1, "args": [{ "index": 2, "value": 4096, "op": "SCMP_CMP_GE" }] }
        ]
    }"#;
    let imp_disjoint = import_oci_json(disjoint, &OciImportOptions::new(Arch::X86_64)).unwrap();
    assert_eq!(
        imp_disjoint
            .canonical
            .eval(&probe(Arch::X86_64, read_nr, [0, 0, 512, 0, 0, 0])),
        SECCOMP_RET_ALLOW
    );
    assert_eq!(
        imp_disjoint
            .canonical
            .eval(&probe(Arch::X86_64, read_nr, [0, 0, 8192, 0, 0, 0])),
        SECCOMP_RET_ERRNO | 1
    );
    assert_eq!(
        imp_disjoint
            .canonical
            .eval(&probe(Arch::X86_64, read_nr, [0, 0, 2048, 0, 0, 0])),
        SECCOMP_RET_KILL_PROCESS
    );

    // 5. Conflicting unconditional actions -> fail closed ConflictingUnconditionalRules!
    let conflict = r#"{
        "defaultAction": "SCMP_ACT_KILL_PROCESS",
        "architectures": ["SCMP_ARCH_X86_64"],
        "syscalls": [
            { "names": ["read"], "action": "SCMP_ACT_ALLOW" },
            { "names": ["read"], "action": "SCMP_ACT_ERRNO", "errnoRet": 1 }
        ]
    }"#;
    assert!(matches!(
        import_oci_json(conflict, &OciImportOptions::new(Arch::X86_64)),
        Err(OciImportError::ConflictingUnconditionalRules { .. })
    ));
}

/// Defect 2.6 (Red -> Green): `args[].index >= 6` must fail closed without panicking.
#[test]
fn rejects_arg_index_ge_6_without_panic() {
    let json = r#"{
        "defaultAction": "SCMP_ACT_ERRNO",
        "architectures": ["SCMP_ARCH_X86_64"],
        "syscalls": [{
            "names": ["read"],
            "action": "SCMP_ACT_ALLOW",
            "args": [{ "index": 6, "value": 1, "op": "SCMP_CMP_EQ" }]
        }]
    }"#;
    assert!(matches!(
        import_oci_json(json, &OciImportOptions::new(Arch::X86_64)),
        Err(OciImportError::InvalidArgIndex { index: 6 })
    ));
    let spec: OciSeccomp = serde_json::from_str(json).unwrap();
    let p = probe(Arch::X86_64, 0, [0; 6]);
    assert!(matches!(
        eval_oci_seccomp_checked(&spec, &OciImportOptions::new(Arch::X86_64), &p),
        Err(OciImportError::InvalidArgIndex { index: 6 })
    ));
    // Legacy eval_oci_seccomp fails closed to SECCOMP_RET_KILL_PROCESS without panicking!
    assert_eq!(
        eval_oci_seccomp(&spec, Arch::X86_64, &p),
        SECCOMP_RET_KILL_PROCESS
    );
}

#[test]
fn fail_closed_negative_schema_flags_unknown_fields_and_legacy_name() {
    // Unknown field typo "arg" instead of "args": warns by default, fails under strict_schema!
    let typo = r#"{
        "defaultAction": "SCMP_ACT_ERRNO",
        "architectures": ["SCMP_ARCH_X86_64"],
        "syscalls": [{
            "name": "read",
            "action": "SCMP_ACT_ALLOW",
            "arg": [{ "index": 0, "value": 1, "op": "SCMP_CMP_EQ" }]
        }]
    }"#;
    let imp = import_oci_json(typo, &OciImportOptions::new(Arch::X86_64)).unwrap();
    assert!(imp.warnings.iter().any(|w| matches!(
        w,
        OciImportWarning::UnknownField { field, .. } if field == "arg"
    )));
    let mut strict = OciImportOptions::new(Arch::X86_64);
    strict.strict_schema = true;
    assert!(matches!(
        import_oci_json(typo, &strict),
        Err(OciImportError::UnknownField { ref field, .. }) if field == "arg"
    ));

    // SECCOMP_FILTER_FLAG_SPEC_ALLOW warns; unknown/listener flags reject!
    let spec_allow = r#"{
        "defaultAction": "SCMP_ACT_ERRNO",
        "architectures": ["SCMP_ARCH_X86_64"],
        "flags": ["SECCOMP_FILTER_FLAG_SPEC_ALLOW"],
        "syscalls": []
    }"#;
    let imp_flag = import_oci_json(spec_allow, &OciImportOptions::new(Arch::X86_64)).unwrap();
    assert!(imp_flag
        .warnings
        .iter()
        .any(|w| matches!(w, OciImportWarning::SpecAllowFlag)));

    for bad_json in [
        r#"{"defaultAction":"SCMP_ACT_ERRNO","architectures":["SCMP_ARCH_X86_64"],"flags":["SECCOMP_FILTER_FLAG_UNKNOWN"],"syscalls":[]}"#,
        r#"{"defaultAction":"SCMP_ACT_ERRNO","architectures":["SCMP_ARCH_X86_64"],"flags":["SECCOMP_FILTER_FLAG_NEW_LISTENER"],"syscalls":[]}"#,
        r#"{"defaultAction":"SCMP_ACT_NOTIFY","architectures":["SCMP_ARCH_X86_64"],"syscalls":[]}"#,
        r#"{"defaultAction":"SCMP_ACT_ERRNO","architectures":["SCMP_ARCH_X86_64"],"listenerPath":"/run/s.sock","syscalls":[]}"#,
        r#"{"defaultAction":"SCMP_ACT_ERRNO","architectures":["SCMP_ARCH_X86_64"],"syscalls":[{"names":["read"],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"value":1,"valueTwo":2,"op":"SCMP_CMP_EQ"}]}]}"#,
        r#"{"defaultAction":"SCMP_ACT_ERRNO","architectures":["SCMP_ARCH_X86_64"],"syscalls":[{"names":["read"],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"value":1,"op":"SCMP_CMP_EQ"},{"index":0,"value":2,"op":"SCMP_CMP_NE"}]}]}"#,
        r#"{"defaultAction":"SCMP_ACT_ALLOW","architectures":["SCMP_ARCH_X86_64"],"syscalls":[{"names":["not_a_real_syscall_xyz"],"action":"SCMP_ACT_ERRNO"}]}"#,
        r#"{"defaultAction":"SCMP_ACT_ERRNO","architectures":["SCMP_ARCH_AARCH64"],"syscalls":[]}"#,
    ] {
        assert!(
            import_oci_json(bad_json, &OciImportOptions::new(Arch::X86_64)).is_err(),
            "expected fail-closed error for: {bad_json}"
        );
    }

    // Oversized JSON (> 4 MiB) rejected upfront.
    let huge = " ".repeat(MAX_OCI_JSON_BYTES + 1);
    assert!(matches!(
        import_oci_json(&huge, &OciImportOptions::new(Arch::X86_64)),
        Err(OciImportError::InputTooLarge { .. })
    ));

    // strict_arch rejects compat sub-arches.
    let compat = r#"{
        "defaultAction": "SCMP_ACT_ERRNO",
        "architectures": ["SCMP_ARCH_X86_64", "SCMP_ARCH_X32"],
        "syscalls": []
    }"#;
    let mut strict_arch = OciImportOptions::new(Arch::X86_64);
    strict_arch.strict_arch = true;
    assert!(matches!(
        import_oci_json(compat, &strict_arch),
        Err(OciImportError::CompatSubArchRejected { .. })
    ));
}

#[test]
fn bidirectional_caps_oci_roundtrip_and_cbpf_parity_on_both_arches() {
    for arch in [Arch::X86_64, Arch::Aarch64] {
        let caps = format!(
            r#"
            policy "rt-{arch}" {{
                arch = {arch};
                default_action = errno(EPERM);
                use capability base_runtime;
                use capability stdio;
                use capability threads;
                use capability safe_tty;
                use capability safe_prctl;
            }}
        "#
        );
        let ast = parse_caps(&caps).unwrap();
        let orig_canon = normalize_policy(&ast).unwrap();
        let oci_json = compile_oci_json(&ast).unwrap();
        let oci_spec = compile_oci_seccomp(&ast).unwrap();

        let imported = import_oci_json(&oci_json, &OciImportOptions::new(arch)).unwrap();
        assert!(
            imported.canonical.semantic_eq(&orig_canon),
            "round-trip canonical mismatch on {arch}"
        );
        let imported_from_struct =
            import_oci_seccomp(&oci_spec, &OciImportOptions::new(arch)).unwrap();
        assert!(imported_from_struct.canonical.semantic_eq(&orig_canon));

        let prog_orig = compile_bpf(&ast).unwrap();
        let prog_rt =
            compile_canonical_bpf(&imported.canonical, CompileOptions::default()).unwrap();

        let mmap_nr = syscall_number(arch, "mmap").unwrap();
        let ioctl_nr = syscall_number(arch, "ioctl").unwrap();
        let clone_nr = syscall_number(arch, "clone").unwrap();
        let clone3_nr = syscall_number(arch, "clone3").unwrap();
        let ptrace_nr = syscall_number(arch, "ptrace").unwrap();

        for p in [
            probe(arch, mmap_nr, [0, 4096, 3, 0x22, 0, 0]),
            probe(arch, mmap_nr, [0, 4096, 6, 0x22, 0, 0]),
            probe(arch, ioctl_nr, [1, 0x5401, 0, 0, 0, 0]),
            probe(arch, ioctl_nr, [1, 0x5412, 0, 0, 0, 0]),
            probe(arch, clone_nr, [0x0001_0000, 0, 0, 0, 0, 0]),
            probe(arch, clone_nr, [0x1000_0000, 0, 0, 0, 0, 0]),
            probe(arch, clone3_nr, [0; 6]),
            probe(arch, ptrace_nr, [0; 6]),
        ] {
            let v_orig = eval_cbpf(&prog_orig, &p).unwrap();
            let v_rt = eval_cbpf(&prog_rt, &p).unwrap();
            let v_oci =
                eval_oci_seccomp_checked(&oci_spec, &OciImportOptions::new(arch), &p).unwrap();
            assert_eq!(v_orig, v_rt, "cBPF parity failed on {arch} {p:?}");
            assert_eq!(v_orig, v_oci, "OCI parity failed on {arch} {p:?}");
        }
    }
}
