use std::collections::BTreeMap;

use proptest::prelude::*;
use seccomp_synth::arch::{Arch, AUDIT_ARCH_I386, X32_SYSCALL_BIT};
use seccomp_synth::codegen::{
    compile_bpf, compile_bpf_linear, compile_bpf_with_options, CompileOptions, DispatchStrategy,
};
use seccomp_synth::dsl::{
    parse_caps, ArgCmp, ArgExpr, CmpOp, PolicyAst, PolicyRule, RuleOrigin, SeccompAction,
    SECCOMP_RET_KILL_PROCESS,
};
use seccomp_synth::vm::{eval_cbpf, reference_spec_eval, verify_cbpf};
use seccomp_synth::SeccompData;

fn arb_action() -> impl Strategy<Value = SeccompAction> {
    prop_oneof![
        Just(SeccompAction::Allow),
        Just(SeccompAction::Errno(1)),
        Just(SeccompAction::Errno(38)),
        Just(SeccompAction::Trap),
        Just(SeccompAction::KillProcess),
        Just(SeccompAction::Log),
    ]
}

fn arb_u64_interesting() -> impl Strategy<Value = u64> {
    prop_oneof![
        Just(0u64),
        Just(1u64),
        Just(0x2u64),
        Just(0x4u64),
        Just(0x6u64),
        Just(0x5412u64),
        Just(0x1000_0000u64),
        Just(0xffff_ffffu64),
        Just(0x1_0000_0000u64),
        Just(0x1_0000_5412u64),
        Just(u64::MAX),
        any::<u64>(),
    ]
}

fn arb_expr(depth: u32) -> impl Strategy<Value = ArgExpr> {
    let leaf = prop_oneof![
        (0u8..6, 0u8..6, arb_u64_interesting()).prop_map(|(arg, op_i, value)| {
            let op = match op_i {
                0 => CmpOp::Eq,
                1 => CmpOp::Ne,
                2 => CmpOp::Lt,
                3 => CmpOp::Le,
                4 => CmpOp::Gt,
                _ => CmpOp::Ge,
            };
            ArgExpr::Cmp(ArgCmp { arg, op, value })
        }),
        (0u8..6, arb_u64_interesting(), arb_u64_interesting()).prop_map(|(arg, mask, val)| {
            ArgExpr::MaskedEq {
                arg,
                mask,
                value: val & mask,
            }
        }),
        (0u8..6, arb_u64_interesting(), arb_u64_interesting()).prop_map(|(arg, mask, val)| {
            ArgExpr::MaskedNe {
                arg,
                mask,
                value: val & mask,
            }
        }),
    ];
    if depth == 0 {
        leaf.boxed()
    } else {
        prop_oneof![
            3 => leaf,
            1 => (arb_expr(depth - 1), arb_expr(depth - 1))
                .prop_map(|(a, b)| ArgExpr::And(Box::new(a), Box::new(b))),
            1 => (arb_expr(depth - 1), arb_expr(depth - 1))
                .prop_map(|(a, b)| ArgExpr::Or(Box::new(a), Box::new(b))),
            1 => arb_expr(depth - 1).prop_map(|a| ArgExpr::Not(Box::new(a))),
        ]
        .boxed()
    }
}

fn arb_policy_and_input() -> impl Strategy<Value = (PolicyAst, SeccompData)> {
    (
        prop_oneof![Just(Arch::X86_64), Just(Arch::Aarch64)],
        arb_action(),
        prop::collection::vec(
            (0u32..64, arb_action(), prop::option::of(arb_expr(2))),
            0..16,
        ),
        prop_oneof![0i32..70, Just(-1i32), Just(X32_SYSCALL_BIT as i32 | 39)],
        prop::bool::weighted(0.9),
        prop::array::uniform6(arb_u64_interesting()),
    )
        .prop_map(|(arch, default_action, raw_rules, nr, valid_arch, args)| {
            let rules = raw_rules
                .into_iter()
                .enumerate()
                .map(|(idx, (syscall, action, predicate))| PolicyRule {
                    action,
                    syscall,
                    syscall_name: format!("nr_{syscall}"),
                    predicate,
                    origin: RuleOrigin::User { line: idx + 1 },
                })
                .collect();
            let policy = PolicyAst {
                name: None,
                arch,
                default_action,
                capabilities: Vec::new(),
                rules,
                weights: BTreeMap::new(),
            };
            let data = SeccompData {
                nr,
                arch: if valid_arch {
                    arch.audit_arch()
                } else {
                    AUDIT_ARCH_I386
                },
                instruction_pointer: 0x7fff_0000_1234,
                args,
            };
            (policy, data)
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(50_000))]
    #[test]
    fn cbpf_matches_reference_spec_over_50000_random_pairs((policy, data) in arb_policy_and_input()) {
        let prog = compile_bpf(&policy).expect("policy compiles");
        let stats = verify_cbpf(&prog).expect("compiled cBPF verifies");
        prop_assert!(stats.insn_count <= seccomp_synth::BPF_MAXINSNS);
        let got = eval_cbpf(&prog, &data).expect("cBPF evaluates");
        let expected = reference_spec_eval(&policy, &data).expect("reference eval succeeds");
        prop_assert_eq!(got, expected);
    }
}

#[test]
fn rejects_wrong_arch_x32_and_64bit_high_word_truncation_attacks() {
    let policy = parse_caps(
        r#"
        arch = x86_64
        default_action = errno(EPERM)
        allow syscall ioctl where arg1 == TCGETS
        allow syscall mmap where (arg2 & PROT_WRITE) == 0 || (arg2 & PROT_EXEC) == 0
        allow syscall getpid
    "#,
    )
    .unwrap();
    let prog = compile_bpf(&policy).unwrap();
    verify_cbpf(&prog).unwrap();

    // Wrong arch (int 0x80 ia32) -> mandatory KILL_PROCESS regardless of default_action!
    let ia32 = SeccompData {
        nr: 39,
        arch: AUDIT_ARCH_I386,
        instruction_pointer: 0,
        args: [0; 6],
    };
    assert_eq!(eval_cbpf(&prog, &ia32).unwrap(), SECCOMP_RET_KILL_PROCESS);

    // __X32_SYSCALL_BIT -> mandatory KILL_PROCESS!
    let x32 = SeccompData {
        nr: (X32_SYSCALL_BIT | 39) as i32,
        arch: Arch::X86_64.audit_arch(),
        instruction_pointer: 0,
        args: [0; 6],
    };
    assert_eq!(eval_cbpf(&prog, &x32).unwrap(), SECCOMP_RET_KILL_PROCESS);

    // 64-bit high-word spoofing: 0x1_0000_5401 != 0x5401 (TCGETS)
    let spoofed_ioctl = SeccompData {
        nr: 16,
        arch: Arch::X86_64.audit_arch(),
        instruction_pointer: 0,
        args: [1, 0x1_0000_5401, 0, 0, 0, 0],
    };
    assert_eq!(
        eval_cbpf(&prog, &spoofed_ioctl).unwrap(),
        SeccompAction::Errno(1).to_ret_u32()
    );

    // Exact 64-bit TCGETS passes
    let good_ioctl = SeccompData {
        nr: 16,
        arch: Arch::X86_64.audit_arch(),
        instruction_pointer: 0,
        args: [1, 0x5401, 0, 0, 0, 0],
    };
    assert_eq!(
        eval_cbpf(&prog, &good_ioctl).unwrap(),
        SeccompAction::Allow.to_ret_u32()
    );
}

#[test]
fn inserts_bpf_ja_trampolines_above_255_insns_and_bounds_bst_depth() {
    // 60 predicated syscalls => > 400 instructions, forcing BPF_JA trampolines across >255 jumps!
    let mut src = String::from("arch = x86_64\ndefault_action = errno(EPERM)\n");
    for nr in 0..60u32 {
        src.push_str(&format!(
            "allow syscall {nr} where arg0 >= 1 && arg0 <= 0x100000000 && arg1 != 0xdeadbeef && (arg2 & 0x6) != 0x6\n"
        ));
    }
    let big_policy = parse_caps(&src).unwrap();
    let prog = compile_bpf(&big_policy).unwrap();
    let stats = verify_cbpf(&prog).unwrap();
    assert!(
        stats.insn_count > 300,
        "expected large filter > 300 insns, got {}",
        stats.insn_count
    );
    assert!(
        stats.ja_trampolines > 0,
        "expected >0 BPF_JA trampolines for >255 jump span"
    );

    // Verify exact equivalence across all 60 syscalls (pass and fail cases).
    for nr in 0..60i32 {
        let pass = SeccompData {
            nr,
            arch: Arch::X86_64.audit_arch(),
            instruction_pointer: 0,
            args: [10, 0x1234, 0x2, 0, 0, 0],
        };
        assert_eq!(
            eval_cbpf(&prog, &pass).unwrap(),
            reference_spec_eval(&big_policy, &pass).unwrap()
        );
        let fail = SeccompData {
            nr,
            arch: Arch::X86_64.audit_arch(),
            instruction_pointer: 0,
            args: [10, 0x1234, 0x6, 0, 0, 0],
        };
        assert_eq!(
            eval_cbpf(&prog, &fail).unwrap(),
            reference_spec_eval(&big_policy, &fail).unwrap()
        );
    }

    // Deterministic worst-case path-length bound on a realistic 80-syscall profile.
    let mut profile80 = String::from("arch = x86_64\ndefault_action = errno(ENOSYS)\n");
    let realistic_nrs: Vec<u32> = seccomp_synth::arch::all_syscalls(Arch::X86_64)
        .iter()
        .take(80)
        .map(|&(nr, _)| nr)
        .collect();
    for nr in &realistic_nrs {
        profile80.push_str(&format!("allow syscall {nr}\n"));
    }
    let p80 = parse_caps(&profile80).unwrap();
    let bst = compile_bpf_with_options(
        &p80,
        CompileOptions::with_strategy(DispatchStrategy::BalancedBst),
    )
    .unwrap();
    let lin = compile_bpf_linear(&p80).unwrap();
    let bst_stats = verify_cbpf(&bst).unwrap();
    let lin_stats = verify_cbpf(&lin).unwrap();
    // ceil(log2(80)) + 5 = 7 + 5 = 12 vs linear >= 83
    assert!(
        bst_stats.max_path_len <= 12,
        "expected BST worst-case path <= 12, got {}",
        bst_stats.max_path_len
    );
    assert!(lin_stats.max_path_len >= 83);
}

#[test]
fn weighted_optimal_bst_shortens_hot_syscall_path_and_verifier_rejects_malformed() {
    use seccomp_synth::vm::opcodes::{
        BPF_ABS, BPF_ALU, BPF_DIV, BPF_JA, BPF_JMP, BPF_K, BPF_LD, BPF_RET, BPF_W,
    };
    use seccomp_synth::vm::{eval_cbpf_with_steps, VerifyError};
    use seccomp_synth::SockFilter;

    // 40 non-adjacent syscalls (0, 2, 4, ..., 78) with nr=78 overwhelmingly hot.
    let mut src = String::from("arch = x86_64\ndefault_action = errno(EPERM)\n");
    for i in 0..40u32 {
        src.push_str(&format!("allow syscall {}\n", i * 2));
    }
    src.push_str("weight syscall 78 = 100000\n");
    let policy = parse_caps(&src).unwrap();
    let balanced = compile_bpf_with_options(
        &policy,
        CompileOptions::with_strategy(DispatchStrategy::BalancedBst),
    )
    .unwrap();
    let weighted = compile_bpf_with_options(
        &policy,
        CompileOptions::with_strategy(DispatchStrategy::WeightedOptimalBst),
    )
    .unwrap();

    let hot = SeccompData {
        nr: 78,
        arch: Arch::X86_64.audit_arch(),
        instruction_pointer: 0,
        args: [0; 6],
    };
    let (r_bal, steps_bal) = eval_cbpf_with_steps(&balanced, &hot).unwrap();
    let (r_opt, steps_opt) = eval_cbpf_with_steps(&weighted, &hot).unwrap();
    assert_eq!(r_bal, r_opt);
    assert_eq!(r_opt, SeccompAction::Allow.to_ret_u32());
    assert!(
        steps_opt < steps_bal,
        "weighted Optimal BST should evaluate hot syscall faster ({steps_opt} vs {steps_bal})"
    );

    // Malformed cBPF verifier rejections
    assert_eq!(verify_cbpf(&[]), Err(VerifyError::EmptyProgram));
    assert!(matches!(
        verify_cbpf(&[SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 0
        }]),
        Err(VerifyError::LastNotRet { .. })
    ));
    assert!(matches!(
        verify_cbpf(&[
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: 3
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: 0
            },
        ]),
        Err(VerifyError::InvalidSeccompLoad { .. })
    ));
    assert!(matches!(
        verify_cbpf(&[
            SockFilter {
                code: BPF_JMP | BPF_JA,
                jt: 0,
                jf: 0,
                k: 5
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: 0
            },
        ]),
        Err(VerifyError::OutOfBoundsJump { .. })
    ));
    assert!(matches!(
        verify_cbpf(&[
            SockFilter {
                code: BPF_ALU | BPF_DIV | BPF_K,
                jt: 0,
                jf: 0,
                k: 0
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: 0
            },
        ]),
        Err(VerifyError::DivisionByZero { .. })
    ));
}

fn arb_full_range_policy() -> impl Strategy<Value = PolicyAst> {
    (
        prop_oneof![Just(Arch::X86_64), Just(Arch::Aarch64)],
        arb_action(),
        prop::collection::vec(
            (0u32..462, arb_action(), prop::option::of(arb_expr(2))),
            1..14,
        ),
    )
        .prop_map(|(arch, default_action, raw_rules)| {
            let mut weights = BTreeMap::new();
            let rules: Vec<PolicyRule> = raw_rules
                .into_iter()
                .enumerate()
                .map(|(idx, (syscall, action, predicate))| {
                    weights.insert(syscall, (idx as u64 + 1) * 10);
                    PolicyRule {
                        action,
                        syscall,
                        syscall_name: format!("nr_{syscall}"),
                        predicate,
                        origin: RuleOrigin::User { line: idx + 1 },
                    }
                })
                .collect();
            PolicyAst {
                name: Some("multi-arch-prop".into()),
                arch,
                default_action,
                capabilities: Vec::new(),
                rules,
                weights,
            }
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn multi_arch_differential_all_strategies_and_canonical_match(policy in arb_full_range_policy()) {
        use seccomp_synth::ir::normalize_policy;
        use seccomp_synth::vm::equiv::{
            check_all_strategies_equivalent, check_equivalence, EquivalenceOptions, EvalTarget,
        };

        let opts = EquivalenceOptions {
            arch: policy.arch,
            seed: 0x5ecc_0003_2026_1230,
            random_samples: 256,
            require_abi_guards: true,
        };
        let reports = check_all_strategies_equivalent(&policy, opts).expect("all strategies verify");
        prop_assert_eq!(reports.len(), 3);
        for (_, rep) in reports {
            prop_assert!(rep.no_counterexample_found, "mismatch: {:?}", rep.mismatch);
            prop_assert!(rep.abi_guards_verified);
        }

        let canonical = normalize_policy(&policy).expect("canonical normalizes");
        let prog = compile_bpf(&policy).expect("compiles");
        let rep = check_equivalence(EvalTarget::Cbpf(&prog), EvalTarget::Canonical(&canonical), opts)
            .expect("equiv check succeeds");
        prop_assert!(rep.no_counterexample_found, "canonical mismatch: {:?}", rep.mismatch);
        prop_assert!(rep.abi_guards_verified);
    }
}

#[test]
fn multi_arch_differential_fault_injection_mutants_and_negative_control() {
    use seccomp_synth::arch::{AUDIT_ARCH_AARCH64, AUDIT_ARCH_ARM};
    use seccomp_synth::oci::compile_oci_seccomp;
    use seccomp_synth::vm::equiv::{
        check_equivalence, decode_kernel_seccomp_action, EquivalenceError, EquivalenceOptions,
        EvalTarget, KernelRetClass, ProbeCategory, MAX_EQUIV_SAMPLES,
    };
    use seccomp_synth::vm::opcodes::{
        BPF_ABS, BPF_JEQ, BPF_JGE, BPF_JGT, BPF_JMP, BPF_K, BPF_LD, BPF_RET, BPF_W,
    };
    use seccomp_synth::SockFilter;

    // Kernel SECCOMP_RET_* action decoding checks.
    assert_eq!(
        decode_kernel_seccomp_action(0x8000_0000),
        KernelRetClass::AlwaysKills
    );
    assert_eq!(
        decode_kernel_seccomp_action(0x0000_0000),
        KernelRetClass::AlwaysKills
    );
    assert_eq!(
        decode_kernel_seccomp_action(0x0003_0000),
        KernelRetClass::AlwaysBlocks
    );
    assert_eq!(
        decode_kernel_seccomp_action(0x0005_0001),
        KernelRetClass::AlwaysBlocks
    );
    assert_eq!(
        decode_kernel_seccomp_action(0x7ff0_0000),
        KernelRetClass::ConditionallyPermissive
    );
    assert_eq!(
        decode_kernel_seccomp_action(0x7fc0_0000),
        KernelRetClass::ConditionallyPermissive
    );
    assert_eq!(
        decode_kernel_seccomp_action(0x7ffc_0000),
        KernelRetClass::Permissive
    );
    assert_eq!(
        decode_kernel_seccomp_action(0x7fff_0000),
        KernelRetClass::Permissive
    );
    assert_eq!(
        decode_kernel_seccomp_action(0x1234_0000),
        KernelRetClass::UnknownAction
    );
    assert_eq!(AUDIT_ARCH_ARM, 0x4000_0028);

    // Non-kill-default x86_64 policy for mutation tests 1, 2, 4, 6, 7.
    let x86_policy = parse_caps(
        r#"
        arch = x86_64
        default_action = errno(EPERM)
        allow syscall ioctl where arg1 == TCGETS
        allow syscall read where arg2 >= 4096
        allow syscall getpid
    "#,
    )
    .unwrap();
    let x86_prog = compile_bpf(&x86_policy).unwrap();
    let x86_opts = EquivalenceOptions::new(Arch::X86_64);

    // Sample limit DoS guard.
    let too_many = EquivalenceOptions {
        random_samples: MAX_EQUIV_SAMPLES + 1,
        ..x86_opts
    };
    assert!(matches!(
        check_equivalence(
            EvalTarget::Cbpf(&x86_prog),
            EvalTarget::Policy(&x86_policy),
            too_many
        ),
        Err(EquivalenceError::TooManySamples { .. })
    ));

    // Mutant 1: Drop hi32 load/compare on ioctl arg1 == TCGETS (arg1 hi32 offset = 16 + 8 + 4 = 28).
    let mut m1 = x86_prog.clone();
    let hi_idx = m1
        .iter()
        .position(|i| i.code == (BPF_LD | BPF_W | BPF_ABS) && i.k == 28)
        .expect("ioctl arg1 hi32 load");
    // Make the JEQ immediately after hi32 load always jump to its true branch (ignoring hi32!).
    m1[hi_idx + 1].jf = m1[hi_idx + 1].jt;
    let r1 = check_equivalence(
        EvalTarget::Cbpf(&m1),
        EvalTarget::Policy(&x86_policy),
        x86_opts,
    )
    .unwrap();
    assert!(
        !r1.no_counterexample_found,
        "mutant 1 (drop hi32) must be caught"
    );
    assert_eq!(
        r1.mismatch.as_ref().unwrap().category,
        ProbeCategory::ArgBoundaryAndHighWord
    );

    // Mutant 2: Flip JGE -> JGT on `read where arg2 >= 4096` (lo32 compare against 4096).
    let mut m2 = x86_prog.clone();
    let jge_idx = m2
        .iter()
        .position(|i| i.code == (BPF_JMP | BPF_JGE | BPF_K) && i.k == 4096)
        .expect("arg2 >= 4096 JGE");
    m2[jge_idx].code = BPF_JMP | BPF_JGT | BPF_K;
    let r2 = check_equivalence(
        EvalTarget::Cbpf(&m2),
        EvalTarget::Policy(&x86_policy),
        x86_opts,
    )
    .unwrap();
    assert!(
        !r2.no_counterexample_found,
        "mutant 2 (JGE->JGT) must be caught"
    );
    assert_eq!(
        r2.mismatch.as_ref().unwrap().category,
        ProbeCategory::ArgBoundaryAndHighWord
    );

    // Mutant 3: Bypass AUDIT_ARCH_AARCH64 guard on non-kill-default aarch64 policy.
    let arm_policy = parse_caps(
        r#"
        arch = aarch64
        default_action = errno(ENOSYS)
        allow syscall clone where (arg0 & CLONE_NEWUSER) == 0
        allow syscall read
    "#,
    )
    .unwrap();
    let arm_prog = compile_bpf(&arm_policy).unwrap();
    let arm_opts = EquivalenceOptions::new(Arch::Aarch64);

    let mut m3 = arm_prog.clone();
    let arch_jmp = m3
        .iter()
        .position(|i| i.code == (BPF_JMP | BPF_JEQ | BPF_K) && i.k == AUDIT_ARCH_AARCH64)
        .expect("aarch64 arch guard");
    m3[arch_jmp].jf = m3[arch_jmp].jt;
    let r3 = check_equivalence(
        EvalTarget::Cbpf(&m3),
        EvalTarget::Policy(&arm_policy),
        arm_opts,
    )
    .unwrap();
    assert!(
        !r3.no_counterexample_found,
        "mutant 3 (bypass aarch64 guard) must be caught"
    );
    assert_eq!(
        r3.mismatch.as_ref().unwrap().category,
        ProbeCategory::WrongArchGuard
    );

    // Mutant 4: Bypass __X32_SYSCALL_BIT guard on non-kill-default x86_64 policy.
    let mut m4 = x86_prog.clone();
    let x32_jmp = m4
        .iter()
        .position(|i| i.code == (BPF_JMP | BPF_JGE | BPF_K) && i.k == X32_SYSCALL_BIT)
        .expect("x32 guard");
    m4[x32_jmp].jt = m4[x32_jmp].jf;
    let r4 = check_equivalence(
        EvalTarget::Cbpf(&m4),
        EvalTarget::Policy(&x86_policy),
        x86_opts,
    )
    .unwrap();
    assert!(
        !r4.no_counterexample_found,
        "mutant 4 (bypass x32 guard) must be caught"
    );
    assert_eq!(
        r4.mismatch.as_ref().unwrap().category,
        ProbeCategory::X32AbiGuard
    );

    // Mutant 5: Corrupt aarch64 clone (nr = 220) dispatch target.
    let mut m5 = arm_prog.clone();
    let clone_jmp = m5
        .iter()
        .position(|i| i.k == 220 && (i.code & 0x07) == BPF_JMP)
        .expect("aarch64 clone nr=220 jump");
    m5[clone_jmp].k = 221;
    let r5 = check_equivalence(
        EvalTarget::Cbpf(&m5),
        EvalTarget::Policy(&arm_policy),
        arm_opts,
    )
    .unwrap();
    assert!(
        !r5.no_counterexample_found,
        "mutant 5 (corrupt aarch64 clone=220) must be caught"
    );
    assert!(matches!(
        r5.mismatch.as_ref().unwrap().category,
        ProbeCategory::SyscallBoundary | ProbeCategory::ArgBoundaryAndHighWord
    ));

    // Mutant 6 (F6): Filter branching on instruction_pointer offset 8 with arbitrary immediate 0xdead_beef!
    let mut m6 = vec![
        // Check arch first
        SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 4,
        },
        SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: Arch::X86_64.audit_arch(),
        },
        SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_KILL_PROCESS,
        },
        // Check x32 bit
        SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        },
        SockFilter {
            code: BPF_JMP | BPF_JGE | BPF_K,
            jt: 0,
            jf: 1,
            k: X32_SYSCALL_BIT,
        },
        SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_KILL_PROCESS,
        },
        // Sneaky backdoor: if instruction_pointer lo32 (offset 8) == 0xdead_beef, ALLOW!
        SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 8,
        },
        SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 1,
            k: 0xdead_beef,
        },
        SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SeccompAction::Allow.to_ret_u32(),
        },
    ];
    m6.extend_from_slice(&x86_prog);
    let r6 = check_equivalence(
        EvalTarget::Cbpf(&m6),
        EvalTarget::Policy(&x86_policy),
        x86_opts,
    )
    .unwrap();
    assert!(
        !r6.no_counterexample_found,
        "mutant 6 (instruction_pointer backdoor) must be caught"
    );
    assert_eq!(
        r6.mismatch.as_ref().unwrap().category,
        ProbeCategory::InstructionPointerBoundary
    );

    // Mutant 7: Return SECCOMP_RET_TRACE (0x7ff0_0000) on wrong arch -> MUST fail strict ABI guard
    // even when comparing the mutated filter against itself!
    let mut m7 = x86_prog.clone();
    m7[4].k = 0x7ff0_0000; // SECCOMP_RET_TRACE instead of KILL_PROCESS in prologue
    let r7 = check_equivalence(EvalTarget::Cbpf(&m7), EvalTarget::Cbpf(&m7), x86_opts).unwrap();
    assert!(
        !r7.no_counterexample_found,
        "mutant 7 (SECCOMP_RET_TRACE on wrong arch) must fail"
    );
    assert!(!r7.abi_guards_verified);
    assert_eq!(
        r7.mismatch.as_ref().unwrap().category,
        ProbeCategory::WrongArchGuard
    );

    // Equivalent-mutant negative control (C3-b): under default_action = kill_process, bypassing
    // the x32 jump falls through the BST to the kill_process default sink -> observationally equivalent!
    let kill_policy = parse_caps(
        r#"
        arch = x86_64
        default_action = kill_process
        allow syscall getpid
    "#,
    )
    .unwrap();
    let kill_prog = compile_bpf(&kill_policy).unwrap();
    let mut eq_mutant = kill_prog.clone();
    let x32_kill_jmp = eq_mutant
        .iter()
        .position(|i| i.code == (BPF_JMP | BPF_JGE | BPF_K) && i.k == X32_SYSCALL_BIT)
        .expect("x32 guard");
    eq_mutant[x32_kill_jmp].jt = eq_mutant[x32_kill_jmp].jf;
    let r_eq = check_equivalence(
        EvalTarget::Cbpf(&eq_mutant),
        EvalTarget::Policy(&kill_policy),
        x86_opts,
    )
    .unwrap();
    assert!(
        r_eq.no_counterexample_found && r_eq.abi_guards_verified,
        "equivalent mutant under kill_process default should remain observationally equivalent"
    );

    // OCI-to-BPF differential parity on BOTH x86_64 and aarch64.
    for (arch, pol, prog) in [
        (Arch::X86_64, &x86_policy, &x86_prog),
        (Arch::Aarch64, &arm_policy, &arm_prog),
    ] {
        let oci = compile_oci_seccomp(pol).unwrap();
        let rep = check_equivalence(
            EvalTarget::Cbpf(prog),
            EvalTarget::Oci(&oci),
            EquivalenceOptions::new(arch),
        )
        .unwrap();
        assert!(
            rep.no_counterexample_found && rep.abi_guards_verified,
            "OCI-to-BPF parity failed on {arch}: {:?}",
            rep.mismatch
        );
    }
}

/// Regression: constant and syscall harvesting must not drop high-value IP immediates or
/// high-number landmark syscalls on realistic multi-bundle and large sparse filters, and
/// `abi_guards_verified` must reflect `options.require_abi_guards`.
#[test]
fn catches_ip_backdoor_and_landmark_mutations_on_realistic_filters_and_honors_abi_guard_flag() {
    use seccomp_synth::vm::equiv::{
        check_equivalence, EquivalenceOptions, EvalTarget, ProbeCategory,
    };
    use seccomp_synth::vm::opcodes::{BPF_ABS, BPF_JEQ, BPF_JMP, BPF_K, BPF_LD, BPF_RET, BPF_W};
    use seccomp_synth::SockFilter;

    // 1. README `http-worker` policy (7 bundles, >100 insns) with prepended 3-instruction IP backdoor.
    let http_worker = parse_caps(
        r#"
        policy "http-worker" {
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
    "#,
    )
    .unwrap();
    let http_prog = compile_bpf(&http_worker).unwrap();
    let det_opts = EquivalenceOptions {
        arch: Arch::X86_64,
        seed: 1,
        random_samples: 0,
        require_abi_guards: true,
    };

    for (offset, imm, label) in [
        (8u32, 0xdead_beefu32, "lo32 high immediate"),
        (12u32, 0x7fff_1337u32, "hi32 high immediate"),
        (8u32, 42u32, "lo32 small immediate"),
    ] {
        let mut backdoored = vec![
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: offset,
            },
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 1,
                k: imm,
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SeccompAction::Allow.to_ret_u32(),
            },
        ];
        backdoored.extend_from_slice(&http_prog);

        let rep = check_equivalence(
            EvalTarget::Policy(&http_worker),
            EvalTarget::Cbpf(&backdoored),
            det_opts,
        )
        .unwrap();
        assert!(
            !rep.no_counterexample_found,
            "http-worker IP backdoor ({label}, off={offset}, k={imm:#x}) must be caught deterministically"
        );
        assert_eq!(
            rep.mismatch.as_ref().unwrap().category,
            ProbeCategory::InstructionPointerBoundary,
            "unexpected category for {label}"
        );
    }

    // 2. 80-syscall sparse filter + high landmark syscall (`clone3 = 435`): both IP backdoor and
    //    high-syscall mutation must be caught deterministically (even with random_samples = 0).
    let mut sparse_src = String::from("arch = x86_64\ndefault_action = errno(ENOSYS)\n");
    for i in 0..80u32 {
        sparse_src.push_str(&format!("allow syscall {}\n", i * 2));
    }
    let sparse_base = parse_caps(&sparse_src).unwrap();
    let sparse_prog = compile_bpf(&sparse_base).unwrap();

    let mut sparse_ip = vec![
        SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 8,
        },
        SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 1,
            k: 0xdead_beef,
        },
        SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SeccompAction::Allow.to_ret_u32(),
        },
    ];
    sparse_ip.extend_from_slice(&sparse_prog);
    let rep_sparse_ip = check_equivalence(
        EvalTarget::Policy(&sparse_base),
        EvalTarget::Cbpf(&sparse_ip),
        det_opts,
    )
    .unwrap();
    assert!(!rep_sparse_ip.no_counterexample_found);
    assert_eq!(
        rep_sparse_ip.mismatch.as_ref().unwrap().category,
        ProbeCategory::InstructionPointerBoundary
    );

    let mut sparse_with_clone3_src = sparse_src;
    sparse_with_clone3_src.push_str("allow syscall clone3\n");
    let sparse_with_clone3 = parse_caps(&sparse_with_clone3_src).unwrap();
    let rep_landmark = check_equivalence(
        EvalTarget::Policy(&sparse_with_clone3),
        EvalTarget::Cbpf(&sparse_prog),
        det_opts,
    )
    .unwrap();
    assert!(
        !rep_landmark.no_counterexample_found,
        "high landmark syscall clone3 (nr=435) divergence must be caught deterministically on 80-syscall filter"
    );
    assert_eq!(rep_landmark.mismatch.as_ref().unwrap().nr, 435);

    // 3. `require_abi_guards: false` must report `abi_guards_verified: false` and render honest text.
    let no_guard_opts = EquivalenceOptions {
        arch: Arch::X86_64,
        seed: 1,
        random_samples: 64,
        require_abi_guards: false,
    };
    let rep_no_guard = check_equivalence(
        EvalTarget::Policy(&http_worker),
        EvalTarget::Cbpf(&http_prog),
        no_guard_opts,
    )
    .unwrap();
    assert!(rep_no_guard.no_counterexample_found);
    assert!(
        !rep_no_guard.abi_guards_verified,
        "abi_guards_verified must be false when require_abi_guards is false"
    );
    assert!(
        rep_no_guard.to_text().contains("ABI guards not required"),
        "expected 'ABI guards not required' in text output, got: {}",
        rep_no_guard.to_text()
    );
}
