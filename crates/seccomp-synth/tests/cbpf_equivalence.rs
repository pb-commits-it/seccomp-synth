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
        CompileOptions {
            strategy: DispatchStrategy::BalancedBst,
        },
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
        CompileOptions {
            strategy: DispatchStrategy::BalancedBst,
        },
    )
    .unwrap();
    let weighted = compile_bpf_with_options(
        &policy,
        CompileOptions {
            strategy: DispatchStrategy::WeightedOptimalBst,
        },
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
