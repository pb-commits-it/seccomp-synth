use std::collections::BTreeMap;

use proptest::prelude::*;
use seccomp_synth::arch::{syscall_number, Arch, AUDIT_ARCH_I386, X32_SYSCALL_BIT};
use seccomp_synth::codegen::{
    compile_bpf, compile_canonical_bpf, CompileError, CompileOptions, DispatchStrategy,
};
use seccomp_synth::dsl::{
    parse_caps, ArgCmp, ArgExpr, CmpOp, PolicyAst, PolicyRule, RuleOrigin, SeccompAction,
};
use seccomp_synth::ir::{
    normalize_policy, CanonicalExpr, CanonicalPolicy, MAX_CANONICAL_RULE_EXPR_NODES,
};
use seccomp_synth::vm::{eval_cbpf, reference_spec_eval};
use seccomp_synth::{SeccompData, BPF_MAXINSNS};

fn arb_action() -> impl Strategy<Value = SeccompAction> {
    prop_oneof![
        Just(SeccompAction::Allow),
        Just(SeccompAction::Errno(1)),
        Just(SeccompAction::Errno(38)),
        Just(SeccompAction::Trap),
        Just(SeccompAction::KillProcess),
        Just(SeccompAction::KillThread),
        Just(SeccompAction::Log),
    ]
}

fn arb_u64_interesting() -> impl Strategy<Value = u64> {
    prop_oneof![
        Just(0u64),
        Just(1u64),
        Just(2u64),
        Just(0x4u64),
        Just(0x6u64),
        Just(0x5412u64),
        Just(0x1000_0000u64),
        Just(0xffff_ffffu64),
        Just(0x1_0000_0000u64),
        Just(0x1_0000_5412u64),
        Just(u64::MAX - 1),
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
                value: val,
            }
        }),
        (0u8..6, arb_u64_interesting(), arb_u64_interesting()).prop_map(|(arg, mask, val)| {
            ArgExpr::MaskedNe {
                arg,
                mask,
                value: val,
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

fn harvest_constants(expr: &ArgExpr, out: &mut Vec<u64>) {
    match expr {
        ArgExpr::Cmp(c) => out.push(c.value),
        ArgExpr::MaskedEq { mask, value, .. } | ArgExpr::MaskedNe { mask, value, .. } => {
            out.push(*mask);
            out.push(*value);
        }
        ArgExpr::And(a, b) | ArgExpr::Or(a, b) => {
            harvest_constants(a, out);
            harvest_constants(b, out);
        }
        ArgExpr::Not(inner) => harvest_constants(inner, out),
    }
}

fn arb_policy_and_input() -> impl Strategy<Value = (PolicyAst, SeccompData)> {
    (
        prop_oneof![Just(Arch::X86_64), Just(Arch::Aarch64)],
        arb_action(),
        prop::collection::vec(
            (0u32..462, arb_action(), prop::option::of(arb_expr(2))),
            0..18,
        ),
        prop_oneof![
            0i32..465,
            Just(-1i32),
            Just(0x3fff_ffffi32),
            Just(X32_SYSCALL_BIT as i32 | 39),
        ],
        prop::bool::weighted(0.92),
        prop::array::uniform6(0usize..16),
        prop::array::uniform6(arb_u64_interesting()),
    )
        .prop_map(
            |(arch, default_action, raw_rules, nr_choice, valid_arch, bias_sel, raw_args)| {
                let mut harvested = vec![0u64, 1, 0xffff_ffff, 0x1_0000_0000, u64::MAX];
                let mut rule_nrs = Vec::new();
                let rules = raw_rules
                    .into_iter()
                    .enumerate()
                    .map(|(idx, (syscall, action, predicate))| {
                        rule_nrs.push(syscall);
                        if let Some(ref p) = predicate {
                            harvest_constants(p, &mut harvested);
                        }
                        PolicyRule {
                            action,
                            syscall,
                            syscall_name: format!("nr_{syscall}"),
                            predicate,
                            origin: RuleOrigin::User { line: idx + 1 },
                        }
                    })
                    .collect();

                let mut biased_pool = Vec::new();
                for v in harvested {
                    biased_pool.push(v);
                    biased_pool.push(v.wrapping_sub(1));
                    biased_pool.push(v.wrapping_add(1));
                    biased_pool.push(v ^ (1u64 << 32));
                }

                let mut args = raw_args;
                for i in 0..6 {
                    if bias_sel[i] < 10 && !biased_pool.is_empty() {
                        args[i] = biased_pool[(raw_args[i] as usize) % biased_pool.len()];
                    }
                }

                let nr = if !rule_nrs.is_empty() && (nr_choice as usize) % 2 == 0 {
                    rule_nrs[(nr_choice.unsigned_abs() as usize) % rule_nrs.len()] as i32
                } else {
                    nr_choice
                };

                let policy = PolicyAst {
                    name: Some("prop-ir".into()),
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
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10_000))]
    #[test]
    fn canonical_ir_preserves_semantics_idempotence_roundtrip_and_cbpf(
        (policy, data) in arb_policy_and_input()
    ) {
        let canonical = normalize_policy(&policy).expect("policy normalizes");
        let expected = reference_spec_eval(&policy, &data).expect("reference eval succeeds");
        prop_assert_eq!(canonical.eval(&data), expected);

        // Strict IR idempotence (including fixpoint pass 5 + origins preservation).
        prop_assert_eq!(canonical.renormalize(), canonical.clone());

        // PolicyAst round-trip (modulo origins).
        let rt_ast = normalize_policy(&canonical.to_policy_ast()).expect("ast round-trip normalizes");
        prop_assert!(rt_ast.semantic_eq(&canonical));

        // .caps text round-trip (modulo origins).
        let caps_text = canonical.to_caps_string();
        let parsed = parse_caps(&caps_text).expect("canonical .caps text parses");
        let rt_caps = normalize_policy(&parsed).expect("reparsed .caps normalizes");
        prop_assert!(rt_caps.semantic_eq(&canonical));

        // Compiled canonical cBPF parity.
        let prog = compile_canonical_bpf(&canonical, CompileOptions::with_strategy(DispatchStrategy::Auto))
            .expect("canonical cBPF compiles");
        prop_assert_eq!(eval_cbpf(&prog, &data).expect("cBPF evaluates"), expected);
    }
}

#[test]
fn algebraic_folding_demorgan_complements_and_fixpoint_pass5() {
    // De Morgan + double negation + 0/u64::MAX bounds + masks
    let policy = parse_caps(
        r#"
        arch = x86_64
        default_action = errno(EPERM)
        allow syscall read where !(!(arg0 < 0 || arg1 > 0xffffffffffffffff))
        allow syscall write where arg0 >= 0 && arg1 <= 0xffffffffffffffff
        allow syscall close where (arg0 & 0) == 0 && (arg1 & 0xffffffffffffffff) == 7
        allow syscall openat where (arg0 & 0x2) == 0x4
        allow syscall getpid where (arg0 & 0x2) != 0x4
        allow syscall gettid where arg0 <= 0 && arg1 > 0 && arg2 >= 0xffffffffffffffff && arg3 < 0xffffffffffffffff
    "#,
    )
    .unwrap();

    let canon = normalize_policy(&policy).unwrap();
    // read folded to False -> dropped
    let read_nr = syscall_number(Arch::X86_64, "read").unwrap();
    assert!(!canon.syscalls.contains_key(&read_nr));
    // write folded to True -> unconditional
    let write_nr = syscall_number(Arch::X86_64, "write").unwrap();
    assert_eq!(canon.syscalls[&write_nr].len(), 1);
    assert_eq!(canon.syscalls[&write_nr][0].predicate, None);
    // close: (arg0 & 0) == 0 -> True, (arg1 & MAX) == 7 -> arg1 == 7
    let close_nr = syscall_number(Arch::X86_64, "close").unwrap();
    assert_eq!(
        canon.syscalls[&close_nr][0].predicate,
        Some(CanonicalExpr::Cmp(ArgCmp {
            arg: 1,
            op: CmpOp::Eq,
            value: 7
        }))
    );
    // openat: (arg0 & 2) == 4 -> impossible -> False -> dropped
    let openat_nr = syscall_number(Arch::X86_64, "openat").unwrap();
    assert!(!canon.syscalls.contains_key(&openat_nr));
    // getpid: (arg0 & 2) != 4 -> tautology -> unconditional
    let getpid_nr = syscall_number(Arch::X86_64, "getpid").unwrap();
    assert_eq!(canon.syscalls[&getpid_nr][0].predicate, None);
    // gettid: folded bounds
    let gettid_nr = syscall_number(Arch::X86_64, "gettid").unwrap();
    assert_eq!(
        canon.syscalls[&gettid_nr][0].predicate,
        Some(CanonicalExpr::And(vec![
            CanonicalExpr::Cmp(ArgCmp {
                arg: 0,
                op: CmpOp::Eq,
                value: 0,
            }),
            CanonicalExpr::Cmp(ArgCmp {
                arg: 1,
                op: CmpOp::Ne,
                value: 0,
            }),
            CanonicalExpr::Cmp(ArgCmp {
                arg: 2,
                op: CmpOp::Eq,
                value: u64::MAX,
            }),
            CanonicalExpr::Cmp(ArgCmp {
                arg: 3,
                op: CmpOp::Ne,
                value: u64::MAX,
            }),
        ]))
    );

    // Fixpoint complement test: adjacent e || !e folds to True -> truncates trailing deny rule in one normalize_policy call.
    let complement_chain = parse_caps(
        r#"
        arch = x86_64
        default_action = errno(EPERM)
        allow syscall read where arg0 == 5
        allow syscall read where arg0 != 5
        deny syscall read where arg1 == 99
    "#,
    )
    .unwrap();
    let cc = normalize_policy(&complement_chain).unwrap();
    assert_eq!(cc.syscalls[&read_nr].len(), 1);
    assert_eq!(cc.syscalls[&read_nr][0].action, SeccompAction::Allow);
    assert_eq!(cc.syscalls[&read_nr][0].predicate, None);
    assert_eq!(cc.renormalize(), cc);
}

#[test]
fn preserves_mixed_action_order_and_eliminates_only_trailing_default_action() {
    let policy = parse_caps(
        r#"
        arch = x86_64
        default_action = errno(EPERM)
        allow syscall read where arg0 == 1
        deny syscall read where arg0 == 2
        allow syscall read where arg0 == 3
        deny syscall read where arg0 == 4
        allow syscall write where arg0 == 1
        allow syscall write where arg0 == 2
    "#,
    )
    .unwrap();
    let canon = normalize_policy(&policy).unwrap();
    let read_nr = syscall_number(Arch::X86_64, "read").unwrap();
    let write_nr = syscall_number(Arch::X86_64, "write").unwrap();

    // Non-adjacent allow rules must NOT merge across intervening deny; trailing deny (== default) is popped!
    assert_eq!(canon.syscalls[&read_nr].len(), 3);
    assert_eq!(canon.syscalls[&read_nr][0].action, SeccompAction::Allow);
    assert_eq!(canon.syscalls[&read_nr][1].action, SeccompAction::Errno(1));
    assert_eq!(canon.syscalls[&read_nr][2].action, SeccompAction::Allow);

    // Adjacent same-action rules merge into a single Or.
    assert_eq!(canon.syscalls[&write_nr].len(), 1);
    assert!(matches!(
        canon.syscalls[&write_nr][0].predicate,
        Some(CanonicalExpr::Or(ref v)) if v.len() == 2
    ));

    // Aarch64 alias `fstatat` normalizes to canonical `newfstatat` and round-trips cleanly.
    let alias_policy = parse_caps(
        r#"
        arch = aarch64
        default_action = errno(EPERM)
        allow syscall fstatat where arg0 == 1
    "#,
    )
    .unwrap();
    let alias_canon = normalize_policy(&alias_policy).unwrap();
    assert_eq!(alias_canon.syscalls[&79][0].syscall_name, "newfstatat");
    let rt = normalize_policy(&parse_caps(&alias_canon.to_caps_string()).unwrap()).unwrap();
    assert!(rt.semantic_eq(&alias_canon));
}

#[test]
fn coalescing_caps_at_max_canonical_rule_expr_nodes_and_round_trips_caps() {
    for count in [64usize, 256, 600] {
        let mut src = String::from("arch = x86_64\ndefault_action = errno(EPERM)\n");
        for i in 0..count {
            src.push_str(&format!(
                "allow syscall ioctl where arg1 == {:#x}\n",
                0x6000 + i
            ));
        }
        let ast = parse_caps(&src).expect("large policy parses");
        let canon = normalize_policy(&ast).expect("large policy normalizes");
        let ioctl_nr = syscall_number(Arch::X86_64, "ioctl").unwrap();
        let chain = &canon.syscalls[&ioctl_nr];
        for rule in chain {
            if let Some(ref pred) = rule.predicate {
                assert!(
                    pred.node_count() <= MAX_CANONICAL_RULE_EXPR_NODES,
                    "coalesced rule exceeded MAX_CANONICAL_RULE_EXPR_NODES ({} > {})",
                    pred.node_count(),
                    MAX_CANONICAL_RULE_EXPR_NODES
                );
            }
        }
        assert_eq!(canon.renormalize(), canon);

        let rendered = canon.to_caps_string();
        let reparsed = parse_caps(&rendered)
            .unwrap_or_else(|e| panic!("count={count} canonical .caps failed to re-parse: {e}"));
        let rt_canon = normalize_policy(&reparsed).expect("reparsed normalizes");
        assert!(rt_canon.semantic_eq(&canon));
    }

    // Fixpoint boundary test: 256 leaves (511 binary nodes) + complementary pair right after.
    let mut fixpoint_src = String::from("arch = x86_64\ndefault_action = errno(EPERM)\n");
    for i in 0..256u64 {
        fixpoint_src.push_str(&format!(
            "allow syscall read where arg0 == {:#x}\n",
            0x8000 + i
        ));
    }
    fixpoint_src.push_str("allow syscall read where arg1 == 42\n");
    fixpoint_src.push_str("allow syscall read where arg1 != 42\n");
    fixpoint_src.push_str("deny syscall read where arg2 == 7\n");
    let fixpoint_ast = parse_caps(&fixpoint_src).unwrap();
    let fixpoint_canon = normalize_policy(&fixpoint_ast).unwrap();
    let read_nr = syscall_number(Arch::X86_64, "read").unwrap();
    assert_eq!(fixpoint_canon.syscalls[&read_nr].len(), 1);
    assert_eq!(fixpoint_canon.syscalls[&read_nr][0].predicate, None);
    assert_eq!(fixpoint_canon.renormalize(), fixpoint_canon);
}

#[test]
fn default_compile_bpf_preserves_cart_ast_exceeds_max_insns_non_regression() {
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
    let cart_ast = parse_caps(&cart).unwrap();
    // Default compile_bpf (normalize = false) preserves raw ExceedsMaxInsns behavior.
    assert!(matches!(
        compile_bpf(&cart_ast),
        Err(CompileError::ExceedsMaxInsns { len, max }) if max == BPF_MAXINSNS && len <= BPF_MAXINSNS + 16
    ));
    // Canonical normalization folds argN >= 0 tautology -> tiny verified cBPF!
    let canon: CanonicalPolicy = normalize_policy(&cart_ast).unwrap();
    let prog = compile_canonical_bpf(&canon, CompileOptions::default()).unwrap();
    assert!(
        prog.len() <= 20,
        "expected tiny canonical filter, got {}",
        prog.len()
    );
}
