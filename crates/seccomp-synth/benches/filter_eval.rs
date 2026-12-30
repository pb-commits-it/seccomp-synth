use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion};

use seccomp_synth::arch::Arch;
use seccomp_synth::audit::audit_policy_with_stats;
use seccomp_synth::codegen::{
    compile_bpf, compile_bpf_with_options, CompileOptions, DispatchStrategy,
};
use seccomp_synth::dsl::parse_caps;
use seccomp_synth::vm::eval_cbpf_unchecked_with_steps;
use seccomp_synth::SeccompData;

fn sparse_policy(n: usize) -> seccomp_synth::PolicyAst {
    let mut src = String::from("arch = x86_64\ndefault_action = errno(ENOSYS)\n");
    for i in 0..n {
        src.push_str(&format!("allow syscall {}\n", i * 2));
    }
    // Hot tail syscall to highlight WeightedOptimalBst vs BalancedBst vs Linear.
    let hot = (n.saturating_sub(1)) * 2;
    src.push_str(&format!("weight syscall {hot} = 100000\n"));
    parse_caps(&src).unwrap()
}

fn bench_cbpf_vm_dispatch(c: &mut Criterion) {
    let mut group = c.benchmark_group("cbpf_vm_eval");
    for n in [10usize, 40, 80, 160, 300] {
        let policy = sparse_policy(n);
        let bst = compile_bpf_with_options(
            &policy,
            CompileOptions {
                strategy: DispatchStrategy::BalancedBst,
            },
        )
        .unwrap();
        let opt = compile_bpf_with_options(
            &policy,
            CompileOptions {
                strategy: DispatchStrategy::WeightedOptimalBst,
            },
        )
        .unwrap();
        let lin = compile_bpf_with_options(
            &policy,
            CompileOptions {
                strategy: DispatchStrategy::Linear,
            },
        )
        .unwrap();

        let probe = SeccompData {
            nr: ((n - 1) * 2) as i32,
            arch: Arch::X86_64.audit_arch(),
            instruction_pointer: 0,
            args: [0; 6],
        };

        group.bench_with_input(BenchmarkId::new("balanced_bst", n), &n, |b, _| {
            b.iter(|| eval_cbpf_unchecked_with_steps(black_box(&bst), black_box(&probe)));
        });
        group.bench_with_input(BenchmarkId::new("weighted_opt_bst", n), &n, |b, _| {
            b.iter(|| eval_cbpf_unchecked_with_steps(black_box(&opt), black_box(&probe)));
        });
        group.bench_with_input(BenchmarkId::new("linear", n), &n, |b, _| {
            b.iter(|| eval_cbpf_unchecked_with_steps(black_box(&lin), black_box(&probe)));
        });
    }
    group.finish();
}

fn bench_dos_budget_bounds(c: &mut Criterion) {
    let mut disjoint_src = String::from("arch = x86_64\ndefault_action = errno(EPERM)\n");
    for r in 0..100u64 {
        disjoint_src.push_str("allow syscall read where ");
        for k in 0..500u64 {
            if k > 0 {
                disjoint_src.push_str(" || ");
            }
            disjoint_src.push_str(&format!("arg0 == {}", r * 1000 + k));
        }
        disjoint_src.push('\n');
    }
    disjoint_src.push_str("allow syscall ioctl where arg1 == 0x5412\n");
    let disjoint_ast = parse_caps(&disjoint_src).unwrap();

    let mut cart_src = String::from("arch = x86_64\ndefault_action = kill_process\n");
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
        cart_src.push_str(&format!(
            "allow syscall write where (({group0})&&({group1}))&&({group2})\n"
        ));
    }
    let cart_ast = parse_caps(&cart_src).unwrap();

    let mut group = c.benchmark_group("dos_budget_bounds");
    group.sample_size(10);
    group.bench_function("audit_100x500_disjoint", |b| {
        b.iter(|| audit_policy_with_stats(black_box(&disjoint_ast)).unwrap());
    });
    group.bench_function("audit_200_cartesian", |b| {
        b.iter(|| audit_policy_with_stats(black_box(&cart_ast)).unwrap());
    });
    group.bench_function("compile_oversized_short_circuit", |b| {
        b.iter(|| compile_bpf(black_box(&cart_ast)));
    });
    group.finish();
}

criterion_group!(benches, bench_cbpf_vm_dispatch, bench_dos_budget_bounds);
criterion_main!(benches);
