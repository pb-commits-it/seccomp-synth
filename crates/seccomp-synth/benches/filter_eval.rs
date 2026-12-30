use std::io::Cursor;

use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion};

use seccomp_synth::arch::Arch;
use seccomp_synth::audit::{audit_policy, audit_policy_with_stats};
use seccomp_synth::codegen::{
    compile_bpf, compile_bpf_with_options, compile_canonical_bpf, CompileOptions, DispatchStrategy,
};
use seccomp_synth::diff::{diff_policies, DiffOptions};
use seccomp_synth::dsl::parse_caps;
use seccomp_synth::oci::{import_oci_json, CapPreset, OciImportOptions};
use seccomp_synth::trace_ingest::{learn_from_trace, LearnOptions};
use seccomp_synth::vm::eval_cbpf_unchecked_with_steps;
use seccomp_synth::SeccompData;

fn sparse_policy(arch: Arch, n: usize) -> seccomp_synth::PolicyAst {
    let mut src = format!("arch = {arch}\ndefault_action = errno(ENOSYS)\n");
    for i in 0..n {
        src.push_str(&format!("allow syscall {}\n", i * 2));
    }
    // Hot tail syscall to highlight WeightedOptimalBst vs BalancedBst vs Linear.
    let hot = (n.saturating_sub(1)) * 2;
    src.push_str(&format!("weight syscall {hot} = 100000\n"));
    parse_caps(&src).unwrap()
}

fn bench_cbpf_vm_dispatch_for_arch(c: &mut Criterion, group_name: &str, arch: Arch) {
    let mut group = c.benchmark_group(group_name);
    for n in [10usize, 40, 80, 160, 300] {
        let policy = sparse_policy(arch, n);
        let bst = compile_bpf_with_options(
            &policy,
            CompileOptions::with_strategy(DispatchStrategy::BalancedBst),
        )
        .unwrap();
        let opt = compile_bpf_with_options(
            &policy,
            CompileOptions::with_strategy(DispatchStrategy::WeightedOptimalBst),
        )
        .unwrap();
        let lin = compile_bpf_with_options(
            &policy,
            CompileOptions::with_strategy(DispatchStrategy::Linear),
        )
        .unwrap();

        let probe = SeccompData {
            nr: ((n - 1) * 2) as i32,
            arch: arch.audit_arch(),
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

fn bench_cbpf_vm_dispatch(c: &mut Criterion) {
    bench_cbpf_vm_dispatch_for_arch(c, "cbpf_vm_eval", Arch::X86_64);
    bench_cbpf_vm_dispatch_for_arch(c, "cbpf_vm_eval_aarch64", Arch::Aarch64);
}

fn bench_v02_pipeline(c: &mut Criterion) {
    let synthetic_oci = r#"{
        "defaultAction": "SCMP_ACT_ERRNO",
        "defaultErrnoRet": 1,
        "archMap": [
            { "architecture": "SCMP_ARCH_X86_64", "subArchitectures": ["SCMP_ARCH_X86", "SCMP_ARCH_X32"] },
            { "architecture": "SCMP_ARCH_AARCH64", "subArchitectures": ["SCMP_ARCH_ARM"] }
        ],
        "syscalls": [
            {
                "names": [
                    "read", "write", "openat", "close", "fstat", "lseek", "brk", "munmap",
                    "rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "pread64", "pwrite64",
                    "pipe2", "dup3", "getpid", "gettid", "futex", "epoll_create1", "epoll_ctl",
                    "epoll_wait", "clock_gettime", "getrandom", "exit", "exit_group"
                ],
                "action": "SCMP_ACT_ALLOW",
                "args": null
            },
            {
                "names": ["clone3"],
                "action": "SCMP_ACT_ERRNO",
                "errnoRet": 38,
                "includes": { "minKernel": "5.3" }
            },
            {
                "names": ["clone"],
                "action": "SCMP_ACT_ALLOW",
                "args": [{ "index": 0, "value": 2114060288, "valueTwo": 0, "op": "SCMP_CMP_MASKED_EQ" }]
            },
            {
                "names": ["socket"],
                "action": "SCMP_ACT_ALLOW",
                "args": [{ "index": 0, "value": 40, "op": "SCMP_CMP_NE" }]
            },
            {
                "names": ["mount"],
                "action": "SCMP_ACT_ALLOW",
                "includes": { "caps": ["CAP_SYS_ADMIN"] }
            }
        ]
    }"#;
    let mut oci_opts = OciImportOptions::new(Arch::X86_64);
    oci_opts.cap_preset = CapPreset::DockerDefault;

    let escape_policy = parse_caps(
        r#"
        policy "escape-bench" {
            arch = x86_64;
            default_action = errno(EPERM);
            use capability base_runtime;
            use capability stdio;
            use capability threads;
            allow syscall unshare;
            allow syscall mount;
            allow syscall userfaultfd;
            allow syscall io_uring_setup;
            allow syscall open_by_handle_at;
            allow syscall ptrace;
            allow syscall bpf;
        }
    "#,
    )
    .unwrap();

    let mut diff_base_src = String::from("arch = x86_64\ndefault_action = errno(ENOSYS)\n");
    let mut diff_head_src = String::from("arch = x86_64\ndefault_action = errno(ENOSYS)\n");
    for i in 0..300u32 {
        diff_base_src.push_str(&format!("allow syscall {i}\n"));
        if i % 15 == 0 {
            diff_head_src.push_str(&format!("allow syscall {i} where arg0 <= 4096\n"));
        } else {
            diff_head_src.push_str(&format!("allow syscall {i}\n"));
        }
    }
    let diff_base = parse_caps(&diff_base_src).unwrap();
    let diff_head = parse_caps(&diff_head_src).unwrap();

    let mut trace_10k = String::with_capacity(512 * 1024);
    for i in 0..2500u64 {
        trace_10k.push_str("100 read(3, \"buf\", 4096) = 4096\n");
        trace_10k.push_str("100 write(1, \"ok\", 2) = 2\n");
        trace_10k.push_str(
            "100 mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) = 0x1000\n",
        );
        trace_10k.push_str(&format!(
            "100 ioctl(1, {:#x}, 0x7fff) = 0\n",
            0x5401 + (i % 8)
        ));
    }

    let mut group = c.benchmark_group("v02_pipeline");
    group.bench_function("oci_import_canonicalize_compile", |b| {
        b.iter(|| {
            let imp = import_oci_json(black_box(synthetic_oci), black_box(&oci_opts)).unwrap();
            compile_canonical_bpf(
                black_box(&imp.canonical),
                CompileOptions::with_strategy(DispatchStrategy::BalancedBst),
            )
            .unwrap()
        });
    });
    group.bench_function("escape_graph_audit", |b| {
        b.iter(|| audit_policy(black_box(&escape_policy)).unwrap());
    });
    group.bench_function("semantic_policy_diff_300", |b| {
        b.iter(|| {
            diff_policies(
                black_box(&diff_base),
                black_box(&diff_head),
                DiffOptions::default(),
            )
            .unwrap()
        });
    });
    group.bench_function("trace_learn_10k_events", |b| {
        b.iter(|| {
            learn_from_trace(
                Cursor::new(black_box(trace_10k.as_bytes())),
                LearnOptions::new(Arch::X86_64),
            )
            .unwrap()
        });
    });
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

criterion_group!(
    benches,
    bench_cbpf_vm_dispatch,
    bench_v02_pipeline,
    bench_dos_budget_bounds
);
criterion_main!(benches);
