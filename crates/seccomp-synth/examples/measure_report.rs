//! Measures verified path lengths, cBPF VM timings, and live Linux seccomp(2) syscall latency
//! across unconditional (kernel bitmap-cached) and predicated (JIT-evaluated) syscalls.

use std::time::Instant;

use seccomp_synth::arch::{all_syscalls, Arch};
use seccomp_synth::codegen::{
    compile_bpf_with_options, measure_dispatch_metrics, CompileOptions, DispatchStrategy,
};
use seccomp_synth::dsl::parse_caps;
use seccomp_synth::vm::eval_cbpf_unchecked_with_steps;
use seccomp_synth::SeccompData;

fn sparse_policy(arch: Arch, n: usize) -> seccomp_synth::PolicyAst {
    let mut src = format!("arch = {arch}\ndefault_action = errno(ENOSYS)\n");
    for i in 0..n {
        src.push_str(&format!("allow syscall {}\n", i * 2));
    }
    let hot = (n - 1) * 2;
    src.push_str(&format!("weight syscall {hot} = 100000\n"));
    parse_caps(&src).unwrap()
}

fn live_profile(n: usize) -> seccomp_synth::PolicyAst {
    let all = all_syscalls(Arch::X86_64);
    let required = [1u32, 3, 39, 60, 231]; // write, close, getpid, exit, exit_group
    let pool: Vec<u32> = all
        .iter()
        .map(|&(nr, _)| nr)
        .filter(|&nr| nr < 318 && nr != 17 && !required.contains(&nr))
        .collect();
    let need = n.saturating_sub(required.len() + 2);
    let stride = (pool.len() / need.max(1)).max(1);
    let mut chosen: Vec<u32> = pool.iter().copied().step_by(stride).take(need).collect();
    if chosen.len() < need {
        for &nr in &pool {
            if !chosen.contains(&nr) {
                chosen.push(nr);
                if chosen.len() == need {
                    break;
                }
            }
        }
    }
    chosen.extend_from_slice(&required);
    chosen.sort_unstable();

    let mut src = String::from("arch = x86_64\ndefault_action = errno(ENOSYS)\n");
    for nr in &chosen {
        src.push_str(&format!("allow syscall {nr}\n"));
    }
    // Predicated syscalls bypass Linux 5.11+ constant-action bitmap cache and run cBPF JIT!
    src.push_str("allow syscall pread64 where arg2 <= 65536\n");
    src.push_str("allow syscall getrandom where arg1 <= 64 && arg2 == 0\n");
    src.push_str("weight syscall pread64 = 50000\nweight syscall getrandom = 50000\n");
    parse_caps(&src).unwrap()
}

fn print_sparse_scaling(arch: Arch) {
    println!("=== 1. SPARSE NON-ADJACENT PATH-LENGTH SCALING ({arch}) ===");
    println!("N | BST_insns | BST_max_path | OPT_hot_steps | LIN_insns | LIN_max_path | Reduction");
    for n in [10usize, 40, 80, 160, 300] {
        let p = sparse_policy(arch, n);
        let bst = measure_dispatch_metrics(&p, DispatchStrategy::BalancedBst).unwrap();
        let lin = measure_dispatch_metrics(&p, DispatchStrategy::Linear).unwrap();
        let opt_prog = compile_bpf_with_options(
            &p,
            CompileOptions::with_strategy(DispatchStrategy::WeightedOptimalBst),
        )
        .unwrap();
        let hot = SeccompData {
            nr: ((n - 1) * 2) as i32,
            arch: arch.audit_arch(),
            instruction_pointer: 0,
            args: [0; 6],
        };
        let (_, opt_steps) = eval_cbpf_unchecked_with_steps(&opt_prog, &hot);
        let ratio = lin.max_path_len as f64 / bst.max_path_len as f64;
        println!(
            "{n:3} | {:9} | {:12} | {:13} | {:9} | {:12} | {:.2}x",
            bst.insn_count, bst.max_path_len, opt_steps, lin.insn_count, lin.max_path_len, ratio
        );
    }
}

fn main() {
    print_sparse_scaling(Arch::X86_64);
    println!();
    print_sparse_scaling(Arch::Aarch64);

    println!(
        "\n=== 2. PREDICATED 80- & 300-SYSCALL PROFILE METRICS (getrandom nr=318 at tail) ==="
    );
    for n in [80usize, 300] {
        let p = live_profile(n);
        for strat in [
            DispatchStrategy::BalancedBst,
            DispatchStrategy::WeightedOptimalBst,
            DispatchStrategy::Linear,
        ] {
            let m = measure_dispatch_metrics(&p, strat).unwrap();
            let prog = compile_bpf_with_options(&p, CompileOptions::with_strategy(strat)).unwrap();
            let gr_probe = SeccompData {
                nr: 318,
                arch: Arch::X86_64.audit_arch(),
                instruction_pointer: 0,
                args: [0, 8, 0, 0, 0, 0],
            };
            let pr_probe = SeccompData {
                nr: 17,
                arch: Arch::X86_64.audit_arch(),
                instruction_pointer: 0,
                args: [3, 0, 4096, 0, 0, 0],
            };
            let (_, s_gr) = eval_cbpf_unchecked_with_steps(&prog, &gr_probe);
            let (_, s_pr) = eval_cbpf_unchecked_with_steps(&prog, &pr_probe);
            println!(
                "N={n:3} {strat:?}: insns={} max_path={} getrandom_steps={} pread64_steps={}",
                m.insn_count, m.max_path_len, s_gr, s_pr
            );
        }
    }

    #[cfg(target_os = "linux")]
    measure_live_linux();
}

#[cfg(target_os = "linux")]
struct LatencySummary {
    min: f64,
    p25: f64,
    med: f64,
    p75: f64,
    max: f64,
}

#[cfg(target_os = "linux")]
fn summarize_trials(mut samples: Vec<f64>) -> LatencySummary {
    assert_eq!(samples.len(), 15, "expected 15 interleaved trials");
    samples.sort_by(|a, b| a.total_cmp(b));
    LatencySummary {
        min: samples[0],
        p25: samples[3],
        med: samples[7],
        p75: samples[11],
        max: samples[14],
    }
}

#[cfg(target_os = "linux")]
fn measure_live_linux() {
    use std::io::Write;
    use std::os::unix::io::AsRawFd;

    const TRIALS: usize = 15;

    println!(
        "\n=== 3. LIVE LINUX KERNEL SYSCALL LATENCY (n=200,000 calls x {TRIALS} interleaved trials + 1 warmup, median, IQR [p25, p75], [min, max]) ==="
    );
    let p80 = live_profile(80);
    let p300 = live_profile(300);
    let bst80 = compile_bpf_with_options(
        &p80,
        CompileOptions::with_strategy(DispatchStrategy::BalancedBst),
    )
    .unwrap();
    let lin80 = compile_bpf_with_options(
        &p80,
        CompileOptions::with_strategy(DispatchStrategy::Linear),
    )
    .unwrap();
    let bst300 = compile_bpf_with_options(
        &p300,
        CompileOptions::with_strategy(DispatchStrategy::BalancedBst),
    )
    .unwrap();
    let lin300 = compile_bpf_with_options(
        &p300,
        CompileOptions::with_strategy(DispatchStrategy::Linear),
    )
    .unwrap();

    let pr_probe = SeccompData {
        nr: 17,
        arch: Arch::X86_64.audit_arch(),
        instruction_pointer: 0,
        args: [3, 0, 4096, 0, 0, 0],
    };
    let gr_probe = SeccompData {
        nr: 318,
        arch: Arch::X86_64.audit_arch(),
        instruction_pointer: 0,
        args: [0, 8, 0, 0, 0, 0],
    };

    let tmp_path =
        std::env::temp_dir().join(format!("seccomp-synth-bench-{}.bin", std::process::id()));
    let mut f = std::fs::File::create(&tmp_path).unwrap();
    f.write_all(&vec![0xABu8; 4096]).unwrap();
    drop(f);
    let ro = std::fs::File::open(&tmp_path).unwrap();
    let fd = ro.as_raw_fd();

    let cases: [(&str, Option<&[seccomp_synth::SockFilter]>); 5] = [
        ("baseline_no_filter", None),
        ("bst_80_syscalls", Some(&bst80)),
        ("linear_80_syscalls", Some(&lin80)),
        ("bst_300_syscalls", Some(&bst300)),
        ("linear_300_syscalls", Some(&lin300)),
    ];

    // 1-trial warmup per case (discarded) before interleaved measurement.
    for &(_, filt) in &cases {
        let _ = run_forked_timing(filt, fd);
    }

    let mut gp_all: Vec<Vec<f64>> = vec![Vec::with_capacity(TRIALS); cases.len()];
    let mut pr_all: Vec<Vec<f64>> = vec![Vec::with_capacity(TRIALS); cases.len()];
    let mut gr_all: Vec<Vec<f64>> = vec![Vec::with_capacity(TRIALS); cases.len()];

    // 15 round-robin interleaved trials with rotating start offset to neutralize host drift.
    for round in 0..TRIALS {
        for offset in 0..cases.len() {
            let idx = (offset + round) % cases.len();
            let (gp, pr, gr) = run_forked_timing(cases[idx].1, fd);
            gp_all[idx].push(gp);
            pr_all[idx].push(pr);
            gr_all[idx].push(gr);
        }
    }

    for (idx, &(label, filt)) in cases.iter().enumerate() {
        let (pr_steps, gr_steps) = match filt {
            None => (0, 0),
            Some(prog) => (
                eval_cbpf_unchecked_with_steps(prog, &pr_probe).1,
                eval_cbpf_unchecked_with_steps(prog, &gr_probe).1,
            ),
        };
        let gp = summarize_trials(std::mem::take(&mut gp_all[idx]));
        let pr = summarize_trials(std::mem::take(&mut pr_all[idx]));
        let gr = summarize_trials(std::mem::take(&mut gr_all[idx]));
        println!(
            "{label:20} | steps(pr/gr): {:3}/{:3} | getpid(cached): {:6.1} ns IQR[{:5.1},{:5.1}] [{:5.1},{:5.1}] | pread64(pred): {:6.1} ns IQR[{:5.1},{:5.1}] [{:5.1},{:5.1}] | getrandom(pred): {:6.1} ns IQR[{:5.1},{:5.1}] [{:5.1},{:5.1}]",
            pr_steps,
            gr_steps,
            gp.med,
            gp.p25,
            gp.p75,
            gp.min,
            gp.max,
            pr.med,
            pr.p25,
            pr.p75,
            pr.min,
            pr.max,
            gr.med,
            gr.p25,
            gr.p75,
            gr.min,
            gr.max
        );
    }
    drop(ro);
    let _ = std::fs::remove_file(&tmp_path);
}

#[cfg(target_os = "linux")]
fn run_forked_timing(filter: Option<&[seccomp_synth::SockFilter]>, fd: i32) -> (f64, f64, f64) {
    let mut pipefd = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(pipefd.as_mut_ptr()) }, 0);
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        unsafe { libc::close(pipefd[0]) };
        if let Some(insns) = filter {
            if seccomp_synth::linux_exec::install_seccomp_filter(insns).is_err() {
                unsafe { libc::_exit(99) };
            }
        }
        const N: usize = 200_000;
        let t0 = Instant::now();
        for _ in 0..N {
            unsafe { libc::syscall(libc::SYS_getpid) };
        }
        let gp_ns = t0.elapsed().as_nanos() as f64 / N as f64;

        let mut buf = [0u8; 4096];
        let t1 = Instant::now();
        for _ in 0..N {
            unsafe { libc::syscall(libc::SYS_pread64, fd, buf.as_mut_ptr(), 4096usize, 0i64) };
        }
        let pr_ns = t1.elapsed().as_nanos() as f64 / N as f64;

        let mut rbuf = [0u8; 8];
        let t2 = Instant::now();
        for _ in 0..N {
            unsafe { libc::syscall(libc::SYS_getrandom, rbuf.as_mut_ptr(), 8usize, 0u32) };
        }
        let gr_ns = t2.elapsed().as_nanos() as f64 / N as f64;

        let mut payload = [0u8; 24];
        payload[0..8].copy_from_slice(&gp_ns.to_le_bytes());
        payload[8..16].copy_from_slice(&pr_ns.to_le_bytes());
        payload[16..24].copy_from_slice(&gr_ns.to_le_bytes());
        unsafe {
            libc::write(pipefd[1], payload.as_ptr().cast(), 24);
            libc::close(pipefd[1]);
            libc::_exit(0);
        }
    }
    unsafe { libc::close(pipefd[1]) };
    let mut payload = [0u8; 24];
    let n = unsafe { libc::read(pipefd[0], payload.as_mut_ptr().cast(), 24) };
    unsafe { libc::close(pipefd[0]) };
    let mut status = 0;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(n, 24);
    assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
    (
        f64::from_le_bytes(payload[0..8].try_into().unwrap()),
        f64::from_le_bytes(payload[8..16].try_into().unwrap()),
        f64::from_le_bytes(payload[16..24].try_into().unwrap()),
    )
}
