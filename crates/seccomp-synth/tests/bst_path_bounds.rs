use seccomp_synth::arch::{all_syscalls, Arch};
use seccomp_synth::codegen::{measure_dispatch_metrics, DispatchStrategy};
use seccomp_synth::dsl::parse_caps;

fn realistic_profile(n: usize) -> seccomp_synth::PolicyAst {
    // Pick n distinct syscalls spaced across Linux x86_64 table to include both contiguous runs and gaps.
    let all = all_syscalls(Arch::X86_64);
    let mut src = String::from("arch = x86_64\ndefault_action = errno(ENOSYS)\n");
    for &(nr, _) in all.iter().take(n) {
        src.push_str(&format!("allow syscall {nr}\n"));
    }
    parse_caps(&src).unwrap()
}

fn sparse_profile(n: usize) -> seccomp_synth::PolicyAst {
    // Non-adjacent syscalls (0, 2, 4, ..., 2*(n-1)) — worst case for interval coalescing.
    let mut src = String::from("arch = x86_64\ndefault_action = errno(ENOSYS)\n");
    for i in 0..n {
        src.push_str(&format!("allow syscall {}\n", i * 2));
    }
    parse_caps(&src).unwrap()
}

#[test]
fn bst_worst_case_path_scales_logarithmically_against_linear() {
    for n in [10usize, 40, 80, 160, 300] {
        let ceil_log2 = (n as f64).log2().ceil() as usize;

        let real = realistic_profile(n);
        let bst = measure_dispatch_metrics(&real, DispatchStrategy::BalancedBst).unwrap();
        let lin = measure_dispatch_metrics(&real, DispatchStrategy::Linear).unwrap();
        assert!(
            bst.max_path_len <= ceil_log2 + 5,
            "realistic N={n}: BST max_path_len {} > ceil(log2(N))+5 ({})",
            bst.max_path_len,
            ceil_log2 + 5
        );
        assert!(
            lin.max_path_len >= n + 3,
            "realistic N={n}: Linear max_path_len {} < N+3",
            lin.max_path_len
        );

        let sparse = sparse_profile(n);
        let s_bst = measure_dispatch_metrics(&sparse, DispatchStrategy::BalancedBst).unwrap();
        let s_lin = measure_dispatch_metrics(&sparse, DispatchStrategy::Linear).unwrap();
        // Information-theoretic bound for 2N+1 sparse intervals + 4 x86_64 prologue + 1 RET.
        assert!(
            s_bst.max_path_len <= ceil_log2 + 6,
            "sparse N={n}: BST max_path_len {} > ceil(log2(N))+6 ({})",
            s_bst.max_path_len,
            ceil_log2 + 6
        );
        assert!(s_bst.max_path_len < s_lin.max_path_len);
    }
}
