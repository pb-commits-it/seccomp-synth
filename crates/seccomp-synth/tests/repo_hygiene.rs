use std::fs;
use std::path::{Path, PathBuf};

use seccomp_synth::arch::{all_syscalls, Arch};
use seccomp_synth::audit::{
    AuditFinding, AuditReport, AuditSeverity, EscapeGraph, AUDIT_RULE_IDS, ESCAPE_GRAPH_RULE_IDS,
};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn read_ws(rel: &str) -> String {
    let path = workspace_root().join(rel);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()));
    for entry in entries {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if path.is_dir() {
            if matches!(name_str.as_ref(), "target" | ".git" | ".toolchain") {
                continue;
            }
            collect_files(&path, out);
        } else {
            out.push(path);
        }
    }
}

#[test]
fn forbids_github_actions_and_hosted_ci_badges() {
    let root = workspace_root();
    assert!(
        !root.join(".github").exists(),
        "repository must not contain a .github/ directory"
    );

    let hosted_ci_markers = [
        "shields.io",
        "actions/workflows",
        "badge.svg",
        "travis-ci.org",
        "travis-ci.com",
        "circleci.com",
        "codecov.io",
    ];
    for rel in [
        "README.md",
        "assets/seccomp-synth-plate.svg",
        "assets/seccomp-synth-plate-dark.svg",
    ] {
        let text = read_ws(rel);
        let lower = text.to_ascii_lowercase();
        for marker in hosted_ci_markers {
            assert!(
                !lower.contains(marker),
                "{rel} must not reference hosted CI marker '{marker}'"
            );
        }
    }
}

#[test]
fn forbids_host_fingerprint_and_specific_kernel_pins() {
    let readme = read_ws("README.md");
    let svg_light = read_ws("assets/seccomp-synth-plate.svg");
    let svg_dark = read_ws("assets/seccomp-synth-plate-dark.svg");
    let measure = read_ws("crates/seccomp-synth/examples/measure_report.rs");
    let license = read_ws("LICENSE");
    let cargo_toml = read_ws("Cargo.toml");

    // Generic public platform phrasing required in docs, assets, and benchmark banner.
    assert!(
        readme.contains("Linux x86_64"),
        "README.md must state generic 'Linux x86_64' platform phrasing"
    );
    assert!(
        readme.contains("rustc 1.85.0"),
        "README.md must state MSRV rustc 1.85.0"
    );
    assert!(
        !readme.contains("-generic"),
        "README.md must not disclose distro kernel release strings"
    );
    assert!(
        !readme.to_ascii_lowercase().contains("load average")
            && !readme.to_ascii_lowercase().contains("load avg"),
        "README.md must not disclose host load average"
    );
    assert!(
        !readme.contains("Linux 7."),
        "README.md must not hardcode a specific build-host kernel major version"
    );
    assert!(
        !readme.contains("threads,"),
        "README.md must not disclose build-host CPU thread count"
    );

    for (name, svg) in [
        ("assets/seccomp-synth-plate.svg", &svg_light),
        ("assets/seccomp-synth-plate-dark.svg", &svg_dark),
    ] {
        assert!(
            svg.contains(">Linux x86_64<"),
            "{name} title block must use generic 'Linux x86_64' platform label"
        );
        assert!(
            svg.contains("METRIC (Linux x86_64 · CPU)"),
            "{name} ledger header must use 'METRIC (Linux x86_64 · CPU)'"
        );
        assert!(
            !svg.contains("Linux 7."),
            "{name} must not hardcode a specific build-host kernel version"
        );
        assert!(
            !svg.to_ascii_lowercase().contains("load avg"),
            "{name} must not disclose host load average"
        );
        assert!(
            svg.contains(">pb-commits-it<"),
            "{name} title block must attribute 'pb-commits-it'"
        );
        assert!(
            !svg.contains("Drawn "),
            "{name} must not contain personal initials attribution"
        );
    }

    assert!(
        !measure.contains("LIVE LINUX 7."),
        "measure_report.rs must not hardcode a specific kernel version in stdout banner"
    );
    assert!(
        measure.contains("LIVE LINUX KERNEL SYSCALL LATENCY"),
        "measure_report.rs must use generic Linux kernel banner"
    );

    // Attribution standardized to pb-commits-it across package metadata, license, and README.
    assert!(
        license.contains("Copyright (c) 2026 pb-commits-it"),
        "LICENSE must standardize copyright attribution to pb-commits-it"
    );
    assert!(
        cargo_toml.contains(r#"authors = ["pb-commits-it"]"#),
        "Cargo.toml must standardize workspace authors to pb-commits-it"
    );
    assert!(
        readme.contains("Copyright (c) 2026 pb-commits-it"),
        "README.md must standardize license copyright attribution to pb-commits-it"
    );
}

#[test]
fn readme_live_kernel_table_reports_all_five_profiles() {
    let readme = read_ws("README.md");
    let required_rows = [
        "Baseline (no filter)",
        "`N = 80` Balanced BST",
        "`N = 80` Linear",
        "`N = 300` Balanced BST",
        "`N = 300` Linear",
    ];
    for row in required_rows {
        assert!(
            readme.contains(row),
            "README.md live-kernel latency table must include profile row '{row}'"
        );
    }
    assert!(
        readme.contains("IQR"),
        "README.md live-kernel latency table must report IQR spread bounds"
    );

    for rel in [
        "assets/seccomp-synth-plate.svg",
        "assets/seccomp-synth-plate-dark.svg",
    ] {
        let svg = read_ws(rel);
        assert!(
            !svg.contains("Live getrandom") && !svg.contains("ns med"),
            "{rel} must not elevate bare-median live-kernel latency into a headline row"
        );
        assert!(
            svg.contains("Predicated N=300 tail (JIT)") && svg.contains("16 vs 314 insns (19.6×)"),
            "{rel} must report exact deterministic predicated N=300 JIT tail instruction counts"
        );
    }
}

#[test]
fn forbids_flaky_wall_clock_assertions_in_tests() {
    let root = workspace_root();
    let forbidden = [
        concat!("std::time::", "Instant"),
        concat!("Inst", "ant::now"),
        concat!(".elap", "sed("),
    ];
    for test_dir in [
        root.join("crates/seccomp-synth/tests"),
        root.join("crates/seccomp-synth-cli/tests"),
    ] {
        let mut files = Vec::new();
        collect_files(&test_dir, &mut files);
        for path in files {
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let text = fs::read_to_string(&path).expect("read test file");
            for token in forbidden {
                assert!(
                    !text.contains(token),
                    "{} must not contain wall-clock timing assertion token '{token}'",
                    path.display()
                );
            }
        }
    }
}

#[test]
fn forbids_internal_amendment_and_codename_leaks() {
    let root = workspace_root();
    let mut files = Vec::new();
    collect_files(&root, &mut files);

    let forbidden = [
        concat!("amend", "ment #"),
        concat!("at", "las"),
        concat!("co-authored-", "by:"),
    ];

    for path in files {
        if path.file_name().and_then(|n| n.to_str()) == Some("Cargo.lock") {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let lower = text.to_ascii_lowercase();
        for needle in forbidden {
            assert!(
                !lower.contains(needle),
                "{} contains forbidden internal token '{needle}'",
                path.display()
            );
        }
    }
}

#[test]
fn syscall_table_doc_count_parity() {
    let x86 = all_syscalls(Arch::X86_64);
    let arm = all_syscalls(Arch::Aarch64);
    assert_eq!(x86.len(), 373);
    assert_eq!(x86.last().map(|&(nr, _)| nr), Some(461));
    assert_eq!(arm.len(), 317);
    assert_eq!(arm.last().map(|&(nr, _)| nr), Some(461));

    let readme = read_ws("README.md");
    assert!(
        !readme.contains(concat!("Complete Linux ", "6.8+")),
        "README.md must not claim 'Complete Linux 6.8+'"
    );
    assert!(
        readme.contains("Linux 6.8 UAPI")
            && readme.contains("373")
            && readme.contains("317")
            && readme.contains("461"),
        "README.md must state exact Linux 6.8 UAPI syscall counts (373 / 317 through nr 461)"
    );

    for rel in [
        "crates/seccomp-synth/src/arch.rs",
        "crates/seccomp-synth/src/arch/x86_64.rs",
        "crates/seccomp-synth/src/arch/aarch64.rs",
        "crates/seccomp-synth/tests/dsl_and_strace.rs",
    ] {
        let text = read_ws(rel);
        assert!(
            !text.contains("Linux 6.8+"),
            "{rel} should reference 'Linux 6.8 UAPI' rather than 'Linux 6.8+'"
        );
    }
}

#[test]
fn audit_rule_count_and_ssa016_doc_parity() {
    assert_eq!(AUDIT_RULE_IDS.len(), 16);
    assert_eq!(AUDIT_RULE_IDS[0], "SSA001");
    assert_eq!(AUDIT_RULE_IDS[15], "SSA016");

    // Verify every exported rule ID has a dedicated non-fallback SARIF shortDescription title.
    let synthetic = AuditReport {
        arch: Arch::X86_64,
        rules_analyzed: AUDIT_RULE_IDS.len(),
        findings: AUDIT_RULE_IDS
            .iter()
            .enumerate()
            .map(|(i, id)| AuditFinding {
                rule_id: (*id).to_string(),
                severity: AuditSeverity::High,
                syscall: None,
                line: Some(i + 1),
                message: format!("synthetic finding for {id}"),
                remediation: "synthetic remediation".to_string(),
                witness_args: None,
                chain_path: Vec::new(),
            })
            .collect(),
        escape_graph: EscapeGraph::default(),
    };
    let sarif_text = synthetic
        .to_sarif_json("synthetic.caps")
        .expect("SARIF serializes");
    let sarif: serde_json::Value = serde_json::from_str(&sarif_text).expect("valid SARIF JSON");
    let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .expect("SARIF rules array");
    assert_eq!(rules.len(), AUDIT_RULE_IDS.len());
    for (id, rule_obj) in AUDIT_RULE_IDS.iter().zip(rules.iter()) {
        assert_eq!(rule_obj["id"].as_str(), Some(*id));
        let title = rule_obj["shortDescription"]["text"]
            .as_str()
            .expect("rule title");
        assert!(
            !title.is_empty() && title != "Seccomp policy security finding",
            "SARIF title for {id} fell back to generic string: '{title}'"
        );
    }

    let audit_rs = read_ws("crates/seccomp-synth/src/audit.rs");
    let rules_rs = read_ws("crates/seccomp-synth/src/audit/rules.rs");
    let readme = read_ws("README.md");
    let cli_main = read_ws("crates/seccomp-synth-cli/src/main.rs");
    let svg_light = read_ws("assets/seccomp-synth-plate.svg");
    let svg_dark = read_ws("assets/seccomp-synth-plate-dark.svg");

    let stale_markers = [
        concat!("15-", "rule"),
        concat!("15 static ", "audit"),
        concat!("SSA001", "–", "SSA015"),
        concat!("15 / ", "15"),
    ];
    for (name, text) in [
        ("crates/seccomp-synth/src/audit.rs", &audit_rs),
        ("crates/seccomp-synth/src/audit/rules.rs", &rules_rs),
        ("README.md", &readme),
        ("crates/seccomp-synth-cli/src/main.rs", &cli_main),
        ("assets/seccomp-synth-plate.svg", &svg_light),
        ("assets/seccomp-synth-plate-dark.svg", &svg_dark),
    ] {
        for marker in stale_markers {
            assert!(
                !text.contains(marker),
                "{name} contains stale 15-rule reference '{marker}'"
            );
        }
        assert!(
            text.contains("SSA016"),
            "{name} must document SSA016 alongside SSA001-SSA015"
        );
    }

    assert!(
        svg_light.contains("16 / 16 (SSA001–SSA016)")
            && svg_dark.contains("16 / 16 (SSA001–SSA016)"),
        "both SVG plates must state '16 / 16 (SSA001–SSA016)'"
    );
}

#[test]
fn svg_plates_zero_external_fetches_and_ofl_guard() {
    let root = workspace_root();
    for rel in [
        "assets/seccomp-synth-plate.svg",
        "assets/seccomp-synth-plate-dark.svg",
    ] {
        let svg = read_ws(rel);
        let trimmed = svg.trim();
        assert!(
            trimmed.starts_with(r#"<svg xmlns="http://www.w3.org/2000/svg""#)
                && trimmed.ends_with("</svg>"),
            "{rel} must have valid root <svg> envelope"
        );

        // XML 1.0 section 2.5 forbids '--' inside XML comments.
        let mut rest = svg.as_str();
        while let Some(start) = rest.find("<!--") {
            let after = &rest[start + 4..];
            let end = after
                .find("-->")
                .unwrap_or_else(|| panic!("{rel} has unterminated XML comment"));
            let body = &after[..end];
            assert!(
                !body.contains("--"),
                "{rel} contains illegal '--' inside XML comment: {body}"
            );
            rest = &after[end + 3..];
        }

        // Only allowed URL is the SVG XML namespace itself; zero external CDN/font fetches.
        let scrubbed = svg.replace(r#"xmlns="http://www.w3.org/2000/svg""#, "");
        assert!(
            !scrubbed.contains("http://")
                && !scrubbed.contains("https://")
                && !scrubbed.contains("@import"),
            "{rel} must not contain external network URLs or @import rules"
        );

        // If font binaries are ever embedded later, require THIRD_PARTY_NOTICES.md + <metadata>.
        let lower = svg.to_ascii_lowercase();
        let has_embedded_font =
            lower.contains("@font-face") || lower.contains("woff2") || lower.contains("data:font/");
        if has_embedded_font {
            assert!(
                root.join("THIRD_PARTY_NOTICES.md").exists(),
                "{rel} embeds font binaries without THIRD_PARTY_NOTICES.md"
            );
            assert!(
                lower.contains("<metadata>") && lower.contains("</metadata>"),
                "{rel} embeds font binaries without XML <metadata> block"
            );
        } else {
            assert!(
                !svg.contains("IBM Plex"),
                "{rel} should use pure system fallback font stacks without proprietary/RFN font names"
            );
        }
    }
}

#[test]
fn escape_graph_rules_and_v02_version_parity() {
    assert_eq!(ESCAPE_GRAPH_RULE_IDS.len(), 6);
    assert_eq!(ESCAPE_GRAPH_RULE_IDS[0], "SEG001");
    assert_eq!(ESCAPE_GRAPH_RULE_IDS[5], "SEG006");

    // Verify every exported SEG001..SEG006 rule ID has a dedicated non-fallback SARIF title.
    let synthetic = AuditReport {
        arch: Arch::X86_64,
        rules_analyzed: ESCAPE_GRAPH_RULE_IDS.len(),
        findings: ESCAPE_GRAPH_RULE_IDS
            .iter()
            .enumerate()
            .map(|(i, id)| AuditFinding {
                rule_id: (*id).to_string(),
                severity: AuditSeverity::Critical,
                syscall: Some("mount".to_string()),
                line: Some(i + 1),
                message: format!("synthetic escape-graph finding for {id}"),
                remediation: "synthetic remediation".to_string(),
                witness_args: None,
                chain_path: vec![format!("prim:leg_{i}"), "state:s".into(), "risk:r".into()],
            })
            .collect(),
        escape_graph: EscapeGraph::default(),
    };
    let sarif_text = synthetic
        .to_sarif_json("synthetic.caps")
        .expect("SARIF serializes");
    let sarif: serde_json::Value = serde_json::from_str(&sarif_text).expect("valid SARIF JSON");
    let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .expect("SARIF rules array");
    assert_eq!(rules.len(), ESCAPE_GRAPH_RULE_IDS.len());
    for (id, rule_obj) in ESCAPE_GRAPH_RULE_IDS.iter().zip(rules.iter()) {
        assert_eq!(rule_obj["id"].as_str(), Some(*id));
        let title = rule_obj["shortDescription"]["text"]
            .as_str()
            .expect("rule title");
        assert!(
            !title.is_empty() && title != "Seccomp policy security finding",
            "SARIF title for {id} fell back to generic string: '{title}'"
        );
    }

    // Documentation & CLI parity for SEG001..SEG006.
    for rel in [
        "README.md",
        "crates/seccomp-synth/src/audit.rs",
        "crates/seccomp-synth-cli/src/main.rs",
    ] {
        let text = read_ws(rel);
        assert!(
            text.contains("SEG001") && text.contains("SEG006"),
            "{rel} must document SEG001..SEG006 escape-graph rules"
        );
    }

    // Version 0.2.0 parity across Cargo.toml, Cargo.lock local packages, and both SVG plates.
    let cargo_toml = read_ws("Cargo.toml");
    assert!(
        cargo_toml.contains(r#"version = "0.2.0""#),
        "Cargo.toml workspace version must be 0.2.0"
    );

    let cargo_lock = read_ws("Cargo.lock");
    for pkg in ["seccomp-synth", "seccomp-synth-cli"] {
        let expected_block = format!("name = \"{pkg}\"\nversion = \"0.2.0\"");
        assert!(
            cargo_lock.contains(&expected_block),
            "Cargo.lock must pin local package '{pkg}' at version 0.2.0"
        );
    }

    for rel in [
        "assets/seccomp-synth-plate.svg",
        "assets/seccomp-synth-plate-dark.svg",
    ] {
        let svg = read_ws(rel);
        assert!(
            svg.contains("01 · v0.2.0"),
            "{rel} must carry release tag '01 · v0.2.0'"
        );
    }
}
