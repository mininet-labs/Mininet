//! The voice/value wall as a test (P1, Directive 16): the inspector is the
//! value-side process, so it links `mini-settlement` and nothing governance-
//! side; the journey service and library link neither it nor any value crate.
use std::process::Command;

fn tree(package: &str) -> String {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let out = Command::new(cargo)
        .args([
            "tree",
            "--offline",
            "-p",
            package,
            "-e",
            "normal",
            "--prefix",
            "none",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn names(tree: &str) -> std::collections::BTreeSet<String> {
    tree.lines()
        .filter_map(|l| l.split_whitespace().next().map(String::from))
        .collect()
}

#[test]
fn the_inspector_links_no_governance_crate() {
    let deps = names(&tree("mini-credit-inspect"));
    assert!(deps.contains("mini-settlement"));
    for forbidden in [
        "mini-forge",
        "mini-cli",
        "mini-journey",
        "mini-journey-service",
        "mini-anon",
        "mini-chain",
        "mini-chain-node",
        "mini-store",
        "mini-sync",
        "mini-safety",
        "did-mini",
    ] {
        assert!(
            !deps.contains(forbidden),
            "{forbidden} is governance/review side"
        );
    }
}

#[test]
fn the_journey_side_links_no_value_crate_and_not_the_inspector() {
    for package in ["mini-journey-service", "mini-journey", "mini-cli"] {
        let deps = names(&tree(package));
        for forbidden in [
            "mini-value",
            "mini-private-payment",
            "mini-shielded-verify",
            "mini-claim-verify",
            "mini-claim-transport",
            "mini-payment-intent",
            "mini-v3-wallet",
            "mini-bounty",
            "mini-treasury",
            "mini-settlement",
            "mini-economy",
            "mini-credit-inspect",
        ] {
            assert!(!deps.contains(forbidden), "{package} links {forbidden}");
        }
    }
}
