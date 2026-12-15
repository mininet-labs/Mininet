//! D-0710: this crate coordinates around shielded payments but must never link
//! the value stack to do it. It holds opaque settlement references and reads
//! finality through `mini_settlement::FinalityView`; wallets build claims.
//! A direct dependency on any of these would also be the first step toward a
//! value-to-voice path (P1, Directive 16), so it fails here before review.

#[test]
fn contribution_has_no_direct_link_to_the_value_stack() {
    let manifest = include_str!("../Cargo.toml");
    let runtime = manifest
        .split("[dependencies]")
        .nth(1)
        .expect("a dependency section")
        .split("\n[")
        .next()
        .unwrap();
    for forbidden in [
        "mini-value",
        "mini-private-payment",
        "mini-shielded-verify",
        "mini-v3-wallet",
        "mini-bounty",
        "mini-forge",
        "mini-chain",
        "mini-treasury",
    ] {
        assert!(
            !runtime
                .lines()
                .map(str::trim)
                .filter(|l| !l.starts_with('#'))
                .any(|l| l.starts_with(forbidden)),
            "mini-contribution must not depend on {forbidden}"
        );
    }
}
