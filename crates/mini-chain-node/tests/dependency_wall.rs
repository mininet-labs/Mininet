//! The follower sits on the consensus side of the voice/value wall (P1,
//! Directive 16): it must never link value crates, Beta MINI, or Forge
//! governance, in either direction of the dependency graph.

#[test]
fn chain_node_has_no_value_beta_or_forge_dependencies() {
    let manifest = include_str!("../Cargo.toml");
    let deps = manifest
        .split("[dependencies]")
        .nth(1)
        .expect("dependency section")
        .split("[dev-dependencies]")
        .next()
        .unwrap();
    for forbidden in [
        "mini-value",
        "mini-bounty",
        "mini-treasury",
        "mini-private-payment",
        "mini-beta",
        "mini-forge",
        "mini-airdrop",
        "mini-custody",
    ] {
        assert!(
            !deps.contains(forbidden),
            "mini-chain-node must not depend on {forbidden}"
        );
    }
}

#[test]
fn head_record_and_hex_round_trip() {
    let bytes = [0xab, 0x01, 0xff];
    assert_eq!(
        mini_chain_node::unhex(&mini_chain_node::hex(&bytes)).unwrap(),
        bytes
    );
    assert!(mini_chain_node::unhex("abc").is_none());
    assert!(mini_chain_node::unhex("zz").is_none());
}
