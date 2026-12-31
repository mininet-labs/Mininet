# mini-econ-sim

Deterministic cohort simulator for the D-0074 MINI issuance envelope.

Run:

```text
cargo run -p mini-econ-sim > economy-200y.csv
```

The built-in run covers 200 years and emits integer CSV. The library exposes
scenario inputs for population growth, dormancy, verified Sybil identities,
whale opening share, and optional-channel utilization.

Unlike the earlier Python prototype, Human Share is allocated equally per
active identity rather than in proportion to existing holdings. The harness
is still not an economic proof: it does not model prices, markets, external
asset shocks, service-reward concavity, transaction demand, or personhood
costs. Those remain explicit review work.

## `coin`: a "what if", not adopted (D-0795)

`src/coin.rs` models the Founder's home-internet proposal: every action has a
price, and coins come only from an equal daily share per identity root. It is a
simulation of something the repository has **not** adopted. It contradicts D-0074
and D-0311 and touches P1 (a price on a vote); see the module text.

```text
cargo run --release -p mini-econ-sim --example home_internet
```

prints the proposal's supply table and a toy town. Every habit and price in it
is an assumption, and it uses floating point: it decides nothing.
