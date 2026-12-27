#!/usr/bin/env bash
# Build a self-contained Linux bundle of the anonymous node for beta testing
# (including on Tails): the node, the offline owner tool, the launcher, the
# runbook, and a SHA-256 manifest.
#
#   tools/linux/build-anon-beta-bundle.sh            # cargo build --release, then package
#   BIN_DIR=target/debug tools/linux/build-anon-beta-bundle.sh   # package existing binaries
#
# Output: dist/mininet-anon-beta-<git-sha>.tar.gz (+ .sha256 beside it).
#
# Honest limits: this packages what was built on THIS machine. It is not a
# reproducible-build proof (see the reproducibility workflow for that), the
# bundle is unsigned, and testers must compare the printed digest against one
# obtained from a second source before running anything.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
sha="$(git rev-parse --short=12 HEAD)"
dirty=""
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then dirty="-dirty"; fi

bin_dir="${BIN_DIR:-}"
if [ -z "$bin_dir" ]; then
  # The beta bundle is built WITH opt-in local diagnostics (nothing is written
  # unless the tester passes --diagnostics-dir). A production build must not
  # use this feature: tools/check_no_prod_diagnostics.py guards the defaults.
  cargo build --release --locked -p mini-anon --features beta-diagnostics \
    --bin mini-anon-node --bin mini-anon-owner
  # The identity-journey service (D-0790): no value crate, no diagnostics.
  cargo build --release --locked -p mini-journey-service --bin mininet-journey
  # The value-side credit inspector (D-0791): a separate process so the journey
  # service never links a value crate. It must sit next to mininet-journey.
  cargo build --release --locked -p mini-credit-inspect --bin mininet-credit-inspect
  bin_dir="target/release"
fi
for b in mini-anon-node mini-anon-owner mininet-journey mininet-credit-inspect; do
  [ -x "$bin_dir/$b" ] || { echo "missing $bin_dir/$b" >&2; exit 1; }
done

name="mininet-anon-beta-${sha}${dirty}"
stage="dist/$name"
rm -rf "$stage"
mkdir -p "$stage"
cp "$bin_dir/mini-anon-node" "$bin_dir/mini-anon-owner" "$bin_dir/mininet-journey" "$bin_dir/mininet-credit-inspect" "$stage/"
cp tools/linux/run-anon-node-tails.sh tools/linux/mininet tools/linux/egress_check.py tools/linux/onion-grater-mini-anon-node.yml.example "$stage/"
cp docs/guides/tails-beta-testing.md "$stage/README-tails-beta.md"
chmod 0755 "$stage/mini-anon-node" "$stage/mini-anon-owner" "$stage/mininet-journey" "$stage/mininet-credit-inspect" "$stage/run-anon-node-tails.sh" "$stage/mininet" "$stage/egress_check.py"
{
  echo "git: $sha$dirty"
  echo "rustc: $(rustc --version 2>/dev/null || echo unknown)"
  echo "built: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "features: beta-diagnostics (opt-in, local only, off unless --diagnostics-dir is given)"
  echo "note: unsigned; compare the tarball digest with one from a second source"
} > "$stage/BUILD-INFO.txt"
(cd "$stage" && sha256sum mini-anon-node mini-anon-owner mininet-journey mininet-credit-inspect run-anon-node-tails.sh mininet egress_check.py onion-grater-mini-anon-node.yml.example README-tails-beta.md BUILD-INFO.txt > SHA256SUMS)

tar -C dist -czf "dist/$name.tar.gz" "$name"
(cd dist && sha256sum "$name.tar.gz" | tee "$name.tar.gz.sha256")
echo "bundle: dist/$name.tar.gz"
if [ -n "$dirty" ]; then
  echo "WARNING: the working tree had uncommitted changes; do not distribute this bundle." >&2
fi
