#!/usr/bin/env python3
"""Fail if a default (production) build could write beta diagnostics.

Beta diagnostics (crates/mini-diag, D-0579) exist only behind the `beta`
feature. The rule is: a production build keeps no logs. Two independent checks:

1. static: no Cargo.toml lists a diagnostics feature in a `default = [...]`
   feature list (a default feature would silently ship it);
2. resolved: `cargo tree --workspace -e features -i mini-diag` for the default
   feature set must not show `mini-diag feature "beta"`.

Run from the repository root. `--static-only` skips the cargo check (used by
the unit tests and by environments without a Rust toolchain).
"""
import pathlib
import re
import subprocess
import sys

DIAG_FEATURE_WORDS = ("beta-diagnostics", "mini-diag/beta", "mini-diag?/beta")


def static_problems(root: pathlib.Path):
    problems = []
    for manifest in sorted(root.glob("**/Cargo.toml")):
        parts = manifest.relative_to(root).parts
        if "target" in parts or ".claude" in parts or "vendor" in parts:
            continue
        text = manifest.read_text(encoding="utf-8")
        for match in re.finditer(r"(?ms)^\s*default\s*=\s*\[(.*?)\]", text):
            body = match.group(1)
            for word in DIAG_FEATURE_WORDS:
                if word in body:
                    problems.append(
                        f"{manifest.relative_to(root)}: default features include {word!r}"
                    )
    return problems


def resolved_problems(root: pathlib.Path):
    result = subprocess.run(
        ["cargo", "tree", "--workspace", "-e", "features", "-i", "mini-diag", "--locked"],
        cwd=root,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        return [f"cargo tree failed: {result.stderr.strip()[:300]}"]
    if 'feature "beta"' in result.stdout:
        return [
            "the default workspace feature set enables mini-diag/beta:\n" + result.stdout
        ]
    return []


def main(argv):
    root = pathlib.Path(__file__).resolve().parent.parent
    problems = static_problems(root)
    if "--static-only" not in argv:
        problems += resolved_problems(root)
    if problems:
        print("beta diagnostics would be compiled into a production build:")
        for p in problems:
            print(" -", p)
        return 1
    print("ok: no default feature set enables beta diagnostics")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
