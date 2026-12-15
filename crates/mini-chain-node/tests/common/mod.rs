//! Shared helpers: locate (building on demand) the value-side verifier binary
//! and write a fixture with it. This crate never links that binary; tests reach
//! it only as a separate process, exactly as the node does.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

/// Path to `mini-claim-verify`, building it first if this test run has not.
pub fn verify_bin() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let exe = std::env::current_exe().unwrap();
        // target/<profile>/deps/<test exe> -> target/<profile>/mini-claim-verify
        let profile_dir = exe.parent().unwrap().parent().unwrap();
        let name = if cfg!(windows) {
            "mini-claim-verify.exe"
        } else {
            "mini-claim-verify"
        };
        let bin = profile_dir.join(name);
        if !bin.is_file() {
            let mut build = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
            build.args(["build", "-p", "mini-claim-verify"]);
            if profile_dir.file_name().is_some_and(|p| p == "release") {
                build.arg("--release");
            }
            let status = build.status().expect("cargo build mini-claim-verify");
            assert!(status.success(), "building mini-claim-verify failed");
        }
        assert!(
            bin.is_file(),
            "mini-claim-verify not found at {}",
            bin.display()
        );
        bin
    })
}

/// Write a fresh fixture (genesis, evidence, plans) into `dir`.
pub fn write_fixture(dir: &Path) {
    let out = Command::new(verify_bin())
        .args(["fixture", "--out"])
        .arg(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "fixture failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
