//! The page's inspection panel, tested where a test can reach it:
//!
//! * `view_test.js` runs the pure render logic under `node` (no DOM, no
//!   browser): every state carries its request, a failure never shows a verdict,
//!   a refusal never says "addressed to you: yes", u64 values stay exact.
//! * `inspect_ui.js` drives the REAL page, served by the real `mininet-journey`
//!   binary, in headless Chromium through Playwright: a stale verdict never
//!   survives a new request, a real validation failure, a network error, a
//!   malformed response or a missing inspector.
//!
//! Each needs a tool this repository does not install (node; Playwright and a
//! Chromium, found at the paths below or via `PLAYWRIGHT_MODULE` and
//! `CHROMIUM`). Where one is missing the test says so and passes: it is then NOT
//! a rendered check, and the report must not claim it was.
use std::path::Path;
use std::process::Command;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/browser");

fn node() -> Option<String> {
    let ok = Command::new("node")
        .arg("--version")
        .output()
        .ok()?
        .status
        .success();
    ok.then(|| "node".to_string())
}

#[test]
fn the_pure_render_logic_passes_under_node() {
    let Some(node) = node() else {
        eprintln!("SKIPPED (not run): node is not installed");
        return;
    };
    let out = Command::new(node)
        .arg(format!("{DIR}/view_test.js"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn the_real_page_in_headless_chromium_never_shows_a_stale_verdict() {
    let module = std::env::var("PLAYWRIGHT_MODULE")
        .unwrap_or_else(|_| "/opt/node22/lib/node_modules/playwright".into());
    let chromium = std::env::var("CHROMIUM")
        .unwrap_or_else(|_| "/opt/pw-browsers/chromium-1243/chrome-linux64/chrome".into());
    let Some(node) = node() else {
        eprintln!("SKIPPED (not rendered): node is not installed");
        return;
    };
    if !Path::new(&module).exists() || !Path::new(&chromium).exists() {
        eprintln!("SKIPPED (not rendered): no Playwright at {module} or Chromium at {chromium}");
        return;
    }
    let out = Command::new(node)
        .arg(format!("{DIR}/inspect_ui.js"))
        .arg(env!("CARGO_BIN_EXE_mininet-journey"))
        .env("PLAYWRIGHT_MODULE", module)
        .env("CHROMIUM", chromium)
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{text}");
    assert!(text.contains("ALL OK"), "{text}");
}
