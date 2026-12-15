//! Real-binary tests of identity seed encryption at rest (D-0778). Each call
//! is a separate `mini` process, so nothing leaks between commands in memory.
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

fn mini(home: &Path, extra: &[&str], args: &[&str]) -> (bool, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mini"));
    cmd.arg("--home").arg(home).args(extra).args(args);
    cmd.env_remove("MININET_PASSPHRASE_FILE");
    let out = cmd.output().expect("run mini");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

fn passfile(dir: &Path, name: &str, text: &str) -> String {
    let path = dir.join(name);
    fs::write(&path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    path.to_str().unwrap().to_string()
}

fn did_line(show: &str) -> String {
    show.lines()
        .find(|l| l.starts_with("human:"))
        .expect("human line")
        .to_string()
}

#[test]
fn encrypt_decrypt_round_trip_and_failures() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let good = passfile(tmp.path(), "good", "correct horse battery staple\n");
    let bad = passfile(tmp.path(), "bad", "not the passphrase\n");

    assert!(mini(&home, &[], &["identity", "init"]).0);
    let (ok, shown) = mini(&home, &[], &["identity", "show"]);
    assert!(ok);
    let before_did = did_line(&shown);
    let plain_human = fs::read(home.join("human.seed")).unwrap();
    let plain_device = fs::read(home.join("device.seed")).unwrap();
    assert_eq!(plain_human.len(), 64);

    // Encrypt: both files become 128-byte sealed files that do not contain
    // the plaintext seeds, and keep owner-only permissions.
    let (ok, out) = mini(
        &home,
        &["--passphrase-file", &good],
        &["identity", "encrypt"],
    );
    assert!(ok, "{out}");
    for (name, plain) in [("human.seed", &plain_human), ("device.seed", &plain_device)] {
        let sealed = fs::read(home.join(name)).unwrap();
        assert_eq!(sealed.len(), 128, "{name}");
        assert_eq!(&sealed[..7], b"MSEEDv1");
        assert!(!sealed.windows(32).any(|w| w == &plain[..32]));
        assert!(!sealed.windows(32).any(|w| w == &plain[32..]));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(home.join(name)).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "{name} must stay owner-only");
        }
    }
    // Idempotent.
    let (ok, out) = mini(
        &home,
        &["--passphrase-file", &good],
        &["identity", "encrypt"],
    );
    assert!(ok && out.contains("0 file(s) changed"), "{out}");

    // No passphrase, wrong passphrase: refused, and never a plaintext
    // fallback.
    let (ok, out) = mini(&home, &[], &["identity", "show"]);
    assert!(!ok && out.contains("encrypted"), "{out}");
    let (ok, out) = mini(&home, &["--passphrase-file", &bad], &["identity", "show"]);
    assert!(!ok && out.contains("wrong passphrase"), "{out}");

    // Correct passphrase: the same identity.
    let (ok, out) = mini(&home, &["--passphrase-file", &good], &["identity", "show"]);
    assert!(ok, "{out}");
    assert_eq!(did_line(&out), before_did);

    // A passphrase file readable by others is refused.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let open = passfile(tmp.path(), "open", "correct horse battery staple\n");
        fs::set_permissions(&open, fs::Permissions::from_mode(0o644)).unwrap();
        let (ok, out) = mini(&home, &["--passphrase-file", &open], &["identity", "show"]);
        assert!(!ok && out.contains("owner-only"), "{out}");
    }

    // A tampered file is refused.
    let mut sealed = fs::read(home.join("human.seed")).unwrap();
    sealed[100] ^= 1;
    fs::write(home.join("human.seed"), &sealed).unwrap();
    let (ok, _) = mini(&home, &["--passphrase-file", &good], &["identity", "show"]);
    assert!(!ok);
    sealed[100] ^= 1;
    fs::write(home.join("human.seed"), &sealed).unwrap();

    // Decrypt restores the original bytes exactly.
    let (ok, out) = mini(
        &home,
        &["--passphrase-file", &good],
        &["identity", "decrypt"],
    );
    assert!(ok, "{out}");
    assert_eq!(fs::read(home.join("human.seed")).unwrap(), plain_human);
    assert_eq!(fs::read(home.join("device.seed")).unwrap(), plain_device);
}

#[test]
fn the_passphrase_can_come_from_standard_input() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    assert!(mini(&home, &[], &["identity", "init"]).0);
    let run_stdin = |args: &[&str]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_mini"))
            .arg("--home")
            .arg(&home)
            .args(["--passphrase-file", "-"])
            .args(args)
            .env_remove("MININET_PASSPHRASE_FILE")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"a long enough passphrase\n")
            .unwrap();
        let out = child.wait_with_output().unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).to_string(),
        )
    };
    assert!(run_stdin(&["identity", "encrypt"]).0);
    assert_eq!(fs::read(home.join("human.seed")).unwrap().len(), 128);
    assert!(run_stdin(&["identity", "show"]).0);
}
