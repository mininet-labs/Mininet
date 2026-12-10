//! Identity rotation, device replacement, escrow and recovery over the
//! persisted full KEL (D-0780). Every command is a separate `run` against the
//! same home, so state must survive in files, not in memory.
use std::fs;
use std::sync::Mutex;

/// The fault-injection hook is process-global, so these tests run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());
use std::path::Path;

fn run(home: &Path, args: &[&str]) -> Result<String, String> {
    let mut argv = vec!["--home".to_string(), home.to_str().unwrap().to_string()];
    argv.extend(args.iter().map(|s| s.to_string()));
    mini_cli::run(&argv).map_err(|e| e.to_string())
}

fn line(text: &str, prefix: &str) -> String {
    text.lines()
        .find_map(|l| l.trim().strip_prefix(prefix).map(|d| d.trim().to_string()))
        .unwrap_or_else(|| panic!("no {prefix:?} in {text}"))
}

fn live_kel_path(home: &Path) -> std::path::PathBuf {
    match fs::read_to_string(home.join("identity.gen")) {
        Ok(t) => {
            let g = t
                .lines()
                .nth(1)
                .unwrap()
                .trim_start_matches("generation=")
                .to_string();
            home.join(format!("human.kel.{g}"))
        }
        Err(_) => home.join("human.kel"),
    }
}

fn dids(home: &Path) -> (String, String) {
    let shown = run(home, &["identity", "show"]).unwrap();
    (line(&shown, "human:"), line(&shown, "device:"))
}

fn kel_hex(home: &Path) -> String {
    run(home, &["kel", "export"]).unwrap().trim().to_string()
}

#[test]
fn rotation_survives_process_boundaries_and_keeps_the_identity() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("h");
    run(&home, &["identity", "init"]).unwrap();
    let (human0, device0) = dids(&home);
    let kel0 = kel_hex(&home);
    assert!(home.join("human.kel").exists());

    run(&home, &["identity", "rotate"]).unwrap();
    let (human1, device1) = dids(&home);
    assert_eq!(
        (human1.clone(), device1.clone()),
        (human0.clone(), device0.clone())
    );
    let kel1 = kel_hex(&home);
    assert_ne!(kel0, kel1, "the exported KEL must now contain the rotation");

    run(&home, &["identity", "rotate"]).unwrap();
    assert_eq!(dids(&home), (human0, device0));
    assert_ne!(kel_hex(&home), kel1);
}

#[test]
fn an_identity_made_before_the_persisted_kel_still_loads_and_can_rotate() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("h");
    run(&home, &["identity", "init"]).unwrap();
    let before = dids(&home);
    fs::remove_file(home.join("human.kel")).unwrap(); // a pre-D-0780 home
    assert_eq!(dids(&home), before);
    run(&home, &["identity", "rotate"]).unwrap();
    assert!(live_kel_path(&home).exists());
    assert_eq!(dids(&home), before);
}

/// Interrupt `op` at EVERY write boundary it crosses (a fault injected before
/// each staged write, each rename, the commit and each cleanup step) and check
/// the home is then a complete old or complete new generation, and that a
/// retry finishes the change. `warm_up` runs first so both the legacy layout
/// and a numbered generation are covered as starting points.
fn interrupt_everywhere(op: &[&str], warm_up: &[&[&str]]) {
    let mut n = 0u64;
    loop {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("h");
        run(&home, &["identity", "init"]).unwrap();
        for w in warm_up {
            run(&home, w).unwrap();
        }
        let before = (dids(&home), kel_hex(&home));
        mini_cli::identity::set_fault_after(Some(n));
        let outcome = run(&home, op);
        let crossed = mini_cli::identity::fault_points_seen();
        mini_cli::identity::set_fault_after(None);
        match outcome {
            Ok(_) => {
                assert!(
                    crossed > 0 && n > 0,
                    "the operation must cross write boundaries"
                );
                return; // n is past the last boundary
            }
            Err(e) => assert!(e.contains("injected fault"), "{e}"),
        }
        // Whatever happened, the home loads and is exactly the old or the new
        // generation, never a mixture.
        let after = (dids(&home), kel_hex(&home));
        let committed = home.join("identity.gen").exists()
            && fs::read_to_string(home.join("identity.gen"))
                .unwrap()
                .contains(&format!("generation={}", warm_up.len() + 1));
        if committed {
            assert_ne!(
                after.1, before.1,
                "boundary {n}: committed means the new KEL is live"
            );
        } else {
            assert_eq!(
                after, before,
                "boundary {n}: an uncommitted change must leave the old generation"
            );
        }
        // The retry completes and the result is the new generation.
        run(&home, op).unwrap_or_else(|e| panic!("boundary {n}: retry failed: {e}"));
        let done = (dids(&home), kel_hex(&home));
        assert_ne!(
            done.1, before.1,
            "boundary {n}: the retry must produce the new KEL"
        );
        assert_eq!(done.0 .0, before.0 .0, "the identity never changes");
        n += 1;
        assert!(n < 64, "unbounded number of write boundaries");
    }
}

#[test]
fn rotation_interrupted_at_every_write_boundary_never_mixes_generations() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    interrupt_everywhere(&["identity", "rotate"], &[]);
    interrupt_everywhere(&["identity", "rotate"], &[&["identity", "rotate"]]);
}

#[test]
fn device_replacement_interrupted_at_every_write_boundary_never_mixes_generations() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    interrupt_everywhere(&["identity", "replace-device"], &[]);
    interrupt_everywhere(&["identity", "replace-device"], &[&["identity", "rotate"]]);
}

#[test]
fn a_generation_with_a_missing_file_stops_with_an_actionable_error() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("h");
    run(&home, &["identity", "init"]).unwrap();
    run(&home, &["identity", "rotate"]).unwrap();
    fs::remove_file(home.join("human.kel.1")).unwrap();
    let err = run(&home, &["identity", "show"]).unwrap_err();
    assert!(
        err.contains("incomplete") && err.contains("mini identity recover"),
        "{err}"
    );
    // A corrupt generation record is an error, not a silent fallback.
    fs::write(home.join("identity.gen"), "garbage").unwrap();
    let err = run(&home, &["identity", "show"]).unwrap_err();
    assert!(err.contains("identity.gen is corrupt"), "{err}");
}

#[test]
fn seeds_that_do_not_match_the_kel_fail_closed() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let a = tmp.path().join("a");
    let b = tmp.path().join("b");
    run(&a, &["identity", "init"]).unwrap();
    run(&b, &["identity", "init"]).unwrap();
    fs::copy(b.join("human.kel"), a.join("human.kel")).unwrap();
    let err = run(&a, &["identity", "show"]).unwrap_err();
    assert!(err.contains("do not match the KEL"), "{err}");
}

#[test]
fn replacing_the_device_revokes_the_old_one_and_persists() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("h");
    run(&home, &["identity", "init"]).unwrap();
    let (human0, device0) = dids(&home);
    run(&home, &["identity", "replace-device"]).unwrap();
    let (human1, device1) = dids(&home);
    assert_eq!(human1, human0);
    assert_ne!(device1, device0);
    // The old device is revoked in the persisted KEL.
    let kel = did_mini::Kel::from_bytes(&fs::read(live_kel_path(&home)).unwrap()).unwrap();
    let delegated: Vec<String> = kel
        .delegated_devices()
        .iter()
        .map(|(d, _)| d.as_str().to_string())
        .collect();
    assert!(delegated.contains(&device1) && !delegated.contains(&device0));
}

#[test]
fn lost_device_recovery_from_the_public_kel_and_the_escrow() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let lost = tmp.path().join("lost");
    run(&lost, &["identity", "init"]).unwrap();
    run(&lost, &["identity", "rotate"]).unwrap();
    let (human, lost_device) = dids(&lost);
    let escrow = tmp.path().join("escrow.txt");
    run(
        &lost,
        &["identity", "backup", "--out", escrow.to_str().unwrap()],
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&escrow).unwrap().permissions().mode() & 0o077,
            0
        );
    }
    // An escrow file is never overwritten.
    assert!(run(
        &lost,
        &["identity", "backup", "--out", escrow.to_str().unwrap()]
    )
    .is_err());
    // The public KEL, as any peer would hold it.
    let bundle = tmp.path().join("bundle.hex");
    fs::write(&bundle, kel_hex(&lost)).unwrap();

    // The device is gone; a new home recovers the same identity.
    let fresh = tmp.path().join("fresh");
    let out = run(
        &fresh,
        &[
            "identity",
            "recover",
            "--bundle",
            bundle.to_str().unwrap(),
            "--escrow",
            escrow.to_str().unwrap(),
        ],
    )
    .unwrap();
    assert!(out.contains("recovered"), "{out}");
    let (human2, device2) = dids(&fresh);
    assert_eq!(human2, human, "the identity is the same");
    assert_ne!(device2, lost_device, "the device is new");
    let kel = did_mini::Kel::from_bytes(&fs::read(live_kel_path(&fresh)).unwrap()).unwrap();
    let delegated: Vec<String> = kel
        .delegated_devices()
        .iter()
        .map(|(d, _)| d.as_str().to_string())
        .collect();
    assert_eq!(
        delegated,
        vec![device2.clone()],
        "every old device is revoked"
    );
    // The recovered home keeps working and can rotate again.
    run(&fresh, &["identity", "rotate"]).unwrap();
    assert_eq!(dids(&fresh).0, human);

    // Recovery refuses to run over an existing identity.
    let err = run(
        &fresh,
        &[
            "identity",
            "recover",
            "--bundle",
            bundle.to_str().unwrap(),
            "--escrow",
            escrow.to_str().unwrap(),
        ],
    )
    .unwrap_err();
    assert!(err.to_lowercase().contains("already"), "{err}");
}

#[test]
fn recovery_refuses_a_wrong_or_stale_escrow() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let a = tmp.path().join("a");
    let b = tmp.path().join("b");
    run(&a, &["identity", "init"]).unwrap();
    run(&b, &["identity", "init"]).unwrap();
    let esc_a = tmp.path().join("esc_a");
    let esc_b = tmp.path().join("esc_b");
    run(
        &a,
        &["identity", "backup", "--out", esc_a.to_str().unwrap()],
    )
    .unwrap();
    run(
        &b,
        &["identity", "backup", "--out", esc_b.to_str().unwrap()],
    )
    .unwrap();
    let bundle_a = tmp.path().join("bundle_a");
    fs::write(&bundle_a, kel_hex(&a)).unwrap();
    // Another identity's escrow.
    let err = run(
        &tmp.path().join("x"),
        &[
            "identity",
            "recover",
            "--bundle",
            bundle_a.to_str().unwrap(),
            "--escrow",
            esc_b.to_str().unwrap(),
        ],
    )
    .unwrap_err();
    assert!(err.contains("different identity"), "{err}");
    // A stale escrow: A rotates after the escrow was written, so the escrowed
    // seed is no longer the committed next key.
    run(&a, &["identity", "rotate"]).unwrap();
    fs::write(&bundle_a, kel_hex(&a)).unwrap();
    let err = run(
        &tmp.path().join("y"),
        &[
            "identity",
            "recover",
            "--bundle",
            bundle_a.to_str().unwrap(),
            "--escrow",
            esc_a.to_str().unwrap(),
        ],
    )
    .unwrap_err();
    assert!(!err.is_empty());
    assert!(!tmp.path().join("y").join("human.seed").exists());
}

#[test]
fn user_files_that_merely_look_like_identity_files_are_never_deleted() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("h");
    run(&home, &["identity", "init"]).unwrap();
    // The reported case: an escrow written into the home under a name that
    // starts like an identity file, plus other look-alikes.
    let escrow = home.join("human.seed.escrow");
    run(
        &home,
        &["identity", "backup", "--out", escrow.to_str().unwrap()],
    )
    .unwrap();
    let others = [
        "device.seed.bak",
        "human.kel.old",
        "human.seed.1.copy",
        "human.kel.pub.txt",
    ];
    for o in others {
        fs::write(home.join(o), b"mine").unwrap();
    }
    let survives = |home: &Path| {
        assert!(
            home.join("human.seed.escrow").exists(),
            "the escrow was deleted"
        );
        for o in others {
            assert!(home.join(o).exists(), "{o} was deleted");
        }
    };
    run(&home, &["identity", "rotate"]).unwrap();
    survives(&home);
    run(&home, &["identity", "replace-device"]).unwrap();
    survives(&home);
    // Also when the operation FAILS at any write boundary (cleanup runs
    // before staging, so a failed run must not have destroyed anything).
    for n in 0..12u64 {
        mini_cli::identity::set_fault_after(Some(n));
        let _ = run(&home, &["identity", "rotate"]);
        mini_cli::identity::set_fault_after(None);
        survives(&home);
    }
    // The strict matcher: only the names this code writes.
    for yes in [
        "human.seed",
        "device.seed",
        "human.kel",
        "human.seed.3",
        "device.seed.12",
        "human.kel.7",
        "human.seed.3.4242.tmp",
        "human.kel.9.1.tmp",
        "human.seed.4242.tmp",
    ] {
        assert!(mini_cli::identity::is_identity_artifact(yes), "{yes}");
    }
    for no in [
        "human.seed.escrow",
        "human.seed.",
        "human.seed.1.copy",
        "human.seed.1.2",
        "human.kel.old",
        "device.seed.bak",
        "xhuman.seed",
        "human.seed.tmp",
    ] {
        assert!(!mini_cli::identity::is_identity_artifact(no), "{no}");
    }
}

/// A legacy-layout home whose human KEL has exactly `events` events.
fn home_with_events(dir: &Path, events: usize) -> std::path::PathBuf {
    use did_mini::{Capabilities, Controller};
    use mini_crypto::SigningKey;
    let home = dir.join("big");
    fs::create_dir_all(&home).unwrap();
    let mut current = [1u8; 32];
    let mut next = [2u8; 32];
    let mut human = Controller::incept_single_from_seeds(&current, &next).unwrap();
    let device =
        Controller::incept_device_single_from_seeds(&human.did(), &[3u8; 32], &[4u8; 32]).unwrap();
    human
        .delegate_device(&device.did(), Capabilities::primary())
        .unwrap();
    let mut n = 0u8;
    while human.kel().events().len() < events {
        n = n.wrapping_add(1);
        let fresh = [100u8.wrapping_add(n); 32];
        human
            .rotate_with_next(vec![SigningKey::from_seed(&fresh)])
            .unwrap();
        current = next;
        next = fresh;
    }
    assert_eq!(human.kel().events().len(), events);
    let write = |name: &str, bytes: &[u8]| {
        let path = home.join(name);
        fs::write(&path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    };
    let mut seeds = current.to_vec();
    seeds.extend_from_slice(&next);
    write("human.seed", &seeds);
    let mut dev = vec![3u8; 32];
    dev.extend_from_slice(&[4u8; 32]);
    write("device.seed", &dev);
    write("human.kel", &human.kel().to_bytes());
    home
}

#[test]
fn a_change_that_would_exceed_the_kel_loader_bounds_is_refused_and_the_identity_survives() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();

    // One event below the loader's limit: the change fits and the result loads.
    let ok_home = home_with_events(tmp.path(), 1023);
    assert!(ok_home.join("human.kel").exists());
    let before = dids(&ok_home);
    run(&ok_home, &["identity", "rotate"]).unwrap();
    assert_eq!(dids(&ok_home), before, "1024 events still load");

    // At the limit, a further change would strand the identity: refused
    // before anything is staged or collected.
    let tmp2 = tempfile::tempdir().unwrap();
    let full = home_with_events(tmp2.path(), 1024);
    let before = dids(&full);
    let kel_before = fs::read(full.join("human.kel")).unwrap();
    for op in [
        &["identity", "rotate"][..],
        &["identity", "replace-device"][..],
    ] {
        let err = run(&full, op).unwrap_err();
        assert!(
            err.contains("NOT applied") && err.contains("unchanged"),
            "{err}"
        );
        assert!(
            !full.join("identity.gen").exists(),
            "no generation was committed"
        );
        assert_eq!(fs::read(full.join("human.kel")).unwrap(), kel_before);
        assert_eq!(dids(&full), before, "the identity still loads");
    }
}
