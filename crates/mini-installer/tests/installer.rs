//! Adversarial/integration tests: real files on real disk, in a fresh temp
//! directory per test, exercising the whole pipeline against genuine
//! content-addressed store bytes -- not mocked staging, not mocked
//! activation.

use std::fs;
use std::path::PathBuf;

use did_mini::{Capabilities, Controller};
use mini_forge::VerifiedRelease;
use mini_installer::{HealthCheckOutcome, Installer, InstallerError, OwnerApproval};
use mini_store::{MemoryBackend, Store};

fn tempdir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "mini-installer-test-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    p
}

fn human(seed: u8) -> (Controller, Controller) {
    let mut root = Controller::incept_single_from_seeds(&[seed; 32], &[seed + 1; 32]).unwrap();
    let device =
        Controller::incept_device_single_from_seeds(&root.did(), &[seed + 2; 32], &[seed + 3; 32])
            .unwrap();
    root.delegate_device(&device.did(), Capabilities::primary())
        .unwrap();
    (root, device)
}

/// A `VerifiedRelease` this crate can act on, without going through the full
/// governance chain -- `mini-forge`/`mini-update`'s own tests already cover
/// producing one honestly; this crate only ever consumes an
/// already-verified value, so tests construct one directly.
fn a_verified_release(
    store: &mut Store<MemoryBackend>,
    seed: u8,
    content: &[u8],
    version: &str,
) -> VerifiedRelease {
    let (root, dev) = human(seed);
    let manifest = mini_media::publish_media(
        store,
        &root.did(),
        &dev,
        "application/octet-stream",
        content,
        100,
        1,
    )
    .unwrap();
    // A distinct id standing in for the RELEASE object's own id (in a real
    // chain this is `mini-forge`'s job, not this crate's).
    let marker = mini_media::publish_media(
        store,
        &root.did(),
        &dev,
        "text/plain",
        format!("release:{version}").as_bytes(),
        101,
        2,
    )
    .unwrap();
    VerifiedRelease {
        id: marker.id,
        version: version.to_string(),
        artifact: manifest,
        attesters: 2,
    }
}

#[test]
fn the_happy_path_stages_activates_and_passes_health_check() {
    let dir = tempdir("happy");
    let mut store = Store::new(MemoryBackend::new());
    let verified = a_verified_release(&mut store, 10, b"binary v1", "1.0.0");

    let installer = Installer::new(&dir).unwrap();
    assert!(installer.current().unwrap().is_none());

    let staged = installer.stage(&store, &verified, 100).unwrap();
    assert_eq!(staged.digest, verified.artifact.digest);

    let passed = installer.preflight(&staged, 200).unwrap();
    let approval = OwnerApproval::new(verified.id.clone(), 500);
    let activation = installer.activate(&passed, &approval).unwrap();
    assert_eq!(activation.previous, None);
    assert_eq!(installer.current().unwrap(), Some(verified.id.clone()));

    let outcome = installer.health_check(activation, || true, 400).unwrap();
    assert_eq!(outcome, HealthCheckOutcome::Active(verified.id.clone()));
    assert_eq!(installer.current().unwrap(), Some(verified.id));

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn staging_a_release_whose_bytes_dont_match_the_claimed_digest_is_refused() {
    let dir = tempdir("bad-digest");
    let mut store = Store::new(MemoryBackend::new());
    let mut verified = a_verified_release(&mut store, 11, b"real bytes", "1.0.0");
    verified.artifact.digest = [0xAAu8; 32]; // claim a digest the real bytes don't match

    let installer = Installer::new(&dir).unwrap();
    let err = installer.stage(&store, &verified, 100).unwrap_err();
    // `mini_media::assemble` itself catches this (it re-verifies the
    // digest internally before this crate gets a chance to), so the error
    // arrives wrapped as `Media(DigestMismatch)` rather than this crate's
    // own bare `DigestMismatch` variant (that one fires when `assemble`
    // succeeds but this crate's own independent re-check still disagrees --
    // belt and suspenders, not the same code path).
    assert!(matches!(
        err,
        InstallerError::Media(mini_media::MediaError::DigestMismatch)
    ));

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn preflight_catches_staged_artifact_corruption_on_disk() {
    let dir = tempdir("corrupt");
    let mut store = Store::new(MemoryBackend::new());
    let verified = a_verified_release(&mut store, 12, b"trustworthy bytes", "1.0.0");

    let installer = Installer::new(&dir).unwrap();
    let staged = installer.stage(&store, &verified, 100).unwrap();

    // Simulate corruption/tampering of the staging directory after staging.
    fs::write(&staged.path, b"tampered").unwrap();

    let err = installer.preflight(&staged, 200).unwrap_err();
    assert!(matches!(err, InstallerError::DigestMismatch));

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn activate_refuses_an_approval_naming_a_different_release() {
    let dir = tempdir("mismatch");
    let mut store = Store::new(MemoryBackend::new());
    let verified = a_verified_release(&mut store, 13, b"binary v1", "1.0.0");
    let other = a_verified_release(&mut store, 14, b"binary v2", "2.0.0");

    let installer = Installer::new(&dir).unwrap();
    let staged = installer.stage(&store, &verified, 100).unwrap();
    let passed = installer.preflight(&staged, 200).unwrap();

    let wrong_approval = OwnerApproval::new(other.id.clone(), 500);
    let err = installer.activate(&passed, &wrong_approval).unwrap_err();
    assert!(matches!(err, InstallerError::ApprovalMismatch { .. }));
    assert!(installer.current().unwrap().is_none());

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn activate_refuses_when_the_staged_directory_no_longer_exists() {
    let dir = tempdir("missing-staged");
    let mut store = Store::new(MemoryBackend::new());
    let verified = a_verified_release(&mut store, 15, b"binary v1", "1.0.0");

    let installer = Installer::new(&dir).unwrap();
    let staged = installer.stage(&store, &verified, 100).unwrap();
    let passed = installer.preflight(&staged, 200).unwrap();

    // Simulate the staged directory having been removed between preflight
    // and activation (disk cleanup race, tampering, etc.).
    fs::remove_dir_all(staged.path.parent().unwrap()).unwrap();

    let approval = OwnerApproval::new(verified.id.clone(), 500);
    let err = installer.activate(&passed, &approval).unwrap_err();
    assert!(matches!(err, InstallerError::StagedArtifactMissing));

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_failed_health_check_rolls_back_to_the_previous_release() {
    let dir = tempdir("rollback");
    let mut store = Store::new(MemoryBackend::new());
    let a = a_verified_release(&mut store, 16, b"binary v1", "1.0.0");
    let b = a_verified_release(&mut store, 17, b"binary v2", "2.0.0");

    let installer = Installer::new(&dir).unwrap();

    let staged_a = installer.stage(&store, &a, 100).unwrap();
    let passed_a = installer.preflight(&staged_a, 200).unwrap();
    let activation_a = installer
        .activate(&passed_a, &OwnerApproval::new(a.id.clone(), 500))
        .unwrap();
    let outcome_a = installer.health_check(activation_a, || true, 400).unwrap();
    assert_eq!(outcome_a, HealthCheckOutcome::Active(a.id.clone()));

    let staged_b = installer.stage(&store, &b, 100).unwrap();
    let passed_b = installer.preflight(&staged_b, 200).unwrap();
    let activation_b = installer
        .activate(&passed_b, &OwnerApproval::new(b.id.clone(), 600))
        .unwrap();
    assert_eq!(activation_b.previous, Some(a.id.clone()));
    assert_eq!(installer.current().unwrap(), Some(b.id.clone()));

    let outcome_b = installer.health_check(activation_b, || false, 400).unwrap();
    assert_eq!(
        outcome_b,
        HealthCheckOutcome::RolledBack {
            failed: b.id.clone(),
            restored: a.id.clone(),
        }
    );
    assert_eq!(installer.current().unwrap(), Some(a.id));

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn stale_health_checks_cannot_report_success_or_roll_back_a_newer_release() {
    for healthy in [false, true] {
        for reconstructed in [false, true] {
            let dir = tempdir("stale-health-check");
            let installer = Installer::new(&dir).unwrap();
            let mut store = Store::new(MemoryBackend::new());
            let a = a_verified_release(&mut store, 190, b"binary a", "1.0.0");
            let b = a_verified_release(&mut store, 191, b"binary b", "2.0.0");
            let staged = installer.stage(&store, &a, 100).unwrap();
            let passed = installer.preflight(&staged, 200).unwrap();
            let mut stale = installer
                .activate(&passed, &OwnerApproval::new(a.id.clone(), 300))
                .unwrap();
            if reconstructed {
                stale = installer.activation_record(&a.id).unwrap();
            }
            let staged = installer.stage(&store, &b, 400).unwrap();
            let passed = installer.preflight(&staged, 500).unwrap();
            installer
                .activate(&passed, &OwnerApproval::new(b.id.clone(), 600))
                .unwrap();
            let log = fs::read(dir.join("event_log.bin")).unwrap();
            let previous = fs::read(dir.join("previous")).unwrap();
            let mut called = false;
            let result = installer.health_check(
                stale,
                || {
                    called = true;
                    healthy
                },
                700,
            );
            assert!(matches!(result, Err(InstallerError::NotCurrentlyActive(id)) if id == a.id));
            assert!(
                !called,
                "stale checks must be rejected before the predicate"
            );
            assert_eq!(installer.current().unwrap(), Some(b.id));
            assert_eq!(fs::read(dir.join("previous")).unwrap(), previous);
            assert_eq!(fs::read(dir.join("event_log.bin")).unwrap(), log);
            fs::remove_dir_all(dir).unwrap();
        }
    }
}

#[test]
fn rollback_rejects_changed_or_missing_artifacts_without_consuming_recovery_state() {
    for missing in [false, true] {
        for automatic in [false, true] {
            for reopen in [false, true] {
                let dir = tempdir("rollback-artifact-integrity");
                let mut installer = Installer::new(&dir).unwrap();
                let mut store = Store::new(MemoryBackend::new());
                let a = a_verified_release(&mut store, 193, b"binary a", "1.0.0");
                let b = a_verified_release(&mut store, 194, b"binary b", "2.0.0");
                let staged_a = installer.stage(&store, &a, 100).unwrap();
                let passed = installer.preflight(&staged_a, 200).unwrap();
                let active = installer
                    .activate(&passed, &OwnerApproval::new(a.id.clone(), 300))
                    .unwrap();
                installer.health_check(active, || true, 400).unwrap();
                let staged_b = installer.stage(&store, &b, 500).unwrap();
                let passed = installer.preflight(&staged_b, 600).unwrap();
                let active_b = installer
                    .activate(&passed, &OwnerApproval::new(b.id.clone(), 700))
                    .unwrap();
                if missing {
                    fs::remove_file(&staged_a.path).unwrap();
                } else {
                    fs::write(&staged_a.path, b"tampered").unwrap();
                }
                if reopen {
                    installer = Installer::new(&dir).unwrap();
                }
                let events_before = installer.event_log().unwrap();
                let previous = fs::read(dir.join("previous")).unwrap();
                let result = if automatic {
                    installer.health_check(active_b, || false, 800).map(|_| ())
                } else {
                    installer.rollback(800).map(|_| ())
                };
                assert!(
                    matches!(&result, Err(InstallerError::StagedArtifactMissing)) && missing
                        || matches!(&result, Err(InstallerError::DigestMismatch)) && !missing,
                    "rollback must reject damaged bytes: {result:?}"
                );
                assert_eq!(installer.current().unwrap(), Some(b.id.clone()));
                assert_eq!(fs::read(dir.join("previous")).unwrap(), previous);
                assert_eq!(fs::read(&staged_b.path).unwrap(), b"binary b");
                let events = installer.event_log().unwrap();
                assert_eq!(&events[..events_before.len()], events_before);
                let added: Vec<_> = events[events_before.len()..]
                    .iter()
                    .map(|event| event.kind)
                    .collect();
                use mini_installer::InstallEventKind;
                assert_eq!(
                    added,
                    if automatic {
                        vec![
                            InstallEventKind::HealthCheckStarted,
                            InstallEventKind::HealthCheckFailed,
                        ]
                    } else {
                        vec![]
                    }
                );
                // Repair the prior artifact with the original bytes. The
                // failed attempt must leave the rollback slot usable.
                fs::write(&staged_a.path, b"binary a").unwrap();
                assert_eq!(installer.rollback(900).unwrap(), a.id);
                mini_installer::verify_install_event_log(&installer.event_log().unwrap()).unwrap();
                fs::remove_dir_all(dir).unwrap();
            }
        }
    }
}

#[test]
fn health_check_rejects_a_record_after_the_release_was_deactivated() {
    let dir = tempdir("deactivated-health-check");
    let installer = Installer::new(&dir).unwrap();
    let mut store = Store::new(MemoryBackend::new());
    let release = a_verified_release(&mut store, 192, b"binary", "1.0.0");
    let staged = installer.stage(&store, &release, 100).unwrap();
    let passed = installer.preflight(&staged, 200).unwrap();
    let activation = installer
        .activate(&passed, &OwnerApproval::new(release.id.clone(), 300))
        .unwrap();
    installer
        .health_check(activation.clone(), || false, 400)
        .unwrap();
    assert_eq!(installer.current().unwrap(), None);
    let log = fs::read(dir.join("event_log.bin")).unwrap();
    let result = installer.health_check(
        activation,
        || panic!("a deactivated release must not reach the health predicate"),
        500,
    );
    assert!(matches!(result, Err(InstallerError::NotCurrentlyActive(id)) if id == release.id));
    assert_eq!(installer.current().unwrap(), None);
    assert_eq!(fs::read(dir.join("event_log.bin")).unwrap(), log);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn rollback_requires_intact_evidence_for_a_previously_activated_target() {
    for fault in ["missing-log", "tampered-log", "unactivated-target"] {
        let dir = tempdir(fault);
        let installer = Installer::new(&dir).unwrap();
        let mut store = Store::new(MemoryBackend::new());
        for (seed, version) in [(195, "1.0.0"), (196, "2.0.0")] {
            let release = a_verified_release(&mut store, seed, version.as_bytes(), version);
            let staged = installer.stage(&store, &release, 100).unwrap();
            let passed = installer.preflight(&staged, 200).unwrap();
            installer
                .activate(&passed, &OwnerApproval::new(release.id, 300))
                .unwrap();
        }
        let current = installer.current().unwrap();
        let log_path = dir.join("event_log.bin");
        match fault {
            "missing-log" => fs::remove_file(&log_path).unwrap(),
            "tampered-log" => {
                // Change a timestamp byte, preserving framing but invalidating
                // the recorded event hash.
                let mut bytes = fs::read(&log_path).unwrap();
                *bytes.last_mut().unwrap() ^= 1;
                fs::write(&log_path, bytes).unwrap();
            }
            "unactivated-target" => {
                let release = a_verified_release(&mut store, 197, b"unapproved", "3.0.0");
                let staged = installer.stage(&store, &release, 400).unwrap();
                installer.preflight(&staged, 500).unwrap();
                fs::write(dir.join("previous"), release.id.as_str()).unwrap();
            }
            _ => unreachable!(),
        }
        let log_before = fs::read(&log_path).ok();
        let marker_before = fs::read(dir.join("previous")).unwrap();
        let error = installer.rollback(600).unwrap_err();
        assert!(
            matches!(error, InstallerError::Log(_)),
            "{fault}: {error:?}"
        );
        assert_eq!(installer.current().unwrap(), current);
        assert_eq!(fs::read(dir.join("previous")).unwrap(), marker_before);
        assert_eq!(fs::read(&log_path).ok(), log_before);
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn rollback_after_successful_health_checks_preserves_a_valid_history() {
    let dir = tempdir("healthy-rollback-history");
    let installer = Installer::new(&dir).unwrap();
    let mut store = Store::new(MemoryBackend::new());
    let original = a_verified_release(&mut store, 198, b"original", "1.0.0");
    let staged = installer.stage(&store, &original, 100).unwrap();
    let passed = installer.preflight(&staged, 200).unwrap();
    let active = installer
        .activate(&passed, &OwnerApproval::new(original.id.clone(), 300))
        .unwrap();
    installer.health_check(active, || true, 400).unwrap();
    for (seed, version) in [(199, "2.0.0"), (200, "3.0.0")] {
        let release = a_verified_release(&mut store, seed, version.as_bytes(), version);
        let staged = installer.stage(&store, &release, 500).unwrap();
        let passed = installer.preflight(&staged, 600).unwrap();
        let active = installer
            .activate(&passed, &OwnerApproval::new(release.id, 700))
            .unwrap();
        installer.health_check(active, || true, 800).unwrap();
        assert_eq!(installer.rollback(900).unwrap(), original.id);
        mini_installer::verify_install_event_log(&installer.event_log().unwrap()).unwrap();
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_failed_health_check_on_the_first_ever_activation_leaves_nothing_active() {
    let dir = tempdir("first-fails");
    let mut store = Store::new(MemoryBackend::new());
    let a = a_verified_release(&mut store, 18, b"binary v1", "1.0.0");

    let installer = Installer::new(&dir).unwrap();
    let staged = installer.stage(&store, &a, 100).unwrap();
    let passed = installer.preflight(&staged, 200).unwrap();
    let activation = installer
        .activate(&passed, &OwnerApproval::new(a.id.clone(), 500))
        .unwrap();
    assert_eq!(installer.current().unwrap(), Some(a.id.clone()));

    let outcome = installer.health_check(activation, || false, 400).unwrap();
    assert_eq!(
        outcome,
        HealthCheckOutcome::FailedWithNoPriorRelease { failed: a.id }
    );
    // Nothing is left marked "current" -- a known-unhealthy release is
    // never left silently active just because there was nothing to fall
    // back to.
    assert!(installer.current().unwrap().is_none());

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn rollback_with_nothing_to_roll_back_to_errors_cleanly() {
    let dir = tempdir("nothing-to-rollback");
    let installer = Installer::new(&dir).unwrap();
    let err = installer.rollback(700).unwrap_err();
    assert!(matches!(err, InstallerError::NoPriorActivation));

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn rollback_does_not_toggle_back_and_forth_on_repeated_calls() {
    let dir = tempdir("no-toggle");
    let mut store = Store::new(MemoryBackend::new());
    let a = a_verified_release(&mut store, 19, b"binary v1", "1.0.0");
    let b = a_verified_release(&mut store, 20, b"binary v2", "2.0.0");

    let installer = Installer::new(&dir).unwrap();
    let staged_a = installer.stage(&store, &a, 100).unwrap();
    let passed_a = installer.preflight(&staged_a, 200).unwrap();
    installer
        .activate(&passed_a, &OwnerApproval::new(a.id.clone(), 500))
        .unwrap();

    let staged_b = installer.stage(&store, &b, 100).unwrap();
    let passed_b = installer.preflight(&staged_b, 200).unwrap();
    installer
        .activate(&passed_b, &OwnerApproval::new(b.id.clone(), 600))
        .unwrap();

    let restored = installer.rollback(700).unwrap();
    assert_eq!(restored, a.id);
    assert_eq!(installer.current().unwrap(), Some(a.id.clone()));

    // A second rollback call in a row has nothing recorded to undo -- it
    // must fail cleanly, not silently swap back to `b`.
    let err = installer.rollback(700).unwrap_err();
    assert!(matches!(err, InstallerError::NoPriorActivation));
    assert_eq!(installer.current().unwrap(), Some(a.id));

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn an_upgrade_then_explicit_rollback_round_trips_correctly() {
    let dir = tempdir("round-trip");
    let mut store = Store::new(MemoryBackend::new());
    let a = a_verified_release(&mut store, 21, b"binary v1", "1.0.0");
    let b = a_verified_release(&mut store, 22, b"binary v2", "2.0.0");

    let installer = Installer::new(&dir).unwrap();
    let staged_a = installer.stage(&store, &a, 100).unwrap();
    let passed_a = installer.preflight(&staged_a, 200).unwrap();
    installer
        .activate(&passed_a, &OwnerApproval::new(a.id.clone(), 500))
        .unwrap();

    let staged_b = installer.stage(&store, &b, 100).unwrap();
    let passed_b = installer.preflight(&staged_b, 200).unwrap();
    installer
        .activate(&passed_b, &OwnerApproval::new(b.id.clone(), 600))
        .unwrap();
    assert_eq!(installer.current().unwrap(), Some(b.id.clone()));

    let restored = installer.rollback(700).unwrap();
    assert_eq!(restored, a.id);
    assert_eq!(installer.current().unwrap(), Some(a.id));

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn activation_rechecks_bytes_after_owner_approval_wait() {
    for (reconstructed, existing) in [(false, false), (true, false), (false, true), (true, true)] {
        for missing in [false, true] {
            let dir = tempdir("changed-after-preflight");
            let mut store = Store::new(MemoryBackend::new());
            let release = a_verified_release(&mut store, 60, b"approved binary", "1.0.0");
            let installer = Installer::new(&dir).unwrap();
            if existing {
                let old = a_verified_release(&mut store, 70, b"old binary", "0.9.0");
                let staged = installer.stage(&store, &old, 10).unwrap();
                let passed = installer.preflight(&staged, 20).unwrap();
                let activation = installer
                    .activate(&passed, &OwnerApproval::new(old.id, 30))
                    .unwrap();
                installer.health_check(activation, || true, 40).unwrap();
            }
            let staged = installer.stage(&store, &release, 100).unwrap();
            let passed = installer.preflight(&staged, 200).unwrap();
            let passed = if reconstructed {
                Installer::new(&dir)
                    .unwrap()
                    .preflight_passed(&release.id)
                    .unwrap()
            } else {
                passed
            };
            let before = fs::read(dir.join("event_log.bin")).unwrap();
            let current = installer.current().unwrap();
            let previous = fs::read(dir.join("previous")).ok();
            if missing {
                fs::remove_file(&staged.path).unwrap();
            } else {
                fs::write(&staged.path, b"tampered binary").unwrap();
            }
            let result = installer.activate(&passed, &OwnerApproval::new(release.id.clone(), 300));
            if missing {
                assert!(
                    matches!(result, Err(InstallerError::StagedArtifactMissing)),
                    "{result:?}"
                );
            } else {
                assert!(
                    matches!(result, Err(InstallerError::DigestMismatch)),
                    "{result:?}"
                );
            }
            assert_eq!(installer.current().unwrap(), current);
            assert_eq!(fs::read(dir.join("previous")).ok(), previous);
            assert_eq!(fs::read(dir.join("event_log.bin")).unwrap(), before);
            fs::remove_dir_all(dir).unwrap();
        }
    }
}

#[cfg(unix)]
#[test]
fn staging_replaces_artifact_symlink_without_following_it() {
    let dir = tempdir("artifact-symlink");
    let installer = Installer::new(&dir).unwrap();
    let mut store = Store::new(MemoryBackend::new());
    let release = a_verified_release(&mut store, 100, b"release binary", "1.0.0");
    let outside = dir.join("unrelated-user-data");
    fs::write(&outside, b"preserve me").unwrap();
    let staged_dir = dir.join("staged").join(release.id.as_str());
    fs::create_dir_all(&staged_dir).unwrap();
    let artifact = staged_dir.join("artifact");
    std::os::unix::fs::symlink(&outside, &artifact).unwrap();

    let staged = installer.stage(&store, &release, 100).unwrap();
    assert_eq!(fs::read(&outside).unwrap(), b"preserve me");
    assert!(!fs::symlink_metadata(&artifact)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(fs::read(&staged.path).unwrap(), b"release binary");
    assert!(installer.current().unwrap().is_none());
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
fn staging_failure_preserves_existing_complete_artifact() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir("artifact-create-denied");
    let installer = Installer::new(&dir).unwrap();
    let mut store = Store::new(MemoryBackend::new());
    let release = a_verified_release(&mut store, 110, b"release binary", "1.0.0");
    let staged_dir = dir.join("staged").join(release.id.as_str());
    fs::create_dir_all(&staged_dir).unwrap();
    let artifact = staged_dir.join("artifact");
    fs::write(&artifact, b"prior complete artifact").unwrap();
    fs::set_permissions(&staged_dir, fs::Permissions::from_mode(0o500)).unwrap();
    let probe = staged_dir.join("permission-probe");
    if fs::write(&probe, b"").is_ok() {
        fs::set_permissions(&staged_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(dir).unwrap();
        eprintln!("temporary-file permission fault requires an unprivileged user");
        return;
    }
    let result = installer.stage(&store, &release, 100);
    fs::set_permissions(&staged_dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(matches!(result, Err(InstallerError::Io(_))), "{result:?}");
    assert_eq!(fs::read(&artifact).unwrap(), b"prior complete artifact");
    assert!(installer.current().unwrap().is_none());
    assert!(!installer
        .event_log()
        .unwrap()
        .iter()
        .any(|event| event.kind == mini_installer::InstallEventKind::Staged));
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
fn rollback_marker_failure_does_not_switch_the_active_release() {
    for existing in [false, true] {
        for kind in ["directory", "invalid", "symlink"] {
            let dir = tempdir("marker-failure");
            let installer = Installer::new(&dir).unwrap();
            let mut store = Store::new(MemoryBackend::new());
            if existing {
                let old = a_verified_release(&mut store, 120, b"old binary", "0.9.0");
                let staged = installer.stage(&store, &old, 10).unwrap();
                let passed = installer.preflight(&staged, 20).unwrap();
                let active = installer
                    .activate(&passed, &OwnerApproval::new(old.id, 30))
                    .unwrap();
                installer.health_check(active, || true, 40).unwrap();
            }
            let release = a_verified_release(&mut store, 130, b"new binary", "1.0.0");
            let staged = installer.stage(&store, &release, 100).unwrap();
            let passed = installer.preflight(&staged, 200).unwrap();
            let current = installer.current().unwrap();
            let history = fs::read(dir.join("event_log.bin")).unwrap();
            let marker = dir.join("previous");
            let outside = dir.join("unrelated-data");
            fs::write(&outside, release.id.as_str()).unwrap();
            match kind {
                "directory" => fs::create_dir(&marker).unwrap(),
                "invalid" => fs::write(&marker, b"invalid release ID").unwrap(),
                _ => std::os::unix::fs::symlink(&outside, &marker).unwrap(),
            }
            let result = installer.activate(&passed, &OwnerApproval::new(release.id.clone(), 300));
            assert!(
                matches!(result, Err(InstallerError::CorruptCurrentLink)),
                "{result:?}"
            );
            assert_eq!(installer.current().unwrap(), current);
            assert_eq!(fs::read(dir.join("event_log.bin")).unwrap(), history);
            assert_eq!(fs::read_to_string(&outside).unwrap(), release.id.as_str());
            match kind {
                "directory" => assert!(marker.is_dir()),
                "invalid" => assert_eq!(fs::read(&marker).unwrap(), b"invalid release ID"),
                _ => assert_eq!(fs::read_link(&marker).unwrap(), outside),
            }
            fs::remove_dir_all(dir).unwrap();
        }
    }
}

#[cfg(unix)]
#[test]
fn pointer_swap_failure_preserves_the_prior_rollback_marker() {
    for old_count in [0, 1, 2] {
        let dir = tempdir("pointer-failure");
        let installer = Installer::new(&dir).unwrap();
        let mut store = Store::new(MemoryBackend::new());
        for index in 0..old_count {
            let release = a_verified_release(
                &mut store,
                140 + index,
                b"old binary",
                &format!("0.{index}.0"),
            );
            let staged = installer.stage(&store, &release, 10).unwrap();
            let passed = installer.preflight(&staged, 20).unwrap();
            let active = installer
                .activate(&passed, &OwnerApproval::new(release.id, 30))
                .unwrap();
            installer.health_check(active, || true, 40).unwrap();
        }
        let release = a_verified_release(&mut store, 150, b"new binary", "1.0.0");
        let staged = installer.stage(&store, &release, 100).unwrap();
        let passed = installer.preflight(&staged, 200).unwrap();
        let current = installer.current().unwrap();
        let marker = fs::read(dir.join("previous")).ok();
        fs::create_dir(dir.join(format!("current.tmp.{}", std::process::id()))).unwrap();
        let result = installer.activate(&passed, &OwnerApproval::new(release.id, 300));
        assert!(result.is_err());
        assert_eq!(installer.current().unwrap(), current);
        assert_eq!(fs::read(dir.join("previous")).ok(), marker);
        fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn activation_resumes_after_a_failed_pointer_swap_with_the_same_approval() {
    let dir = tempdir("resume-after-swap-failure");
    let installer = Installer::new(&dir).unwrap();
    let mut store = Store::new(MemoryBackend::new());
    let release = a_verified_release(&mut store, 180, b"new binary", "1.0.0");
    let staged = installer.stage(&store, &release, 100).unwrap();
    let passed = installer.preflight(&staged, 200).unwrap();
    let collision = dir.join(format!("current.tmp.{}", std::process::id()));
    fs::create_dir(&collision).unwrap();
    let approval = OwnerApproval::new(release.id.clone(), 300);
    assert!(installer.activate(&passed, &approval).is_err());
    assert_eq!(installer.current().unwrap(), None);

    // The failure is cleared; the same release resumes from OwnerApproved,
    // also when reconstructed in a later process.
    fs::remove_dir(&collision).unwrap();
    let again = installer.preflight_passed(&release.id).unwrap();
    let active = installer.activate(&again, &approval).unwrap();
    assert_eq!(active.release_id, release.id);
    installer.health_check(active, || true, 400).unwrap();

    let events = installer.event_log().unwrap();
    mini_installer::verify_install_event_log(&events).unwrap();
    let approved = events
        .iter()
        .filter(|e| e.kind == mini_installer::InstallEventKind::OwnerApproved)
        .count();
    assert_eq!(approved, 1, "approval is recorded once");

    // Typed approval is still required: another release's approval is refused.
    let other = OwnerApproval::new(a_verified_release(&mut store, 181, b"x", "1.0.1").id, 500);
    assert!(installer.activate(&passed, &other).is_err());
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
fn activation_directory_write_failure_preserves_current_and_existing_marker() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir("marker-write-denied");
    let installer = Installer::new(&dir).unwrap();
    let mut store = Store::new(MemoryBackend::new());
    for index in 0..2 {
        let release = a_verified_release(
            &mut store,
            160 + index,
            b"old binary",
            &format!("0.{index}.0"),
        );
        let staged = installer.stage(&store, &release, 10).unwrap();
        let passed = installer.preflight(&staged, 20).unwrap();
        let active = installer
            .activate(&passed, &OwnerApproval::new(release.id, 30))
            .unwrap();
        installer.health_check(active, || true, 40).unwrap();
    }
    let release = a_verified_release(&mut store, 170, b"new binary", "1.0.0");
    let staged = installer.stage(&store, &release, 100).unwrap();
    let passed = installer.preflight(&staged, 200).unwrap();
    let current = installer.current().unwrap();
    let marker = fs::read(dir.join("previous")).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
    if fs::write(dir.join("permission-probe"), b"").is_ok() {
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(dir).unwrap();
        eprintln!("rollback-marker permission fault requires an unprivileged user");
        return;
    }
    let result = installer.activate(&passed, &OwnerApproval::new(release.id, 300));
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(result.is_err());
    assert_eq!(installer.current().unwrap(), current);
    assert_eq!(fs::read(dir.join("previous")).unwrap(), marker);
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
fn activation_retry_after_pointer_publication_preserves_the_recovery_marker() {
    use std::os::unix::fs::PermissionsExt;
    for reopen in [false, true] {
        let dir = tempdir("resume-after-marker-failure");
        let mut installer = Installer::new(&dir).unwrap();
        let mut store = Store::new(MemoryBackend::new());
        for (seed, version) in [(201, "1.0.0"), (202, "2.0.0")] {
            let release = a_verified_release(&mut store, seed, version.as_bytes(), version);
            let staged = installer.stage(&store, &release, 100).unwrap();
            let passed = installer.preflight(&staged, 200).unwrap();
            installer
                .activate(&passed, &OwnerApproval::new(release.id, 300))
                .unwrap();
        }
        let release = a_verified_release(&mut store, 203, b"new binary", "3.0.0");
        let staged = installer.stage(&store, &release, 400).unwrap();
        let passed = installer.preflight(&staged, 500).unwrap();
        let approval = OwnerApproval::new(release.id.clone(), 600);
        let marker = dir.join("previous");
        let marker_before = fs::read(&marker).unwrap();
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o400)).unwrap();
        if fs::OpenOptions::new().write(true).open(&marker).is_ok() {
            fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
            fs::remove_dir_all(dir).unwrap();
            eprintln!("post-publication permission fault requires an unprivileged user");
            return;
        }
        let first = installer.activate(&passed, &approval);
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            matches!(first, Err(InstallerError::Io(ref e)) if e.kind() == std::io::ErrorKind::PermissionDenied)
        );
        assert_eq!(installer.current().unwrap(), Some(release.id.clone()));
        assert_eq!(fs::read(&marker).unwrap(), marker_before);
        let log_before = fs::read(dir.join("event_log.bin")).unwrap();
        if reopen {
            installer = Installer::new(&dir).unwrap();
        }
        let resumed = installer.preflight_passed(&release.id).unwrap();
        let retry = installer.activate(&resumed, &approval);
        assert!(
            matches!(&retry, Err(InstallerError::ActivationRecoveryRequired(id)) if id == &release.id),
            "ambiguous retry must require recovery: {retry:?}"
        );
        assert_eq!(installer.current().unwrap(), Some(release.id));
        assert_eq!(fs::read(&marker).unwrap(), marker_before);
        assert_eq!(fs::read(dir.join("event_log.bin")).unwrap(), log_before);
        fs::remove_dir_all(dir).unwrap();
    }
}
