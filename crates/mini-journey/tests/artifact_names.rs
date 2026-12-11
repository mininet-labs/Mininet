//! Stale staging files of identity material must always be recognised by the
//! garbage collector and the encryption purge: a plaintext seed temporary that
//! slipped past them would defeat both. Every temporary shape the writer has
//! produced (and the one it produces now) is covered, for the base names and
//! for numbered generations; user files that merely look similar are not.

use mini_journey::identity::{collect_garbage, init, is_identity_artifact, layout};

#[test]
fn every_staging_temporary_shape_is_recognised() {
    for name in [
        "human.seed.4242.tmp",
        "human.seed.4242.987654321.tmp",
        "human.seed.2",
        "human.seed.2.4242.tmp",
        "human.seed.2.4242.987654321.tmp",
        "device.seed.1.9.8.tmp",
        "human.kel.3.4242.123.tmp",
        "human.kel.4242.123.tmp",
    ] {
        assert!(is_identity_artifact(name), "{name} must be collected");
    }
}

#[test]
fn look_alike_user_files_are_never_recognised() {
    for name in [
        "human.seed.escrow",
        "human.seed.bak",
        "human.seed.2.tmp.bak",
        "human.seed.x.4242.tmp",
        "human.seed.2.4242.abc.tmp",
        "human.seed.2.4242.987.tmp.keep",
        "notes.4242.987.tmp",
    ] {
        assert!(!is_identity_artifact(name), "{name} must be left alone");
    }
}

#[test]
fn stale_generation_temporaries_are_collected_and_user_files_survive() {
    let home = tempfile::tempdir().unwrap();
    init(home.path()).unwrap();
    let live = layout(home.path()).unwrap();
    let stale = [
        "human.seed.7.4242.987654321.tmp",
        "device.seed.7.4242.987654321.tmp",
        "human.kel.7.4242.987654321.tmp",
        "human.seed.4242.987654321.tmp",
    ];
    let keep = ["human.seed.escrow", "human.seed.bak"];
    for n in stale.iter().chain(keep.iter()) {
        std::fs::write(home.path().join(n), b"x").unwrap();
    }
    collect_garbage(home.path(), &live).unwrap();
    for n in stale {
        assert!(!home.path().join(n).exists(), "{n} should be collected");
    }
    for n in keep {
        assert!(home.path().join(n).exists(), "{n} must survive");
    }
    assert!(live.human_seed.exists() && live.device_seed.exists());
}
