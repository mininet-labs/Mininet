//! Separate process: the in-process temp sequence starts at zero here.
use std::fs;

#[test]
fn exhausting_the_bounded_retries_fails_without_touching_any_collision_file() {
    let root = std::env::temp_dir().join(format!(
        "mini-durable-exhaust-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&root).unwrap();
    let state = root.join("state");
    fs::write(&state, b"committed state").unwrap();
    for n in 0..200 {
        fs::write(
            root.join(format!("state.{}-{n}.tmp", std::process::id())),
            b"recovery",
        )
        .unwrap();
    }
    let error = mini_durable::atomic_replace(&state, b"new state").unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&state).unwrap(), b"committed state");
    assert_eq!(fs::read_dir(&root).unwrap().count(), 201);
    fs::remove_dir_all(root).unwrap();
}
