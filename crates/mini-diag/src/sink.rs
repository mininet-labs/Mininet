//! The beta-only file sink. Compiled only with the `beta` feature.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use crate::Event;

/// Hard cap on one run's file; further events are dropped after one marker.
pub const MAX_RUN_BYTES: u64 = 256 * 1024;
/// Most run files kept (older ones are deleted when a new run starts).
pub const MAX_RUN_FILES: usize = 8;
/// Run files older than this are deleted when a new run starts.
const RETENTION: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const PREFIX: &str = "run-";
const SUFFIX: &str = ".log";
const HEADER: &str = "# mininet beta diagnostics v1; local only; closed vocabulary\n";
/// How many of the newest lines a report shows.
const REPORT_TAIL: usize = 40;

struct Inner {
    file: File,
    written: u64,
    seq: u64,
    start: Instant,
    truncated: bool,
}

/// A handle to this run's diagnostics file. Cloning shares the same file.
#[derive(Clone)]
pub struct Diag {
    inner: Arc<Mutex<Inner>>,
}

impl std::fmt::Debug for Diag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Diag(..)")
    }
}

impl Diag {
    /// Record one event. Best effort: a failed write is dropped silently, and
    /// this never panics or blocks on anything but a short local write.
    pub fn record(&self, event: Event) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        if inner.truncated {
            return;
        }
        inner.seq += 1;
        let line = format!(
            "{} {} {}\n",
            inner.seq,
            inner.start.elapsed().as_secs(),
            event
        );
        if inner.written + line.len() as u64 > MAX_RUN_BYTES {
            inner.truncated = true;
            let marker = format!(
                "{} {} truncated\n",
                inner.seq,
                inner.start.elapsed().as_secs()
            );
            let _ = inner.file.write_all(marker.as_bytes());
            return;
        }
        if inner.file.write_all(line.as_bytes()).is_ok() {
            inner.written += line.len() as u64;
        }
    }
}

fn is_run_file(name: &str) -> bool {
    name.strip_prefix(PREFIX)
        .and_then(|rest| rest.strip_suffix(SUFFIX))
        .is_some_and(|id| id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Run files in `dir`, regular files only (never a symlink), with their age.
fn run_files(dir: &Path) -> io::Result<Vec<(std::path::PathBuf, SystemTime)>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !is_run_file(name) {
            continue;
        }
        let meta = fs::symlink_metadata(entry.path())?;
        if !meta.file_type().is_file() {
            continue;
        }
        out.push((
            entry.path(),
            meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
        ));
    }
    out.sort_by_key(|(_, t)| *t);
    Ok(out)
}

fn run_id() -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    );
    h.write_u32(std::process::id());
    format!("{:016x}", h.finish())
}

/// Open this run's diagnostics file in `dir` (created owner-only on Unix),
/// after deleting runs older than the retention period and the oldest runs
/// beyond [`MAX_RUN_FILES`]. Refuses a `dir` that is a symlink or not a
/// directory.
pub fn open_dir(dir: &Path) -> io::Result<Diag> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if !meta.file_type().is_dir() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a plain directory",
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)?;
            }
            #[cfg(not(unix))]
            fs::create_dir_all(dir)?;
        }
        Err(e) => return Err(e),
    }
    let now = SystemTime::now();
    let mut files = run_files(dir)?;
    files.retain(|(path, modified)| {
        let old = now
            .duration_since(*modified)
            .is_ok_and(|age| age > RETENTION);
        if old {
            let _ = fs::remove_file(path);
        }
        !old
    });
    while files.len() >= MAX_RUN_FILES {
        let (oldest, _) = files.remove(0);
        let _ = fs::remove_file(oldest);
    }
    let path = dir.join(format!("{PREFIX}{}{SUFFIX}", run_id()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(HEADER.as_bytes())?;
    Ok(Diag {
        inner: Arc::new(Mutex::new(Inner {
            file,
            written: HEADER.len() as u64,
            seq: 0,
            start: Instant::now(),
            truncated: false,
        })),
    })
}

static GLOBAL: OnceLock<Mutex<Option<Diag>>> = OnceLock::new();

fn global() -> &'static Mutex<Option<Diag>> {
    GLOBAL.get_or_init(|| Mutex::new(None))
}

/// Make `diag` the process-wide recorder used by [`crate::record`].
pub fn install(diag: Diag) {
    if let Ok(mut slot) = global().lock() {
        *slot = Some(diag);
    }
}

pub(crate) fn record_global(event: Event) {
    let diag = global().lock().ok().and_then(|slot| slot.clone());
    if let Some(diag) = diag {
        diag.record(event);
    }
}

pub(crate) fn enabled_global() -> bool {
    global().lock().map(|slot| slot.is_some()).unwrap_or(false)
}

/// A plain-text summary a tester can read before deciding to share it: counts
/// per event kind across the kept runs, then the newest lines. It contains
/// only what [`Event`] can express plus relative seconds.
pub fn report(dir: &Path) -> io::Result<String> {
    let files = run_files(dir)?;
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut tail: Vec<String> = Vec::new();
    let mut unrecognised = 0usize;
    let mut total = 0usize;
    for (path, _) in &files {
        let mut text = String::new();
        File::open(path)?
            .take(MAX_RUN_BYTES + 1)
            .read_to_string(&mut text)?;
        for line in text.lines() {
            if line.starts_with('#') {
                continue;
            }
            let mut parts = line.split(' ');
            let (seq, secs, kind) = (parts.next(), parts.next(), parts.next());
            let ok = seq.is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                && secs.is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                && kind.is_some_and(|k| {
                    !k.is_empty() && k.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                })
                && line.len() <= 128;
            if !ok {
                unrecognised += 1;
                continue;
            }
            total += 1;
            *counts.entry(kind.unwrap().to_string()).or_default() += 1;
            tail.push(line.to_string());
            if tail.len() > REPORT_TAIL {
                tail.remove(0);
            }
        }
    }
    let mut out =
        String::from("mininet beta diagnostics report (local file; share only if you choose to)\n");
    out.push_str(&format!("runs: {}\nevents: {total}\n", files.len()));
    if unrecognised > 0 {
        out.push_str(&format!("unrecognised lines ignored: {unrecognised}\n"));
    }
    for (kind, n) in &counts {
        out.push_str(&format!("{kind}: {n}\n"));
    }
    out.push_str("-- newest events (sequence, seconds since that run started, event) --\n");
    for line in &tail {
        out.push_str(line);
        out.push('\n');
    }
    Ok(out)
}

/// Delete every diagnostics run file in `dir`. Returns how many were removed.
/// Only files this crate would have created (by name, as regular files) are
/// touched.
pub fn clear(dir: &Path) -> io::Result<usize> {
    let mut removed = 0;
    for (path, _) in run_files(dir)? {
        fs::remove_file(path)?;
        removed += 1;
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Bucket, ErrorClass, NodeMode, ReadOutcome, StopReason, Subsystem};

    fn temp(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("mini-diag-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn events_are_written_as_closed_vocabulary_lines_and_reported() {
        let dir = temp("basic");
        let diag = open_dir(&dir).unwrap();
        diag.record(Event::NodeStarted {
            mode: NodeMode::Anonymous,
        });
        diag.record(Event::PublicRead {
            outcome: ReadOutcome::Served,
        });
        diag.record(Event::PublicRead {
            outcome: ReadOutcome::NotAvailable,
        });
        diag.record(Event::WithdrawalsApplied {
            count: Bucket::of(3),
        });
        diag.record(Event::Error {
            subsystem: Subsystem::Anon,
            class: ErrorClass::Io,
        });
        diag.record(Event::NodeStopped {
            reason: StopReason::Owner,
        });
        let text = report(&dir).unwrap();
        assert!(
            text.contains("runs: 1") && text.contains("events: 6"),
            "{text}"
        );
        assert!(text.contains("public_read: 2"), "{text}");
        assert!(text.contains("withdrawals_applied count=2_9"), "{text}");
        // Nothing but the vocabulary ended up in the file.
        let file = run_files(&dir).unwrap().remove(0).0;
        let raw = fs::read_to_string(file).unwrap();
        for line in raw.lines().filter(|l| !l.starts_with('#')) {
            assert!(
                line.bytes().all(|b| b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || matches!(b, b'_' | b'=' | b' ')),
                "{line}"
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn the_directory_and_file_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp("perm");
        let _diag = open_dir(&dir).unwrap();
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let file = run_files(&dir).unwrap().remove(0).0;
        assert_eq!(
            fs::metadata(file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_run_file_is_capped_with_one_truncation_marker() {
        let dir = temp("cap");
        let diag = open_dir(&dir).unwrap();
        for _ in 0..(MAX_RUN_BYTES as usize / 10) {
            diag.record(Event::OnionServiceCreated);
        }
        let file = run_files(&dir).unwrap().remove(0).0;
        let len = fs::metadata(&file).unwrap().len();
        assert!(len <= MAX_RUN_BYTES + 64, "{len}");
        let raw = fs::read_to_string(file).unwrap();
        assert_eq!(raw.matches("truncated").count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn old_runs_are_deleted_and_the_count_is_bounded() {
        let dir = temp("prune");
        fs::create_dir_all(&dir).unwrap();
        for i in 0..(MAX_RUN_FILES + 4) {
            fs::write(dir.join(format!("run-{i:016x}.log")), "# x\n").unwrap();
            std::thread::sleep(Duration::from_millis(5));
        }
        // A foreign file is never touched.
        fs::write(dir.join("notes.txt"), "keep").unwrap();
        let _diag = open_dir(&dir).unwrap();
        assert_eq!(run_files(&dir).unwrap().len(), MAX_RUN_FILES);
        assert!(dir.join("notes.txt").exists());
        assert_eq!(clear(&dir).unwrap(), MAX_RUN_FILES);
        assert!(dir.join("notes.txt").exists());
        assert!(run_files(&dir).unwrap().is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_directory_or_run_file_is_refused_or_ignored() {
        let dir = temp("link");
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("real");
        fs::create_dir_all(&target).unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(open_dir(&link).is_err());
        // A run-named symlink is not a regular file: never listed, never removed.
        let victim = dir.join("victim.txt");
        fs::write(&victim, "keep").unwrap();
        std::os::unix::fs::symlink(&victim, target.join("run-0000000000000000.log")).unwrap();
        assert!(run_files(&target).unwrap().is_empty());
        assert_eq!(clear(&target).unwrap(), 0);
        assert!(victim.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_global_recorder_is_a_no_op_until_installed_then_writes() {
        // One test owns the global to avoid cross-test interference.
        crate::record(Event::OnionServiceCreated);
        let dir = temp("global");
        install(open_dir(&dir).unwrap());
        assert!(crate::enabled());
        crate::record(Event::OnionServiceCreated);
        let text = report(&dir).unwrap();
        assert!(text.contains("onion_service_created: 1"), "{text}");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_report_ignores_lines_outside_the_vocabulary() {
        let dir = temp("tamper");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("run-00000000000000aa.log"),
            "# h\n1 0 node_started mode=offline\nSECRET did:mini:abc\n2 x bad\n",
        )
        .unwrap();
        let text = report(&dir).unwrap();
        assert!(text.contains("events: 1"), "{text}");
        assert!(text.contains("unrecognised lines ignored: 2"), "{text}");
        assert!(!text.contains("SECRET"), "{text}");
        fs::remove_dir_all(dir).unwrap();
    }
}
