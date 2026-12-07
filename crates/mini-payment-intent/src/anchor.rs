//! The rollback anchor: a counter that only moves forward and that is *not*
//! restored together with the journal.
//!
//! Same contract as `mini_custody::MonotonicCounter` (so one backing store can
//! serve both); it is restated here only to keep this wallet crate free of
//! the FROST/bearer dependency tree.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crate::error::{IntentError, Result};

pub trait RollbackAnchor {
    fn current(&self) -> Result<u64>;
    /// Atomically set the counter to `expected + 1` only if it currently
    /// equals `expected`. Any other value is an error; it never decreases.
    fn compare_and_advance(&mut self, expected: u64) -> Result<()>;
}

fn anchor_err(m: impl std::fmt::Display) -> IntentError {
    IntentError::Anchor(m.to_string())
}

/// In-process counter, for tests and hosts that share one handle. Clones
/// share the value, so it survives "reopening" a journal in a test.
#[derive(Clone, Debug, Default)]
pub struct MemoryAnchor(Arc<Mutex<u64>>);

impl MemoryAnchor {
    pub fn new() -> Self {
        Self::default()
    }
}

impl RollbackAnchor for MemoryAnchor {
    fn current(&self) -> Result<u64> {
        Ok(*self.0.lock().map_err(|_| anchor_err("poisoned"))?)
    }
    fn compare_and_advance(&mut self, expected: u64) -> Result<()> {
        let mut v = self.0.lock().map_err(|_| anchor_err("poisoned"))?;
        if *v != expected {
            return Err(anchor_err("counter moved"));
        }
        *v += 1;
        Ok(())
    }
}

/// A counter in a file. **It protects only as far as its medium does:** put
/// it on storage that is not restored with the journal (secure element,
/// separate device, remote service), or it protects nothing.
#[derive(Debug)]
pub struct FileAnchor {
    path: PathBuf,
}

impl FileAnchor {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl RollbackAnchor for FileAnchor {
    fn current(&self) -> Result<u64> {
        match std::fs::read(&self.path) {
            Ok(b) => {
                Ok(u64::from_be_bytes(b.try_into().map_err(|_| {
                    anchor_err("counter file is not eight bytes")
                })?))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(anchor_err(e)),
        }
    }
    fn compare_and_advance(&mut self, expected: u64) -> Result<()> {
        if self.current()? != expected {
            return Err(anchor_err("counter moved"));
        }
        let next = expected
            .checked_add(1)
            .ok_or_else(|| anchor_err("exhausted"))?;
        mini_durable::atomic_replace(&self.path, &next.to_be_bytes()).map_err(anchor_err)
    }
}
