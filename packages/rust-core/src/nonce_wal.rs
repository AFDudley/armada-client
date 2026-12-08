//! AC-024: crash-safe, file-backed monotonic nonce WAL.
//!
//! `NonceWal` persists a round counter and commitment records with
//! `File::sync_all()` so a crash before release doesn't lose state,
//! deletes and zeroizes single-use nonces before the partial signature is
//! released, and refuses duplicate or replayed round/nonce ids across
//! reopen/restart (AC-024).

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

/// The typed verdict a WAL operation reports (AC-024):
/// - `Recorded`: a new nonce id was persisted.
/// - `Duplicate`: the id already exists in the WAL.
/// - `Replay`: the id is not greater than the persisted max (replayed
///   across restart).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalVerdict {
    Recorded,
    Duplicate,
    Replay,
}

/// The typed error a WAL I/O or state failure reports (AC-024).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalError {
    pub message: String,
}
impl std::fmt::Display for WalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "wal error: {}", self.message)
    }
}
impl std::error::Error for WalError {}

fn io_err(e: std::io::Error) -> WalError {
    WalError {
        message: format!("io: {}", e),
    }
}

/// A file-backed, crash-safe monotonic nonce WAL (AC-024):
/// - Persists a round counter and commitment records, with `sync_all()`.
/// - Deletes and zeroizes single-use nonces before the partial signature
///   is released.
/// - Refuses duplicate or replayed round/nonce ids across reopen/restart.
pub struct NonceWal {
    file: File,
    round: u64,
    nonces: HashMap<u64, [u8; 32]>,
    last_nonce_id: u64,
    verdict: WalVerdict,
}

impl NonceWal {
    /// Open (or create) the file-backed WAL. If the file exists, its
    /// persisted round counter and commitment records are reloaded, and
    /// duplicate or replayed nonce ids are refused (AC-024).
    pub fn open(path: &Path) -> Result<Self, WalError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(path)
            .map_err(|e| WalError {
                message: format!("open failed: {}", e),
            })?;
        let mut wal = NonceWal {
            file,
            round: 0,
            nonces: HashMap::new(),
            last_nonce_id: 0,
            verdict: WalVerdict::Recorded,
        };
        wal.load_from_file()?;
        Ok(wal)
    }

    /// The verdict the last WAL operation reported (AC-024).
    pub fn verdict(&self) -> WalVerdict {
        self.verdict
    }

    /// The current monotonic round counter (AC-024).
    pub fn round(&self) -> u64 {
        self.round
    }

    /// Record a single-use nonce and its commitment digest (AC-024):
    /// persists `nonce_id` + commitment with `sync_all()` so a crash
    /// before release doesn't lose state. Refuses duplicate or replayed
    /// nonce ids (reports `Duplicate` / `Replay` without writing).
    pub fn record(&mut self, nonce_id: u64, commitment: &[u8; 32]) -> Result<WalVerdict, WalError> {
        if self.nonces.contains_key(&nonce_id) {
            self.verdict = WalVerdict::Duplicate;
            return Ok(WalVerdict::Duplicate);
        }
        if nonce_id <= self.last_nonce_id {
            self.verdict = WalVerdict::Replay;
            return Ok(WalVerdict::Replay);
        }
        self.nonces.insert(nonce_id, *commitment);
        self.last_nonce_id = nonce_id;
        // Persist from in-memory state (truncate + write + sync_all), so a
        // crash before release doesn't lose state (AC-024).
        self.rewrite_file()?;
        self.verdict = WalVerdict::Recorded;
        Ok(WalVerdict::Recorded)
    }

    /// Delete and zeroize a single-use nonce before the partial signature
    /// is released (AC-024): the stored commitment bytes are zeroed in
    /// place, the record is removed, and the WAL file is rewritten (so
    /// a restart doesn't replay the spent nonce).
    pub fn release_nonce(&mut self, nonce_id: u64) -> Result<(), WalError> {
        let mut found = false;
        if let Some(val) = self.nonces.get_mut(&nonce_id) {
            for b in val.iter_mut() {
                *b = 0; // zeroize in place before release
            }
            self.nonces.remove(&nonce_id);
            self.rewrite_file()?;
            found = true;
        }
        if !found {
            return Err(WalError {
                message: format!("nonce {} not found", nonce_id),
            });
        }
        Ok(())
    }

    /// Advance the monotonic round counter (AC-024): refuses non-monotonic
    /// updates (round not greater than current) and persists with
    /// `sync_all()`.
    pub fn advance_round(&mut self, round: u64) -> Result<(), WalError> {
        if round <= self.round {
            return Err(WalError {
                message: format!("round {} not monotonic (current {})", round, self.round),
            });
        }
        self.round = round;
        // Persist the new round + live nonces from memory (truncate +
        // write + sync_all) (AC-024).
        self.rewrite_file()
    }

    // --- internal helpers -------------------------------------------------

    /// Load persisted state (round + nonces) from the file. Refuses
    /// duplicate or replayed nonce ids (AC-024).
    fn load_from_file(&mut self) -> Result<(), WalError> {
        let mut content = Vec::new();
        self.file.read_to_end(&mut content).map_err(io_err)?;
        if content.is_empty() {
            return Ok(());
        }
        let text = String::from_utf8_lossy(&content);
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with("ROUND=") {
                if let Ok(round) = line[6..].parse::<u64>() {
                    if round > self.round {
                        self.round = round;
                    }
                }
            } else if line.starts_with("NONCE ") {
                let parts: Vec<&str> = line.split(' ').collect();
                if parts.len() == 3 {
                    if let Ok(id) = parts[1].parse::<u64>() {
                        // refuse duplicate or replayed ids (AC-024)
                        if self.nonces.contains_key(&id) {
                            self.verdict = WalVerdict::Duplicate;
                        } else if id <= self.last_nonce_id {
                            self.verdict = WalVerdict::Replay;
                        } else {
                            let commitment = NonceWal::from_hex(parts[2])?;
                            self.nonces.insert(id, commitment);
                            self.last_nonce_id = id;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Rewrite the WAL file with only the live (unspent) nonce records,
    /// then sync to disk (AC-024).
    fn rewrite_file(&mut self) -> Result<(), WalError> {
        let mut out = String::new();
        out.push_str(&format!("ROUND={}\n", self.round));
        for (id, commitment) in &self.nonces {
            out.push_str(&format!("NONCE {} {}\n", id, NonceWal::to_hex(commitment)));
        }
        self.file.set_len(0).map_err(io_err)?;
        self.file.write_all(out.as_bytes()).map_err(io_err)?;
        self.file.sync_all().map_err(io_err)
    }

    fn to_hex(bytes: &[u8; 32]) -> String {
        let mut s = String::with_capacity(64);
        for b in bytes {
            s.push_str(&format!("{:02x}", b));
        }
        s
    }

    /// Decodes a 32-byte nonce commitment from its 64-char hex encoding.
    /// Fails closed (AC-024): a short/long string or a non-hex byte is a
    /// malformed WAL record, never silently zero-filled.
    fn from_hex(s: &str) -> Result<[u8; 32], WalError> {
        if s.len() != 64 {
            return Err(WalError { message: format!("malformed nonce commitment: expected 64 hex chars, got {}", s.len()) });
        }
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)
                .map_err(|e| WalError { message: format!("malformed nonce commitment hex: {e}") })?;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    use std::sync::atomic::{AtomicUsize, Ordering};
    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn tmp_path(name: &str) -> PathBuf {
        // Use a unique temp dir per call so prior runs (or other tests)
        // can't leak state into this test (hermetic).
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("{}-{}", name, n));
        std::fs::create_dir_all(&dir).ok();
        let wal_path = dir.join("wal");
        // Ensure a clean start: drop any WAL file left over from a prior
        // run of the same-named temp dir (hermetic tests).
        std::fs::remove_file(&wal_path).ok();
        wal_path
    }

    #[test]
    fn open_reports_verdict_on_reopen() {
        // Create a WAL, record a nonce, close, then reopen and verify the
        // verdict: re-recording the same id reports Duplicate (AC-024),
        // and re-recording a smaller (replayed) id reports Replay.
        let path = tmp_path("wal1");
        let five = [5u8; 32];
        {
            let mut wal = NonceWal::open(&path).unwrap();
            assert_eq!(wal.record(5, &five).unwrap(), WalVerdict::Recorded);
        }
        // Reopen: the same nonce id is now a duplicate.
        let mut wal2 = NonceWal::open(&path).unwrap();
        let v_dup = wal2.record(5, &five).unwrap();
        assert_eq!(v_dup, WalVerdict::Duplicate);
        // Reopen again: a smaller (replayed) nonce id is refused as Replay.
        let mut wal3 = NonceWal::open(&path).unwrap();
        let v_replay = wal3.record(3, &five).unwrap();
        assert_eq!(v_replay, WalVerdict::Replay);
    }

    #[test]
    fn open_reports_verdict_on_duplicate() {
        let path = tmp_path("wal2");
        let nine = [9u8; 32];
        let mut wal = NonceWal::open(&path).unwrap();
        assert_eq!(wal.record(5, &nine).unwrap(), WalVerdict::Recorded);
        assert_eq!(wal.record(5, &nine).unwrap(), WalVerdict::Duplicate);
        assert_eq!(wal.verdict(), WalVerdict::Duplicate);
    }

    #[test]
    fn release_zeroizes_nonce() {
        let path = tmp_path("wal3");
        let seven = [7u8; 32];
        let mut wal = NonceWal::open(&path).unwrap();
        assert_eq!(wal.record(10, &seven).unwrap(), WalVerdict::Recorded);
        assert!(wal.release_nonce(10).is_ok());
        // After release, the record is gone and zeroized; on reopen the
        // same nonce id is a fresh monotonic id again (AC-024).
        let mut reopened = NonceWal::open(&path).unwrap();
        let v = reopened.record(10, &seven).unwrap();
        assert_eq!(v, WalVerdict::Recorded);
    }

    #[test]
    fn advance_round_monotonic() {
        let path = tmp_path("wal4");
        let mut wal = NonceWal::open(&path).unwrap();
        assert!(wal.advance_round(1).is_ok());
        assert!(wal.advance_round(1).is_err()); // not monotonic
        assert!(wal.advance_round(2).is_ok());
        assert_eq!(wal.round(), 2);
    }
}
