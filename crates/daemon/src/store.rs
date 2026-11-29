//! SQLite persistence — AC-007 (survive restart). Shells out to the
//! `sqlite3` binary in PATH on every call rather than linking a SQLite
//! crate, so the crate keeps zero crates.io dependencies. Every write runs
//! `PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;` first (set
//! per-connection, so re-asserted every invocation); every read uses the
//! CLI's `.mode json` so result rows come back as JSON text the daemon's
//! own `json` module already knows how to parse — no second, ad-hoc output
//! format to maintain.
//!
//! Schema: a singleton `state` row (`id = 1`) holding the current
//! `ClientMode` as JSON text, and an append-only `history` table of every
//! applied `(event, effect, resulting mode)` triple, foreign-keyed to the
//! state row with `ON DELETE CASCADE` (docs/process.md Layer 3 storage
//! note) — history for a session the process never actually initialized is
//! unrepresentable.

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::json::{self, Value};

#[derive(Debug)]
pub struct StoreError(pub String);

impl core::fmt::Display for StoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)
    }
}

const SCHEMA_AND_SEED: &str = "
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
CREATE TABLE IF NOT EXISTS state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  mode_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS history (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  state_id INTEGER NOT NULL REFERENCES state(id) ON DELETE CASCADE,
  event_json TEXT NOT NULL,
  effect_json TEXT NOT NULL,
  mode_json TEXT NOT NULL
);
INSERT OR IGNORE INTO state (id, mode_json) VALUES (1, '{\"type\":\"Idle\"}');
";

/// A loaded `history` row, JSON text for each of its three typed columns —
/// the caller (server.rs) decodes these through `dto::parse_*` exactly as
/// it would an HTTP request body, never trusting the stored bytes any more
/// than the wire.
pub struct HistoryRow {
    pub event_json: String,
    pub effect_json: String,
    pub mode_json: String,
}

/// Run a SQL script against `db_path` via the `sqlite3` binary, returning
/// its stdout. `db_path`'s parent directory must already exist.
fn run_sql(db_path: &Path, script: &str) -> Result<String, StoreError> {
    let mut child = Command::new("sqlite3")
        .arg(db_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| StoreError(format!("spawn sqlite3: {e}")))?;
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(script.as_bytes())
        .map_err(|e| StoreError(format!("write sqlite3 stdin: {e}")))?;
    let output = child
        .wait_with_output()
        .map_err(|e| StoreError(format!("wait sqlite3: {e}")))?;
    if !output.status.success() {
        return Err(StoreError(format!(
            "sqlite3 exited with {:?}: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr),
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Escape a JSON-text value for embedding as a single-quoted SQL string
/// literal. Every value passed here is produced by `dto::encode_*`
/// (fixed-shape ASCII with no embedded `'`), so this never actually fires —
/// it exists so a future caller cannot reintroduce an injection by
/// forgetting to escape.
fn sql_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

/// Idempotent: create the schema and seed the singleton `state` row if
/// absent. Safe to call on every daemon startup, including a restart
/// against an existing database file.
pub fn init(db_path: &Path) -> Result<(), StoreError> {
    run_sql(db_path, SCHEMA_AND_SEED)?;
    Ok(())
}

/// Load the current persisted mode (as JSON text) and the total history row
/// count — read once at startup so a restarted daemon resumes exactly where
/// the last successful write left off (AC-007).
pub fn load_current(db_path: &Path) -> Result<(String, u64), StoreError> {
    let script = ".mode json\nSELECT mode_json FROM state WHERE id = 1;\nSELECT COUNT(*) AS c FROM history;\n";
    let output = run_sql(db_path, script)?;
    let mut lines = output.lines().filter(|l| !l.trim().is_empty());

    let state_line = lines.next().ok_or_else(|| StoreError("no state row returned".to_string()))?;
    let state_rows = json::parse(state_line).map_err(StoreError)?;
    let mode_json = state_rows
        .as_array()
        .and_then(|rows| rows.first())
        .and_then(|row| row.get("mode_json"))
        .and_then(Value::as_str)
        .ok_or_else(|| StoreError("malformed state row".to_string()))?
        .to_string();

    let count_line = lines.next().ok_or_else(|| StoreError("no count row returned".to_string()))?;
    let count_rows = json::parse(count_line).map_err(StoreError)?;
    let history_count = count_rows
        .as_array()
        .and_then(|rows| rows.first())
        .and_then(|row| row.get("c"))
        .and_then(Value::as_u64)
        .ok_or_else(|| StoreError("malformed count row".to_string()))?;

    Ok((mode_json, history_count))
}

/// Atomically persist the new mode and append one history row — wrapped in
/// `BEGIN IMMEDIATE ... COMMIT` so a reader never observes `state` updated
/// without the matching `history` row, or vice versa.
pub fn append(
    db_path: &Path,
    event_json: &str,
    effect_json: &str,
    mode_json: &str,
) -> Result<(), StoreError> {
    let script = format!(
        "PRAGMA foreign_keys = ON;\nPRAGMA journal_mode = WAL;\nBEGIN IMMEDIATE;\nUPDATE state SET mode_json = {mode} WHERE id = 1;\nINSERT INTO history (state_id, event_json, effect_json, mode_json) VALUES (1, {event}, {effect}, {mode});\nCOMMIT;\n",
        mode = sql_quote(mode_json),
        event = sql_quote(event_json),
        effect = sql_quote(effect_json),
    );
    run_sql(db_path, &script)?;
    Ok(())
}

/// The full history in application order, oldest first.
pub fn history(db_path: &Path) -> Result<Vec<HistoryRow>, StoreError> {
    let script = ".mode json\nSELECT event_json, effect_json, mode_json FROM history ORDER BY seq ASC;\n";
    let output = run_sql(db_path, script)?;
    let line = output
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("[]");
    let rows = json::parse(line).map_err(StoreError)?;
    let items = rows.as_array().ok_or_else(|| StoreError("expected array of history rows".to_string()))?;
    items
        .iter()
        .map(|row| {
            let event_json = row.get("event_json").and_then(Value::as_str).ok_or_else(|| {
                StoreError("history row missing event_json".to_string())
            })?;
            let effect_json = row.get("effect_json").and_then(Value::as_str).ok_or_else(|| {
                StoreError("history row missing effect_json".to_string())
            })?;
            let mode_json = row.get("mode_json").and_then(Value::as_str).ok_or_else(|| {
                StoreError("history row missing mode_json".to_string())
            })?;
            Ok(HistoryRow {
                event_json: event_json.to_string(),
                effect_json: effect_json.to_string(),
                mode_json: mode_json.to_string(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// A fresh scratch directory respecting `$TMPDIR`/`CARGO_TARGET_TMPDIR`
    /// (never a hardcoded `/tmp`, which a sandboxed or read-only-`/tmp`
    /// environment may not grant write access to) — `CARGO_TARGET_TMPDIR`
    /// is only set for integration-test binaries, so unit tests fall back
    /// to `std::env::temp_dir()`, which itself already honors `$TMPDIR`.
    fn scratch_dir(name: &str) -> std::path::PathBuf {
        let root = std::env::var("CARGO_TARGET_TMPDIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir());
        let base = root.join(name);
        fs::create_dir_all(&base).expect("create scratch dir");
        base
    }

    #[test]
    fn init_seeds_idle_state_with_zero_history() {
        let dir = scratch_dir("store-init");
        let db = dir.join("daemon.sqlite3");
        let _ = fs::remove_file(&db);
        init(&db).expect("init");
        let (mode_json, count) = load_current(&db).expect("load");
        assert_eq!(mode_json, "{\"type\":\"Idle\"}");
        assert_eq!(count, 0);
    }

    #[test]
    fn append_persists_mode_and_history_row_across_a_fresh_process_view() {
        let dir = scratch_dir("store-append");
        let db = dir.join("daemon.sqlite3");
        let _ = fs::remove_file(&db);
        init(&db).expect("init");

        append(
            &db,
            "{\"type\":\"Shield\",\"amount\":100}",
            "{\"type\":\"SubmitShield\",\"amount\":100}",
            "{\"type\":\"Shielded\",\"balance\":100}",
        )
        .expect("append");

        // Simulate a daemon restart: load again as if this were a brand new
        // process pointed at the same database file (AC-007).
        let (mode_json, count) = load_current(&db).expect("load after append");
        assert_eq!(mode_json, "{\"type\":\"Shielded\",\"balance\":100}");
        assert_eq!(count, 1);

        let rows = history(&db).expect("history");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].event_json, "{\"type\":\"Shield\",\"amount\":100}");
        assert_eq!(rows[0].mode_json, "{\"type\":\"Shielded\",\"balance\":100}");
    }

    #[test]
    fn journal_mode_is_wal() {
        let dir = scratch_dir("store-wal");
        let db = dir.join("daemon.sqlite3");
        let _ = fs::remove_file(&db);
        init(&db).expect("init");
        let out = run_sql(&db, "PRAGMA journal_mode;\n").expect("pragma query");
        assert!(out.to_lowercase().contains("wal"), "expected WAL, got {out:?}");
    }
}
