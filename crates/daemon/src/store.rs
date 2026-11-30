//! SQLite persistence — AC-007 (survive restart). Stage 1 upgrades this
//! module from shelling out to the `sqlite3` binary to a real
//! `rusqlite::Connection`: every write runs `PRAGMA foreign_keys = ON;
//! PRAGMA journal_mode = WAL;` on connection open, every value crosses the
//! boundary through a bound parameter (never a formatted SQL string, so
//! there is no injection surface to guard against), and `append` runs
//! inside an `IMMEDIATE` transaction so a reader never observes `state`
//! updated without the matching `history` row, or vice versa.
//!
//! Schema: a singleton `state` row (`id = 1`) holding the current
//! `ClientMode` as JSON text, and an append-only `history` table of every
//! applied `(event, effect, resulting mode)` triple, foreign-keyed to the
//! state row with `ON DELETE CASCADE` (docs/process.md Layer 3 storage
//! note) — history for a session the process never actually initialized is
//! unrepresentable.
//!
//! Each call below opens its own short-lived `Connection` (matching the
//! call shape the Stage 0 `sqlite3`-subprocess version already used, and
//! what `server.rs` still calls per-request) rather than holding one open
//! for the daemon's lifetime; WAL mode is exactly what makes that safe
//! under concurrent readers/writers against the same file.

use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

#[derive(Debug)]
pub struct StoreError(pub String);

impl core::fmt::Display for StoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        StoreError(e.to_string())
    }
}

const SCHEMA: &str = "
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
";
const IDLE_MODE_JSON: &str = "{\"type\":\"Idle\"}";

/// A loaded `history` row, JSON text for each of its three typed columns —
/// the caller (server.rs) decodes these through `dto::parse_*` exactly as
/// it would an HTTP request body, never trusting the stored bytes any more
/// than the wire.
pub struct HistoryRow {
    pub event_json: String,
    pub effect_json: String,
    pub mode_json: String,
}

/// Open `db_path`, re-asserting the two load-bearing PRAGMAs every call —
/// `foreign_keys` is a per-connection setting SQLite never persists to the
/// database file itself, and re-running `journal_mode = WAL` on an
/// already-WAL database is a no-op.
pub(crate) fn open(db_path: &Path) -> Result<Connection, StoreError> {
    let conn = Connection::open(db_path)?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    Ok(conn)
}

/// Idempotent: create the schema and seed the singleton `state` row if
/// absent. Safe to call on every daemon startup, including a restart
/// against an existing database file.
pub fn init(db_path: &Path) -> Result<(), StoreError> {
    let conn = open(db_path)?;
    conn.execute_batch(SCHEMA)?;
    conn.execute(
        "INSERT OR IGNORE INTO state (id, mode_json) VALUES (1, ?1)",
        params![IDLE_MODE_JSON],
    )?;
    Ok(())
}

/// Load the current persisted mode (as JSON text) and the total history row
/// count — read once at startup so a restarted daemon resumes exactly where
/// the last successful write left off (AC-007).
pub fn load_current(db_path: &Path) -> Result<(String, u64), StoreError> {
    let conn = open(db_path)?;
    let mode_json: String = conn
        .query_row("SELECT mode_json FROM state WHERE id = 1", [], |row| row.get(0))
        .optional()?
        .ok_or_else(|| StoreError("no state row returned".to_string()))?;
    let history_count: i64 = conn.query_row("SELECT COUNT(*) FROM history", [], |row| row.get(0))?;
    Ok((mode_json, history_count as u64))
}

/// Atomically persist the new mode and append one history row — wrapped in
/// an `IMMEDIATE` transaction so a reader never observes `state` updated
/// without the matching `history` row, or vice versa.
pub fn append(db_path: &Path, event_json: &str, effect_json: &str, mode_json: &str) -> Result<(), StoreError> {
    let mut conn = open(db_path)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute("UPDATE state SET mode_json = ?1 WHERE id = 1", params![mode_json])?;
    tx.execute(
        "INSERT INTO history (state_id, event_json, effect_json, mode_json) VALUES (1, ?1, ?2, ?3)",
        params![event_json, effect_json, mode_json],
    )?;
    tx.commit()?;
    Ok(())
}

/// The full history in application order, oldest first.
pub fn history(db_path: &Path) -> Result<Vec<HistoryRow>, StoreError> {
    let conn = open(db_path)?;
    let mut stmt = conn.prepare("SELECT event_json, effect_json, mode_json FROM history ORDER BY seq ASC")?;
    let rows = stmt.query_map([], |row| {
        Ok(HistoryRow { event_json: row.get(0)?, effect_json: row.get(1)?, mode_json: row.get(2)? })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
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

        // Simulate a daemon restart: load again through a brand new
        // `rusqlite::Connection` pointed at the same database file (AC-007).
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
        let conn = open(&db).expect("open");
        let mode: String = conn.query_row("PRAGMA journal_mode", [], |row| row.get(0)).expect("pragma query");
        assert_eq!(mode.to_lowercase(), "wal");
    }

    #[test]
    fn foreign_keys_on_cascades_history_deletion_with_the_state_row() {
        // Real enforcement, not just a per-call `PRAGMA` that happens to be
        // present: deleting the `state` row must cascade-delete every
        // `history` row that references it, proving `foreign_keys = ON`
        // is actually in effect for this connection.
        let dir = scratch_dir("store-fk-cascade");
        let db = dir.join("daemon.sqlite3");
        let _ = fs::remove_file(&db);
        init(&db).expect("init");
        append(&db, "{}", "{}", "{\"type\":\"Idle\"}").expect("append");

        let conn = open(&db).expect("open");
        conn.execute("DELETE FROM state WHERE id = 1", []).expect("delete state row");
        let remaining: i64 = conn.query_row("SELECT COUNT(*) FROM history", [], |row| row.get(0)).expect("count");
        assert_eq!(remaining, 0);
    }
}
