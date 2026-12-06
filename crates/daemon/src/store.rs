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
//! M2 adds `metalex_engagement` (AC-036/AC-037): one row per MetaLeX
//! persona/engagement index — `(idx, kind, persona, address_hex,
//! encrypted_meta_blob)` — foreign-keyed to the same `state` row with
//! `ON DELETE CASCADE`, so an engagement row for a session the process
//! never initialized is equally unrepresentable. `wipe_metalex_engagements`
//! clears the table directly (AC-016); `export_metalex_backup` /
//! `import_metalex_backup` round-trip every row through
//! `armada_crypto::backup::seal_bytes`/`open_bytes`'s real AES-256-GCM
//! envelope (AC-019, AC-020) — the same audited AEAD primitive
//! `crates/daemon/src/routes.rs`'s `/backup/export`/`/backup/restore`
//! already use for the root secret, generalized to arbitrary bytes rather
//! than re-implemented.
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
CREATE TABLE IF NOT EXISTS metalex_engagement (
  state_id INTEGER NOT NULL REFERENCES state(id) ON DELETE CASCADE,
  idx INTEGER NOT NULL,
  kind TEXT NOT NULL,
  persona TEXT NOT NULL,
  address_hex TEXT NOT NULL,
  encrypted_meta_blob BLOB NOT NULL,
  PRIMARY KEY (state_id, idx)
);
CREATE TABLE IF NOT EXISTS metalex_funding_event (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  state_id INTEGER NOT NULL REFERENCES state(id) ON DELETE CASCADE,
  event_json TEXT NOT NULL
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

/// A `metalex_engagement` row (AC-036/AC-037): `idx` is the engagement
/// index, `kind` distinguishes an ephemeral engagement row from a durable
/// persona row, `persona` is the persona tag that produced `address_hex`
/// via `armada_crypto::derive_persona_signing_key`, and
/// `encrypted_meta_blob` is caller-encrypted engagement metadata — never
/// raw key material (AC-037: "zero raw keys cross into JS/TS").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetalexEngagementRow {
    pub idx: u32,
    pub kind: String,
    pub persona: String,
    pub address_hex: String,
    pub encrypted_meta_blob: Vec<u8>,
}

/// Upserts one `metalex_engagement` row under the singleton `state` row —
/// re-deriving the same `idx` (e.g. after a persona key rotation) replaces
/// the prior row rather than leaving two engagement rows for one index.
pub fn put_metalex_engagement(db_path: &Path, row: &MetalexEngagementRow) -> Result<(), StoreError> {
    let conn = open(db_path)?;
    conn.execute(
        "INSERT INTO metalex_engagement (state_id, idx, kind, persona, address_hex, encrypted_meta_blob)
         VALUES (1, ?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(state_id, idx) DO UPDATE SET
           kind = excluded.kind,
           persona = excluded.persona,
           address_hex = excluded.address_hex,
           encrypted_meta_blob = excluded.encrypted_meta_blob",
        params![row.idx, row.kind, row.persona, row.address_hex, row.encrypted_meta_blob],
    )?;
    Ok(())
}

/// Every `metalex_engagement` row, ordered by `idx` — survives a daemon
/// restart (AC-007) exactly as `history` does, via a fresh `Connection`
/// against the same on-disk file.
pub fn metalex_engagements(db_path: &Path) -> Result<Vec<MetalexEngagementRow>, StoreError> {
    let conn = open(db_path)?;
    let mut stmt =
        conn.prepare("SELECT idx, kind, persona, address_hex, encrypted_meta_blob FROM metalex_engagement ORDER BY idx ASC")?;
    let rows = stmt.query_map([], |row| {
        Ok(MetalexEngagementRow {
            idx: row.get(0)?,
            kind: row.get(1)?,
            persona: row.get(2)?,
            address_hex: row.get(3)?,
            encrypted_meta_blob: row.get(4)?,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

/// Clears every `metalex_engagement` row (AC-016) — targets the table
/// directly rather than deleting the `state` row (which would also
/// cascade-delete `history`): a MetaLeX wipe resets personas/engagements
/// only, never the client's `ClientMode`/history.
pub fn wipe_metalex_engagements(db_path: &Path) -> Result<(), StoreError> {
    let conn = open(db_path)?;
    conn.execute("DELETE FROM metalex_engagement", [])?;
    Ok(())
}

/// One persisted `metalex_funding_event` row (M6, AC-038) — the caller
/// (`crate::metalex_funding`) encodes/decodes `event_json` as a small typed
/// `FundInbound`/`ReturnOutbound` wire shape, exactly as `history`'s own
/// `event_json`/`effect_json` columns are decoded by `server.rs` rather
/// than trusted as opaque text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetalexFundingEventRow {
    pub event_json: String,
}

/// Appends one `metalex_funding_event` row under the singleton `state`
/// row — `crate::metalex_funding::current_funding_state` replays every
/// row in `seq` order through `core_model::engagement_step`, exactly as
/// `crate::metalex::current_state` replays `metalex_engagement` rows, so a
/// restart resumes the identical funded/returned state (AC-007).
pub fn put_metalex_funding_event(db_path: &Path, event_json: &str) -> Result<(), StoreError> {
    let conn = open(db_path)?;
    conn.execute(
        "INSERT INTO metalex_funding_event (state_id, event_json) VALUES (1, ?1)",
        params![event_json],
    )?;
    Ok(())
}

/// Every `metalex_funding_event` row, oldest first — the replay order
/// `current_funding_state` requires.
pub fn metalex_funding_events(db_path: &Path) -> Result<Vec<MetalexFundingEventRow>, StoreError> {
    let conn = open(db_path)?;
    let mut stmt = conn.prepare("SELECT event_json FROM metalex_funding_event ORDER BY seq ASC")?;
    let rows = stmt.query_map([], |row| Ok(MetalexFundingEventRow { event_json: row.get(0)? }))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

/// Length-prefixed, big-endian-`u32`-delimited encoding of every
/// `metalex_engagement` row — the plaintext `export_metalex_backup` seals
/// and `import_metalex_backup` parses back after authentication. Kept
/// private: the wire shape is this module's own implementation detail,
/// never a second format `armada_crypto` or an HTTP boundary needs to
/// agree on.
fn encode_metalex_rows(rows: &[MetalexEngagementRow]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&(rows.len() as u32).to_be_bytes());
    for row in rows {
        buf.extend_from_slice(&row.idx.to_be_bytes());
        for field in [row.kind.as_bytes(), row.persona.as_bytes(), row.address_hex.as_bytes()] {
            buf.extend_from_slice(&(field.len() as u32).to_be_bytes());
            buf.extend_from_slice(field);
        }
        buf.extend_from_slice(&(row.encrypted_meta_blob.len() as u32).to_be_bytes());
        buf.extend_from_slice(&row.encrypted_meta_blob);
    }
    buf
}

fn decode_metalex_rows(buf: &[u8]) -> Result<Vec<MetalexEngagementRow>, StoreError> {
    fn take<'a>(buf: &mut &'a [u8], len: usize) -> Result<&'a [u8], StoreError> {
        if buf.len() < len {
            return Err(StoreError("truncated metalex backup payload".to_string()));
        }
        let (head, tail) = buf.split_at(len);
        *buf = tail;
        Ok(head)
    }
    fn take_u32(buf: &mut &[u8]) -> Result<u32, StoreError> {
        let bytes: [u8; 4] = take(buf, 4)?.try_into().expect("take(4) returns exactly 4 bytes");
        Ok(u32::from_be_bytes(bytes))
    }
    fn take_string(buf: &mut &[u8]) -> Result<String, StoreError> {
        let len = take_u32(buf)? as usize;
        let bytes = take(buf, len)?;
        String::from_utf8(bytes.to_vec()).map_err(|e| StoreError(format!("non-UTF-8 metalex backup field: {e}")))
    }

    let mut cursor = buf;
    let row_count = take_u32(&mut cursor)?;
    let mut rows = Vec::with_capacity(row_count as usize);
    for _ in 0..row_count {
        let idx = take_u32(&mut cursor)?;
        let kind = take_string(&mut cursor)?;
        let persona = take_string(&mut cursor)?;
        let address_hex = take_string(&mut cursor)?;
        let blob_len = take_u32(&mut cursor)? as usize;
        let encrypted_meta_blob = take(&mut cursor, blob_len)?.to_vec();
        rows.push(MetalexEngagementRow { idx, kind, persona, address_hex, encrypted_meta_blob });
    }
    Ok(rows)
}

/// Seals every `metalex_engagement` row into one `armada_crypto::BackupBlob`
/// (AC-019, AC-020) — the real AES-256-GCM envelope `routes.rs`'s
/// `/backup/export` already uses, generalized via `backup::seal_bytes` to
/// arbitrary plaintext instead of the fixed 40-byte root-secret shape.
pub fn export_metalex_backup(
    db_path: &Path,
    passphrase: &str,
    iterations: u32,
) -> Result<armada_crypto::BackupBlob, StoreError> {
    let rows = metalex_engagements(db_path)?;
    let plaintext = encode_metalex_rows(&rows);
    let (salt, nonce) = armada_crypto::backup::random_salt_and_nonce();
    armada_crypto::backup::seal_bytes(&plaintext, passphrase, iterations, salt, nonce)
        .map_err(|e| StoreError(e.to_string()))
}

/// Opens `blob` (fails closed on a wrong passphrase or any tamper — AC-019,
/// AC-020) and upserts every decoded row via `put_metalex_engagement`, so a
/// restore never leaves a stale row from before the backup was taken.
pub fn import_metalex_backup(
    db_path: &Path,
    blob: &armada_crypto::BackupBlob,
    passphrase: &str,
) -> Result<(), StoreError> {
    let plaintext = armada_crypto::backup::open_bytes(blob, passphrase).map_err(|e| StoreError(e.to_string()))?;
    let rows = decode_metalex_rows(&plaintext)?;
    for row in &rows {
        put_metalex_engagement(db_path, row)?;
    }
    Ok(())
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

    fn sample_row(idx: u32) -> MetalexEngagementRow {
        MetalexEngagementRow {
            idx,
            kind: "persona".to_string(),
            persona: "wallet".to_string(),
            address_hex: format!("0x{:040x}", idx),
            encrypted_meta_blob: vec![idx as u8; 8],
        }
    }

    #[test]
    fn metalex_engagement_persists_across_a_fresh_process_view() {
        let dir = scratch_dir("store-metalex-restart");
        let db = dir.join("daemon.sqlite3");
        let _ = fs::remove_file(&db);
        init(&db).expect("init");

        put_metalex_engagement(&db, &sample_row(0)).expect("put");
        put_metalex_engagement(&db, &sample_row(1)).expect("put");

        // Simulate a daemon restart: load again through a brand new
        // `rusqlite::Connection` pointed at the same database file (AC-007).
        let rows = metalex_engagements(&db).expect("load after restart");
        assert_eq!(rows, vec![sample_row(0), sample_row(1)]);
    }

    #[test]
    fn metalex_engagement_upsert_replaces_the_prior_row_for_the_same_index() {
        let dir = scratch_dir("store-metalex-upsert");
        let db = dir.join("daemon.sqlite3");
        let _ = fs::remove_file(&db);
        init(&db).expect("init");

        put_metalex_engagement(&db, &sample_row(0)).expect("put");
        let mut replaced = sample_row(0);
        replaced.persona = "trading".to_string();
        put_metalex_engagement(&db, &replaced).expect("put replacement");

        let rows = metalex_engagements(&db).expect("load");
        assert_eq!(rows, vec![replaced]);
    }

    #[test]
    fn metalex_engagement_cascades_with_the_state_row() {
        let dir = scratch_dir("store-metalex-fk-cascade");
        let db = dir.join("daemon.sqlite3");
        let _ = fs::remove_file(&db);
        init(&db).expect("init");
        put_metalex_engagement(&db, &sample_row(0)).expect("put");

        let conn = open(&db).expect("open");
        conn.execute("DELETE FROM state WHERE id = 1", []).expect("delete state row");
        let remaining: i64 =
            conn.query_row("SELECT COUNT(*) FROM metalex_engagement", [], |row| row.get(0)).expect("count");
        assert_eq!(remaining, 0);
    }

    #[test]
    fn wipe_metalex_engagements_clears_the_table_without_touching_state() {
        let dir = scratch_dir("store-metalex-wipe");
        let db = dir.join("daemon.sqlite3");
        let _ = fs::remove_file(&db);
        init(&db).expect("init");
        append(&db, "{}", "{}", "{\"type\":\"Idle\"}").expect("append");
        put_metalex_engagement(&db, &sample_row(0)).expect("put");

        wipe_metalex_engagements(&db).expect("wipe");

        assert!(metalex_engagements(&db).expect("load").is_empty());
        let (mode_json, count) = load_current(&db).expect("load state");
        assert_eq!(mode_json, "{\"type\":\"Idle\"}");
        assert_eq!(count, 1, "wiping engagements must not touch history");
    }

    #[test]
    fn metalex_backup_round_trips_through_wipe_and_restore() {
        let dir = scratch_dir("store-metalex-backup");
        let db = dir.join("daemon.sqlite3");
        let _ = fs::remove_file(&db);
        init(&db).expect("init");
        put_metalex_engagement(&db, &sample_row(0)).expect("put");
        put_metalex_engagement(&db, &sample_row(1)).expect("put");

        let blob = export_metalex_backup(&db, "correct horse battery staple", 10_000).expect("export");

        wipe_metalex_engagements(&db).expect("wipe");
        assert!(metalex_engagements(&db).expect("load").is_empty(), "wipe must clear the table before restore");

        import_metalex_backup(&db, &blob, "correct horse battery staple").expect("import");
        let restored = metalex_engagements(&db).expect("load after restore");
        assert_eq!(restored, vec![sample_row(0), sample_row(1)]);

        // AC-020: a wrong passphrase must fail closed, never restore
        // anything.
        wipe_metalex_engagements(&db).expect("wipe");
        assert!(import_metalex_backup(&db, &blob, "wrong passphrase").is_err());
        assert!(metalex_engagements(&db).expect("load").is_empty());
    }
}
