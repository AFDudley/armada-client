//! Integration tests against the public `armada_daemon` library surface —
//! AC-009 (relayer disabled by default), `core_model::step` dispatch
//! through the HTTP route layer, and SQLite restart persistence, exercised
//! the same way `scripts/test.mjs --verify-stage0-e2e` exercises them: a
//! real `rusqlite::Connection` against a real on-disk database (Stage 1
//! S1-1 upgraded `store.rs` off the Stage 0 `sqlite3`-subprocess shell-out),
//! never a mocked store.

use std::fs;
use std::path::PathBuf;

use armada_daemon::http::Request;
use armada_daemon::server::{handle, AppState};

fn scratch_db(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("integration");
    fs::create_dir_all(&dir).expect("create scratch dir");
    let db = dir.join(format!("{name}.sqlite3"));
    let _ = fs::remove_file(&db);
    db
}

fn req(method: &str, path: &str, body: &str) -> Request {
    let mut parts = path.splitn(2, '?');
    let p = parts.next().unwrap_or("").to_string();
    let q = parts.next().unwrap_or("").to_string();
    Request { method: method.to_string(), path: p, query: q, body: body.as_bytes().to_vec() }
}

#[test]
fn ac009_relayer_routes_are_disabled_unless_opted_in() {
    let mut disabled = AppState::open(scratch_db("ac009-disabled"), false).expect("open");
    assert_eq!(handle(&mut disabled, &req("GET", "/fees", "")).status, 404);
    assert_eq!(handle(&mut disabled, &req("POST", "/relay", "{}")).status, 404);

    let mut enabled = AppState::open(scratch_db("ac009-enabled"), true).expect("open");
    assert_eq!(handle(&mut enabled, &req("GET", "/fees", "")).status, 200);
}

#[test]
fn full_shield_yield_watchtower_settle_unshield_tour_dispatches_through_step() {
    let mut state = AppState::open(scratch_db("full-tour"), false).expect("open");

    let shield = handle(&mut state, &req("POST", "/action", r#"{"type":"Shield","amount":100000000}"#));
    assert_eq!(shield.status, 200);

    let open = handle(
        &mut state,
        &req("POST", "/action", r#"{"type":"OpenYieldChannel","channel_id":1,"amount":100000000}"#),
    );
    assert_eq!(open.status, 200);
    assert!(open.body.contains("SubmitDepositFromNote"));

    let accrue = handle(&mut state, &req("POST", "/action", r#"{"type":"AccrueYield","delta":5000000}"#));
    assert_eq!(accrue.status, 200);
    assert!(accrue.body.contains("\"turn_num\":2"));

    let challenge =
        handle(&mut state, &req("POST", "/action", r#"{"type":"ChallengeRegistered","challenge_turn":1}"#));
    assert_eq!(challenge.status, 200);
    assert!(challenge.body.contains("\"held_turn\":2"));

    let settle_1 = handle(&mut state, &req("POST", "/action", r#"{"type":"SettleShield"}"#));
    assert_eq!(settle_1.status, 200);
    assert!(settle_1.body.contains("\"total\":105000000"));

    let settle_2 = handle(&mut state, &req("POST", "/action", r#"{"type":"SettleShield"}"#));
    assert_eq!(settle_2.status, 200);
    assert!(settle_2.body.contains("\"balance\":105000000"));

    let unshield = handle(&mut state, &req("POST", "/action", r#"{"type":"Unshield","amount":105000000}"#));
    assert_eq!(unshield.status, 200);
    assert!(unshield.body.contains("\"type\":\"Unshielded\""));
}

#[test]
fn sqlite_persists_mode_across_simulated_daemon_restart() {
    let db = scratch_db("restart");
    {
        let mut state = AppState::open(db.clone(), false).expect("first instance");
        let resp = handle(&mut state, &req("POST", "/action", r#"{"type":"Shield","amount":42}"#));
        assert_eq!(resp.status, 200);
    }
    let mut restarted = AppState::open(db, false).expect("second instance, same db file");
    let health = handle(&mut restarted, &req("GET", "/health", ""));
    assert!(health.body.contains("\"balance\":42"));
}

#[test]
fn negative_zero_amount_shield_and_over_balance_unshield_reject_with_422() {
    let mut state = AppState::open(scratch_db("negative"), false).expect("open");
    let zero = handle(&mut state, &req("POST", "/action", r#"{"type":"Shield","amount":0}"#));
    assert_eq!(zero.status, 422);
    assert!(zero.body.contains("ZeroAmount"));

    let shield = handle(&mut state, &req("POST", "/action", r#"{"type":"Shield","amount":10}"#));
    assert_eq!(shield.status, 200);
    let over = handle(&mut state, &req("POST", "/action", r#"{"type":"Unshield","amount":11}"#));
    assert_eq!(over.status, 422);
    assert!(over.body.contains("InsufficientBalance"));
}

#[test]
fn backup_export_restore_round_trips_through_the_http_layer() {
    let mut state = AppState::open(scratch_db("backup-roundtrip"), false).expect("open");
    let root_secret_hex = "ab".repeat(32);

    let export = handle(
        &mut state,
        &req(
            "POST",
            "/backup/export",
            &format!(r#"{{"root_secret_hex":"{root_secret_hex}","creation_block":7,"passphrase":"hunter2"}}"#),
        ),
    );
    assert_eq!(export.status, 200);

    let envelope: serde_json::Value = serde_json::from_str(&export.body).expect("valid JSON envelope");
    let mut restore_body = envelope.clone();
    restore_body["passphrase"] = serde_json::Value::String("hunter2".to_string());
    let restore = handle(&mut state, &req("POST", "/backup/restore", &restore_body.to_string()));
    assert_eq!(restore.status, 200);
    assert!(restore.body.contains(&root_secret_hex));
    assert!(restore.body.contains("\"creation_block\":7"));
}

#[test]
fn deposit_binding_route_matches_a_cast_ground_truth_vector() {
    let mut state = AppState::open(scratch_db("deposit-binding"), false).expect("open");
    let response = handle(
        &mut state,
        &req(
            "POST",
            "/contracts/deposit-binding",
            r#"{"channel_id_hex":"1111111111111111111111111111111111111111111111111111111111111111","expected_held":"1000000"}"#,
        ),
    );
    assert_eq!(response.status, 200);
    assert!(response.body.contains("0x9b768da0910cd9d678f93c1eb418dc9aa34d36b764aa640d1c73a8ffafd2a73d"));
}
