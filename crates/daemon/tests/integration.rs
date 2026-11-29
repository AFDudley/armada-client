//! Integration tests against the public `armada_daemon` library surface —
//! AC-009 (relayer disabled by default), `core_model::step` dispatch
//! through the HTTP route layer, and SQLite restart persistence, exercised
//! the same way `scripts/test.mjs --verify-stage0-e2e` exercises them: real
//! `sqlite3` subprocess calls against a real on-disk database, never a
//! mocked store.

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
    Request { method: method.to_string(), path: path.to_string(), body: body.as_bytes().to_vec() }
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
