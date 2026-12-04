//! Stage 1 (S1-1) JSON HTTP routes fronting `armada_crypto`'s backup
//! seal/unseal and `depositBinding` — `POST /backup/export`,
//! `POST /backup/restore`, `POST /contracts/deposit-binding`. These are a
//! second, deliberately separate wire boundary from `crate::json`/`dto.rs`
//! (which owns `core_model`'s `ClientEvent`/`ClientMode`/`ClientEffect`):
//! every field here crosses the wire as hex/decimal text parsed once into
//! `armada_crypto`'s typed envelope / `ChannelId` / `U256`, via `serde_json`
//! rather than the hand-rolled `crate::json::Value` (whose `Number` is a
//! plain `i64`, far too narrow for a 32-byte secret or a `U256`).

use core::str::FromStr;

use armada_crypto::{BackupBlob, BackupPayload, CipherSuiteId, Zeroizing, U256};
use serde::{Deserialize, Serialize};

use crate::http::Response;

const DEFAULT_PBKDF2_ITERATIONS: u32 = 600_000;

#[derive(Deserialize)]
struct BackupExportRequest {
    root_secret_hex: String,
    creation_block: u64,
    passphrase: String,
    #[serde(default)]
    iterations: Option<u32>,
}

#[derive(Serialize)]
struct BackupEnvelopeWire {
    suite: u8,
    salt_hex: String,
    iterations: u32,
    nonce_hex: String,
    ciphertext_hex: String,
    tag_hex: String,
}

#[derive(Deserialize)]
struct BackupRestoreRequest {
    suite: u8,
    salt_hex: String,
    iterations: u32,
    nonce_hex: String,
    ciphertext_hex: String,
    tag_hex: String,
    passphrase: String,
}

#[derive(Serialize)]
struct BackupPayloadWire {
    root_secret_hex: String,
    creation_block: u64,
}

#[derive(Deserialize)]
struct DepositBindingRequest {
    channel_id_hex: String,
    expected_held: String,
}

#[derive(Serialize)]
struct DepositBindingWire {
    deposit_binding_hex: String,
}

#[derive(Serialize)]
struct ErrorWire<'a> {
    error: &'a str,
}

fn json_response(status: u16, body: &impl Serialize) -> Response {
    let text = serde_json::to_string(body).expect("response DTOs are always serializable");
    Response::json(status, text)
}

/// Malformed JSON or a wrong-length/non-hex field — the request never
/// named a well-formed envelope to begin with.
fn bad_request(message: &str) -> Response {
    json_response(400, &ErrorWire { error: message })
}

/// A well-formed request whose cryptographic content is invalid — an
/// unknown `CipherSuiteId`, a tampered tag/AAD, or a wrong passphrase
/// (AC-019, AC-020).
fn unprocessable(message: &str) -> Response {
    json_response(422, &ErrorWire { error: message })
}

fn parse_hex_array<const N: usize>(field: &str, hex_str: &str) -> Result<[u8; N], String> {
    let stripped = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    let bytes = armada_crypto::hex::decode(stripped).map_err(|e| format!("{field}: invalid hex ({e})"))?;
    let len = bytes.len();
    bytes
        .try_into()
        .map_err(|_: Vec<u8>| format!("{field}: expected {N} bytes, got {len}"))
}

fn parse_hex_vec(field: &str, hex_str: &str) -> Result<Vec<u8>, String> {
    let stripped = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    armada_crypto::hex::decode(stripped).map_err(|e| format!("{field}: invalid hex ({e})"))
}

/// `POST /backup/export`: seals `{root_secret_hex, creation_block}` under
/// `passphrase` with a fresh CSPRNG salt/nonce (`armada_crypto::backup::
/// random_salt_and_nonce`), returning the `CipherSuiteId`-headered envelope.
pub fn backup_export(body: &[u8]) -> Response {
    let request: BackupExportRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("malformed JSON body: {e}")),
    };
    let root_secret = match parse_hex_array::<{ armada_crypto::backup::ROOT_SECRET_LEN }>(
        "root_secret_hex",
        &request.root_secret_hex,
    ) {
        Ok(bytes) => bytes,
        Err(e) => return bad_request(&e),
    };
    let payload = BackupPayload { root_secret: Zeroizing::new(root_secret), creation_block: request.creation_block };
    let iterations = request.iterations.unwrap_or(DEFAULT_PBKDF2_ITERATIONS);
    let (salt, nonce) = armada_crypto::backup::random_salt_and_nonce();

    match armada_crypto::backup::seal_backup(&payload, &request.passphrase, iterations, salt, nonce) {
        Ok(blob) => json_response(
            200,
            &BackupEnvelopeWire {
                suite: blob.suite.to_u8(),
                salt_hex: armada_crypto::hex::encode(blob.salt),
                iterations: blob.iterations,
                nonce_hex: armada_crypto::hex::encode(blob.nonce),
                ciphertext_hex: armada_crypto::hex::encode(&blob.ciphertext),
                tag_hex: armada_crypto::hex::encode(blob.tag),
            },
        ),
        Err(e) => bad_request(&e.to_string()),
    }
}

/// `POST /backup/restore`: opens an envelope `backup_export` (or a
/// web/mobile peer sealing the same suite) produced. `422` on an unknown
/// suite or any authentication failure (wrong passphrase, tampered
/// tag/ciphertext/header) — AC-019, AC-020.
pub fn backup_restore(body: &[u8]) -> Response {
    let request: BackupRestoreRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("malformed JSON body: {e}")),
    };
    let suite = match CipherSuiteId::from_u8(request.suite) {
        Some(suite) => suite,
        None => return unprocessable(&format!("unknown CipherSuiteId {}", request.suite)),
    };
    let salt = match parse_hex_array::<{ armada_crypto::backup::SALT_LEN }>("salt_hex", &request.salt_hex) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    let nonce = match parse_hex_array::<{ armada_crypto::backup::NONCE_LEN }>("nonce_hex", &request.nonce_hex) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    let tag = match parse_hex_array::<{ armada_crypto::backup::TAG_LEN }>("tag_hex", &request.tag_hex) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    let ciphertext = match parse_hex_vec("ciphertext_hex", &request.ciphertext_hex) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };

    let blob = BackupBlob { suite, salt, iterations: request.iterations, nonce, ciphertext, tag };
    match armada_crypto::backup::open_backup(&blob, &request.passphrase) {
        Ok(payload) => json_response(
            200,
            &BackupPayloadWire {
                root_secret_hex: armada_crypto::hex::encode(&*payload.root_secret),
                creation_block: payload.creation_block,
            },
        ),
        Err(e) => unprocessable(&e.to_string()),
    }
}

/// `POST /contracts/deposit-binding`: `keccak256(abi.encode(bytes32,
/// uint256))` via `armada_crypto::deposit_binding` (AC-008) —
/// `expected_held` crosses the wire as a decimal string so a `uint256`
/// outside `f64`'s safe-integer range round-trips exactly.
pub fn deposit_binding(body: &[u8]) -> Response {
    let request: DepositBindingRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("malformed JSON body: {e}")),
    };
    let channel_id = match parse_hex_array::<32>("channel_id_hex", &request.channel_id_hex) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    let expected_held = match U256::from_str(&request.expected_held) {
        Ok(v) => v,
        Err(e) => return bad_request(&format!("expected_held: invalid decimal uint256 ({e})")),
    };

    let hash = armada_crypto::deposit_binding(channel_id, expected_held);
    json_response(200, &DepositBindingWire { deposit_binding_hex: format!("0x{}", armada_crypto::hex::encode(hash)) })
}

/// Phase 2 `POST /transport/send` request wire shape: a content topic and
/// a hex-encoded opaque payload (the transport never interprets the
/// payload — that is every consumer's own concern).
#[derive(Deserialize)]
struct TransportSendRequest {
    topic: String,
    payload_hex: String,
}

#[derive(Serialize)]
struct TransportSendWire {
    ok: bool,
    seq: u64,
}

#[derive(Serialize)]
struct TransportMessageWire {
    seq: u64,
    payload_hex: String,
}

#[derive(Serialize)]
struct TransportMessagesWire {
    messages: Vec<TransportMessageWire>,
}

/// `POST /transport/send`: publishes a message under a content topic via
/// `crate::transport::MessageTransport` — Phase 2's `InMemoryRouter`,
/// swappable for a real Waku/HTTP peer transport without touching this
/// route (see `transport.rs`'s doc comment).
pub fn transport_send(router: &mut crate::transport::InMemoryRouter, body: &[u8]) -> Response {
    use crate::transport::MessageTransport;

    let request: TransportSendRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("malformed JSON body: {e}")),
    };
    if request.topic.is_empty() {
        return bad_request("topic must not be empty");
    }
    let payload = match parse_hex_vec("payload_hex", &request.payload_hex) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    match router.send(&request.topic, payload) {
        Ok(seq) => json_response(200, &TransportSendWire { ok: true, seq }),
        Err(e) => bad_request(&e.to_string()),
    }
}

/// `GET /transport/messages?topic=...`: every message published under
/// `topic` so far, oldest first.
pub fn transport_messages(router: &crate::transport::InMemoryRouter, query: &str) -> Response {
    use crate::transport::MessageTransport;

    let params = crate::watcher::parse_query(query);
    let topic = match params.get("topic") {
        Some(t) if !t.is_empty() => t,
        _ => return bad_request("missing required query param: topic"),
    };
    match router.messages(topic) {
        Ok(messages) => json_response(
            200,
            &TransportMessagesWire {
                messages: messages
                    .into_iter()
                    .map(|m| TransportMessageWire { seq: m.seq, payload_hex: armada_crypto::hex::encode(m.payload) })
                    .collect(),
            },
        ),
        Err(e) => bad_request(&e.to_string()),
    }
}

/// Real `HubCustodian` JSON HTTP routes (pebble arc-a67) — thin adapters
/// over `crate::hub_custodian_rpc::HubCustodianRpcClient` against the
/// `HubCustodianConfig` `server::handle` resolves from `AppState`. Every
/// field here crosses the wire as `0x`-prefixed hex (addresses, hashes,
/// `uint256`s), matching the rest of the Ethereum tooling this module
/// talks to (`cast`, `anvil`) rather than `deposit-binding`'s decimal
/// convention above.
fn hub_custodian_rpc_error(e: &crate::hub_custodian_rpc::RpcError) -> Response {
    json_response(502, &ErrorWire { error: &e.to_string() })
}

fn encode_hub_custodian_event(event: &crate::hub_custodian_rpc::HubCustodianEvent) -> HubCustodianEventWire {
    use crate::hub_custodian_rpc::HubCustodianEvent;
    match event {
        HubCustodianEvent::Executed { nonce, target, value, data } => HubCustodianEventWire {
            kind: "Executed".to_string(),
            nonce_hex: Some(format!("0x{nonce:x}")),
            target_hex: Some(target.to_string()),
            value_hex: Some(format!("0x{value:x}")),
            data_hex: Some(format!("0x{}", armada_crypto::hex::encode(data))),
            delegate_hex: None,
            revoked_at: None,
            group_key_x_hex: None,
            group_key_y_hex: None,
        },
        HubCustodianEvent::DelegateAuthorized { delegate } => HubCustodianEventWire {
            kind: "DelegateAuthorized".to_string(),
            nonce_hex: None,
            target_hex: None,
            value_hex: None,
            data_hex: None,
            delegate_hex: Some(delegate.to_string()),
            revoked_at: None,
            group_key_x_hex: None,
            group_key_y_hex: None,
        },
        HubCustodianEvent::DelegateRevocationScheduled { delegate, revoked_at } => HubCustodianEventWire {
            kind: "DelegateRevocationScheduled".to_string(),
            nonce_hex: None,
            target_hex: None,
            value_hex: None,
            data_hex: None,
            delegate_hex: Some(delegate.to_string()),
            revoked_at: Some(*revoked_at),
            group_key_x_hex: None,
            group_key_y_hex: None,
        },
        HubCustodianEvent::GroupKeyRotated { group_key_x, group_key_y } => HubCustodianEventWire {
            kind: "GroupKeyRotated".to_string(),
            nonce_hex: None,
            target_hex: None,
            value_hex: None,
            data_hex: None,
            delegate_hex: None,
            revoked_at: None,
            group_key_x_hex: Some(format!("0x{group_key_x:x}")),
            group_key_y_hex: Some(format!("0x{group_key_y:x}")),
        },
    }
}

#[derive(Serialize)]
struct HubCustodianEventWire {
    kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    value_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    data_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    delegate_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revoked_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    group_key_x_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    group_key_y_hex: Option<String>,
}

#[derive(Serialize)]
struct HubCustodianStatusWire {
    enabled: bool,
    custodian: String,
    nonce_hex: String,
    group_key_x_hex: String,
    group_key_y_hex: String,
    revocation_delay_hex: String,
}

/// `GET /hub-custodian/status`: `nonce()`/`groupKeyX()`/`groupKeyY()`/
/// `revocationDelay()` read live off the real deployed contract — never
/// cached, so a caller always sees the current on-chain state.
pub fn hub_custodian_status(config: &crate::server::HubCustodianConfig) -> Response {
    let custodian = config.custodian;
    let nonce = match config.client.nonce(custodian) {
        Ok(v) => v,
        Err(e) => return hub_custodian_rpc_error(&e),
    };
    let group_key_x = match config.client.group_key_x(custodian) {
        Ok(v) => v,
        Err(e) => return hub_custodian_rpc_error(&e),
    };
    let group_key_y = match config.client.group_key_y(custodian) {
        Ok(v) => v,
        Err(e) => return hub_custodian_rpc_error(&e),
    };
    let revocation_delay = match config.client.revocation_delay(custodian) {
        Ok(v) => v,
        Err(e) => return hub_custodian_rpc_error(&e),
    };
    json_response(
        200,
        &HubCustodianStatusWire {
            enabled: true,
            custodian: custodian.to_string(),
            nonce_hex: format!("0x{nonce:x}"),
            group_key_x_hex: format!("0x{group_key_x:x}"),
            group_key_y_hex: format!("0x{group_key_y:x}"),
            revocation_delay_hex: format!("0x{revocation_delay:x}"),
        },
    )
}

#[derive(Deserialize)]
struct HubCustodianExecuteRequest {
    from_hex: String,
    target_hex: String,
    value_hex: String,
    data_hex: String,
    signature_commitment_x_hex: String,
    signature_commitment_y_hex: String,
    signature_z_hex: String,
}

#[derive(Serialize)]
struct HubCustodianExecuteWire {
    status: bool,
    nonce_hex: String,
    events: Vec<HubCustodianEventWire>,
}

/// `POST /hub-custodian/execute`: submits a FROST-signed
/// `execute(target, value, data, signature)` to the real deployed
/// custodian and waits for its real receipt — `status: false` for a REAL
/// on-chain revert (replay, wrong key, `OnlySelf`, ...), never
/// distinguished from success by this route (the caller inspects
/// `status`); a transport/connection failure is a `502`, not a `200`
/// with a made-up body.
pub fn hub_custodian_execute(config: &crate::server::HubCustodianConfig, body: &[u8]) -> Response {
    let request: HubCustodianExecuteRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("malformed JSON body: {e}")),
    };
    let from = match request.from_hex.parse::<armada_crypto::Address>() {
        Ok(v) => v,
        Err(e) => return bad_request(&format!("from_hex: {e}")),
    };
    let target = match request.target_hex.parse::<armada_crypto::Address>() {
        Ok(v) => v,
        Err(e) => return bad_request(&format!("target_hex: {e}")),
    };
    let value = match request.value_hex.parse::<U256>() {
        Ok(v) => v,
        Err(e) => return bad_request(&format!("value_hex: {e}")),
    };
    let data = match parse_hex_vec("data_hex", &request.data_hex) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    let commitment_x = match request.signature_commitment_x_hex.parse::<U256>() {
        Ok(v) => v,
        Err(e) => return bad_request(&format!("signature_commitment_x_hex: {e}")),
    };
    let commitment_y = match request.signature_commitment_y_hex.parse::<U256>() {
        Ok(v) => v,
        Err(e) => return bad_request(&format!("signature_commitment_y_hex: {e}")),
    };
    let z = match request.signature_z_hex.parse::<U256>() {
        Ok(v) => v,
        Err(e) => return bad_request(&format!("signature_z_hex: {e}")),
    };
    let signature = armada_crypto::GroupSignature { commitment_x, commitment_y, z };

    let receipt = match config.client.execute(from, config.custodian, target, value, &data, signature) {
        Ok(r) => r,
        Err(e) => return hub_custodian_rpc_error(&e),
    };
    let nonce = match config.client.nonce(config.custodian) {
        Ok(v) => v,
        Err(e) => return hub_custodian_rpc_error(&e),
    };
    let events: Vec<HubCustodianEventWire> = receipt
        .logs
        .iter()
        .filter_map(crate::hub_custodian_rpc::decode_log)
        .map(|e| encode_hub_custodian_event(&e))
        .collect();
    json_response(200, &HubCustodianExecuteWire { status: receipt.status, nonce_hex: format!("0x{nonce:x}"), events })
}

#[derive(Deserialize)]
struct HubCustodianVerifyDelegateRequest {
    hash_hex: String,
    signature_hex: String,
}

#[derive(Serialize)]
struct HubCustodianVerifyDelegateWire {
    magic_hex: String,
    valid: bool,
}

/// `POST /hub-custodian/verify-delegate`: the real on-chain
/// `isValidSignature(bytes32,bytes)` EIP-1271 check — the same call
/// `crate::channels::verify_hub_custodian_signature` makes, exposed
/// directly for `scripts/test.mjs --verify-hub-custodian-evm` to
/// cross-check independently against the external `cast call` CLI.
pub fn hub_custodian_verify_delegate(config: &crate::server::HubCustodianConfig, body: &[u8]) -> Response {
    let request: HubCustodianVerifyDelegateRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("malformed JSON body: {e}")),
    };
    let hash = match parse_hex_array::<32>("hash_hex", &request.hash_hex) {
        Ok(v) => armada_crypto::B256::from(v),
        Err(e) => return bad_request(&e),
    };
    let signature = match parse_hex_vec("signature_hex", &request.signature_hex) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    match config.client.is_valid_signature(config.custodian, hash, &signature) {
        Ok(magic) => json_response(
            200,
            &HubCustodianVerifyDelegateWire {
                magic_hex: format!("0x{}", armada_crypto::hex::encode(magic)),
                valid: magic == armada_crypto::HUB_CUSTODIAN_EIP1271_MAGIC_VALUE,
            },
        ),
        Err(e) => hub_custodian_rpc_error(&e),
    }
}

#[derive(Serialize)]
struct HubCustodianSyncLogsWire {
    events: Vec<HubCustodianEventWire>,
}

/// `POST /hub-custodian/sync-logs`: real `eth_getLogs` against the
/// deployed custodian, decoded into typed events — the watcher-ingestion
/// read path a Phase 2 watcher would poll.
pub fn hub_custodian_sync_logs(config: &crate::server::HubCustodianConfig) -> Response {
    match config.client.get_hub_custodian_logs(config.custodian) {
        Ok(logs) => json_response(
            200,
            &HubCustodianSyncLogsWire {
                events: logs.iter().filter_map(|(_, decoded)| decoded.as_ref().map(encode_hub_custodian_event)).collect(),
            },
        ),
        Err(e) => hub_custodian_rpc_error(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(json: &str) -> Vec<u8> {
        json.as_bytes().to_vec()
    }

    #[test]
    fn export_then_restore_round_trips() {
        let export_req = format!(
            r#"{{"root_secret_hex":"{}","creation_block":7,"passphrase":"hunter2"}}"#,
            "42".repeat(32)
        );
        let export = backup_export(&body(&export_req));
        assert_eq!(export.status, 200);
        let envelope: serde_json::Value = serde_json::from_str(&export.body).expect("valid JSON");

        let mut restore_req = envelope.clone();
        restore_req["passphrase"] = serde_json::Value::String("hunter2".to_string());
        let restore = backup_restore(&body(&restore_req.to_string()));
        assert_eq!(restore.status, 200);
        let payload: serde_json::Value = serde_json::from_str(&restore.body).expect("valid JSON");
        assert_eq!(payload["root_secret_hex"], serde_json::Value::String("42".repeat(32)));
        assert_eq!(payload["creation_block"], 7);
    }

    #[test]
    fn restore_rejects_tampered_tag_with_422() {
        let export_req = format!(
            r#"{{"root_secret_hex":"{}","creation_block":1,"passphrase":"p"}}"#,
            "11".repeat(32)
        );
        let export = backup_export(&body(&export_req));
        let mut envelope: serde_json::Value = serde_json::from_str(&export.body).expect("valid JSON");
        // Flip the first hex digit of the tag.
        let tag_hex = envelope["tag_hex"].as_str().expect("tag_hex").to_string();
        let mut tampered = tag_hex.into_bytes();
        tampered[0] = if tampered[0] == b'0' { b'1' } else { b'0' };
        envelope["tag_hex"] = serde_json::Value::String(String::from_utf8(tampered).expect("utf8"));
        envelope["passphrase"] = serde_json::Value::String("p".to_string());

        let restore = backup_restore(&body(&envelope.to_string()));
        assert_eq!(restore.status, 422);
    }

    #[test]
    fn restore_rejects_unknown_suite_with_422() {
        let body_json = format!(
            r#"{{"suite":9,"salt_hex":"{}","iterations":1,"nonce_hex":"{}","ciphertext_hex":"","tag_hex":"{}","passphrase":"p"}}"#,
            "00".repeat(16),
            "00".repeat(12),
            "00".repeat(16)
        );
        let restore = backup_restore(&body(&body_json));
        assert_eq!(restore.status, 422);
    }

    #[test]
    fn deposit_binding_matches_cast_ground_truth_vector() {
        let request = format!(
            r#"{{"channel_id_hex":"{}","expected_held":"1000000"}}"#,
            "11".repeat(32)
        );
        let response = deposit_binding(&body(&request));
        assert_eq!(response.status, 200);
        let value: serde_json::Value = serde_json::from_str(&response.body).expect("valid JSON");
        assert_eq!(
            value["deposit_binding_hex"],
            "0x9b768da0910cd9d678f93c1eb418dc9aa34d36b764aa640d1c73a8ffafd2a73d"
        );
    }

    #[test]
    fn deposit_binding_rejects_malformed_channel_id_with_400() {
        let request = r#"{"channel_id_hex":"not-hex","expected_held":"0"}"#;
        let response = deposit_binding(&body(request));
        assert_eq!(response.status, 400);
    }

    #[test]
    fn transport_send_and_messages_round_trip() {
        let mut router = crate::transport::InMemoryRouter::default();
        let send = transport_send(
            &mut router,
            &body(r#"{"topic":"stage2-topic","payload_hex":"68656c6c6f"}"#),
        );
        assert_eq!(send.status, 200);
        let send_json: serde_json::Value = serde_json::from_str(&send.body).expect("valid JSON");
        assert_eq!(send_json["ok"], true);
        assert_eq!(send_json["seq"], 0);

        let messages = transport_messages(&router, "topic=stage2-topic");
        assert_eq!(messages.status, 200);
        let messages_json: serde_json::Value = serde_json::from_str(&messages.body).expect("valid JSON");
        assert_eq!(messages_json["messages"][0]["seq"], 0);
        assert_eq!(messages_json["messages"][0]["payload_hex"], "68656c6c6f");
    }

    #[test]
    fn transport_messages_rejects_missing_topic_with_400() {
        let router = crate::transport::InMemoryRouter::default();
        let response = transport_messages(&router, "");
        assert_eq!(response.status, 400);
    }
}
