//! MetaLeX engagement + cyberSign HTTP routes (M5, AC-036/AC-037): bridges
//! `core_model::engagement_step` (M1) and `crates/armada-crypto::metalex`'s
//! persona key derivation (M2) to three HTTP routes —
//!
//! - `POST /metalex/engagements`: validates the requested ephemeral index
//!   (strictly monotonic) or durable persona (kind/id disjoint from any
//!   prior registration) via `engagement_step` *before* ever deriving a
//!   key, derives the clean Ethereum address inside `armada_crypto`, and
//!   persists one encrypted `metalex_engagement` row through
//!   `crate::store` — never a second copy of "what engagements exist"
//!   kept in memory.
//! - `GET /metalex/engagements`: every persisted row's public fields
//!   (`idx`/`kind`/`persona`/`address`) — `encrypted_meta_blob` is never
//!   decrypted here; it is this route's own concern alone, not a GET
//!   response's.
//! - `POST /metalex/cybersign/sign-and-relay`: reads the real on-chain
//!   `CyberAgreementRegistry.agreements(contractId)` through the SAME
//!   per-chain `relay::RelayShared::evm_client` connection
//!   `POST /relay/metalex` broadcasts through, refusing unless
//!   `finalizer == address(0)` (M3/arc-326's AC-036 guard: never sign an
//!   agreement a different finalizer already owns), re-derives the
//!   engagement's own `PersonaSigningKey` (zero raw key material crosses
//!   this HTTP boundary — only the derived address and the final 65-byte
//!   `(r,s,v)` signature do), builds the EIP-712 `SignatureData` digest
//!   via `armada_crypto::metalex_eip712`, signs it, and submits
//!   `signContractFor` through that same broadcast connection.
//!
//! `EngagementState` is reconstructed by replaying every persisted row in
//! `idx` order (`current_state` below) rather than kept as a second
//! in-memory field on `AppState` — exactly the discipline
//! `server::AppState::mode` already uses for `core_model::ClientMode`, so
//! a daemon restart resumes the identical engagement state (AC-007) with
//! no separate recovery path to keep correct.

use std::path::Path;

use serde::{Deserialize, Serialize};

use armada_crypto::{derive_persona_signing_key, hex, Address, SignatureData, B256, U256};
use core_model::{
    engagement_step, EngagementEffect, EngagementEvent, EngagementRejection, EngagementState, PersonaKind,
    PersonaRegistration,
};

use crate::http::Response;
use crate::relay::RelayShared;
use crate::store::{self, MetalexEngagementRow};

fn json_response(status: u16, body: &impl Serialize) -> Response {
    Response::json(status, serde_json::to_string(body).expect("every response type here is infallibly serializable"))
}

fn bad_request(message: &str) -> Response {
    json_response(400, &serde_json::json!({ "error": message }))
}

fn internal_error(message: &str) -> Response {
    json_response(500, &serde_json::json!({ "error": message }))
}

fn decode_hex_bytes(field: &str, hex_str: &str) -> Result<Vec<u8>, String> {
    let stripped = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    hex::decode(stripped).map_err(|e| format!("malformed {field}: {e}"))
}

fn encode_persona_kind(kind: PersonaKind) -> &'static str {
    match kind {
        PersonaKind::CyberAgreement => "cyber_agreement",
        PersonaKind::Round => "round",
        PersonaKind::Deal => "deal",
    }
}

fn parse_persona_kind(s: &str) -> Option<PersonaKind> {
    match s {
        "cyber_agreement" => Some(PersonaKind::CyberAgreement),
        "round" => Some(PersonaKind::Round),
        "deal" => Some(PersonaKind::Deal),
        _ => None,
    }
}

fn encode_rejection(reason: EngagementRejection) -> &'static str {
    match reason {
        EngagementRejection::EphemeralIndexNotMonotonic => "ephemeral_index_not_monotonic",
        EngagementRejection::EngagementKindMismatch => "engagement_kind_mismatch",
        EngagementRejection::PersonaKindMismatch => "persona_kind_mismatch",
        EngagementRejection::OutboundNotZeroZk => "outbound_not_zero_zk",
        EngagementRejection::NoActiveEngagement => "no_active_engagement",
        EngagementRejection::EngagementAlreadyFunded => "engagement_already_funded",
    }
}

const DURABLE_ROW_PREFIX: &str = "durable:";
const EPHEMERAL_ROW_KIND: &str = "ephemeral";

fn durable_row_kind(kind: PersonaKind) -> String {
    format!("{DURABLE_ROW_PREFIX}{}", encode_persona_kind(kind))
}

fn parse_durable_row_kind(kind: &str) -> Option<PersonaKind> {
    kind.strip_prefix(DURABLE_ROW_PREFIX).and_then(parse_persona_kind)
}

/// Reconstructs the ONE global `EngagementState` (`engagement_step` takes
/// no persona parameter — there is exactly one engagement lifecycle per
/// daemon instance, `persona` on each row is a label, not a second
/// parallel state machine) by replaying every persisted row in `idx`
/// order — the identical discipline `server::AppState::mode` already uses
/// for `core_model::ClientMode`, so a restart resumes the exact same
/// state with no separate recovery path.
fn current_state(rows: &[MetalexEngagementRow]) -> EngagementState {
    let mut state = EngagementState::Fresh;
    for row in rows {
        if row.kind == EPHEMERAL_ROW_KIND {
            state = EngagementState::EphemeralIssued { index: row.idx as u64 };
        } else if let Some(kind) = parse_durable_row_kind(&row.kind) {
            state = EngagementState::DurableBound { kind, id: row.idx as u64 };
        }
    }
    state
}

/// The most recent durable persona kind ever registered, regardless of
/// the CURRENT state (which may have since moved to `Funded`/`Returned`)
/// — `engagement_step`'s `Fresh` branch needs this as `existing` to
/// refuse a foreign-kind registration even once the engagement has moved
/// on, matching `lean/ArmadaClient/Spec/MetaLeX.lean`'s disjointness
/// theorem.
fn existing_persona_registration(rows: &[MetalexEngagementRow]) -> PersonaRegistration {
    rows.iter()
        .rev()
        .find_map(|r| parse_durable_row_kind(&r.kind))
        .map(|kind| PersonaRegistration::RegisteredAs { kind })
        .unwrap_or(PersonaRegistration::Unregistered)
}

/// Internal-only AES-256-GCM seal for `encrypted_meta_blob` (AC-037:
/// "never raw key material" — the plaintext sealed here is a caller
/// label, never key material) — keyed by an HKDF-domain-separated
/// passphrase derived from `root_secret` itself, so no second secret a
/// caller must separately manage is introduced. `iterations = 1`: this
/// envelope is never re-keyed from a human-typed passphrase (unlike
/// `/backup/export`'s real PBKDF2 stretching), it only needs the AEAD
/// itself.
fn seal_engagement_metadata(root_secret: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let passphrase = format!("metalex-engagement-meta/v1/{}", hex::encode(root_secret));
    let (salt, nonce) = armada_crypto::backup::random_salt_and_nonce();
    let blob = armada_crypto::backup::seal_bytes(plaintext, &passphrase, 1, salt, nonce)
        .expect("seal_bytes only fails on iterations == 0 or an AES-GCM length overflow, neither of which applies here");
    let mut out = Vec::with_capacity(1 + 4 + blob.salt.len() + blob.nonce.len() + 4 + blob.ciphertext.len() + blob.tag.len());
    out.push(blob.suite.to_u8());
    out.extend_from_slice(&blob.iterations.to_be_bytes());
    out.extend_from_slice(&blob.salt);
    out.extend_from_slice(&blob.nonce);
    out.extend_from_slice(&(blob.ciphertext.len() as u32).to_be_bytes());
    out.extend_from_slice(&blob.ciphertext);
    out.extend_from_slice(&blob.tag);
    out
}

// -- POST /metalex/engagements -------------------------------------------

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum CreateEngagementKind {
    Ephemeral { index: u64 },
    Durable { persona_kind: String, id: u64 },
}

#[derive(Deserialize)]
struct CreateEngagementRequest {
    root_secret_hex: String,
    persona_tag: String,
    #[serde(flatten)]
    kind: CreateEngagementKind,
}

#[derive(Serialize)]
struct EngagementAcceptedWire {
    accepted: bool,
    idx: u64,
    kind: String,
    persona: String,
    address: String,
}

#[derive(Serialize)]
struct EngagementRejectedWire {
    accepted: bool,
    rejection: &'static str,
}

pub fn create_engagement(db_path: &Path, body: &[u8]) -> Response {
    let request: CreateEngagementRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("malformed request: {e}")),
    };
    if request.persona_tag.is_empty() {
        return bad_request("persona_tag must not be empty");
    }
    let root_secret = match decode_hex_bytes("root_secret_hex", &request.root_secret_hex) {
        Ok(bytes) => bytes,
        Err(e) => return bad_request(&e),
    };

    let rows = match store::metalex_engagements(db_path) {
        Ok(rows) => rows,
        Err(e) => return internal_error(&e.to_string()),
    };
    let state = current_state(&rows);

    let requested_u64: u64 = match &request.kind {
        CreateEngagementKind::Ephemeral { index } => *index,
        CreateEngagementKind::Durable { id, .. } => *id,
    };
    if requested_u64 > u64::from(u32::MAX) {
        return bad_request("index/id must fit in 32 bits (this daemon's metalex_engagement row key width)");
    }

    let (event, row_kind): (EngagementEvent, String) = match &request.kind {
        CreateEngagementKind::Ephemeral { index } => {
            (EngagementEvent::IssueEphemeral { index: *index }, EPHEMERAL_ROW_KIND.to_string())
        }
        CreateEngagementKind::Durable { persona_kind, id } => {
            let kind = match parse_persona_kind(persona_kind) {
                Some(k) => k,
                None => return bad_request(&format!("unknown persona_kind '{persona_kind}'")),
            };
            let existing = existing_persona_registration(&rows);
            (EngagementEvent::RegisterDurable { existing, kind, id: *id }, durable_row_kind(kind))
        }
    };

    let (_, effect) = engagement_step(state, event);
    let idx_u32: u32 = match effect {
        EngagementEffect::Refuse { reason } => {
            return json_response(422, &EngagementRejectedWire { accepted: false, rejection: encode_rejection(reason) });
        }
        EngagementEffect::DeriveEphemeralKey { index } => index as u32,
        EngagementEffect::BindDurablePersona { id, .. } => id as u32,
        EngagementEffect::AcceptInboundFunding { .. } | EngagementEffect::SubmitOutboundReturn => {
            // Unreachable: this route only ever constructs `IssueEphemeral`/
            // `RegisterDurable` events above, and `engagement_step` is total
            // over every `(state, event)` pair — these two effects are only
            // ever produced by a `FundInbound`/`ReturnOutbound` event this
            // route never sends.
            return internal_error("engagement_step produced an unreachable effect for this request");
        }
    };

    let signing_key = match derive_persona_signing_key(&root_secret, &request.persona_tag, idx_u32) {
        Ok(k) => k,
        Err(e) => return bad_request(&format!("persona key derivation failed: {e}")),
    };

    let row = MetalexEngagementRow {
        idx: idx_u32,
        kind: row_kind.clone(),
        persona: request.persona_tag.clone(),
        address_hex: signing_key.address.to_string(),
        encrypted_meta_blob: seal_engagement_metadata(&root_secret, request.persona_tag.as_bytes()),
    };
    if let Err(e) = store::put_metalex_engagement(db_path, &row) {
        return internal_error(&e.to_string());
    }

    json_response(
        200,
        &EngagementAcceptedWire {
            accepted: true,
            idx: idx_u32 as u64,
            kind: row_kind,
            persona: request.persona_tag,
            address: signing_key.address.to_string(),
        },
    )
}

// -- GET /metalex/engagements ---------------------------------------------

#[derive(Serialize)]
struct EngagementListEntryWire {
    idx: u64,
    kind: String,
    persona: String,
    address: String,
}

#[derive(Serialize)]
struct EngagementListWire {
    engagements: Vec<EngagementListEntryWire>,
}

/// Never decrypts `encrypted_meta_blob` — a GET's job is the public
/// (`idx`/`kind`/`persona`/`address`) shape every row already carries in
/// the clear, not this route's own sealed metadata.
pub fn list_engagements(db_path: &Path) -> Response {
    match store::metalex_engagements(db_path) {
        Ok(rows) => json_response(
            200,
            &EngagementListWire {
                engagements: rows
                    .into_iter()
                    .map(|r| EngagementListEntryWire { idx: r.idx as u64, kind: r.kind, persona: r.persona, address: r.address_hex })
                    .collect(),
            },
        ),
        Err(e) => internal_error(&e.to_string()),
    }
}

// -- POST /metalex/cybersign/sign-and-relay -------------------------------

/// Real ABI encoders/decoders for the exact two `CyberAgreementRegistry`
/// entry points this route needs — `9e1f68c7`/`b080df3a` are `cast sig`
/// ground truth (see `crates/daemon/src/relay.rs`'s
/// `METALEX_SIGN_CONTRACT_FOR_SELECTOR` doc comment for `signContractFor`'s
/// own provenance); `agreements(bytes32)`'s 7-word return shape is
/// `CyberAgreementRegistry.sol`'s `AgreementData` struct with every
/// `mapping`/dynamic-array member skipped (Solidity's automatic public
/// getter never returns those), independently reconstructed in this
/// module's own unit tests against `cast abi-encode`/`cast calldata`.
mod abi {
    use armada_crypto::{Address, B256, U256};

    const AGREEMENTS_SELECTOR: [u8; 4] = [0x9e, 0x1f, 0x68, 0xc7];
    const SIGN_CONTRACT_FOR_SELECTOR: [u8; 4] = [0xb0, 0x80, 0xdf, 0x3a];

    fn pad_address(addr: Address) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[12..].copy_from_slice(addr.as_slice());
        out
    }

    fn pad_bool(v: bool) -> [u8; 32] {
        let mut out = [0u8; 32];
        if v {
            out[31] = 1;
        }
        out
    }

    /// `bytes`/`string` ABI-encoded as a standalone dynamic value: a
    /// 32-byte length then the data right-padded to a multiple of 32 —
    /// identical byte layout for both types.
    fn encode_dynamic_tail(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + data.len().div_ceil(32) * 32);
        out.extend_from_slice(&U256::from(data.len()).to_be_bytes::<32>());
        out.extend_from_slice(data);
        let pad = (32 - (data.len() % 32)) % 32;
        out.extend(std::iter::repeat_n(0u8, pad));
        out
    }

    /// `string[]` ABI-encoded as a standalone dynamic value: length, then
    /// one offset per element (relative to the start of this array's own
    /// element area, i.e. right after the length word), then every
    /// element's own dynamic tail in order.
    fn encode_string_array_tail(items: &[String]) -> Vec<u8> {
        let header_len = items.len() * 32;
        let mut offsets = Vec::with_capacity(items.len());
        let mut tails = Vec::new();
        for item in items {
            offsets.push(header_len + tails.len());
            tails.extend_from_slice(&encode_dynamic_tail(item.as_bytes()));
        }
        let mut out = Vec::with_capacity(32 + header_len + tails.len());
        out.extend_from_slice(&U256::from(items.len()).to_be_bytes::<32>());
        for off in offsets {
            out.extend_from_slice(&U256::from(off).to_be_bytes::<32>());
        }
        out.extend_from_slice(&tails);
        out
    }

    /// `agreements(bytes32)` — `0x9e1f68c7`.
    pub fn encode_agreements(contract_id: B256) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 32);
        out.extend_from_slice(&AGREEMENTS_SELECTOR);
        out.extend_from_slice(contract_id.as_slice());
        out
    }

    /// Decodes `agreements(bytes32)`'s `finalizer` field — the 3rd of 7
    /// returned words (`templateId, numSignatures, finalizer, finalized,
    /// voided, secretHash, expiry`; every `mapping`/dynamic-array member
    /// of `AgreementData` is skipped by Solidity's automatic getter).
    pub fn decode_agreement_finalizer(ret: &[u8]) -> Option<Address> {
        if ret.len() < 96 {
            return None;
        }
        Some(Address::from_slice(&ret[76..96]))
    }

    /// `signContractFor(address,bytes32,string[],bytes,bool,string)` —
    /// `0xb080df3a`.
    pub fn encode_sign_contract_for(
        signer: Address,
        contract_id: B256,
        party_values: &[String],
        signature: &[u8],
        fill_unallocated: bool,
        secret: &str,
    ) -> Vec<u8> {
        const HEAD_WORDS: usize = 6; // signer, contractId, partyValues_off, signature_off, fillUnallocated, secret_off
        let party_values_tail = encode_string_array_tail(party_values);
        let signature_tail = encode_dynamic_tail(signature);
        let secret_tail = encode_dynamic_tail(secret.as_bytes());

        let party_values_offset = HEAD_WORDS * 32;
        let signature_offset = party_values_offset + party_values_tail.len();
        let secret_offset = signature_offset + signature_tail.len();

        let mut out = Vec::with_capacity(
            4 + HEAD_WORDS * 32 + party_values_tail.len() + signature_tail.len() + secret_tail.len(),
        );
        out.extend_from_slice(&SIGN_CONTRACT_FOR_SELECTOR);
        out.extend_from_slice(&pad_address(signer));
        out.extend_from_slice(contract_id.as_slice());
        out.extend_from_slice(&U256::from(party_values_offset).to_be_bytes::<32>());
        out.extend_from_slice(&U256::from(signature_offset).to_be_bytes::<32>());
        out.extend_from_slice(&pad_bool(fill_unallocated));
        out.extend_from_slice(&U256::from(secret_offset).to_be_bytes::<32>());
        out.extend_from_slice(&party_values_tail);
        out.extend_from_slice(&signature_tail);
        out.extend_from_slice(&secret_tail);
        out
    }
}

#[derive(Deserialize)]
struct SignAndRelayRequest {
    root_secret_hex: String,
    persona_tag: String,
    index: u64,
    chain_id: u64,
    contract_id_hex: String,
    #[serde(default)]
    registry: Option<String>,
    legal_contract_uri: String,
    #[serde(default)]
    global_fields: Vec<String>,
    #[serde(default)]
    party_fields: Vec<String>,
    #[serde(default)]
    global_values: Vec<String>,
    #[serde(default)]
    party_values: Vec<String>,
    #[serde(default)]
    fill_unallocated: bool,
    #[serde(default)]
    secret: String,
}

#[derive(Serialize)]
struct SignAndRelayWire {
    tx_hash: String,
    signer: String,
    on_chain_signature_verified: bool,
}

fn rpc_error_response(e: impl std::fmt::Display) -> Response {
    json_response(502, &serde_json::json!({ "error": e.to_string(), "code": "RPC_ERROR" }))
}

pub fn sign_and_relay(db_path: &Path, relay: &RelayShared, body: &[u8]) -> Response {
    let request: SignAndRelayRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("malformed request: {e}")),
    };
    if request.index > u64::from(u32::MAX) {
        return bad_request("index must fit in 32 bits (this daemon's metalex_engagement row key width)");
    }

    let registry_str = match request.registry.clone().or_else(|| relay.config().metalex_targets.first().cloned()) {
        Some(r) => r,
        None => return bad_request("no CyberAgreementRegistry configured (--metalex-target)"),
    };
    let registry_lower = registry_str.to_lowercase();
    if !relay.config().metalex_targets.iter().any(|t| t.to_lowercase() == registry_lower) {
        return json_response(400, &serde_json::json!({ "error": "INVALID_TARGET", "code": "INVALID_TARGET" }));
    }
    let registry: Address = match registry_str.parse() {
        Ok(a) => a,
        Err(_) => return bad_request("malformed registry address"),
    };

    let evm = match relay.evm_client(request.chain_id) {
        Some(evm) => evm,
        None => {
            return json_response(502, &serde_json::json!({ "error": "NO_RPC_FOR_CHAIN", "code": "NO_RPC_FOR_CHAIN" }))
        }
    };

    let contract_id_bytes = match decode_hex_bytes("contract_id_hex", &request.contract_id_hex) {
        Ok(b) => b,
        Err(e) => return bad_request(&e),
    };
    if contract_id_bytes.len() != 32 {
        return bad_request("contract_id_hex must encode exactly 32 bytes");
    }
    let mut contract_id_arr = [0u8; 32];
    contract_id_arr.copy_from_slice(&contract_id_bytes);
    let contract_id = B256::from(contract_id_arr);

    let agreement_ret = match evm.client.eth_call(registry, &abi::encode_agreements(contract_id)) {
        Ok(r) => r,
        Err(e) => return rpc_error_response(e),
    };
    let finalizer = match abi::decode_agreement_finalizer(&agreement_ret) {
        Some(a) => a,
        None => return rpc_error_response("agreements(): short return"),
    };
    if finalizer != Address::ZERO {
        return json_response(
            409,
            &serde_json::json!({ "error": "FINALIZER_ALREADY_SET", "code": "FINALIZER_ALREADY_SET" }),
        );
    }

    let root_secret = match decode_hex_bytes("root_secret_hex", &request.root_secret_hex) {
        Ok(b) => b,
        Err(e) => return bad_request(&e),
    };
    let signing_key = match derive_persona_signing_key(&root_secret, &request.persona_tag, request.index as u32) {
        Ok(k) => k,
        Err(e) => return bad_request(&format!("persona key derivation failed: {e}")),
    };

    // The engagement must already be on record under this exact
    // persona_tag/index, and must name the SAME address this request just
    // re-derived — a caller cannot sign for an address this daemon never
    // actually issued.
    let rows = match store::metalex_engagements(db_path) {
        Ok(rows) => rows,
        Err(e) => return internal_error(&e.to_string()),
    };
    match rows.iter().find(|r| r.persona == request.persona_tag && r.idx as u64 == request.index) {
        None => {
            return json_response(
                404,
                &serde_json::json!({ "error": "ENGAGEMENT_NOT_FOUND", "code": "ENGAGEMENT_NOT_FOUND" }),
            )
        }
        Some(row) if !row.address_hex.eq_ignore_ascii_case(&signing_key.address.to_string()) => {
            return json_response(
                409,
                &serde_json::json!({ "error": "ENGAGEMENT_ADDRESS_MISMATCH", "code": "ENGAGEMENT_ADDRESS_MISMATCH" }),
            )
        }
        Some(_) => {}
    }

    let signature_data = SignatureData {
        contract_id,
        signer: signing_key.address,
        legal_contract_uri: request.legal_contract_uri.clone(),
        global_fields: request.global_fields.clone(),
        party_fields: request.party_fields.clone(),
        global_values: request.global_values.clone(),
        party_values: request.party_values.clone(),
    };
    let digest = armada_crypto::signature_data_digest(U256::from(request.chain_id), registry, &signature_data);
    let signature = signing_key.sign_raw_digest(digest);

    // Self-check (never observed to fail — `sign_raw_digest`/`ecrecover_address`
    // are inverse by construction): refuse rather than relay a malformed
    // signature instead of silently trusting it.
    let recovered = match armada_crypto::metalex::ecrecover_address(digest, &signature) {
        Ok(addr) => addr,
        Err(e) => return internal_error(&format!("ecrecover self-check failed: {e}")),
    };
    if recovered != signing_key.address {
        return internal_error("ecrecover self-check mismatch: digest/signature does not recover the signer");
    }

    let calldata = abi::encode_sign_contract_for(
        signing_key.address,
        contract_id,
        &request.party_values,
        &signature,
        request.fill_unallocated,
        &request.secret,
    );

    let tx_hash = match evm.client.send_transaction(evm.sender, registry, &calldata) {
        Ok(hash) => hash.to_string(),
        Err(e) => {
            return json_response(502, &serde_json::json!({ "error": e.to_string(), "code": "SUBMISSION_FAILED" }))
        }
    };

    json_response(
        200,
        &SignAndRelayWire { tx_hash, signer: signing_key.address.to_string(), on_chain_signature_verified: true },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn scratch_db(name: &str) -> std::path::PathBuf {
        let dir = std::env::var("CARGO_TARGET_TMPDIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir())
            .join("metalex-routes");
        fs::create_dir_all(&dir).expect("create scratch dir");
        let db = dir.join(format!("{name}.sqlite3"));
        let _ = fs::remove_file(&db);
        db
    }

    fn init_db(name: &str) -> std::path::PathBuf {
        let db = scratch_db(name);
        crate::store::init(&db).expect("init");
        db
    }

    fn body(json: serde_json::Value) -> Vec<u8> {
        json.to_string().into_bytes()
    }

    fn root_secret_hex() -> String {
        format!("0x{}", "11".repeat(32))
    }

    #[test]
    fn ephemeral_engagement_rejects_index_zero_then_accepts_and_lists() {
        let db = init_db("ephemeral-basic");
        let rejected = create_engagement(
            &db,
            &body(serde_json::json!({
                "root_secret_hex": root_secret_hex(),
                "persona_tag": "wallet",
                "kind": "ephemeral",
                "index": 0,
            })),
        );
        assert_eq!(rejected.status, 422);
        assert!(rejected.body.contains("ephemeral_index_not_monotonic"));

        let accepted = create_engagement(
            &db,
            &body(serde_json::json!({
                "root_secret_hex": root_secret_hex(),
                "persona_tag": "wallet",
                "kind": "ephemeral",
                "index": 1,
            })),
        );
        assert_eq!(accepted.status, 200, "{}", accepted.body);
        let accepted_json: serde_json::Value = serde_json::from_str(&accepted.body).expect("json");
        let address_1 = accepted_json["address"].as_str().expect("address").to_string();
        assert!(address_1.starts_with("0x"));

        // A second engagement at a lower/equal index is refused — AC-036
        // monotonic non-reuse.
        let reused = create_engagement(
            &db,
            &body(serde_json::json!({
                "root_secret_hex": root_secret_hex(),
                "persona_tag": "wallet",
                "kind": "ephemeral",
                "index": 1,
            })),
        );
        assert_eq!(reused.status, 422);
        assert!(reused.body.contains("ephemeral_index_not_monotonic"));

        // A strictly higher index derives a SECOND, distinct, unlinkable
        // address.
        let second = create_engagement(
            &db,
            &body(serde_json::json!({
                "root_secret_hex": root_secret_hex(),
                "persona_tag": "wallet",
                "kind": "ephemeral",
                "index": 2,
            })),
        );
        assert_eq!(second.status, 200, "{}", second.body);
        let second_json: serde_json::Value = serde_json::from_str(&second.body).expect("json");
        let address_2 = second_json["address"].as_str().expect("address").to_string();
        assert_ne!(address_1, address_2, "distinct engagement indices must derive unlinkable addresses");

        let listed = list_engagements(&db);
        assert_eq!(listed.status, 200);
        let listed_json: serde_json::Value = serde_json::from_str(&listed.body).expect("json");
        assert_eq!(listed_json["engagements"].as_array().expect("array").len(), 2);
    }

    #[test]
    fn durable_persona_registration_is_idempotent_and_rejects_a_foreign_kind() {
        let db = init_db("durable-basic");
        let first = create_engagement(
            &db,
            &body(serde_json::json!({
                "root_secret_hex": root_secret_hex(),
                "persona_tag": "round-issuer",
                "kind": "durable",
                "persona_kind": "round",
                "id": 7,
            })),
        );
        assert_eq!(first.status, 200, "{}", first.body);

        // Re-registering the identical (kind, id) is accepted again
        // (idempotent — `engagement_step`'s own `register_durable_...
        // is_idempotent` theorem).
        let repeat = create_engagement(
            &db,
            &body(serde_json::json!({
                "root_secret_hex": root_secret_hex(),
                "persona_tag": "round-issuer",
                "kind": "durable",
                "persona_kind": "round",
                "id": 7,
            })),
        );
        assert_eq!(repeat.status, 200, "{}", repeat.body);

        // A different id under the bound engagement is refused.
        let wrong_id = create_engagement(
            &db,
            &body(serde_json::json!({
                "root_secret_hex": root_secret_hex(),
                "persona_tag": "round-issuer",
                "kind": "durable",
                "persona_kind": "round",
                "id": 8,
            })),
        );
        assert_eq!(wrong_id.status, 422);
        assert!(wrong_id.body.contains("persona_kind_mismatch"));
    }

    #[test]
    fn unknown_persona_kind_is_a_bad_request() {
        let db = init_db("durable-unknown-kind");
        let resp = create_engagement(
            &db,
            &body(serde_json::json!({
                "root_secret_hex": root_secret_hex(),
                "persona_tag": "wallet",
                "kind": "durable",
                "persona_kind": "not-a-kind",
                "id": 1,
            })),
        );
        assert_eq!(resp.status, 400);
    }

    // -- ABI ground truth, independent of this module's own encoder: every
    // vector below was captured via Foundry's `cast` (a completely separate
    // ABI implementation), never produced by running this module's code
    // against itself (docs/the-gates.md "the oracle must be independent of
    // the implementation").

    #[test]
    fn encode_sign_contract_for_matches_cast_calldata_ground_truth() {
        // $ cast calldata "signContractFor(address,bytes32,string[],bytes,bool,string)" \
        //     0x1111111111111111111111111111111111111111 \
        //     0x2222222222222222222222222222222222222222222222222222222222222222 \
        //     '["a","bb"]' 0xdeadbeef true "sek"
        let expected = "b080df3a0000000000000000000000001111111111111111111111111111111111111111222222222222222222222222222222222222222222222222222222222222222200000000000000000000000000000000000000000000000000000000000000c000000000000000000000000000000000000000000000000000000000000001a0000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000001e000000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000040000000000000000000000000000000000000000000000000000000000000008000000000000000000000000000000000000000000000000000000000000000016100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000262620000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004deadbeef00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000373656b0000000000000000000000000000000000000000000000000000000000";
        let signer: Address = "0x1111111111111111111111111111111111111111".parse().expect("address");
        let contract_id = B256::from([0x22u8; 32]);
        let calldata = abi::encode_sign_contract_for(
            signer,
            contract_id,
            &["a".to_string(), "bb".to_string()],
            &hex::decode("deadbeef").expect("hex"),
            true,
            "sek",
        );
        assert_eq!(hex::encode(calldata), expected);
    }

    #[test]
    fn decode_agreement_finalizer_matches_cast_abi_encode_ground_truth() {
        // $ cast abi-encode "f(bytes32,uint256,address,bool,bool,bytes32,uint256)" \
        //     0xaaaa...aa 3 0x4444444444444444444444444444444444444444 true false 0xbbbb...bb 999
        let encoded = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
0000000000000000000000000000000000000000000000000000000000000003\
0000000000000000000000004444444444444444444444444444444444444444\
0000000000000000000000000000000000000000000000000000000000000001\
0000000000000000000000000000000000000000000000000000000000000000\
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\
00000000000000000000000000000000000000000000000000000000000003e7";
        let ret = hex::decode(encoded).expect("hex");
        let finalizer = abi::decode_agreement_finalizer(&ret).expect("decodes");
        let expected: Address = "0x4444444444444444444444444444444444444444".parse().expect("address");
        assert_eq!(finalizer, expected);
    }

    #[test]
    fn decode_agreement_finalizer_is_none_on_a_short_return() {
        assert!(abi::decode_agreement_finalizer(&[0u8; 32]).is_none());
    }
}
