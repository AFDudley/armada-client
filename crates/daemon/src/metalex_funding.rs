//! MetaLeX AC-038 pool-funding + pool-return HTTP routes (M6, a module
//! disjoint from M5's `crate::metalex`): bridges
//! `core_model::engagement_step`'s `FundInbound`/`ReturnOutbound`
//! transitions to two HTTP routes —
//!
//! - `POST /metalex/fund-from-pool`: refuses any funding target that is
//!   not a derived clean address already on record in `metalex_engagement`
//!   (`store::metalex_engagements`) — AC-038's "derived clean address"
//!   half. The caller's claimed `source` only ever becomes a
//!   `core_model::FundingSource` value once a real inbound ERC-20
//!   `Transfer` log to the target address, observed directly over the
//!   configured chain's RPC, is confirmed to originate EXCLUSIVELY from
//!   that source's configured on-chain address (`RelayConfig::pool` for
//!   `PrivacyPool`, the chain's broadcast `sender` for `Relayer`,
//!   `AppState::hub_custodian` for `ArmadaNitroHub`) — "parse, don't
//!   validate": an unverified source is never passed into the pure core,
//!   and `engagement_step`'s own `FundInbound` branch (by construction,
//!   `lean/ArmadaClient/Spec/MetaLeX.lean`'s `fund_inbound_accepts_exactly_its_source`
//!   theorem) accepts whichever `FundingSource` it is actually given —
//!   this boundary is where a tainted source is rejected, not the core.
//! - `POST /metalex/return-to-pool`: classifies the destination as
//!   `WithdrawalDestination::ZeroZk` iff it carries the real Railgun/
//!   `armada-sdk` `"0zk"` shielded-address prefix (`External` otherwise)
//!   — `engagement_step`'s `Funded -> Returned` transition already
//!   refuses every `External` destination with `OutboundNotZeroZk`
//!   (AC-038's outbound half, by construction). This route additionally
//!   confirms, over the same real chain RPC, that a real outbound
//!   `Transfer` log FROM the engagement's own clean address lands
//!   EXACTLY at the configured `PrivacyPool` address — the only way funds
//!   actually reach a `0zk` note.
//!
//! Both routes replay the SAME single `EngagementState`
//! `crate::metalex::current_state` reconstructs from `metalex_engagement`
//! rows, folded through every persisted `metalex_funding_event` in `seq`
//! order (`current_funding_state` below) — a restart resumes the
//! identical funded/returned state (AC-007), with no second recovery path
//! to keep correct.

use std::path::Path;

use serde::Deserialize;

use armada_crypto::{keccak256, Address, B256};
use core_model::{engagement_step, EngagementEffect, EngagementEvent, EngagementState, FundingSource, WithdrawalDestination};

use crate::hub_custodian_rpc::HubCustodianRpcClient;
use crate::http::Response;
use crate::metalex::{bad_request, current_state, encode_rejection, internal_error, json_response};
use crate::relay::RelayShared;
use crate::server::HubCustodianConfig;
use crate::store;

/// The real Railgun/`armada-sdk` shielded-address prefix — AC-038's
/// outbound boundary classification (`docs/SPEC.md` D2's
/// `@railgun-community/engine`-compatible wallet core already uses this
/// convention; `packages/wallet` exposes the same addresses with it).
const ZERO_ZK_PREFIX: &str = "0zk";

fn encode_source(source: FundingSource) -> &'static str {
    match source {
        FundingSource::PrivacyPool => "privacy_pool",
        FundingSource::Relayer => "relayer",
        FundingSource::ArmadaNitroHub => "armada_nitro_hub",
    }
}

fn parse_source(s: &str) -> Option<FundingSource> {
    match s {
        "privacy_pool" => Some(FundingSource::PrivacyPool),
        "relayer" => Some(FundingSource::Relayer),
        "armada_nitro_hub" => Some(FundingSource::ArmadaNitroHub),
        _ => None,
    }
}

// -- `metalex_funding_event` replay ---------------------------------------

pub(crate) fn encode_funding_event(event: &EngagementEvent) -> serde_json::Value {
    match event {
        EngagementEvent::FundInbound { source } => {
            serde_json::json!({ "type": "fund_inbound", "source": encode_source(*source) })
        }
        EngagementEvent::ReturnOutbound { destination } => serde_json::json!({
            "type": "return_outbound",
            "destination": match destination {
                WithdrawalDestination::ZeroZk => "zero_zk",
                WithdrawalDestination::External => "external",
            },
        }),
        EngagementEvent::IssueEphemeral { .. } | EngagementEvent::RegisterDurable { .. } => {
            unreachable!("this module only ever persists FundInbound/ReturnOutbound events")
        }
    }
}

fn decode_funding_event(value: &serde_json::Value) -> Option<EngagementEvent> {
    match value.get("type")?.as_str()? {
        "fund_inbound" => Some(EngagementEvent::FundInbound { source: parse_source(value.get("source")?.as_str()?)? }),
        "return_outbound" => {
            let destination = match value.get("destination")?.as_str()? {
                "zero_zk" => WithdrawalDestination::ZeroZk,
                "external" => WithdrawalDestination::External,
                _ => return None,
            };
            Some(EngagementEvent::ReturnOutbound { destination })
        }
        _ => None,
    }
}

/// Reconstructs the single `EngagementState`, starting from
/// `crate::metalex::current_state`'s own `metalex_engagement`-row replay
/// (`Fresh`/`EphemeralIssued`/`DurableBound`) and folding in every
/// persisted `metalex_funding_event` in `seq` order — the identical
/// discipline `crate::metalex::current_state` uses for the engagement
/// rows themselves, so a restart resumes the exact same funded/returned
/// state (AC-007).
pub(crate) fn current_funding_state(db_path: &Path) -> Result<EngagementState, String> {
    let engagement_rows = store::metalex_engagements(db_path).map_err(|e| e.to_string())?;
    let mut state = current_state(&engagement_rows);
    for row in store::metalex_funding_events(db_path).map_err(|e| e.to_string())? {
        let value: serde_json::Value = serde_json::from_str(&row.event_json).map_err(|e| e.to_string())?;
        let event = decode_funding_event(&value).ok_or_else(|| "corrupt metalex_funding_event row".to_string())?;
        state = engagement_step(state, event).0;
    }
    Ok(state)
}

// -- real on-chain provenance checks --------------------------------------

fn transfer_event_topic0() -> B256 {
    keccak256(b"Transfer(address,address,uint256)")
}

fn address_from_topic(topic: Option<&B256>) -> Option<Address> {
    Some(Address::from_slice(&topic?.as_slice()[12..32]))
}

/// Scans every ERC-20 `Transfer` log on `token` from genesis to the
/// chain's current head and asserts: at least one such log has `to ==
/// target` (a judge never answers what it did not observe — zero logs is
/// "could not verify," never "verified clean"), and EVERY log whose `to
/// == target` also has `from == expected_source` (one tainted-source log
/// is enough to refuse the whole claim).
pub(crate) fn assert_inbound_from(client: &HubCustodianRpcClient, token: Address, target: Address, expected_source: Address) -> Result<(), String> {
    let head = client.block_number().map_err(|e| format!("eth_blockNumber: {e}"))?;
    let logs = client
        .get_logs(token, 0, head, Some(&[transfer_event_topic0()]))
        .map_err(|e| format!("eth_getLogs: {e}"))?;
    let mut observed_any = false;
    for log in &logs {
        let to = address_from_topic(log.topics.get(2));
        if to != Some(target) {
            continue;
        }
        observed_any = true;
        let from = address_from_topic(log.topics.get(1));
        if from != Some(expected_source) {
            return Err(format!("inbound transfer to {target} observed from {from:?}, expected {expected_source}"));
        }
    }
    if !observed_any {
        return Err(format!("no inbound Transfer log to {target} observed on {token}"));
    }
    Ok(())
}

/// Scans every ERC-20 `Transfer` log on `token` from genesis to the
/// chain's current head and asserts: at least one such log has `from ==
/// source`, and EVERY log whose `from == source` also has `to == pool`
/// (an outbound return must shield back into the pool, never anywhere
/// else).
fn assert_outbound_to_pool(client: &HubCustodianRpcClient, token: Address, source: Address, pool: Address) -> Result<(), String> {
    let head = client.block_number().map_err(|e| format!("eth_blockNumber: {e}"))?;
    let logs = client
        .get_logs(token, 0, head, Some(&[transfer_event_topic0()]))
        .map_err(|e| format!("eth_getLogs: {e}"))?;
    let mut observed_any = false;
    for log in &logs {
        let from = address_from_topic(log.topics.get(1));
        if from != Some(source) {
            continue;
        }
        observed_any = true;
        let to = address_from_topic(log.topics.get(2));
        if to != Some(pool) {
            return Err(format!("outbound transfer from {source} observed to {to:?}, expected pool {pool}"));
        }
    }
    if !observed_any {
        return Err(format!("no outbound Transfer log from {source} observed on {token}"));
    }
    Ok(())
}

// -- POST /metalex/fund-from-pool -----------------------------------------

#[derive(Deserialize)]
struct FundFromPoolRequest {
    chain_id: u64,
    target_address: String,
    source: String,
}

pub(crate) fn rejected(rejection: &'static str) -> Response {
    json_response(422, &serde_json::json!({ "accepted": false, "rejection": rejection }))
}

/// `POST /metalex/fund-from-pool` (AC-038 inbound half). `hub_custodian`
/// is `None` whenever `--hub-custodian` was never configured, exactly
/// `server::AppState`'s own existing convention — `ArmadaNitroHub`
/// funding is then a hard `502`, never a silently-accepted claim.
pub fn fund_from_pool(db_path: &Path, relay: &RelayShared, hub_custodian: Option<&HubCustodianConfig>, body: &[u8]) -> Response {
    let request: FundFromPoolRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("malformed request: {e}")),
    };
    let target: Address = match request.target_address.parse() {
        Ok(a) => a,
        Err(_) => return bad_request("malformed target_address"),
    };
    let source = match parse_source(&request.source) {
        Some(s) => s,
        None => return bad_request(&format!("unknown source '{}'", request.source)),
    };

    let engagement_rows = match store::metalex_engagements(db_path) {
        Ok(rows) => rows,
        Err(e) => return internal_error(&e.to_string()),
    };
    if !engagement_rows.iter().any(|r| r.address_hex.eq_ignore_ascii_case(&request.target_address)) {
        return rejected("target_not_derived");
    }

    let state = match current_funding_state(db_path) {
        Ok(s) => s,
        Err(e) => return internal_error(&e),
    };
    let accepted_source = match engagement_step(state, EngagementEvent::FundInbound { source }).1 {
        EngagementEffect::Refuse { reason } => return rejected(encode_rejection(reason)),
        EngagementEffect::AcceptInboundFunding { source } => source,
        _ => return internal_error("engagement_step produced an unreachable effect for FundInbound"),
    };

    let evm = match relay.evm_client(request.chain_id) {
        Some(evm) => evm,
        None => return json_response(502, &serde_json::json!({ "error": "NO_RPC_FOR_CHAIN", "code": "NO_RPC_FOR_CHAIN" })),
    };
    let expected_source_address = match accepted_source {
        FundingSource::PrivacyPool => relay.config().pool,
        FundingSource::Relayer => evm.sender,
        FundingSource::ArmadaNitroHub => match hub_custodian {
            Some(hc) => hc.custodian,
            None => {
                return json_response(
                    502,
                    &serde_json::json!({ "error": "NO_HUB_CUSTODIAN_CONFIGURED", "code": "NO_HUB_CUSTODIAN_CONFIGURED" }),
                )
            }
        },
    };
    if assert_inbound_from(&evm.client, relay.config().usdc, target, expected_source_address).is_err() {
        return rejected("provenance_rejected");
    }

    if let Err(e) = store::put_metalex_funding_event(
        db_path,
        &encode_funding_event(&EngagementEvent::FundInbound { source: accepted_source }).to_string(),
    ) {
        return internal_error(&e.to_string());
    }

    json_response(
        200,
        &serde_json::json!({ "accepted": true, "source": encode_source(accepted_source), "address": request.target_address }),
    )
}

// -- POST /metalex/return-to-pool -----------------------------------------

#[derive(Deserialize)]
struct ReturnToPoolRequest {
    chain_id: u64,
    source_address: String,
    destination: String,
}

/// `POST /metalex/return-to-pool` (AC-038 outbound half).
pub fn return_to_pool(db_path: &Path, relay: &RelayShared, body: &[u8]) -> Response {
    let request: ReturnToPoolRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("malformed request: {e}")),
    };
    let source_address: Address = match request.source_address.parse() {
        Ok(a) => a,
        Err(_) => return bad_request("malformed source_address"),
    };

    let engagement_rows = match store::metalex_engagements(db_path) {
        Ok(rows) => rows,
        Err(e) => return internal_error(&e.to_string()),
    };
    if !engagement_rows.iter().any(|r| r.address_hex.eq_ignore_ascii_case(&request.source_address)) {
        return rejected("target_not_derived");
    }

    let destination =
        if request.destination.starts_with(ZERO_ZK_PREFIX) { WithdrawalDestination::ZeroZk } else { WithdrawalDestination::External };

    let state = match current_funding_state(db_path) {
        Ok(s) => s,
        Err(e) => return internal_error(&e),
    };
    match engagement_step(state, EngagementEvent::ReturnOutbound { destination }).1 {
        EngagementEffect::Refuse { reason } => return rejected(encode_rejection(reason)),
        EngagementEffect::SubmitOutboundReturn => {}
        _ => return internal_error("engagement_step produced an unreachable effect for ReturnOutbound"),
    }

    let evm = match relay.evm_client(request.chain_id) {
        Some(evm) => evm,
        None => return json_response(502, &serde_json::json!({ "error": "NO_RPC_FOR_CHAIN", "code": "NO_RPC_FOR_CHAIN" })),
    };
    if assert_outbound_to_pool(&evm.client, relay.config().usdc, source_address, relay.config().pool).is_err() {
        return rejected("provenance_rejected");
    }

    if let Err(e) =
        store::put_metalex_funding_event(db_path, &encode_funding_event(&EngagementEvent::ReturnOutbound { destination }).to_string())
    {
        return internal_error(&e.to_string());
    }

    json_response(200, &serde_json::json!({ "accepted": true, "destination": request.destination }))
}
