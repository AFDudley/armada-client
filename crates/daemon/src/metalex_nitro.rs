//! MetaLeX HubCustodian standing-inventory Nitro-hub funding HTTP route
//! (M7, pebble arc-622d), a module disjoint from `crate::metalex` (M5),
//! `crate::metalex_funding` (M6), and `crate::metalex_cyberraise` (M9) —
//! reuses rather than duplicates every one of them:
//!
//! - `POST /metalex/fund-from-nitro`: steps the SAME single global
//!   `EngagementState` `crate::metalex_funding::current_funding_state`
//!   replays through `core_model::engagement_step`'s
//!   `FundInbound { source: FundingSource::ArmadaNitroHub }` transition
//!   (never a second lifecycle/state machine for the Nitro-hub path —
//!   this is the SAME transition `crate::metalex_funding::fund_from_pool`
//!   already accepts for a PASSIVELY-observed inbound transfer; this
//!   route instead ACTIVELY triggers that transfer), then:
//!   1. **Co-signed channel update** (AC-031): verifies a REAL off-chain
//!      `ArmadaNitroAdjudicator` channel update — a FROST-signed
//!      `GroupSignature(commitmentX, commitmentY, z)`, ABI-encoded as the
//!      96-byte blob Charter `HubCustodianSol.isValidSignature` decodes
//!      (`abi.decode(signature, (GroupSignature))`), over
//!      `armada_crypto::deposit_binding(channel_id, amount)` — through
//!      `crate::hub_custodian_rpc::HubCustodianRpcClient::
//!      verify_custodian_signature`, the IDENTICAL EIP-1271 verifier
//!      `crate::channels::HubCustodianChannel`'s own settlement path
//!      uses, gated on `AllocationType::Shield` (the real contract-layer
//!      "this allocation is a SHIELD settlement" ordinal).
//!   2. **Standing-inventory payout**: a REAL FROST-signed
//!      `HubCustodian.execute(usdc, 0, transfer(target, amount),
//!      signature)` via `crate::hub_custodian_rpc::HubCustodianRpcClient::
//!      execute` — the SAME method `crate::routes::hub_custodian_execute`
//!      calls, never a second ABI encoder for `execute`.
//!   3. **AC-038 provenance** (reused verbatim): once the payout receipt
//!      mines, `crate::metalex_funding::assert_inbound_from` confirms the
//!      resulting ERC-20 `Transfer` log lands at the target EXCLUSIVELY
//!      from the configured custodian — the identical scanner
//!      `POST /metalex/fund-from-pool`'s own `ArmadaNitroHub` source
//!      already uses, never a second provenance implementation.
//!
//! Only once every one of those steps succeeds is the funding event
//! persisted (`store::put_metalex_funding_event`, the SAME
//! `metalex_funding_event` table/replay `current_funding_state` reads) —
//! an unverifiable channel update, a reverted payout, or an
//! unconfirmed/tainted provenance log never leaves a `Funded` row behind
//! for a chain state the daemon never actually observed.

use std::path::Path;

use serde::{Deserialize, Serialize};

use armada_crypto::{deposit_binding, hex, Address, GroupSignature, B256, U256};
use core_model::{engagement_step, EngagementEffect, EngagementEvent, FundingSource};

use crate::channels::{AllocationType, Eip1271Rejection, EIP1271_MAGIC_VALUE};
use crate::http::Response;
use crate::metalex::{bad_request, encode_rejection, internal_error, json_response};
use crate::metalex_funding::{assert_inbound_from, current_funding_state, encode_funding_event, rejected};
use crate::relay::RelayShared;
use crate::server::HubCustodianConfig;
use crate::store;

fn decode_b256(field: &str, hex_str: &str) -> Result<B256, String> {
    hex_str.parse::<B256>().map_err(|e| format!("malformed {field}: {e}"))
}

fn decode_u256(field: &str, hex_str: &str) -> Result<U256, String> {
    hex_str.parse::<U256>().map_err(|e| format!("malformed {field}: {e}"))
}

/// A real 96-byte ABI-encoded FROST `GroupSignature(commitmentX,
/// commitmentY, z)` — `armada_crypto::hub_custodian_abi::
/// encode_group_signature`'s own output shape, the exact payload the real
/// deployed Charter `HubCustodianSol.isValidSignature(bytes32,bytes)`
/// `abi.decode`s as `(GroupSignature)`. Pebble arc-b15 deleted this Rust
/// workspace's own `DelegateKey` ECDSA signer: HubCustodian authorization
/// here is FROST-only, so a legacy 65-byte `(r, s, v)` blob is refused
/// exactly like any other malformed length, never silently accepted.
fn decode_frost_signature_96(field: &str, hex_str: &str) -> Result<Vec<u8>, String> {
    let stripped = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    let bytes = hex::decode(stripped).map_err(|e| format!("malformed {field}: {e}"))?;
    if bytes.len() != 96 {
        return Err(format!("{field} must encode exactly 96 bytes"));
    }
    Ok(bytes)
}

fn channel_id_bytes(digest: B256) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_slice());
    out
}

/// Maps `crate::channels::Eip1271Rejection` to a distinct, typed
/// `rejection` token — mirrors `crate::metalex::encode_rejection`'s own
/// one-variant-per-reason discipline, never a single free-text reason
/// field collapsing "wrong digest" and "wrong allocation type" into one
/// fact.
fn channel_update_rejection(e: Eip1271Rejection) -> &'static str {
    match e {
        Eip1271Rejection::WrongSelector => "channel_update_wrong_selector",
        Eip1271Rejection::WrongBinding => "channel_update_wrong_binding",
        Eip1271Rejection::WrongAllocationType => "channel_update_wrong_allocation_type",
        Eip1271Rejection::UnknownCustodian => "channel_update_unknown_custodian",
        Eip1271Rejection::OnChainRejected => "channel_update_on_chain_rejected",
        Eip1271Rejection::Rpc(_) => "channel_update_rpc_error",
    }
}

/// Minimal standalone ERC-20 `transfer(address,uint256)` encoder
/// (`0xa9059cbb`) — `HubCustodian.execute`'s `data` payload for the
/// standing-inventory payout. No existing module in this crate encodes a
/// plain ERC-20 `transfer` (every other MetaLeX route only ever READS a
/// `Transfer` log via `assert_inbound_from`/`assert_outbound_to_pool`,
/// never constructs one), so this is new code, not a second copy of an
/// existing encoder.
fn encode_erc20_transfer(to: Address, amount: U256) -> Vec<u8> {
    let mut data = Vec::with_capacity(4 + 64);
    data.extend_from_slice(&[0xa9, 0x05, 0x9c, 0xbb]);
    data.extend_from_slice(&[0u8; 12]);
    data.extend_from_slice(to.as_slice());
    data.extend_from_slice(&amount.to_be_bytes::<32>());
    data
}

#[derive(Deserialize)]
struct FundFromNitroRequest {
    chain_id: u64,
    target_address: String,
    channel_id_hex: String,
    amount_hex: String,
    channel_update_digest_hex: String,
    channel_update_signature_hex: String,
    execute_signature_commitment_x_hex: String,
    execute_signature_commitment_y_hex: String,
    execute_signature_z_hex: String,
}

#[derive(Serialize)]
struct FundFromNitroWire {
    accepted: bool,
    address: String,
    channel_update_verified: bool,
    payout_status: bool,
    nonce_hex: Option<String>,
}

/// `POST /metalex/fund-from-nitro` (M7, AC-031/AC-038). See this module's
/// own doc comment for the full 3-step pipeline. `hub_custodian` is
/// `None` whenever `--hub-custodian` was never configured — a hard
/// `502`, never a silently-accepted claim
/// (`crate::metalex_funding::fund_from_pool`'s own existing convention
/// for the SAME `ArmadaNitroHub` source).
pub fn fund_from_nitro(
    db_path: &Path,
    relay: &RelayShared,
    hub_custodian: Option<&HubCustodianConfig>,
    body: &[u8],
) -> Response {
    let request: FundFromNitroRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("malformed request: {e}")),
    };
    let target: Address = match request.target_address.parse() {
        Ok(a) => a,
        Err(_) => return bad_request("malformed target_address"),
    };
    let channel_id = match decode_b256("channel_id_hex", &request.channel_id_hex) {
        Ok(b) => channel_id_bytes(b),
        Err(e) => return bad_request(&e),
    };
    let amount = match decode_u256("amount_hex", &request.amount_hex) {
        Ok(a) => a,
        Err(e) => return bad_request(&e),
    };
    let claimed_digest = match decode_b256("channel_update_digest_hex", &request.channel_update_digest_hex) {
        Ok(b) => b,
        Err(e) => return bad_request(&e),
    };
    let channel_update_signature =
        match decode_frost_signature_96("channel_update_signature_hex", &request.channel_update_signature_hex) {
            Ok(b) => b,
            Err(e) => return bad_request(&e),
        };
    let commitment_x = match decode_u256("execute_signature_commitment_x_hex", &request.execute_signature_commitment_x_hex) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    let commitment_y = match decode_u256("execute_signature_commitment_y_hex", &request.execute_signature_commitment_y_hex) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    let z = match decode_u256("execute_signature_z_hex", &request.execute_signature_z_hex) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    let execute_signature = GroupSignature { commitment_x, commitment_y, z };

    // AC-038's "derived clean address" half, checked BEFORE any chain
    // read or custodian verification — `fund_from_pool`'s own ordering.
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
    let accepted_source = match engagement_step(state, EngagementEvent::FundInbound { source: FundingSource::ArmadaNitroHub }).1
    {
        EngagementEffect::Refuse { reason } => return rejected(encode_rejection(reason)),
        EngagementEffect::AcceptInboundFunding { source } => source,
        _ => return internal_error("engagement_step produced an unreachable effect for FundInbound"),
    };

    let hub_custodian = match hub_custodian {
        Some(hc) => hc,
        None => {
            return json_response(
                502,
                &serde_json::json!({ "error": "NO_HUB_CUSTODIAN_CONFIGURED", "code": "NO_HUB_CUSTODIAN_CONFIGURED" }),
            )
        }
    };
    let evm = match relay.evm_client(request.chain_id) {
        Some(evm) => evm,
        None => return json_response(502, &serde_json::json!({ "error": "NO_RPC_FOR_CHAIN", "code": "NO_RPC_FOR_CHAIN" })),
    };

    // Step 1: the co-signed off-chain channel update (AC-031) — the SAME
    // EIP-1271 verifier `crate::channels::HubCustodianChannel`'s own
    // settlement path uses, gated on `AllocationType::Shield`.
    let expected_digest = deposit_binding(channel_id, amount);
    if let Err(e) = hub_custodian.client.verify_custodian_signature(
        hub_custodian.custodian,
        EIP1271_MAGIC_VALUE,
        claimed_digest,
        expected_digest,
        AllocationType::Shield,
        &channel_update_signature,
    ) {
        return rejected(channel_update_rejection(e));
    }

    // Step 2: the real FROST-signed standing-inventory payout.
    let transfer_calldata = encode_erc20_transfer(target, amount);
    let receipt = match hub_custodian.client.execute(
        evm.sender,
        hub_custodian.custodian,
        relay.config().usdc,
        U256::ZERO,
        &transfer_calldata,
        execute_signature,
    ) {
        Ok(r) => r,
        Err(e) => return json_response(502, &serde_json::json!({ "error": e.to_string(), "code": "RPC_ERROR" })),
    };
    if !receipt.status {
        return json_response(
            502,
            &serde_json::json!({ "error": "hub custodian payout reverted", "code": "HUB_PAYOUT_REVERTED" }),
        );
    }

    // Step 3: AC-038 provenance, reused verbatim — the resulting
    // `Transfer` log must land at `target` EXCLUSIVELY from the
    // configured custodian.
    if assert_inbound_from(&evm.client, relay.config().usdc, target, hub_custodian.custodian).is_err() {
        return rejected("provenance_rejected");
    }

    if let Err(e) = store::put_metalex_funding_event(
        db_path,
        &encode_funding_event(&EngagementEvent::FundInbound { source: accepted_source }).to_string(),
    ) {
        return internal_error(&e.to_string());
    }

    // A best-effort post-funding status field — the funding event above
    // is ALREADY durably persisted by this point (AC-007), so a transient
    // nonce-lookup failure here must never fail the whole response; it
    // must also never silently coerce into a fabricated `"0x0"`-shaped
    // default that looks like a real nonce. `None` (never
    // `unwrap_or_default`) is the honest "could not read it" value.
    let nonce_hex = hub_custodian.client.nonce(hub_custodian.custodian).ok().map(|v| format!("0x{v:x}"));

    json_response(
        200,
        &FundFromNitroWire {
            accepted: true,
            address: request.target_address,
            channel_update_verified: true,
            payout_status: receipt.status,
            nonce_hex,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn erc20_transfer_selector_matches_the_real_keccak256_function_selector() {
        // Ground truth: `cast sig "transfer(address,uint256)"`.
        let data = encode_erc20_transfer(Address::from([0x11; 20]), U256::from(42u64));
        assert_eq!(&data[..4], &[0xa9, 0x05, 0x9c, 0xbb]);
        assert_eq!(data.len(), 4 + 32 + 32);
        assert_eq!(&data[4..16], &[0u8; 12]);
        assert_eq!(&data[16..36], &[0x11; 20]);
        assert_eq!(U256::from_be_slice(&data[36..68]), U256::from(42u64));
    }

    #[test]
    fn channel_update_rejection_is_a_distinct_token_per_variant() {
        let variants = [
            Eip1271Rejection::WrongSelector,
            Eip1271Rejection::WrongBinding,
            Eip1271Rejection::WrongAllocationType,
            Eip1271Rejection::UnknownCustodian,
            Eip1271Rejection::OnChainRejected,
            Eip1271Rejection::Rpc("x".to_string()),
        ];
        let mut tokens: Vec<&'static str> = variants.into_iter().map(channel_update_rejection).collect();
        tokens.sort_unstable();
        tokens.dedup();
        assert_eq!(tokens.len(), 6, "every Eip1271Rejection variant must map to its own distinct token");
    }
}
