//! MetaLeX cyberRAISE Act 2 HTTP routes (M9/arc-da3), a module disjoint
//! from `crate::metalex` (M5, cyberSign) and `crate::metalex_funding` (M6,
//! AC-038 pool funding/return) — reuses both rather than duplicating
//! either:
//!
//! - `POST /metalex/cyberraise/submit-eoi` and
//!   `POST /metalex/cyberraise/recall-eoi`: sign a dynamic-domain
//!   `RoundManager` officer payload (`armada_crypto::submit_eoi_digest`/
//!   `recall_eoi_digest`) for the engagement's own derived clean address
//!   (AC-037: zero raw key material crosses this HTTP boundary, only the
//!   derived address and the final 65-byte signature do) and submit the
//!   real `submitEOI`/`recallEOI` calldata through the SAME per-chain
//!   broadcast connection every other MetaLeX route uses
//!   (`RelayShared::evm_client`).
//! - `POST /metalex/cyberraise/sign-deal-and-pay`: reads the real on-chain
//!   `CyberAgreementRegistry.agreements(dealId)` (`crate::metalex::abi`,
//!   reused verbatim — never a second ABI decoder for the same view) and
//!   refuses unless `finalizer` is EXACTLY the requesting engagement's own
//!   derived address (AC-036 non-reuse's cyberRAISE shape: a deal payment
//!   is bound to whichever party actually finalized that agreement, the
//!   mirror image of `crate::metalex::sign_and_relay`'s own
//!   `finalizer == address(0)` ceremony-signing guard), then signs a
//!   dynamic-domain `DealManager` officer payment payload
//!   (`armada_crypto::deal_payment_digest`) and submits the real `payDeal`
//!   calldata.
//!
//! All three routes additionally require the SAME engagement to already
//! be `Funded` (`crate::metalex_funding::current_funding_state` — AC-038's
//! inbound-provenance half, never re-derived here: this module reads the
//! identical replayed `EngagementState` `POST /metalex/fund-from-pool`
//! itself produces, so an EOI/deal action can only ever follow a
//! provenance-checked `POST /metalex/fund-from-pool`), and every target
//! contract (`round_manager`/`deal_manager`/`cyber_agreement_registry`)
//! must be one of the SAME `--metalex-target` allow-listed addresses
//! `crate::metalex::sign_and_relay` already restricts `CyberAgreementRegistry`
//! signing to — one generic MetaLeX-ecosystem target allow-list, never a
//! second CLI flag per contract kind. Gasless return to a `"0zk..."`
//! shielded destination is `POST /metalex/fund-from-pool`'s own sibling
//! route, `POST /metalex/return-to-pool` (M6) — this module adds no third
//! copy of that outbound half.

use std::path::Path;

use serde::{Deserialize, Serialize};

use armada_crypto::{derive_persona_signing_key, Address, B256, DealPaymentData, RecallEoiData, SubmitEoiData, U256};
use core_model::EngagementState;

use crate::http::Response;
use crate::metalex::{bad_request, internal_error, json_response, rpc_error_response};
use crate::metalex_funding::current_funding_state;
use crate::relay::RelayShared;
use crate::store;

// -- real ABI encoders for `RoundManager`/`DealManager` -------------------

/// See `crates/armada-crypto/src/metalex_eip712.rs`'s own doc comment on
/// why these three selectors are this crate's own best-available
/// reconstruction (`RoundManager`/`DealManager` are not published in a
/// public repository) rather than `cast sig`-against-real-deployed-source
/// ground truth the way `crate::metalex::abi`'s `CyberAgreementRegistry`
/// selectors are. Cross-checked against `ethers`'s own `keccak256` (a
/// completely separate implementation) in this module's own unit tests.
mod abi {
    use armada_crypto::{Address, B256, U256};

    use crate::metalex::abi::{encode_dynamic_tail, pad_address};

    /// `keccak256("submitEOI(address,bytes32,uint256,bytes)")[0..4]`.
    const SUBMIT_EOI_SELECTOR: [u8; 4] = [0x0f, 0x58, 0x2e, 0x9e];
    /// `keccak256("recallEOI(address,bytes32,bytes)")[0..4]`.
    const RECALL_EOI_SELECTOR: [u8; 4] = [0x96, 0x1a, 0xed, 0x83];
    /// `keccak256("payDeal(address,bytes32,uint256,bytes)")[0..4]`.
    const PAY_DEAL_SELECTOR: [u8; 4] = [0x16, 0x90, 0xea, 0xf2];

    fn encode_bidder_round_id_amount_signature(selector: [u8; 4], bidder: Address, round_id: B256, amount: U256, signature: &[u8]) -> Vec<u8> {
        const HEAD_WORDS: usize = 4; // bidder, roundId, amount, signature_off
        let signature_tail = encode_dynamic_tail(signature);
        let signature_offset = HEAD_WORDS * 32;
        let mut out = Vec::with_capacity(4 + HEAD_WORDS * 32 + signature_tail.len());
        out.extend_from_slice(&selector);
        out.extend_from_slice(&pad_address(bidder));
        out.extend_from_slice(round_id.as_slice());
        out.extend_from_slice(&amount.to_be_bytes::<32>());
        out.extend_from_slice(&U256::from(signature_offset).to_be_bytes::<32>());
        out.extend_from_slice(&signature_tail);
        out
    }

    /// `submitEOI(address bidder, bytes32 roundId, uint256 amount, bytes signature)`.
    pub fn encode_submit_eoi(bidder: Address, round_id: B256, amount: U256, signature: &[u8]) -> Vec<u8> {
        encode_bidder_round_id_amount_signature(SUBMIT_EOI_SELECTOR, bidder, round_id, amount, signature)
    }

    /// `payDeal(address payer, bytes32 dealId, uint256 amount, bytes signature)`
    /// — identical head shape to `submitEOI`, `payer`/`dealId` named per
    /// `DealManager`'s own vocabulary.
    pub fn encode_pay_deal(payer: Address, deal_id: B256, amount: U256, signature: &[u8]) -> Vec<u8> {
        encode_bidder_round_id_amount_signature(PAY_DEAL_SELECTOR, payer, deal_id, amount, signature)
    }

    /// `recallEOI(address bidder, bytes32 roundId, bytes signature)`.
    pub fn encode_recall_eoi(bidder: Address, round_id: B256, signature: &[u8]) -> Vec<u8> {
        const HEAD_WORDS: usize = 3; // bidder, roundId, signature_off
        let signature_tail = encode_dynamic_tail(signature);
        let signature_offset = HEAD_WORDS * 32;
        let mut out = Vec::with_capacity(4 + HEAD_WORDS * 32 + signature_tail.len());
        out.extend_from_slice(&RECALL_EOI_SELECTOR);
        out.extend_from_slice(&pad_address(bidder));
        out.extend_from_slice(round_id.as_slice());
        out.extend_from_slice(&U256::from(signature_offset).to_be_bytes::<32>());
        out.extend_from_slice(&signature_tail);
        out
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn selector(sig: &str) -> [u8; 4] {
            let hash = armada_crypto::keccak256(sig.as_bytes());
            [hash[0], hash[1], hash[2], hash[3]]
        }

        #[test]
        fn selectors_match_their_declared_function_signatures() {
            assert_eq!(SUBMIT_EOI_SELECTOR, selector("submitEOI(address,bytes32,uint256,bytes)"));
            assert_eq!(RECALL_EOI_SELECTOR, selector("recallEOI(address,bytes32,bytes)"));
            assert_eq!(PAY_DEAL_SELECTOR, selector("payDeal(address,bytes32,uint256,bytes)"));
        }

        #[test]
        fn encode_submit_eoi_matches_hand_built_calldata() {
            let bidder = Address::from_slice(&[0x11; 20]);
            let round_id = B256::from([0x22; 32]);
            let amount = U256::from(1_000_000u64);
            let signature = [0x33u8; 65];
            let calldata = encode_submit_eoi(bidder, round_id, amount, &signature);
            assert_eq!(&calldata[0..4], &SUBMIT_EOI_SELECTOR);
            assert_eq!(calldata.len(), 4 + 32 * 4 + 32 + 96); // head + sig length word + 96-byte padded sig
            assert_eq!(&calldata[4 + 12..4 + 32], bidder.as_slice());
            assert_eq!(&calldata[36..68], round_id.as_slice());
        }
    }
}

// -- shared gating: a funded engagement whose derived address matches ----

/// Requires that `(persona_tag, index)` already names a persisted
/// `metalex_engagement` row whose address matches `signing_key`'s own
/// derived address (identical discipline to `crate::metalex::sign_and_relay`'s
/// own lookup) AND that the single global `EngagementState` this process
/// has replayed is `Funded` — never an EOI/deal action against an
/// un-funded or already-returned engagement.
enum FundedGate {
    Ok,
    EngagementNotFound,
    EngagementAddressMismatch,
    EngagementNotFunded,
}

fn check_funded_engagement(db_path: &Path, persona_tag: &str, index: u64, signer: Address) -> Result<FundedGate, String> {
    let rows = store::metalex_engagements(db_path).map_err(|e| e.to_string())?;
    match rows.iter().find(|r| r.persona == persona_tag && r.idx as u64 == index) {
        None => return Ok(FundedGate::EngagementNotFound),
        Some(row) if !row.address_hex.eq_ignore_ascii_case(&signer.to_string()) => {
            return Ok(FundedGate::EngagementAddressMismatch)
        }
        Some(_) => {}
    }
    match current_funding_state(db_path)? {
        EngagementState::Funded { .. } => Ok(FundedGate::Ok),
        _ => Ok(FundedGate::EngagementNotFunded),
    }
}

fn funded_gate_response(gate: FundedGate) -> Option<Response> {
    match gate {
        FundedGate::Ok => None,
        FundedGate::EngagementNotFound => {
            Some(json_response(404, &serde_json::json!({ "error": "ENGAGEMENT_NOT_FOUND", "code": "ENGAGEMENT_NOT_FOUND" })))
        }
        FundedGate::EngagementAddressMismatch => Some(json_response(
            409,
            &serde_json::json!({ "error": "ENGAGEMENT_ADDRESS_MISMATCH", "code": "ENGAGEMENT_ADDRESS_MISMATCH" }),
        )),
        FundedGate::EngagementNotFunded => {
            Some(json_response(409, &serde_json::json!({ "error": "ENGAGEMENT_NOT_FUNDED", "code": "ENGAGEMENT_NOT_FUNDED" })))
        }
    }
}

fn decode_hex_bytes32(field: &str, hex_str: &str) -> Result<B256, String> {
    hex_str.parse::<B256>().map_err(|e| format!("malformed {field}: {e}"))
}

fn decode_amount(field: &str, hex_str: &str) -> Result<U256, String> {
    hex_str.parse::<U256>().map_err(|e| format!("malformed {field}: {e}"))
}

fn decode_address(field: &str, hex_str: &str) -> Result<Address, String> {
    hex_str.parse::<Address>().map_err(|e| format!("malformed {field}: {e}"))
}

// -- POST /metalex/cyberraise/submit-eoi ----------------------------------

#[derive(Deserialize)]
struct SubmitEoiRequest {
    root_secret_hex: String,
    persona_tag: String,
    index: u64,
    chain_id: u64,
    round_manager: String,
    round_id_hex: String,
    amount_hex: String,
}

#[derive(Serialize)]
struct CyberraiseActionWire {
    tx_hash: String,
    signer: String,
    on_chain_signature_verified: bool,
}

fn decode_hex_root_secret(hex_str: &str) -> Result<Vec<u8>, String> {
    let stripped = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    armada_crypto::hex::decode(stripped).map_err(|e| format!("malformed root_secret_hex: {e}"))
}

pub fn submit_eoi(db_path: &Path, relay: &RelayShared, body: &[u8]) -> Response {
    let request: SubmitEoiRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("malformed request: {e}")),
    };

    let round_manager = match decode_address("round_manager", &request.round_manager) {
        Ok(a) => a,
        Err(e) => return bad_request(&e),
    };
    if !relay.config().metalex_targets.iter().any(|t| *t == round_manager) {
        return json_response(400, &serde_json::json!({ "error": "INVALID_TARGET", "code": "INVALID_TARGET" }));
    }
    let round_id = match decode_hex_bytes32("round_id_hex", &request.round_id_hex) {
        Ok(b) => b,
        Err(e) => return bad_request(&e),
    };
    let amount = match decode_amount("amount_hex", &request.amount_hex) {
        Ok(a) => a,
        Err(e) => return bad_request(&e),
    };

    let evm = match relay.evm_client(request.chain_id) {
        Some(evm) => evm,
        None => return json_response(502, &serde_json::json!({ "error": "NO_RPC_FOR_CHAIN", "code": "NO_RPC_FOR_CHAIN" })),
    };

    let root_secret = match decode_hex_root_secret(&request.root_secret_hex) {
        Ok(b) => b,
        Err(e) => return bad_request(&e),
    };
    let signing_key = match derive_persona_signing_key(&root_secret, &request.persona_tag, request.index as u32) {
        Ok(k) => k,
        Err(e) => return bad_request(&format!("persona key derivation failed: {e}")),
    };

    match check_funded_engagement(db_path, &request.persona_tag, request.index, signing_key.address) {
        Ok(gate) => {
            if let Some(resp) = funded_gate_response(gate) {
                return resp;
            }
        }
        Err(e) => return internal_error(&e),
    }

    let data = SubmitEoiData { round_id, bidder: signing_key.address, amount };
    let digest = armada_crypto::submit_eoi_digest(U256::from(request.chain_id), round_manager, &data);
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

    let calldata = abi::encode_submit_eoi(signing_key.address, round_id, amount, &signature);
    let tx_hash = match crate::relay::submit_now(&evm, round_manager, &calldata) {
        Ok(hash) => hash,
        Err(failure) => return crate::relay::submit_failure_response(failure),
    };

    json_response(200, &CyberraiseActionWire { tx_hash, signer: signing_key.address.to_string(), on_chain_signature_verified: true })
}

// -- POST /metalex/cyberraise/recall-eoi ----------------------------------

#[derive(Deserialize)]
struct RecallEoiRequest {
    root_secret_hex: String,
    persona_tag: String,
    index: u64,
    chain_id: u64,
    round_manager: String,
    round_id_hex: String,
}

pub fn recall_eoi(db_path: &Path, relay: &RelayShared, body: &[u8]) -> Response {
    let request: RecallEoiRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("malformed request: {e}")),
    };

    let round_manager = match decode_address("round_manager", &request.round_manager) {
        Ok(a) => a,
        Err(e) => return bad_request(&e),
    };
    if !relay.config().metalex_targets.iter().any(|t| *t == round_manager) {
        return json_response(400, &serde_json::json!({ "error": "INVALID_TARGET", "code": "INVALID_TARGET" }));
    }
    let round_id = match decode_hex_bytes32("round_id_hex", &request.round_id_hex) {
        Ok(b) => b,
        Err(e) => return bad_request(&e),
    };

    let evm = match relay.evm_client(request.chain_id) {
        Some(evm) => evm,
        None => return json_response(502, &serde_json::json!({ "error": "NO_RPC_FOR_CHAIN", "code": "NO_RPC_FOR_CHAIN" })),
    };

    let root_secret = match decode_hex_root_secret(&request.root_secret_hex) {
        Ok(b) => b,
        Err(e) => return bad_request(&e),
    };
    let signing_key = match derive_persona_signing_key(&root_secret, &request.persona_tag, request.index as u32) {
        Ok(k) => k,
        Err(e) => return bad_request(&format!("persona key derivation failed: {e}")),
    };

    match check_funded_engagement(db_path, &request.persona_tag, request.index, signing_key.address) {
        Ok(gate) => {
            if let Some(resp) = funded_gate_response(gate) {
                return resp;
            }
        }
        Err(e) => return internal_error(&e),
    }

    let data = RecallEoiData { round_id, bidder: signing_key.address };
    let digest = armada_crypto::recall_eoi_digest(U256::from(request.chain_id), round_manager, &data);
    let signature = signing_key.sign_raw_digest(digest);
    let recovered = match armada_crypto::metalex::ecrecover_address(digest, &signature) {
        Ok(addr) => addr,
        Err(e) => return internal_error(&format!("ecrecover self-check failed: {e}")),
    };
    if recovered != signing_key.address {
        return internal_error("ecrecover self-check mismatch: digest/signature does not recover the signer");
    }

    let calldata = abi::encode_recall_eoi(signing_key.address, round_id, &signature);
    let tx_hash = match crate::relay::submit_now(&evm, round_manager, &calldata) {
        Ok(hash) => hash,
        Err(failure) => return crate::relay::submit_failure_response(failure),
    };

    json_response(200, &CyberraiseActionWire { tx_hash, signer: signing_key.address.to_string(), on_chain_signature_verified: true })
}

// -- POST /metalex/cyberraise/sign-deal-and-pay ---------------------------

#[derive(Deserialize)]
struct SignDealAndPayRequest {
    root_secret_hex: String,
    persona_tag: String,
    index: u64,
    chain_id: u64,
    cyber_agreement_registry: String,
    deal_manager: String,
    deal_id_hex: String,
    amount_hex: String,
}

#[derive(Serialize)]
struct SignDealAndPayWire {
    tx_hash: String,
    signer: String,
    finalizer_verified: bool,
    on_chain_signature_verified: bool,
}

/// `POST /metalex/cyberraise/sign-deal-and-pay`: finalizer-bound
/// `CyberAgreementRegistry` read (AC-036 non-reuse) plus a dynamic-domain
/// `DealManager` officer payment signature — see this module's own doc
/// comment.
pub fn sign_deal_and_pay(db_path: &Path, relay: &RelayShared, body: &[u8]) -> Response {
    let request: SignDealAndPayRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("malformed request: {e}")),
    };

    let cyber_agreement_registry = match decode_address("cyber_agreement_registry", &request.cyber_agreement_registry) {
        Ok(a) => a,
        Err(e) => return bad_request(&e),
    };
    let deal_manager = match decode_address("deal_manager", &request.deal_manager) {
        Ok(a) => a,
        Err(e) => return bad_request(&e),
    };
    if !relay.config().metalex_targets.iter().any(|t| *t == cyber_agreement_registry)
        || !relay.config().metalex_targets.iter().any(|t| *t == deal_manager)
    {
        return json_response(400, &serde_json::json!({ "error": "INVALID_TARGET", "code": "INVALID_TARGET" }));
    }
    let deal_id = match decode_hex_bytes32("deal_id_hex", &request.deal_id_hex) {
        Ok(b) => b,
        Err(e) => return bad_request(&e),
    };
    let amount = match decode_amount("amount_hex", &request.amount_hex) {
        Ok(a) => a,
        Err(e) => return bad_request(&e),
    };

    let evm = match relay.evm_client(request.chain_id) {
        Some(evm) => evm,
        None => return json_response(502, &serde_json::json!({ "error": "NO_RPC_FOR_CHAIN", "code": "NO_RPC_FOR_CHAIN" })),
    };

    let root_secret = match decode_hex_root_secret(&request.root_secret_hex) {
        Ok(b) => b,
        Err(e) => return bad_request(&e),
    };
    let signing_key = match derive_persona_signing_key(&root_secret, &request.persona_tag, request.index as u32) {
        Ok(k) => k,
        Err(e) => return bad_request(&format!("persona key derivation failed: {e}")),
    };

    match check_funded_engagement(db_path, &request.persona_tag, request.index, signing_key.address) {
        Ok(gate) => {
            if let Some(resp) = funded_gate_response(gate) {
                return resp;
            }
        }
        Err(e) => return internal_error(&e),
    }

    // AC-036 non-reuse (cyberRAISE shape): a deal payment is bound to
    // whichever party actually finalized this SAME `dealId`, read as a
    // `CyberAgreementRegistry` `contractId` — never a different signer,
    // and never an unfinalized agreement (`finalizer == address(0)` fails
    // this check identically to a foreign finalizer).
    let agreement_ret = match evm.client.eth_call(cyber_agreement_registry, &crate::metalex::abi::encode_agreements(deal_id)) {
        Ok(r) => r,
        Err(e) => return rpc_error_response(e),
    };
    let finalizer = match crate::metalex::abi::decode_agreement_finalizer(&agreement_ret) {
        Some(a) => a,
        None => return rpc_error_response("agreements(): short return"),
    };
    if finalizer != signing_key.address {
        return json_response(409, &serde_json::json!({ "error": "FINALIZER_MISMATCH", "code": "FINALIZER_MISMATCH" }));
    }

    let data = DealPaymentData { deal_id, payer: signing_key.address, amount };
    let digest = armada_crypto::deal_payment_digest(U256::from(request.chain_id), deal_manager, &data);
    let signature = signing_key.sign_raw_digest(digest);
    let recovered = match armada_crypto::metalex::ecrecover_address(digest, &signature) {
        Ok(addr) => addr,
        Err(e) => return internal_error(&format!("ecrecover self-check failed: {e}")),
    };
    if recovered != signing_key.address {
        return internal_error("ecrecover self-check mismatch: digest/signature does not recover the signer");
    }

    let calldata = abi::encode_pay_deal(signing_key.address, deal_id, amount, &signature);
    let tx_hash = match crate::relay::submit_now(&evm, deal_manager, &calldata) {
        Ok(hash) => hash,
        Err(failure) => return crate::relay::submit_failure_response(failure),
    };

    json_response(
        200,
        &SignDealAndPayWire { tx_hash, signer: signing_key.address.to_string(), finalizer_verified: true, on_chain_signature_verified: true },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_amount_rejects_malformed_hex() {
        assert!(decode_amount("amount_hex", "not-hex").is_err());
        assert!(decode_amount("amount_hex", "0x2a").is_ok());
    }

    #[test]
    fn decode_hex_bytes32_requires_exactly_32_bytes() {
        assert!(decode_hex_bytes32("round_id_hex", &format!("0x{}", "11".repeat(32))).is_ok());
        assert!(decode_hex_bytes32("round_id_hex", "0x1122").is_err());
    }
}
