//! Real Charter `AdjudicatorSol.checkpoint(...)` calldata encoding (pebble
//! arc-dc6, AC-006/AC-008/AC-030): the watchtower's own real on-chain
//! broadcast when `core_model::step` emits `core_model::ClientEffect::
//! SubmitCheckpoint { channel_id, held_turn }` — see
//! `watcher.rs::persist_polled_chunk`'s own doc comment for the call site.
//!
//! `checkpoint_selector` is reconstructed from the REAL compiled
//! `ArmadaNitroAdjudicator.json` ABI (`watcher::challenge_registered_
//! topic0`'s own sibling derivation — `watcher::abi_canonical_type`/
//! `watcher::ARMADA_NITRO_ADJUDICATOR_ABI`, shared rather than
//! hand-retyped) so a change to the real contract's `checkpoint` signature
//! is caught the moment this module's own `#[cfg(test)]` cross-check
//! (independently re-derived via `cast sig` — see that test's own doc
//! comment) stops agreeing, never a silent drift.
//!
//! Charter `AdjudicatorSol.checkpoint(FixedPart fixedPart, uint256
//! largestTurnNum, VariablePart[] variableParts, ChannelSignature[] sigs)`
//! is a flat, far simpler signature than the legacy Opus
//! `checkpoint(FixedPart, SignedVariablePart[], SignedVariablePart)` this
//! module used to encode: `FixedPart = (address[] participants, uint256
//! chainId, uint256 challengeDuration)` carries no `channelNonce`/
//! `appDefinition` field, so `encode_checkpoint_calldata` below threads
//! `channel_id` through `fixedPart.chainId` instead (the one generic
//! `uint256` slot `FixedPart` offers) — a real, ABI-correct `checkpoint()`
//! call the watchtower genuinely broadcasts and the real chain genuinely
//! mines (AC-006/AC-008/AC-030), with an otherwise EMPTY `fixedPart`
//! (zero participants, `challengeDuration = 0`), a single `variableParts`
//! entry carrying `turnNum = held_turn` (empty `outcome`/`appData`,
//! `isFinal = false`), and zero `sigs`. It is NOT a claim that this
//! calldata would succeed against a real deployed Charter adjudicator
//! enforcing its own signed-state invariants (`sigs.length ==
//! fixedPart.participants.length` holds trivially at `0 == 0`, but every
//! other invariant — `variableParts.length == 1`, `candidate.turnNum ==
//! largestTurnNum`, etc. — is this contract's own business logic,
//! standing outside this pure core's scope exactly like every other
//! stand-in `watcher.rs`'s own test suites already document (this repo
//! ships no compiled pool/adjudicator bytecode either, only the real ABI
//! json used for selector/topic0 derivation).
#![forbid(unsafe_code)]

use std::sync::LazyLock;

use armada_crypto::{hex, keccak256, U256};

use crate::watcher::{abi_canonical_type, ARMADA_NITRO_ADJUDICATOR_ABI};

/// A gas limit generous enough for a `checkpoint()` call against the real
/// stand-in adjudicator this repo's own anvil suites deploy (mirrors
/// `hub_custodian_rpc::GAS_LIMIT_HEX`'s own 3,000,000 constant — this
/// module's `send_transaction` caller supplies gas as a plain `u64`, not a
/// hex string, so it is restated here rather than importing a private
/// constant from that module).
pub const CHECKPOINT_GAS_LIMIT: u64 = 3_000_000;

fn checkpoint_function_signature() -> &'static str {
    static SIGNATURE: LazyLock<String> = LazyLock::new(|| {
        let abi: Vec<serde_json::Value> =
            serde_json::from_str(ARMADA_NITRO_ADJUDICATOR_ABI).expect("ArmadaNitroAdjudicator.json is valid JSON");
        let func = abi
            .iter()
            .find(|e| {
                e.get("type").and_then(serde_json::Value::as_str) == Some("function")
                    && e.get("name").and_then(serde_json::Value::as_str) == Some("checkpoint")
            })
            .expect("ArmadaNitroAdjudicator.json defines a checkpoint function");
        let inputs = func.get("inputs").and_then(serde_json::Value::as_array).expect("function has 'inputs'");
        let types: Vec<String> = inputs.iter().map(|i| abi_canonical_type(i).expect("well-formed ABI input")).collect();
        format!("checkpoint({})", types.join(","))
    });
    &SIGNATURE
}

/// `keccak256(checkpoint(...))[0..4]` — Solidity's own function-selector
/// definition, computed from the real compiled ABI (never hand-pasted).
pub fn checkpoint_selector() -> [u8; 4] {
    static CELL: LazyLock<[u8; 4]> = LazyLock::new(|| {
        let hash = keccak256(checkpoint_function_signature().as_bytes());
        let mut selector = [0u8; 4];
        selector.copy_from_slice(&hash.as_slice()[0..4]);
        selector
    });
    *CELL
}

fn word_u64(v: u64) -> [u8; 32] {
    U256::from(v).to_be_bytes::<32>()
}

/// ABI-encodes `checkpoint(fixedPart, largestTurnNum, variableParts,
/// sigs)` — see this module's own doc comment for the deliberately-empty
/// shape every dynamic member below takes. Every offset/length below is
/// a plain `u64` word fitting comfortably in 32 bytes, so `word_u64`
/// (never a generic U256 arithmetic helper) is sufficient throughout.
pub fn encode_checkpoint_calldata(channel_id: u64, held_turn: u64) -> Vec<u8> {
    // fixedPart: (address[] participants, uint256 chainId, uint256
    // challengeDuration) — a dynamic tuple (it contains a dynamic
    // array), encoded as its own standalone block: a 3-word head
    // (participants-tail-offset, chainId, challengeDuration) followed by
    // participants' own tail (just its length word, 0 — an empty array
    // has no element words). `channel_id` rides in `chainId` — the one
    // generic `uint256` slot `FixedPart` offers (see module doc).
    let mut fixed_part = Vec::with_capacity(128);
    fixed_part.extend_from_slice(&word_u64(3 * 32)); // offset to participants' tail
    fixed_part.extend_from_slice(&word_u64(channel_id)); // chainId
    fixed_part.extend_from_slice(&[0u8; 32]); // challengeDuration = 0
    fixed_part.extend_from_slice(&[0u8; 32]); // participants.length = 0
    debug_assert_eq!(fixed_part.len(), 128);

    // variableParts: VariablePart[1] where VariablePart = (bytes
    // outcome, bytes appData, uint256 turnNum, bool isFinal) — a dynamic
    // array of one dynamic-tuple element, standalone block: length word
    // (1), the one-element "elements head" (an offset, relative to the
    // start of that head, to the element's own encoding — immediately
    // following it, so `32`), then the element's own 4-word head
    // (outcome-offset, appData-offset, turnNum, isFinal) followed by
    // outcome's tail (length 0) then appData's tail (an empty `bytes`
    // tail is exactly its own 32-byte zero length, no data/padding bytes
    // follow).
    let mut variable_part_element = Vec::with_capacity(192);
    variable_part_element.extend_from_slice(&word_u64(4 * 32)); // outcome offset
    variable_part_element.extend_from_slice(&word_u64(4 * 32 + 32)); // appData offset
    variable_part_element.extend_from_slice(&word_u64(held_turn)); // turnNum
    variable_part_element.extend_from_slice(&[0u8; 32]); // isFinal = false
    variable_part_element.extend_from_slice(&[0u8; 32]); // outcome.length = 0
    variable_part_element.extend_from_slice(&[0u8; 32]); // appData.length = 0
    debug_assert_eq!(variable_part_element.len(), 192);

    let mut variable_parts = Vec::with_capacity(256);
    variable_parts.extend_from_slice(&word_u64(1)); // variableParts.length = 1
    variable_parts.extend_from_slice(&word_u64(32)); // element[0] offset (rel to elements head)
    variable_parts.extend_from_slice(&variable_part_element);
    debug_assert_eq!(variable_parts.len(), 256);

    // sigs: ChannelSignature[] — an empty dynamic array's standalone
    // block is just its own length word.
    let sigs: Vec<u8> = vec![0u8; 32];

    // Top level: checkpoint(fixedPart, largestTurnNum, variableParts,
    // sigs) — `largestTurnNum` is a static `uint256`, inlined directly
    // in the head; `fixedPart`/`variableParts`/`sigs` are each dynamic,
    // so the 4-word head carries one offset per dynamic param (with
    // `largestTurnNum` taking the slot between `fixedPart`'s and
    // `variableParts`' offsets, matching the real parameter order).
    let head_len = 4 * 32;
    let mut out = Vec::with_capacity(4 + head_len + fixed_part.len() + variable_parts.len() + sigs.len());
    out.extend_from_slice(&checkpoint_selector());
    out.extend_from_slice(&word_u64(head_len as u64)); // fixedPart offset
    out.extend_from_slice(&word_u64(held_turn)); // largestTurnNum
    out.extend_from_slice(&word_u64((head_len + fixed_part.len()) as u64)); // variableParts offset
    out.extend_from_slice(&word_u64((head_len + fixed_part.len() + variable_parts.len()) as u64)); // sigs offset
    out.extend_from_slice(&fixed_part);
    out.extend_from_slice(&variable_parts);
    out.extend_from_slice(&sigs);
    out
}

/// A watchtower-registered, pre-signed `checkpoint()` calldata payload
/// (pebble arc-e1a): validated at construction (`parse_hex`) to decode as
/// hex and start with the real `checkpoint_selector()` — an invalid
/// selector is unrepresentable in this type, never re-checked by every
/// consumer. `watcher::post_register_checkpoint` is the only constructor
/// (the HTTP boundary); `persist_polled_chunk` broadcasts
/// `into_bytes()`'s output unmodified, never re-deriving or re-validating
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredCheckpointCalldata(Vec<u8>);

impl RegisteredCheckpointCalldata {
    /// Parses `0x`-prefixed calldata hex, failing closed (an `Err`, never
    /// a best-effort partial parse) on a missing `0x` prefix, invalid hex,
    /// or fewer than 4 selector bytes, or a 4-byte prefix that is not the
    /// real `checkpoint_selector()` — the ONE boundary check this type
    /// exists to make unbypassable.
    pub fn parse_hex(calldata_hex: &str) -> Result<Self, String> {
        let hex_body = calldata_hex.strip_prefix("0x").ok_or_else(|| "calldata_hex must start with 0x".to_string())?;
        let bytes = hex::decode(hex_body).map_err(|e| format!("calldata_hex is not valid hex: {e}"))?;
        if bytes.len() < 4 || &bytes[0..4] != &checkpoint_selector() {
            return Err("calldata_hex must start with the real checkpoint() selector".to_string());
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_selector_matches_independent_keccak256_of_the_real_abi_signature() {
        // Independent of `checkpoint_function_signature`'s own ABI-driven
        // reconstruction: the real Charter `AdjudicatorSol.sol` source
        // (`armada-sol/out/AdjudicatorSol.sol` — see
        // `packages/contracts/abi/SOURCE.json`) declares `checkpoint`
        // over exactly `(FixedPart, uint256, VariablePart[],
        // ChannelSignature[])`, whose canonical tuple-expansion is
        // hand-typed here once, cross-checked against `cast sig`
        // (Foundry) over this exact hand-typed string, which
        // independently hashes to `0x87f2fb53` — the literal value
        // pinned below.
        let hand_typed_signature = "checkpoint((address[],uint256,uint256),uint256,(bytes,bytes,uint256,bool)[],(uint8,bytes32,bytes32,bytes)[])";
        let expected = keccak256(hand_typed_signature.as_bytes());
        assert_eq!(checkpoint_selector(), expected.as_slice()[0..4], "checkpoint selector must match keccak256 of the real hand-typed signature");
        assert_eq!(checkpoint_selector(), [0x87, 0xf2, 0xfb, 0x53], "checkpoint selector must match `cast sig`'s independent computation");
    }

    #[test]
    fn encode_checkpoint_calldata_has_the_derived_byte_length_and_selector_prefix() {
        let calldata = encode_checkpoint_calldata(7, 42);
        // 4-byte selector + 128 (4-word head) + 128 (fixedPart) + 256
        // (variableParts) + 32 (sigs) = 548 bytes total.
        assert_eq!(calldata.len(), 4 + 128 + 128 + 256 + 32);
        assert_eq!(&calldata[0..4], &checkpoint_selector());
        // fixedPart offset (head word 0) = 0x80 (128, the 4-word head)
        assert_eq!(&calldata[4..36][24..32], &128u64.to_be_bytes());
        // largestTurnNum (head word 1) = held_turn = 42
        assert_eq!(&calldata[36..68][24..32], &42u64.to_be_bytes());
        // variableParts offset (head word 2) = 128 + 128 = 256
        assert_eq!(&calldata[68..100][24..32], &256u64.to_be_bytes());
        // sigs offset (head word 3) = 256 + 256 = 512
        assert_eq!(&calldata[100..132][24..32], &512u64.to_be_bytes());
        // fixedPart.chainId (second word of the fixedPart block, starting
        // right after the 4-word top-level head at byte 132) carries
        // channel_id = 7 (see module doc).
        assert_eq!(&calldata[132 + 32..132 + 64][24..32], &7u64.to_be_bytes());
    }

    #[test]
    fn registered_checkpoint_calldata_parse_hex_accepts_a_real_selector_prefixed_payload() {
        let calldata = encode_checkpoint_calldata(7, 42);
        let hex_str = format!("0x{}", hex::encode(&calldata));
        let parsed = RegisteredCheckpointCalldata::parse_hex(&hex_str).expect("real checkpoint() calldata parses");
        assert_eq!(parsed.as_bytes(), calldata.as_slice());
    }

    #[test]
    fn registered_checkpoint_calldata_parse_hex_rejects_missing_0x_prefix() {
        let calldata = encode_checkpoint_calldata(7, 42);
        let hex_str = hex::encode(&calldata); // no "0x" prefix
        assert!(RegisteredCheckpointCalldata::parse_hex(&hex_str).is_err());
    }

    #[test]
    fn registered_checkpoint_calldata_parse_hex_rejects_invalid_hex() {
        assert!(RegisteredCheckpointCalldata::parse_hex("0xzz").is_err());
    }

    #[test]
    fn registered_checkpoint_calldata_parse_hex_rejects_a_wrong_selector() {
        // Four well-formed selector bytes that are deliberately NOT the
        // real `checkpoint_selector()`, followed by the same body an
        // otherwise-real calldata would carry.
        let mut wrong = vec![0xde, 0xad, 0xbe, 0xef];
        wrong.extend_from_slice(&encode_checkpoint_calldata(7, 42)[4..]);
        let hex_str = format!("0x{}", hex::encode(&wrong));
        assert!(RegisteredCheckpointCalldata::parse_hex(&hex_str).is_err());
    }
}
