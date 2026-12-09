//! Real Charter `AdjudicatorSol.checkpoint(...)` calldata encoding (pebble
//! arc-dc6, AC-006/AC-008/AC-030): the watchtower's own real on-chain
//! broadcast when `core_model::step` emits `core_model::ClientEffect::
//! SubmitCheckpoint { channel_id, held_turn }` — see
//! `watcher.rs::persist_polled_chunk`'s own doc comment for the call site.
//!
//! `checkpoint_selector` is the real compiled-ABI-derived constant
//! (`armada_crypto::generated::charter_abi::armada_nitro_adjudicator::
//! CHECKPOINT_SELECTOR`, produced by `scripts/sync-charter-abi.mjs` from
//! `packages/contracts/abi/ArmadaNitroAdjudicator.json` — labbook Ruling
//! 2: zero hand-transcribed selectors). `encode_checkpoint_calldata`
//! below ABI-encodes the real full-Nitro `checkpoint(FixedPart fixedPart,
//! SignedVariablePart[] proof, SignedVariablePart candidate)` via
//! `crate::nitro_abi`'s typed encoder — the same struct family
//! `watcher.rs` decodes `ChallengeRegistered`'s `proof`/`candidate` into,
//! never a second independently-offset copy.
//!
//! `core_model`'s own state tracks only `channel_id`/`held_turn` (no
//! participants, `channelNonce`/`appDefinition`/`challengeDuration`, or
//! asset/allocation data), so this is a real, ABI-correct `checkpoint()`
//! call the watchtower genuinely broadcasts and the real chain genuinely
//! mines — with an otherwise EMPTY `fixedPart` (zero participants,
//! `appDefinition = address(0)`, `challengeDuration = 0`, `channel_id`
//! riding in the one generic `uint64` slot `FixedPart.channelNonce`
//! offers), an empty `proof` array, and a `candidate` carrying
//! `turnNum = held_turn` (empty `outcome`/`appData`, `isFinal = false`,
//! zero `sigs`). It is NOT a claim that this calldata would succeed
//! against a real deployed Charter adjudicator enforcing its own
//! signed-state invariants (`sigs.length == fixedPart.participants.len()`
//! holds trivially at `0 == 0`, but every other invariant —
//! `candidate.variablePart.turnNum` progress, `appDefinition`'s
//! `IForceMoveApp.stateIsSupported` call, etc. — is this contract's own
//! business logic, standing outside this pure core's scope exactly like
//! every other stand-in `watcher.rs`'s own test suites already document.
#![forbid(unsafe_code)]

use armada_crypto::{hex, Address};

use crate::nitro_abi::{self, FixedPart, SignedVariablePart, VariablePart};

/// A gas limit generous enough for a `checkpoint()` call against the real
/// stand-in adjudicator this repo's own anvil suites deploy (mirrors
/// `hub_custodian_rpc::GAS_LIMIT_HEX`'s own 3,000,000 constant — this
/// module's `send_transaction` caller supplies gas as a plain `u64`, not a
/// hex string, so it is restated here rather than importing a private
/// constant from that module).
pub const CHECKPOINT_GAS_LIMIT: u64 = 3_000_000;

/// `keccak256("checkpoint(...)")[0..4]` — the generated, ABI-derived
/// selector (never hand-pasted; see this module's own doc comment).
pub fn checkpoint_selector() -> [u8; 4] {
    armada_crypto::generated::charter_abi::armada_nitro_adjudicator::CHECKPOINT_SELECTOR
}

/// ABI-encodes `checkpoint(fixedPart, proof, candidate)` — see this
/// module's own doc comment for the deliberately-empty shape every
/// dynamic member below takes.
pub fn encode_checkpoint_calldata(channel_id: u64, held_turn: u64) -> Vec<u8> {
    let fixed_part = FixedPart {
        participants: Vec::new(),
        channel_nonce: channel_id,
        app_definition: Address::ZERO,
        challenge_duration: 0,
    };
    let candidate = SignedVariablePart {
        variable_part: VariablePart { outcome: Vec::new(), app_data: Vec::new(), turn_num: held_turn, is_final: false },
        sigs: Vec::new(),
    };

    let mut out = Vec::new();
    out.extend_from_slice(&checkpoint_selector());
    out.extend_from_slice(&nitro_abi::encode_checkpoint_args(&fixed_part, &[], &candidate));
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
        if bytes.len() < 4 || bytes[0..4] != checkpoint_selector() {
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
    fn checkpoint_selector_matches_an_independent_ethers_interface_derivation() {
        // Independent of this module's own `CHECKPOINT_SELECTOR` import:
        // `cast sig` over the real Charter `AdjudicatorSol.sol` source
        // (`packages/contracts/abi/SOURCE.json`)'s `checkpoint` function
        // independently hashes to the same 4 bytes — `0xa7a8bba2`
        // (armada-laconic-mono commit `109790cd14`: `SingleAssetExit.
        // assetMetadata` unified onto `AssetMetadata{uint8,bytes}`,
        // shifting the selector from the prior flat-`bytes` shape's
        // `0xbd6a7d2e`).
        assert_eq!(checkpoint_selector(), [0xa7, 0xa8, 0xbb, 0xa2]);
    }

    #[test]
    fn encode_checkpoint_calldata_starts_with_the_real_selector_and_decodes_back_to_the_held_turn() {
        let calldata = encode_checkpoint_calldata(7, 42);
        assert_eq!(&calldata[0..4], &checkpoint_selector());

        let args = &calldata[4..];
        let fixed_part_offset = nitro_abi::read_usize(args, 0).expect("word 0");
        let proof_offset = nitro_abi::read_usize(args, 32).expect("word 1");
        let candidate_offset = nitro_abi::read_usize(args, 64).expect("word 2");

        let channel_nonce = nitro_abi::read_u64(args, fixed_part_offset + 32).expect("channelNonce");
        assert_eq!(channel_nonce, 7, "channel_id rides in FixedPart.channelNonce");

        let proof_length = nitro_abi::read_usize(args, proof_offset).expect("proof.length");
        assert_eq!(proof_length, 0, "proof is empty");

        let candidate = nitro_abi::decode_signed_variable_part(args, candidate_offset).expect("decodes candidate");
        assert_eq!(candidate.variable_part.turn_num, 42);
        assert!(!candidate.variable_part.is_final);
        assert!(candidate.variable_part.outcome.is_empty());
        assert!(candidate.sigs.is_empty());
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
