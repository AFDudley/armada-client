//! Minimal, hand-rolled Solidity ABI decoder for exactly ONE calldata
//! shape: the `Transaction` struct `packages/contracts/abi/
//! ArmadaNitroAdjudicator.json`'s `depositFromNote` defines (ground truth),
//! reused verbatim by the pool's own `transact(Transaction[])` (the Pool
//! contract has no JSON artifact in this repo, so its selector is derived
//! from the SAME `Transaction` struct exactly the way
//! `packages/contracts/src/encoders.ts::getTransactionStruct` does for the
//! TypeScript side). This is NOT a general-purpose ABI decoder — every
//! field offset below is hardwired to this one struct's layout (see
//! `decode_first_tx_fee_outputs`'s doc comment for the full layout) so the
//! relayer (AC-003/AC-004, `relay.rs` step 5) can extract the fee output
//! `armada_daemon` must verify without a new ABI-decode crate dependency
//! (`nix/gate.nix` vendors zero new crates for this pebble). Mirrors
//! `packages/relay/src/verify-fee.ts::verifyFee`'s ethers-based decode,
//! ported to plain-`std` byte arithmetic.
#![forbid(unsafe_code)]

use armada_crypto::{Address, B256};

/// Pool `transact((proof,merkleRoot,nullifiers,commitments,boundParams,unshieldPreimage)[])`
/// — ground truth: `packages/contracts/src/encoders.ts::TRANSACT_SELECTOR`
/// (reconfirmed by `tests::transact_selector_matches_a_pool_interface_built_from_the_same_transaction_struct`
/// below, which derives it from the real compiled `ArmadaNitroAdjudicator.json`
/// artifact's `depositFromNote` `Transaction` struct, never a second
/// independently-typed copy of the struct layout).
pub const TRANSACT_SELECTOR: [u8; 4] = [0x40, 0x7a, 0xe1, 0xb2];

/// `ArmadaNitroAdjudicator.depositFromNote(bytes32,uint256,Transaction[])`
/// — ground truth: `packages/contracts/abi/ArmadaNitroAdjudicator.json`
/// (reconfirmed by `tests::deposit_from_note_selector_matches_the_compiled_artifact`).
pub const DEPOSIT_FROM_NOTE_SELECTOR: [u8; 4] = [0x10, 0xa8, 0x75, 0x40];

/// One decoded `publicOutputs[]` entry (`CommitmentPreimage`): the fee
/// candidate step 5 matches against the configured USDC token address and
/// relayer npk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeeOutput {
    pub npk: B256,
    pub token_address: Address,
    pub value: u128,
}

/// Fails closed (`Err`) on any malformed, short, or out-of-bounds
/// encoding — never a partial/best-effort result standing in for "could
/// not decode" (this module's one judge: "decodable" vs "not," never a
/// third silently-accepted state).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeError;

const WORD: usize = 32;

fn word_at(data: &[u8], byte_offset: usize) -> Result<&[u8; 32], DecodeError> {
    let end = byte_offset.checked_add(WORD).ok_or(DecodeError)?;
    data.get(byte_offset..end).and_then(|s| s.try_into().ok()).ok_or(DecodeError)
}

fn word_at_index(data: &[u8], word_index: usize) -> Result<&[u8; 32], DecodeError> {
    word_at(data, word_index.checked_mul(WORD).ok_or(DecodeError)?)
}

/// A real ABI offset/length is always small enough to fit a `u64` — the
/// top 24 bytes of its word must be zero, or this is not a legitimate
/// offset/length (never truncated/wrapped silently).
fn word_to_usize(w: &[u8; 32]) -> Result<usize, DecodeError> {
    if w[..24].iter().any(|b| *b != 0) {
        return Err(DecodeError);
    }
    Ok(u64::from_be_bytes(w[24..32].try_into().expect("8 bytes")) as usize)
}

fn word_to_address(w: &[u8; 32]) -> Result<Address, DecodeError> {
    if w[..12].iter().any(|b| *b != 0) {
        return Err(DecodeError);
    }
    Ok(Address::from_slice(&w[12..32]))
}

/// `uint120` is right-aligned in its word; the top 16 bytes must be zero
/// for a value that actually fits (this daemon only ever needs to compare
/// it against a `u64`-range advertised fee, so `u128` is generous
/// headroom, never silently wrapped).
fn word_to_u128(w: &[u8; 32]) -> Result<u128, DecodeError> {
    if w[..16].iter().any(|b| *b != 0) {
        return Err(DecodeError);
    }
    Ok(u128::from_be_bytes(w[16..32].try_into().expect("16 bytes")))
}

/// Decodes `transactions[0].boundParams.publicOutputs` from real
/// `transact(Transaction[])` (`args` = calldata with the selector
/// stripped) or `depositFromNote(bytes32,uint256,Transaction[])` calldata.
///
/// Layout (byte offsets relative to the start of whichever region is
/// named), per `ArmadaNitroAdjudicator.json`'s `Transaction` struct:
///
/// - `transact`: single dynamic-array param -> its offset word is word 0
///   of `args`. `depositFromNote`: `(bytes32, uint256, Transaction[])` ->
///   the array's offset word is word 2 (after the two static head words).
/// - The array itself: `[length][per-element offset words]` (`Transaction`
///   is dynamic — it contains `nullifiers`/`commitments`/`boundParams`,
///   each themselves dynamic — so array elements are offset-addressed,
///   never inlined).
/// - `Transaction` head (17 words from its own start): `proof` (8, static:
///   2 G1Point + 1 G2Point), `merkleRoot` (1, static), `nullifiers` (1,
///   offset), `commitments` (1, offset), `boundParams` (1, offset),
///   `unshieldPreimage` (5, static: `CommitmentPreimage` has no dynamic
///   fields).
/// - `BoundParams` head (9 words): `treeNumber`,`minGasPrice`,`unshield`,
///   `chainID`,`adaptContract`,`adaptParams` (6, static — `adaptParams` is
///   typed `bytes32`, NOT dynamic `bytes`, despite its name),
///   `commitmentCiphertext` (1, offset), `ownerField` (1, static),
///   `publicOutputs` (1, offset).
/// - `publicOutputs[]`: `CommitmentPreimage` has NO dynamic fields
///   (`npk bytes32`, `token (tokenType uint8, tokenAddress address,
///   tokenSubID uint256)`, `value uint120`) — 5 words each, inlined
///   directly after the length word (no per-element offsets).
pub fn decode_first_tx_fee_outputs(selector: [u8; 4], args: &[u8]) -> Result<Vec<FeeOutput>, DecodeError> {
    let array_offset_word_index = if selector == TRANSACT_SELECTOR {
        0
    } else if selector == DEPOSIT_FROM_NOTE_SELECTOR {
        2
    } else {
        return Err(DecodeError);
    };

    let array_base = word_to_usize(word_at_index(args, array_offset_word_index)?)?;
    let length = word_to_usize(word_at(args, array_base)?)?;
    if length == 0 {
        return Err(DecodeError);
    }
    let elements_region = array_base.checked_add(WORD).ok_or(DecodeError)?;
    let tx0_rel_offset = word_to_usize(word_at(args, elements_region)?)?;
    let tx0_start = elements_region.checked_add(tx0_rel_offset).ok_or(DecodeError)?;

    const BOUND_PARAMS_FIELD_INDEX: usize = 11; // proof(8) + merkleRoot(1) + nullifiers(1) + commitments(1)
    let bound_params_rel_offset = word_to_usize(word_at(args, tx0_start + BOUND_PARAMS_FIELD_INDEX * WORD)?)?;
    let bound_params_start = tx0_start.checked_add(bound_params_rel_offset).ok_or(DecodeError)?;

    const PUBLIC_OUTPUTS_FIELD_INDEX: usize = 8; // treeNumber,minGasPrice,unshield,chainID,adaptContract,adaptParams,commitmentCiphertext(offset),ownerField
    let public_outputs_rel_offset =
        word_to_usize(word_at(args, bound_params_start + PUBLIC_OUTPUTS_FIELD_INDEX * WORD)?)?;
    let public_outputs_start = bound_params_start.checked_add(public_outputs_rel_offset).ok_or(DecodeError)?;

    let po_length = word_to_usize(word_at(args, public_outputs_start)?)?;
    let po_elements_start = public_outputs_start.checked_add(WORD).ok_or(DecodeError)?;

    const WORDS_PER_COMMITMENT_PREIMAGE: usize = 5; // npk(1) + token{tokenType,tokenAddress,tokenSubID}(3) + value(1)
    let mut outputs = Vec::with_capacity(po_length);
    for i in 0..po_length {
        let elem_start = po_elements_start + i * WORDS_PER_COMMITMENT_PREIMAGE * WORD;
        let npk = B256::from(*word_at(args, elem_start)?);
        let token_address = word_to_address(word_at(args, elem_start + 2 * WORD)?)?;
        let value = word_to_u128(word_at(args, elem_start + 4 * WORD)?)?;
        outputs.push(FeeOutput { npk, token_address, value });
    }
    Ok(outputs)
}

#[cfg(test)]
/// Real ABI-encoded `depositFromNote` calldata, generated via the real
/// `ethers::Interface` over this SAME `ArmadaNitroAdjudicator.json`
/// artifact (ground truth independent of this module's own decoder) —
/// mirrors `packages/relay/test/relay.test.ts`'s `buildDepositCalldata`.
/// USDC = `0x...02`, relayer npk = `0x0d`x32, fee value 5000 unless named
/// otherwise. `pub(crate)` so `relay.rs`'s own step-5 fee-verification
/// tests reuse the SAME real fixtures rather than fabricating a second set.
pub(crate) mod fixtures {
    pub const SUFFICIENT_5000: &str = "0x10a8754009090909090909090909090909090909090909090909090909090909090909090000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000006000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000500000000000000000000000000000000000000000000000000000000000000060a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0000000000000000000000000000000000000000000000000000000000000220000000000000000000000000000000000000000000000000000000000000026000000000000000000000000000000000000000000000000000000000000002a00d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000a000000000000000000000000000000000000000000000000000000000000000101010101010101010101010101010101010101010101010101010101010101010000000000000000000000000000000000000000000000000000000000000001b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001200c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0000000000000000000000000000000000000000000000000000000000000140000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001388";
    pub const INSUFFICIENT_1: &str = "0x10a8754009090909090909090909090909090909090909090909090909090909090909090000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000006000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000500000000000000000000000000000000000000000000000000000000000000060a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0000000000000000000000000000000000000000000000000000000000000220000000000000000000000000000000000000000000000000000000000000026000000000000000000000000000000000000000000000000000000000000002a00d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000a000000000000000000000000000000000000000000000000000000000000000101010101010101010101010101010101010101010101010101010101010101010000000000000000000000000000000000000000000000000000000000000001b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001200c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0000000000000000000000000000000000000000000000000000000000000140000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001";
    pub const WRONG_NPK: &str = "0x10a8754009090909090909090909090909090909090909090909090909090909090909090000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000006000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000500000000000000000000000000000000000000000000000000000000000000060a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0000000000000000000000000000000000000000000000000000000000000220000000000000000000000000000000000000000000000000000000000000026000000000000000000000000000000000000000000000000000000000000002a0eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000a000000000000000000000000000000000000000000000000000000000000000101010101010101010101010101010101010101010101010101010101010101010000000000000000000000000000000000000000000000000000000000000001b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001200c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c000000000000000000000000000000000000000000000000000000000000014000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001388";
    pub const WRONG_TOKEN: &str = "0x10a8754009090909090909090909090909090909090909090909090909090909090909090000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000006000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000500000000000000000000000000000000000000000000000000000000000000060a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0000000000000000000000000000000000000000000000000000000000000220000000000000000000000000000000000000000000000000000000000000026000000000000000000000000000000000000000000000000000000000000002a00d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000a000000000000000000000000000000000000000000000000000000000000000101010101010101010101010101010101010101010101010101010101010101010000000000000000000000000000000000000000000000000000000000000001b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001200c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0000000000000000000000000000000000000000000000000000000000000140000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000999999999999999999999999999999999999999900000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001388";
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const ADJUDICATOR_ABI: &str = include_str!("../../../packages/contracts/abi/ArmadaNitroAdjudicator.json");

    /// Flattens an ABI JSON `inputs[]` entry into its canonical Solidity
    /// type string (`uint256`, `(uint256,uint256)[]`, ...) — the same
    /// recursive flattening `ethers::Interface` performs internally,
    /// reimplemented here so the selector derivation below needs no new
    /// ABI-handling crate.
    fn canonical_type(input: &Value) -> String {
        let base_type = input["type"].as_str().expect("ABI input missing 'type'");
        match input.get("components").and_then(Value::as_array) {
            Some(components) => {
                let inner = components.iter().map(canonical_type).collect::<Vec<_>>().join(",");
                let array_suffix = base_type.strip_prefix("tuple").expect("tuple-typed input");
                format!("({inner}){array_suffix}")
            }
            None => base_type.to_string(),
        }
    }

    fn find_function<'a>(abi: &'a Value, name: &str) -> &'a Value {
        abi.as_array()
            .expect("ABI is a JSON array")
            .iter()
            .find(|item| item["type"] == "function" && item["name"] == name)
            .unwrap_or_else(|| panic!("{name} not found in ABI"))
    }

    fn selector_of(signature: &str) -> [u8; 4] {
        let hash = armada_crypto::keccak256(signature.as_bytes());
        [hash[0], hash[1], hash[2], hash[3]]
    }

    #[test]
    fn deposit_from_note_selector_matches_the_compiled_artifact() {
        let abi: Value = serde_json::from_str(ADJUDICATOR_ABI).expect("valid ABI json");
        let f = find_function(&abi, "depositFromNote");
        let types = f["inputs"].as_array().unwrap().iter().map(canonical_type).collect::<Vec<_>>().join(",");
        assert_eq!(selector_of(&format!("depositFromNote({types})")), DEPOSIT_FROM_NOTE_SELECTOR);
    }

    /// The Pool contract has no JSON artifact in this repo (only
    /// `ArmadaNitroAdjudicator.json` does) — mirror
    /// `packages/contracts/src/encoders.ts::getTransactionStruct` by
    /// reusing `depositFromNote`'s own `transactions` component to build
    /// `transact((...)[])`'s canonical signature, the SAME derivation the
    /// TypeScript side uses for `TRANSACT_SELECTOR`.
    #[test]
    fn transact_selector_matches_a_pool_interface_built_from_the_same_transaction_struct() {
        let abi: Value = serde_json::from_str(ADJUDICATOR_ABI).expect("valid ABI json");
        let f = find_function(&abi, "depositFromNote");
        let tx_input = &f["inputs"][2];
        assert_eq!(tx_input["name"], "transactions");
        let tx_type = canonical_type(tx_input);
        assert_eq!(selector_of(&format!("transact({tx_type})")), TRANSACT_SELECTOR);
    }

    use fixtures::{INSUFFICIENT_1, SUFFICIENT_5000, WRONG_NPK, WRONG_TOKEN};

    fn hex_decode(s: &str) -> Vec<u8> {
        armada_crypto::hex::decode(s.strip_prefix("0x").unwrap()).expect("valid hex fixture")
    }

    #[test]
    fn decodes_the_real_encoded_fee_output_off_deposit_from_note_calldata() {
        let data = hex_decode(SUFFICIENT_5000);
        let selector: [u8; 4] = data[0..4].try_into().unwrap();
        assert_eq!(selector, DEPOSIT_FROM_NOTE_SELECTOR);
        let outputs = decode_first_tx_fee_outputs(selector, &data[4..]).expect("decodes");
        assert_eq!(outputs.len(), 1);
        let usdc: Address = "0x0000000000000000000000000000000000000002".parse().unwrap();
        let npk: B256 = ("0x".to_string() + &"0d".repeat(32)).parse().unwrap();
        assert_eq!(outputs[0].token_address, usdc);
        assert_eq!(outputs[0].npk, npk);
        assert_eq!(outputs[0].value, 5000u128);
    }

    #[test]
    fn decodes_an_insufficient_value_output_distinctly() {
        let data = hex_decode(INSUFFICIENT_1);
        let outputs = decode_first_tx_fee_outputs(DEPOSIT_FROM_NOTE_SELECTOR, &data[4..]).expect("decodes");
        assert_eq!(outputs[0].value, 1u128);
    }

    #[test]
    fn decodes_a_mismatched_npk_distinctly() {
        let data = hex_decode(WRONG_NPK);
        let outputs = decode_first_tx_fee_outputs(DEPOSIT_FROM_NOTE_SELECTOR, &data[4..]).expect("decodes");
        let npk: B256 = ("0x".to_string() + &"ee".repeat(32)).parse().unwrap();
        assert_eq!(outputs[0].npk, npk);
    }

    #[test]
    fn decodes_a_mismatched_token_address_distinctly() {
        let data = hex_decode(WRONG_TOKEN);
        let outputs = decode_first_tx_fee_outputs(DEPOSIT_FROM_NOTE_SELECTOR, &data[4..]).expect("decodes");
        let not_usdc: Address = "0x9999999999999999999999999999999999999999".parse().unwrap();
        assert_eq!(outputs[0].token_address, not_usdc);
    }

    #[test]
    fn rejects_an_unknown_selector() {
        let data = hex_decode(SUFFICIENT_5000);
        assert_eq!(decode_first_tx_fee_outputs([0xde, 0xad, 0xbe, 0xef], &data[4..]), Err(DecodeError));
    }

    #[test]
    fn rejects_truncated_calldata() {
        let data = hex_decode(SUFFICIENT_5000);
        assert_eq!(decode_first_tx_fee_outputs(DEPOSIT_FROM_NOTE_SELECTOR, &data[4..200]), Err(DecodeError));
    }
}
