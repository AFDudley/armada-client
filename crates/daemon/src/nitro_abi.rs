//! Full-Nitro `AdjudicatorSol` struct ABI encode/decode: `FixedPart`,
//! `Allocation`, `AssetMetadata`, `SingleAssetExit`, `VariablePart`,
//! `ChannelSignature`, `SignedVariablePart` — the typed domain model
//! matching the real compiled
//! `packages/contracts/abi/ArmadaNitroAdjudicator.json` (labbook
//! `2026-12-09-charter-full-dsl-and-nitro-scope.md` Ruling 2: full Nitro
//! parity, `channelNonce`/multi-asset `SingleAssetExit[]`/`appDefinition`/
//! `held > 0`/`Guarantee`/`reclaim`; armada-laconic-mono commit
//! `109790cd14`: `SingleAssetExit.assetMetadata` unified onto
//! `ConsensusAppSol`'s canonical `AssetMetadata{uint8 assetType; bytes
//! metadata}` struct, selector `0x9936d812`).
//!
//! Shared by `checkpoint_abi.rs` (encoding a real `checkpoint(FixedPart,
//! SignedVariablePart[], SignedVariablePart)` call) and `watcher.rs`
//! (decoding `ChallengeRegistered`'s own `proof`/`candidate`) — ONE typed
//! encode/decode pipeline for this struct family, never a second
//! independently-offset copy (this repo's "one contract per input"
//! discipline: every consumer of this ABI shape crosses through these
//! same functions).
//!
//! Every struct field keeps its real Solidity name; nothing here
//! Armada-specific beyond matching the Charter ABI's own declared types.
#![forbid(unsafe_code)]

use armada_crypto::{keccak256, Address, B256, U256};

/// `AdjudicatorSol.Allocation(bytes32 destination, uint256 amount, uint8
/// allocationType, bytes metadata)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allocation {
    pub destination: B256,
    pub amount: U256,
    pub allocation_type: u8,
    pub metadata: Vec<u8>,
}

/// `AdjudicatorSol.AssetMetadata(uint8 assetType, bytes metadata)` — the
/// same nested struct `ConsensusAppSol`'s `stateIsSupported` declares;
/// `SingleAssetExit.assetMetadata` was unified onto this shape (from a
/// flat `bytes`) by armada-laconic-mono commit `109790cd14` to make the
/// two contracts' `0x9936d812` staticcall selector agree byte-for-byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetMetadata {
    pub asset_type: u8,
    pub metadata: Vec<u8>,
}

/// `AdjudicatorSol.SingleAssetExit(address asset, AssetMetadata
/// assetMetadata, Allocation[] allocations)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SingleAssetExit {
    pub asset: Address,
    pub asset_metadata: AssetMetadata,
    pub allocations: Vec<Allocation>,
}

/// `AdjudicatorSol.VariablePart(SingleAssetExit[] outcome, bytes appData,
/// uint48 turnNum, bool isFinal)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VariablePart {
    pub outcome: Vec<SingleAssetExit>,
    pub app_data: Vec<u8>,
    pub turn_num: u64,
    pub is_final: bool,
}

/// `AdjudicatorSol.ChannelSignature(uint8 v, bytes32 r, bytes32 s, bytes
/// raw)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelSignature {
    pub v: u8,
    pub r: B256,
    pub s: B256,
    pub raw: Vec<u8>,
}

/// `AdjudicatorSol.SignedVariablePart(VariablePart variablePart,
/// ChannelSignature[] sigs)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedVariablePart {
    pub variable_part: VariablePart,
    pub sigs: Vec<ChannelSignature>,
}

/// `AdjudicatorSol.FixedPart(address[] participants, uint64 channelNonce,
/// address appDefinition, uint48 challengeDuration)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedPart {
    pub participants: Vec<Address>,
    pub channel_nonce: u64,
    pub app_definition: Address,
    pub challenge_duration: u64,
}

const WORD: usize = 32;

// ---------------------------------------------------------------------
// Decode
// ---------------------------------------------------------------------

pub(crate) fn read_word(data: &[u8], offset: usize) -> Result<[u8; 32], String> {
    let end = offset.checked_add(WORD).ok_or_else(|| "ABI offset overflow".to_string())?;
    let slice = data.get(offset..end).ok_or_else(|| format!("ABI short read at {offset}..{end}"))?;
    let mut word = [0u8; 32];
    word.copy_from_slice(slice);
    Ok(word)
}

pub(crate) fn read_u256(data: &[u8], offset: usize) -> Result<U256, String> {
    Ok(U256::from_be_bytes(read_word(data, offset)?))
}

pub(crate) fn read_u64(data: &[u8], offset: usize) -> Result<u64, String> {
    let v = read_u256(data, offset)?;
    u64::try_from(v).map_err(|_| format!("ABI u64 overflow: {v}"))
}

pub(crate) fn read_usize(data: &[u8], offset: usize) -> Result<usize, String> {
    let v = read_u64(data, offset)?;
    usize::try_from(v).map_err(|_| format!("ABI usize overflow: {v}"))
}

pub(crate) fn read_u8(data: &[u8], offset: usize) -> Result<u8, String> {
    let v = read_u64(data, offset)?;
    u8::try_from(v).map_err(|_| format!("ABI u8 overflow: {v}"))
}

pub(crate) fn read_address(data: &[u8], offset: usize) -> Result<Address, String> {
    let word = read_word(data, offset)?;
    Ok(Address::from_slice(&word[12..32]))
}

pub(crate) fn read_bytes(data: &[u8], offset: usize) -> Result<&[u8], String> {
    let len = read_usize(data, offset)?;
    let start = offset.checked_add(WORD).ok_or_else(|| "ABI bytes offset overflow".to_string())?;
    let end = start.checked_add(len).ok_or_else(|| "ABI bytes length overflow".to_string())?;
    data.get(start..end).ok_or_else(|| format!("ABI bytes out of bounds: {start}..{end}"))
}

/// Decodes a dynamic array of dynamic-tuple elements starting at absolute
/// offset `at`: a length word, then one per-element relative-offset word
/// (relative to right after the offsets section), then each element's
/// own tuple encoding (every element type this module decodes —
/// `Allocation`/`SingleAssetExit`/`ChannelSignature`/`SignedVariablePart`
/// — contains at least one dynamic field, so array elements are always
/// offset-addressed here, never inlined).
fn decode_dynamic_array<T>(
    data: &[u8],
    at: usize,
    decode_elem: impl Fn(&[u8], usize) -> Result<T, String>,
) -> Result<Vec<T>, String> {
    let length = read_usize(data, at)?;
    let elements_head = at.checked_add(WORD).ok_or_else(|| "ABI array offset overflow".to_string())?;
    let mut out = Vec::with_capacity(length);
    for i in 0..length {
        let rel_offset = read_usize(data, elements_head + i * WORD)?;
        let elem_at = elements_head.checked_add(rel_offset).ok_or_else(|| "ABI element offset overflow".to_string())?;
        out.push(decode_elem(data, elem_at)?);
    }
    Ok(out)
}

/// Decodes one `Allocation` tuple whose own head starts at absolute
/// offset `at`.
pub fn decode_allocation(data: &[u8], at: usize) -> Result<Allocation, String> {
    let destination = B256::new(read_word(data, at)?);
    let amount = read_u256(data, at + 32)?;
    let allocation_type = read_u8(data, at + 64)?;
    let metadata_offset = read_usize(data, at + 96)?;
    let metadata = read_bytes(data, at.checked_add(metadata_offset).ok_or("ABI offset overflow")?)?.to_vec();
    Ok(Allocation { destination, amount, allocation_type, metadata })
}

/// Decodes one `AssetMetadata` tuple whose own head starts at absolute
/// offset `at`.
pub fn decode_asset_metadata(data: &[u8], at: usize) -> Result<AssetMetadata, String> {
    let asset_type = read_u8(data, at)?;
    let metadata_offset = read_usize(data, at + 32)?;
    let metadata = read_bytes(data, at.checked_add(metadata_offset).ok_or("ABI offset overflow")?)?.to_vec();
    Ok(AssetMetadata { asset_type, metadata })
}

/// Decodes one `SingleAssetExit` tuple whose own head starts at absolute
/// offset `at`.
pub fn decode_single_asset_exit(data: &[u8], at: usize) -> Result<SingleAssetExit, String> {
    let asset = read_address(data, at)?;
    let asset_metadata_offset = read_usize(data, at + 32)?;
    let asset_metadata =
        decode_asset_metadata(data, at.checked_add(asset_metadata_offset).ok_or("ABI offset overflow")?)?;
    let allocations_offset = read_usize(data, at + 64)?;
    let allocations =
        decode_dynamic_array(data, at.checked_add(allocations_offset).ok_or("ABI offset overflow")?, decode_allocation)?;
    Ok(SingleAssetExit { asset, asset_metadata, allocations })
}

/// Decodes one `VariablePart` tuple whose own head starts at absolute
/// offset `at`.
pub fn decode_variable_part(data: &[u8], at: usize) -> Result<VariablePart, String> {
    let outcome_offset = read_usize(data, at)?;
    let outcome =
        decode_dynamic_array(data, at.checked_add(outcome_offset).ok_or("ABI offset overflow")?, decode_single_asset_exit)?;
    let app_data_offset = read_usize(data, at + 32)?;
    let app_data = read_bytes(data, at.checked_add(app_data_offset).ok_or("ABI offset overflow")?)?.to_vec();
    let turn_num = read_u64(data, at + 64)?;
    let is_final = read_u8(data, at + 96)? != 0;
    Ok(VariablePart { outcome, app_data, turn_num, is_final })
}

/// Decodes one `ChannelSignature` tuple whose own head starts at
/// absolute offset `at`.
pub fn decode_channel_signature(data: &[u8], at: usize) -> Result<ChannelSignature, String> {
    let v = read_u8(data, at)?;
    let r = B256::new(read_word(data, at + 32)?);
    let s = B256::new(read_word(data, at + 64)?);
    let raw_offset = read_usize(data, at + 96)?;
    let raw = read_bytes(data, at.checked_add(raw_offset).ok_or("ABI offset overflow")?)?.to_vec();
    Ok(ChannelSignature { v, r, s, raw })
}

/// Decodes one `SignedVariablePart` tuple whose own head starts at
/// absolute offset `at`.
pub fn decode_signed_variable_part(data: &[u8], at: usize) -> Result<SignedVariablePart, String> {
    let vp_offset = read_usize(data, at)?;
    let variable_part =
        decode_variable_part(data, at.checked_add(vp_offset).ok_or("ABI offset overflow")?)?;
    let sigs_offset = read_usize(data, at + 32)?;
    let sigs =
        decode_dynamic_array(data, at.checked_add(sigs_offset).ok_or("ABI offset overflow")?, decode_channel_signature)?;
    Ok(SignedVariablePart { variable_part, sigs })
}

/// Decodes a `SignedVariablePart[]` dynamic array whose own head (length
/// + per-element offsets) starts at absolute offset `at`.
pub fn decode_signed_variable_part_array(data: &[u8], at: usize) -> Result<Vec<SignedVariablePart>, String> {
    decode_dynamic_array(data, at, decode_signed_variable_part)
}

// ---------------------------------------------------------------------
// Encode
// ---------------------------------------------------------------------

fn word_u64(v: u64) -> [u8; 32] {
    U256::from(v).to_be_bytes::<32>()
}

fn word_u8(v: u8) -> [u8; 32] {
    word_u64(v as u64)
}

fn word_bool(v: bool) -> [u8; 32] {
    word_u8(v as u8)
}

fn word_address(a: Address) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a.as_slice());
    w
}

/// ABI-encodes a `bytes` value as its own standalone dynamic block: a
/// 32-byte length word followed by the content, right-padded with zeros
/// to a multiple of 32 bytes.
fn encode_bytes_block(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + data.len().div_ceil(32) * 32);
    out.extend_from_slice(&word_u64(data.len() as u64));
    out.extend_from_slice(data);
    let pad = (32 - data.len() % 32) % 32;
    out.resize(out.len() + pad, 0u8);
    out
}

/// ABI-encodes a dynamic array of STATIC (fixed-one-word) elements —
/// `address[]` is the only such array this module encodes (`FixedPart`'s
/// `participants`): a length word followed by each element's word,
/// inlined directly (never offset-addressed, unlike a dynamic-element
/// array).
fn encode_static_array_block(elements: &[[u8; 32]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + elements.len() * 32);
    out.extend_from_slice(&word_u64(elements.len() as u64));
    for w in elements {
        out.extend_from_slice(w);
    }
    out
}

/// ABI-encodes a dynamic array of already-ABI-encoded dynamic-tuple
/// element blocks: a length word, one relative-offset word per element
/// (relative to right after the offsets section), then each element's
/// own block concatenated in order.
fn encode_dynamic_array_block(elements: &[Vec<u8>]) -> Vec<u8> {
    let offsets_len = elements.len() * WORD;
    let mut out = Vec::with_capacity(32 + offsets_len + elements.iter().map(Vec::len).sum::<usize>());
    out.extend_from_slice(&word_u64(elements.len() as u64));
    let mut running = offsets_len;
    for e in elements {
        out.extend_from_slice(&word_u64(running as u64));
        running += e.len();
    }
    for e in elements {
        out.extend_from_slice(e);
    }
    out
}

fn encode_allocation(a: &Allocation) -> Vec<u8> {
    let metadata_block = encode_bytes_block(&a.metadata);
    let head_len = 4 * WORD;
    let mut out = Vec::with_capacity(head_len + metadata_block.len());
    out.extend_from_slice(a.destination.as_slice());
    out.extend_from_slice(&a.amount.to_be_bytes::<32>());
    out.extend_from_slice(&word_u8(a.allocation_type));
    out.extend_from_slice(&word_u64(head_len as u64));
    out.extend_from_slice(&metadata_block);
    out
}

fn encode_asset_metadata(m: &AssetMetadata) -> Vec<u8> {
    let metadata_block = encode_bytes_block(&m.metadata);
    let head_len = 2 * WORD;
    let mut out = Vec::with_capacity(head_len + metadata_block.len());
    out.extend_from_slice(&word_u8(m.asset_type));
    out.extend_from_slice(&word_u64(head_len as u64));
    out.extend_from_slice(&metadata_block);
    out
}

fn encode_single_asset_exit(e: &SingleAssetExit) -> Vec<u8> {
    let asset_metadata_block = encode_asset_metadata(&e.asset_metadata);
    let allocation_blocks: Vec<Vec<u8>> = e.allocations.iter().map(encode_allocation).collect();
    let allocations_block = encode_dynamic_array_block(&allocation_blocks);
    let head_len = 3 * WORD;
    let mut out = Vec::with_capacity(head_len + asset_metadata_block.len() + allocations_block.len());
    out.extend_from_slice(&word_address(e.asset));
    out.extend_from_slice(&word_u64(head_len as u64));
    out.extend_from_slice(&word_u64((head_len + asset_metadata_block.len()) as u64));
    out.extend_from_slice(&asset_metadata_block);
    out.extend_from_slice(&allocations_block);
    out
}

fn encode_variable_part(vp: &VariablePart) -> Vec<u8> {
    let outcome_blocks: Vec<Vec<u8>> = vp.outcome.iter().map(encode_single_asset_exit).collect();
    let outcome_block = encode_dynamic_array_block(&outcome_blocks);
    let app_data_block = encode_bytes_block(&vp.app_data);
    let head_len = 4 * WORD;
    let mut out = Vec::with_capacity(head_len + outcome_block.len() + app_data_block.len());
    out.extend_from_slice(&word_u64(head_len as u64));
    out.extend_from_slice(&word_u64((head_len + outcome_block.len()) as u64));
    out.extend_from_slice(&word_u64(vp.turn_num));
    out.extend_from_slice(&word_bool(vp.is_final));
    out.extend_from_slice(&outcome_block);
    out.extend_from_slice(&app_data_block);
    out
}

fn encode_channel_signature(sig: &ChannelSignature) -> Vec<u8> {
    let raw_block = encode_bytes_block(&sig.raw);
    let head_len = 4 * WORD;
    let mut out = Vec::with_capacity(head_len + raw_block.len());
    out.extend_from_slice(&word_u8(sig.v));
    out.extend_from_slice(sig.r.as_slice());
    out.extend_from_slice(sig.s.as_slice());
    out.extend_from_slice(&word_u64(head_len as u64));
    out.extend_from_slice(&raw_block);
    out
}

pub fn encode_signed_variable_part(svp: &SignedVariablePart) -> Vec<u8> {
    let vp_block = encode_variable_part(&svp.variable_part);
    let sig_blocks: Vec<Vec<u8>> = svp.sigs.iter().map(encode_channel_signature).collect();
    let sigs_block = encode_dynamic_array_block(&sig_blocks);
    let head_len = 2 * WORD;
    let mut out = Vec::with_capacity(head_len + vp_block.len() + sigs_block.len());
    out.extend_from_slice(&word_u64(head_len as u64));
    out.extend_from_slice(&word_u64((head_len + vp_block.len()) as u64));
    out.extend_from_slice(&vp_block);
    out.extend_from_slice(&sigs_block);
    out
}

fn encode_fixed_part(fp: &FixedPart) -> Vec<u8> {
    let participant_words: Vec<[u8; 32]> = fp.participants.iter().map(|p| word_address(*p)).collect();
    let participants_block = encode_static_array_block(&participant_words);
    let head_len = 4 * WORD;
    let mut out = Vec::with_capacity(head_len + participants_block.len());
    out.extend_from_slice(&word_u64(head_len as u64));
    out.extend_from_slice(&word_u64(fp.channel_nonce));
    out.extend_from_slice(&word_address(fp.app_definition));
    out.extend_from_slice(&word_u64(fp.challenge_duration));
    out.extend_from_slice(&participants_block);
    out
}

/// ABI-encodes `checkpoint(FixedPart fixedPart, SignedVariablePart[]
/// proof, SignedVariablePart candidate)`'s arguments ONLY — the caller
/// prepends the real 4-byte `checkpoint()` selector
/// (`armada_crypto::generated::charter_abi::armada_nitro_adjudicator::CHECKPOINT_SELECTOR`).
/// Every one of `FixedPart`/`SignedVariablePart[]`/`SignedVariablePart`
/// is itself dynamic (each contains at least one dynamic field), so the
/// 3-word top-level head is three offsets, never an inlined static
/// value.
pub fn encode_checkpoint_args(fixed_part: &FixedPart, proof: &[SignedVariablePart], candidate: &SignedVariablePart) -> Vec<u8> {
    let fixed_part_block = encode_fixed_part(fixed_part);
    let proof_blocks: Vec<Vec<u8>> = proof.iter().map(encode_signed_variable_part).collect();
    let proof_block = encode_dynamic_array_block(&proof_blocks);
    let candidate_block = encode_signed_variable_part(candidate);

    let head_len = 3 * WORD;
    let mut out = Vec::with_capacity(head_len + fixed_part_block.len() + proof_block.len() + candidate_block.len());
    out.extend_from_slice(&word_u64(head_len as u64));
    out.extend_from_slice(&word_u64((head_len + fixed_part_block.len()) as u64));
    out.extend_from_slice(&word_u64((head_len + fixed_part_block.len() + proof_block.len()) as u64));
    out.extend_from_slice(&fixed_part_block);
    out.extend_from_slice(&proof_block);
    out.extend_from_slice(&candidate_block);
    out
}

/// ABI-encodes `challenge(FixedPart fixedPart, SignedVariablePart[]
/// proof, SignedVariablePart candidate, ChannelSignature challengerSig)`'s
/// arguments ONLY — the caller prepends the real 4-byte `challenge()`
/// selector (`challenge_selector()` below). Every one of
/// `FixedPart`/`SignedVariablePart[]`/`SignedVariablePart`/
/// `ChannelSignature` is itself dynamic (each contains at least one
/// dynamic field), so the 4-word top-level head is four offsets, never
/// an inlined static value. Used only by a live PoS fixturenet test
/// playing "the adversary" broadcasting a stale, already-signed state
/// directly — `armada-daemon` itself never calls `challenge()`.
pub fn encode_challenge_args(
    fixed_part: &FixedPart,
    proof: &[SignedVariablePart],
    candidate: &SignedVariablePart,
    challenger_sig: &ChannelSignature,
) -> Vec<u8> {
    let fixed_part_block = encode_fixed_part(fixed_part);
    let proof_blocks: Vec<Vec<u8>> = proof.iter().map(encode_signed_variable_part).collect();
    let proof_block = encode_dynamic_array_block(&proof_blocks);
    let candidate_block = encode_signed_variable_part(candidate);
    let challenger_sig_block = encode_channel_signature(challenger_sig);

    let head_len = 4 * WORD;
    let mut out = Vec::with_capacity(
        head_len + fixed_part_block.len() + proof_block.len() + candidate_block.len() + challenger_sig_block.len(),
    );
    out.extend_from_slice(&word_u64(head_len as u64));
    out.extend_from_slice(&word_u64((head_len + fixed_part_block.len()) as u64));
    out.extend_from_slice(&word_u64((head_len + fixed_part_block.len() + proof_block.len()) as u64));
    out.extend_from_slice(&word_u64(
        (head_len + fixed_part_block.len() + proof_block.len() + candidate_block.len()) as u64,
    ));
    out.extend_from_slice(&fixed_part_block);
    out.extend_from_slice(&proof_block);
    out.extend_from_slice(&candidate_block);
    out.extend_from_slice(&challenger_sig_block);
    out
}

/// `keccak256("challenge(...)")[0..4]` — the generated, ABI-derived
/// selector (never hand-pasted), mirroring `checkpoint_abi::
/// checkpoint_selector`.
pub fn challenge_selector() -> [u8; 4] {
    armada_crypto::generated::charter_abi::armada_nitro_adjudicator::CHALLENGE_SELECTOR
}

/// `AdjudicatorSol.getChannelIdOf`: `keccak256(abi.encode(
/// fixedPart.participants, fixedPart.channelNonce,
/// fixedPart.appDefinition, fixedPart.challengeDuration))` — the exact
/// preimage `encode_fixed_part` already produces for a standalone
/// `(address[], uint64, address, uint48)` tuple.
pub fn channel_id_of(fixed_part: &FixedPart) -> B256 {
    keccak256(encode_fixed_part(fixed_part))
}

/// `AdjudicatorSol.stateHashOf`: `keccak256(abi.encode(channelId,
/// vp.appData, vp.outcome, vp.turnNum, vp.isFinal))` — NOTE the field
/// order (`appData` before `outcome`) differs from `VariablePart`'s own
/// struct declaration order (`outcome` before `appData`), so this is its
/// own preimage, never `encode_variable_part`'s output reused.
pub fn state_hash_of(channel_id: B256, vp: &VariablePart) -> B256 {
    let app_data_block = encode_bytes_block(&vp.app_data);
    let outcome_blocks: Vec<Vec<u8>> = vp.outcome.iter().map(encode_single_asset_exit).collect();
    let outcome_block = encode_dynamic_array_block(&outcome_blocks);

    let head_len = 5 * WORD;
    let mut out = Vec::with_capacity(head_len + app_data_block.len() + outcome_block.len());
    out.extend_from_slice(channel_id.as_slice());
    out.extend_from_slice(&word_u64(head_len as u64));
    out.extend_from_slice(&word_u64((head_len + app_data_block.len()) as u64));
    out.extend_from_slice(&word_u64(vp.turn_num));
    out.extend_from_slice(&word_bool(vp.is_final));
    out.extend_from_slice(&app_data_block);
    out.extend_from_slice(&outcome_block);
    keccak256(out)
}

/// `AdjudicatorSol.challenge`'s own `challengeDigest`:
/// `keccak256(abi.encode(stateHash, "forceMove"))` — the digest a
/// participant's `challengerSig` authorizes.
pub fn forcemove_challenge_digest(state_hash: B256) -> B256 {
    let msg_block = encode_bytes_block(b"forceMove");
    let head_len = 2 * WORD;
    let mut out = Vec::with_capacity(head_len + msg_block.len());
    out.extend_from_slice(state_hash.as_slice());
    out.extend_from_slice(&word_u64(head_len as u64));
    out.extend_from_slice(&msg_block);
    keccak256(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_signed_variable_part(turn_num: u64) -> SignedVariablePart {
        SignedVariablePart {
            variable_part: VariablePart {
                outcome: vec![SingleAssetExit {
                    asset: Address::from_slice(&[0x11; 20]),
                    asset_metadata: AssetMetadata { asset_type: 1, metadata: vec![0xaa, 0xbb] },
                    allocations: vec![Allocation {
                        destination: B256::from([0x22; 32]),
                        amount: U256::from(1_000u64),
                        allocation_type: 3,
                        metadata: vec![],
                    }],
                }],
                app_data: vec![0xde, 0xad, 0xbe, 0xef],
                turn_num,
                is_final: turn_num % 2 == 0,
            },
            sigs: vec![ChannelSignature {
                v: 27,
                r: B256::from([0x33; 32]),
                s: B256::from([0x44; 32]),
                raw: vec![],
            }],
        }
    }

    #[test]
    fn signed_variable_part_round_trips_through_encode_then_decode() {
        let original = sample_signed_variable_part(42);
        let block = encode_signed_variable_part(&original);
        let decoded = decode_signed_variable_part(&block, 0).expect("decodes");
        assert_eq!(decoded, original);
    }

    #[test]
    fn signed_variable_part_array_round_trips_through_encode_then_decode() {
        let originals = vec![sample_signed_variable_part(1), sample_signed_variable_part(2)];
        let blocks: Vec<Vec<u8>> = originals.iter().map(encode_signed_variable_part).collect();
        let array_block = encode_dynamic_array_block(&blocks);
        let decoded = decode_signed_variable_part_array(&array_block, 0).expect("decodes");
        assert_eq!(decoded, originals);
    }

    #[test]
    fn checkpoint_args_place_fixed_part_proof_and_candidate_at_their_declared_offsets() {
        let fixed_part = FixedPart {
            participants: vec![Address::from_slice(&[0x01; 20]), Address::from_slice(&[0x02; 20])],
            channel_nonce: 7,
            app_definition: Address::from_slice(&[0x55; 20]),
            challenge_duration: 100,
        };
        let proof = vec![sample_signed_variable_part(1)];
        let candidate = sample_signed_variable_part(2);

        let args = encode_checkpoint_args(&fixed_part, &proof, &candidate);

        let fixed_part_offset = read_usize(&args, 0).expect("word 0");
        let proof_offset = read_usize(&args, 32).expect("word 1");
        let candidate_offset = read_usize(&args, 64).expect("word 2");
        assert_eq!(fixed_part_offset, 96);

        // fixedPart: participants offset (rel to its own start) + channelNonce + appDefinition + challengeDuration.
        let participants_rel = read_usize(&args, fixed_part_offset).expect("participants offset");
        let channel_nonce = read_u64(&args, fixed_part_offset + 32).expect("channelNonce");
        let app_definition = read_address(&args, fixed_part_offset + 64).expect("appDefinition");
        let challenge_duration = read_u64(&args, fixed_part_offset + 96).expect("challengeDuration");
        assert_eq!(channel_nonce, 7);
        assert_eq!(app_definition, fixed_part.app_definition);
        assert_eq!(challenge_duration, 100);
        let participants_len = read_usize(&args, fixed_part_offset + participants_rel).expect("participants length");
        assert_eq!(participants_len, 2);

        let decoded_proof = decode_signed_variable_part_array(&args, proof_offset).expect("decodes proof");
        assert_eq!(decoded_proof, proof);
        let decoded_candidate = decode_signed_variable_part(&args, candidate_offset).expect("decodes candidate");
        assert_eq!(decoded_candidate, candidate);
    }

    /// Known-answer test against reality (`docs/test-validity.md`): the
    /// SAME `(fixedPart, proof, candidate)` values as the test above,
    /// ABI-encoded independently by the real `ethers::Interface` over the
    /// real compiled `packages/contracts/abi/ArmadaNitroAdjudicator.json`
    /// (not this module's own code) — `ethers.Interface(abi)
    /// .encodeFunctionData("checkpoint", [fixedPart, proof, candidate])`
    /// — byte-for-byte, selector included. Proves `encode_checkpoint_args`
    /// (plus the generated `CHECKPOINT_SELECTOR`) produces the exact
    /// calldata the real contract's own ABI expects, not merely a value
    /// this module's decoder agrees with itself about.
    #[test]
    fn encode_checkpoint_args_matches_a_real_ethers_interface_encoding() {
        let fixed_part = FixedPart {
            participants: vec![Address::from_slice(&[0x01; 20]), Address::from_slice(&[0x02; 20])],
            channel_nonce: 7,
            app_definition: Address::from_slice(&[0x55; 20]),
            challenge_duration: 100,
        };
        let proof = vec![sample_signed_variable_part(1)];
        let candidate = sample_signed_variable_part(2);

        let args = encode_checkpoint_args(&fixed_part, &proof, &candidate);
        let mut calldata = armada_crypto::generated::charter_abi::armada_nitro_adjudicator::CHECKPOINT_SELECTOR.to_vec();
        calldata.extend_from_slice(&args);

        let expected_hex = include_str!("../testdata/checkpoint_known_answer.hex").trim();
        let expected = armada_crypto::hex::decode(expected_hex.strip_prefix("0x").unwrap()).expect("valid hex fixture");
        assert_eq!(calldata, expected);
    }

    /// Known-answer test against reality (`docs/test-validity.md`): the
    /// SAME `(fixedPart, proof, candidate)` values plus a `challengerSig`
    /// this module invents, ABI-encoded independently by the real `cast
    /// calldata "challenge(...)" ...` (a separate `alloy`-based
    /// implementation, never this module's own code) — byte-for-byte,
    /// selector included. Proves `encode_challenge_args` (plus the
    /// generated `CHALLENGE_SELECTOR`) produces the exact calldata the
    /// real contract's own ABI expects.
    #[test]
    fn encode_challenge_args_matches_a_real_cast_calldata_encoding() {
        let fixed_part = FixedPart {
            participants: vec![Address::from_slice(&[0x01; 20]), Address::from_slice(&[0x02; 20])],
            channel_nonce: 7,
            app_definition: Address::from_slice(&[0x55; 20]),
            challenge_duration: 100,
        };
        let proof = vec![sample_signed_variable_part(1)];
        let candidate = sample_signed_variable_part(2);
        let challenger_sig =
            ChannelSignature { v: 28, r: B256::from([0x66; 32]), s: B256::from([0x77; 32]), raw: vec![0x01, 0x02] };

        let args = encode_challenge_args(&fixed_part, &proof, &candidate, &challenger_sig);
        let mut calldata = challenge_selector().to_vec();
        calldata.extend_from_slice(&args);

        let expected_hex = include_str!("../testdata/challenge_known_answer.hex").trim();
        let expected = armada_crypto::hex::decode(expected_hex.strip_prefix("0x").unwrap()).expect("valid hex fixture");
        assert_eq!(calldata, expected);
    }

    /// Known-answer test against reality: `cast abi-encode
    /// "f(address[],uint64,address,uint48)" ... | cast keccak` over the
    /// SAME `fixedPart` the two tests above use.
    #[test]
    fn channel_id_of_matches_a_real_cast_keccak_known_answer() {
        let fixed_part = FixedPart {
            participants: vec![Address::from_slice(&[0x01; 20]), Address::from_slice(&[0x02; 20])],
            channel_nonce: 7,
            app_definition: Address::from_slice(&[0x55; 20]),
            challenge_duration: 100,
        };
        let expected: B256 =
            "0xab9b00eb7318fac4aeb595a2df62ef1b617b0137e0f0c38403e491c22a4a9a4e".parse().expect("valid B256");
        assert_eq!(channel_id_of(&fixed_part), expected);
    }

    /// Known-answer test against reality: `cast abi-encode
    /// "f(bytes32,bytes,(address,(uint8,bytes),(bytes32,uint256,uint8,bytes)[])[],uint48,bool)"
    /// ... | cast keccak` over `channel_id_of`'s own known-answer output
    /// above and `sample_signed_variable_part(1)`'s `variable_part`.
    #[test]
    fn state_hash_of_matches_a_real_cast_keccak_known_answer() {
        let channel_id: B256 =
            "0xab9b00eb7318fac4aeb595a2df62ef1b617b0137e0f0c38403e491c22a4a9a4e".parse().expect("valid B256");
        let vp = sample_signed_variable_part(1).variable_part;
        let expected: B256 =
            "0xcfa08461180d44eb4cff81504380fbb25a937c58b8a8c4c5e82f043ec3e3acff".parse().expect("valid B256");
        assert_eq!(state_hash_of(channel_id, &vp), expected);
    }

    /// Known-answer test against reality: `cast abi-encode "f(bytes32,string)"
    /// <stateHash> "forceMove" | cast keccak` over `state_hash_of`'s own
    /// known-answer output above.
    #[test]
    fn forcemove_challenge_digest_matches_a_real_cast_keccak_known_answer() {
        let state_hash: B256 =
            "0xcfa08461180d44eb4cff81504380fbb25a937c58b8a8c4c5e82f043ec3e3acff".parse().expect("valid B256");
        let expected: B256 =
            "0x092b5f857b9829a7832d8a93c6d91980906b8cf65030f96450b8d4d44b6d2e05".parse().expect("valid B256");
        assert_eq!(forcemove_challenge_digest(state_hash), expected);
    }
}
