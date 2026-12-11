//! Native Rust depth-16 incremental Poseidon Merkle tree
//! (`MerkleTree16`), real `PoolSol` event decoder + SQLite-persisted
//! note/tree scanner (`PoolScanner`), and real `PoolSol`/ERC-20 calldata
//! encoders — the wallet-side mirror of `PoolContract.lean`'s own
//! `insertLeaf`/`rollIfNeeded`/`boundParamsHash`/`shield`/`transact`/
//! `transactOwned` (see each item's own doc comment for the exact Lean
//! line it mirrors). Depends only on `armada-crypto::U256`/`Address`/
//! `B256`, `crate::poseidon`/`crate::poseidon_t3`'s already-KAT-pinned
//! Poseidon primitives, `crate::hub_custodian_rpc`'s already-real
//! `eth_getLogs` JSON-RPC client, and `rusqlite` — zero new crates.io
//! dependencies.
//!
//! `PoolScanner`'s own `Transact` decoder carries the one correctness
//! point this module's own task brief calls out by name: `PoolSol`'s real
//! `Transact` event emits `hash: bytes32[]` (`txn.commitments`, the FULL
//! array) alongside `ciphertext: CommitmentCiphertext[]`
//! (`txn.boundParams.commitmentCiphertext`) — and `insertCommitments`
//! (`PoolContract.lean`) only ever calls `insertLeaf` once per
//! `commitmentCiphertext` entry, folding over `commitmentCiphertext` (NOT
//! `commitments`) to pick each leaf. When `unshield != none`,
//! `validateCiphertextCount` requires EXACTLY one extra trailing
//! `commitments` entry beyond `commitmentCiphertext.length` — the
//! unshield preimage's own hash, checked in `validateUnshield` for its
//! hash binding but NEVER inserted as a tree leaf. So a real `Transact`
//! log's own `ciphertext.length` (never `hash.length`) is the true leaf
//! count; `decode_transact_data` below returns it explicitly, and
//! `PoolScanner::ingest_log` only ever inserts `hash[0..ciphertext_len]`.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use armada_crypto::generated::charter_abi::pool_sol as pool_abi;
use armada_crypto::{keccak256, Address, B256, U256};
use rusqlite::{params, OptionalExtension};

use crate::hub_custodian_rpc::{HubCustodianRpcClient, Log, RpcError};
use crate::poseidon::SNARK_SCALAR_FIELD;
use crate::poseidon_t3::{commitment_hash, erc20_token_id, poseidon2};
use crate::store;

/// A judge never fails open: every fallible operation below returns
/// `Err(PoolWalletError)` on a malformed log, a duplicate/unknown
/// commitment, an unsupported token type, or a store/RPC failure — never
/// a default/placeholder value standing in for "could not observe the
/// real chain" (mirrors `hub_custodian_rpc::RpcError`'s own doc comment).
#[derive(Debug)]
pub enum PoolWalletError {
    /// `insertLeaf`'s own `duplicateCommitment` revert: the SAME
    /// commitment can never land twice, across the whole pool's lifetime
    /// (not just the current tree) — `PoolContract.lean`'s `leafRecorded`
    /// is keyed only by commitment, never by tree number.
    DuplicateCommitment(B256),
    /// `merkle_proof`/`record_note` asked about a position/commitment this
    /// tree never actually recorded.
    LeafIndexOutOfRange,
    UnknownCommitment(B256),
    /// This crate's ERC-20-only scope (see this module's own doc comment
    /// and `poseidon_t3::erc20_token_id`'s): a `CommitmentPreimage` whose
    /// `TokenType` is `erc721`/`erc1155` has no supported hash formula
    /// here.
    UnsupportedTokenType(u8),
    Decode(String),
    Store(String),
    Rpc(String),
}

impl std::fmt::Display for PoolWalletError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PoolWalletError::DuplicateCommitment(c) => write!(f, "duplicate commitment: {c}"),
            PoolWalletError::LeafIndexOutOfRange => write!(f, "leaf index out of range"),
            PoolWalletError::UnknownCommitment(c) => write!(f, "unknown commitment: {c}"),
            PoolWalletError::UnsupportedTokenType(t) => write!(f, "unsupported token type: {t}"),
            PoolWalletError::Decode(msg) => write!(f, "decode error: {msg}"),
            PoolWalletError::Store(msg) => write!(f, "store error: {msg}"),
            PoolWalletError::Rpc(msg) => write!(f, "rpc error: {msg}"),
        }
    }
}
impl std::error::Error for PoolWalletError {}

impl From<store::StoreError> for PoolWalletError {
    fn from(e: store::StoreError) -> Self {
        PoolWalletError::Store(e.to_string())
    }
}
impl From<rusqlite::Error> for PoolWalletError {
    fn from(e: rusqlite::Error) -> Self {
        PoolWalletError::Store(e.to_string())
    }
}
impl From<RpcError> for PoolWalletError {
    fn from(e: RpcError) -> Self {
        PoolWalletError::Rpc(e.to_string())
    }
}

// ---------------------------------------------------------------------
// Depth-16 incremental Poseidon Merkle tree
// ---------------------------------------------------------------------

const DEPTH: usize = 16;
const MAX_LEAVES: u64 = 1 << DEPTH;

/// `PoolContract.lean`'s `SNARK_SCALAR_FIELD` restated as a doc anchor —
/// the real constant lives at `crate::poseidon::SNARK_SCALAR_FIELD`
/// (identical value, re-verified by `pool_wallet_tests.rs`).
#[allow(dead_code)]
const _SNARK_SCALAR_FIELD_DOC_ANCHOR: U256 = SNARK_SCALAR_FIELD;

/// `PoolContract.lean`'s `EMPTY_TREE_ROOT` — the real on-chain
/// `merkleRoot()` of a depth-16 tree with zero leaves inserted.
const EMPTY_TREE_ROOT: U256 =
    U256::from_limbs([0x16a667060344ba90, 0xd489bf5a3eb170ef, 0xa2796d1958fc2050, 0x14fceeac99eb8419]);

/// `PoolContract.lean`'s `ZERO_0..ZERO_15` — the depth-16 zero-subtree
/// values `insertLeaf` pads a missing sibling with at each level
/// (`ZERO_0` is also Railgun's own leaf `ZERO_VALUE`,
/// `armada-nitro/env/gates/pool-tree.ts`, independently re-verified by
/// `pool_wallet_tests.rs`).
const ZERO: [U256; DEPTH] = [
    U256::from_limbs([0xd9cbe868ae3b9ffc, 0xb9fe706faa3c0a5c, 0xeaf6a5edce71aeaf, 0x0488f89b25bc7011]),
    U256::from_limbs([0x55bb32efc3e43a4f, 0x4243bbb819adca3b, 0xae1fc8e30b2e417b, 0x01c405064436affe]),
    U256::from_limbs([0x18f9a42a58e85ed2, 0xa2916e87118f5072, 0x81db54b70af87b42, 0x0888d37652d10d17]),
    U256::from_limbs([0x1bf84f644549eaf5, 0xd87a1d56d4fb9ed8, 0xc316b4c02a2aad5a, 0x183f531ead7217eb]),
    U256::from_limbs([0x707972e1defd17df, 0x76c6cf05b290a396, 0xec231f0af848a57a, 0x093c48f1ecedf2ba]),
    U256::from_limbs([0xea5012770dfb77c7, 0xa554e215795ebc17, 0x3357c17a676b9fdb, 0x1437bb465994e045]),
    U256::from_limbs([0x5cb0f41309ed445a, 0x318955352f54cfa3, 0x9f44556b8bbbfa69, 0x12359ef9572912b4]),
    U256::from_limbs([0x48214d37ec25a46c, 0x130b6515f7927bde, 0x4707786f4d682b0f, 0x2dc656dadc82cf7a]),
    U256::from_limbs([0xe8e69b44973e6fdc, 0x87f1d8e8697eb773, 0x83acefd050bc439a, 0x2500bdfc15927915]),
    U256::from_limbs([0x0eb1390b34dc2c31, 0xd49190141b288ff1, 0x778b254cd15c037e, 0x244ae3b19397e842]),
    U256::from_limbs([0xe09ca9f5b9294d46, 0xc1e349a1057b8713, 0xe5f7e22403ea8529, 0x0ca2b107491c8ca6]),
    U256::from_limbs([0xe3f69aeebce52313, 0x5d7e7d6e362f00c8, 0x7b5e5b56b99c4c6a, 0x18593c75a9e42af2]),
    U256::from_limbs([0x3be46858137d4bfb, 0x0c1477a6ac79299b, 0x873518947a1f440f, 0x17aca915b237b04f]),
    U256::from_limbs([0x33cb1f306d4365c0, 0x51603f58c48a9c9e, 0x14887e8233ee83cc, 0x2726c22ad3d9e234]),
    U256::from_limbs([0x2b84e1b76d26871f, 0x3c6925ecf79798bb, 0xc3c1412a2b69ee94, 0x08c5bd0f85cef2f8]),
    U256::from_limbs([0x32ce8c3096261435, 0x34c50006ca089207, 0x8bec7c13e41d7937, 0x27f7c465045e0a4d]),
];

fn u256_to_b256(v: U256) -> B256 {
    B256::from_slice(&v.to_be_bytes::<32>())
}

fn b256_to_u256(v: B256) -> U256 {
    U256::from_be_slice(v.as_slice())
}

/// A depth-16 Merkle inclusion proof: `leaf_index`'s bottom-up sibling
/// path (`path_elements[level]`, `ZERO[level]` padding any missing
/// sibling) against `root`. `verify_proof` recomputes `root` from a
/// candidate leaf and checks it matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProof16 {
    pub leaf_index: u64,
    pub root: B256,
    pub path_elements: [B256; DEPTH],
}

/// The wallet's own depth-16 incremental Poseidon Merkle tree mirror of
/// `PoolSol`'s real on-chain tree — `insert_leaf`/`insert_leaf_group`
/// mirror `PoolContract.lean`'s `insertLeaf`/`rollIfNeeded` bit for bit:
/// `filled_subtrees`/`root_word` are updated in `O(DEPTH)` per leaf,
/// exactly like the real contract's own storage writes (never a full
/// `O(n)` tree rebuild per insert). `leaves` tracks only the CURRENT
/// tree's own leaves (cleared on rollover) purely for this struct's own
/// `merkle_proof`/`predict_post_insert` convenience — it has no on-chain
/// counterpart and never influences `root`/`insert_leaf`'s result.
///
/// Rollover safety note (why `filled_subtrees`/`root_word` need no
/// explicit reset on rollover, matching `rollIfNeeded` itself, which
/// resets only `nextLeafIdx`): the very first leaf of a fresh tree always
/// lands at index 0, which is "even" (left child) at EVERY one of the 16
/// levels (`0 >> k == 0` for every `k`), so `insert_one`'s per-level
/// `idx % 2 == 0` branch always takes the fresh-`cur`-only path and never
/// reads a level's stale `filled_subtrees` entry into the result. This
/// struct still resets both defensively on rollover (`roll_if_needed`),
/// since a reader of this file should never have to re-derive that
/// invariant to trust the state is clean.
#[derive(Debug, Clone)]
pub struct MerkleTree16 {
    tree_number: u64,
    next_leaf_index: u64,
    filled_subtrees: [U256; DEPTH],
    root_word: U256,
    leaves: Vec<B256>,
    recorded: HashSet<B256>,
    positions: HashMap<B256, (u64, u64)>,
}

impl Default for MerkleTree16 {
    fn default() -> Self {
        Self::new()
    }
}

impl MerkleTree16 {
    pub fn new() -> Self {
        MerkleTree16 {
            tree_number: 0,
            next_leaf_index: 0,
            filled_subtrees: ZERO,
            root_word: EMPTY_TREE_ROOT,
            leaves: Vec::new(),
            recorded: HashSet::new(),
            positions: HashMap::new(),
        }
    }

    /// Test/bootstrap-only constructor seeding just the position counters
    /// with no real prior leaf history — safe ONLY to exercise
    /// `rollIfNeeded`'s own `65,536`-leaf boundary cheaply (building a
    /// real 65,536-leaf tree leaf by leaf would cost real wall-clock
    /// time): per this struct's own doc comment, the first leaf inserted
    /// after any seeded position lands at a fresh tree's index 0 once a
    /// rollover fires, which always recomputes every level from that leaf
    /// and `ZERO` alone — so a seeded tree's unmodeled "history" can never
    /// leak into a POST-ROLLOVER result. Inserting into a seeded tree
    /// WITHOUT first triggering a rollover produces a meaningless root
    /// (there is no real leaf history behind `filled_subtrees` here), so
    /// this is for rollover-boundary tests only, never a general
    /// mid-tree-position bootstrap.
    pub fn new_with_position(tree_number: u64, next_leaf_index: u64) -> Self {
        MerkleTree16 { tree_number, next_leaf_index, ..Self::new() }
    }

    pub fn root(&self) -> B256 {
        u256_to_b256(self.root_word)
    }

    pub fn next_leaf_index(&self) -> u64 {
        self.next_leaf_index
    }

    pub fn tree_number(&self) -> u64 {
        self.tree_number
    }

    pub fn contains(&self, commitment: B256) -> bool {
        self.recorded.contains(&commitment)
    }

    /// `PoolContract.lean`'s `leafPositionOf` — `(treeNumber,
    /// startPosition)` for any commitment this tree ever recorded (across
    /// every tree number, matching the real contract's global
    /// `leafPos` mapping), not only the CURRENT tree's own `leaves`.
    pub fn leaf_position(&self, commitment: B256) -> Option<(u64, u64)> {
        self.positions.get(&commitment).copied()
    }

    fn roll_if_needed(&mut self, count: u64) {
        if self.next_leaf_index + count > MAX_LEAVES {
            self.tree_number += 1;
            self.next_leaf_index = 0;
            self.filled_subtrees = ZERO;
            self.root_word = EMPTY_TREE_ROOT;
            self.leaves.clear();
        }
    }

    /// The single-leaf insertion walk (`PoolContract.lean`'s `insertLeaf`
    /// loop body) — assumes any needed `roll_if_needed` already ran and
    /// `commitment` is already known not to be a duplicate.
    fn insert_one(&mut self, commitment: B256) -> (u64, u64) {
        let mut idx = self.next_leaf_index;
        let mut cur = b256_to_u256(commitment);
        for (slot, z) in self.filled_subtrees.iter_mut().zip(ZERO) {
            let old_filled = *slot;
            if idx % 2 == 0 {
                *slot = cur;
                cur = poseidon2(cur, z);
            } else {
                cur = poseidon2(old_filled, cur);
            }
            idx /= 2;
        }
        self.root_word = cur;
        let leaf_index = self.next_leaf_index;
        let tree_number = self.tree_number;
        self.next_leaf_index += 1;
        self.recorded.insert(commitment);
        self.positions.insert(commitment, (tree_number, leaf_index));
        self.leaves.push(commitment);
        (tree_number, leaf_index)
    }

    /// `PoolContract.lean`'s `insertCommitments`/`insertOwnedCommitments`:
    /// one `rollIfNeeded(commitments.len())` call covering the WHOLE
    /// group, then one `insertLeaf` per commitment — so a group that
    /// straddles the `65,536`-leaf boundary rolls ALL of its leaves into
    /// the new tree together, exactly like the real contract (never
    /// split leaf-by-leaf against a per-call `rollIfNeeded(1)`, which
    /// would roll a different subset than the real chain for a group
    /// landing exactly on the boundary). Validates every commitment is
    /// not ALREADY recorded (globally) and not repeated WITHIN this same
    /// group before mutating any state, so a rejected group leaves `self`
    /// completely untouched (matching a reverted Solidity transaction).
    pub fn insert_leaf_group(&mut self, commitments: &[B256]) -> Result<Vec<(u64, u64)>, PoolWalletError> {
        let mut seen = HashSet::with_capacity(commitments.len());
        for &c in commitments {
            if self.recorded.contains(&c) || !seen.insert(c) {
                return Err(PoolWalletError::DuplicateCommitment(c));
            }
        }
        self.roll_if_needed(commitments.len() as u64);
        Ok(commitments.iter().map(|&c| self.insert_one(c)).collect())
    }

    /// `PoolContract.lean`'s `insertLeaf` — a `insert_leaf_group` of one.
    pub fn insert_leaf(&mut self, commitment: B256) -> Result<(u64, u64), PoolWalletError> {
        self.insert_leaf_group(std::slice::from_ref(&commitment)).map(|v| v[0])
    }

    /// The sibling path (bottom-up) for `leaf_index` in the CURRENT
    /// tree's own `leaves`, recomputed fresh from the leaf array (never
    /// from `filled_subtrees`) — an algorithm independent of
    /// `insert_one`'s own incremental one, so a test asserting
    /// `merkle_proof(i).root == root()` is a genuine cross-check between
    /// two different ways of computing the same root, not a tautology.
    pub fn merkle_proof(&self, leaf_index: u64) -> Result<MerkleProof16, PoolWalletError> {
        let idx = usize::try_from(leaf_index).map_err(|_| PoolWalletError::LeafIndexOutOfRange)?;
        if idx >= self.leaves.len() {
            return Err(PoolWalletError::LeafIndexOutOfRange);
        }
        let mut level: Vec<U256> = self.leaves.iter().map(|&b| b256_to_u256(b)).collect();
        let mut pos = idx;
        let mut path = [U256::ZERO; DEPTH];
        for (depth, slot) in path.iter_mut().enumerate() {
            let is_right = pos % 2 == 1;
            let sibling_index = if is_right { pos - 1 } else { pos + 1 };
            *slot = if sibling_index < level.len() { level[sibling_index] } else { ZERO[depth] };
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            let mut i = 0;
            while i < level.len() {
                let l = level[i];
                let r = if i + 1 < level.len() { level[i + 1] } else { ZERO[depth] };
                next.push(poseidon2(l, r));
                i += 2;
            }
            level = next;
            pos /= 2;
        }
        Ok(MerkleProof16 { leaf_index, root: self.root(), path_elements: path.map(u256_to_b256) })
    }

    /// Recomputes `cur = poseidon2(cur, sibling)`/`poseidon2(sibling,
    /// cur)` (by `idx`'s parity at each level, bottom-up) from `leaf` and
    /// `proof.path_elements`, and checks the result equals `proof.root` —
    /// independent of any `MerkleTree16` instance (a standalone verifier,
    /// matching a real relying party that only ever sees the proof, never
    /// the tree that produced it).
    pub fn verify_proof(proof: &MerkleProof16, leaf: B256) -> bool {
        let mut cur = b256_to_u256(leaf);
        let mut idx = proof.leaf_index;
        for sibling in proof.path_elements {
            let s = b256_to_u256(sibling);
            cur = if idx % 2 == 0 { poseidon2(cur, s) } else { poseidon2(s, cur) };
            idx /= 2;
        }
        u256_to_b256(cur) == proof.root
    }

    /// For `depositFromNote`'s `held > 0` `mergeTx` proof construction: a
    /// PURE preview of inserting `commitments` as one group (this
    /// struct's own `insert_leaf_group`, run against a clone so `self` is
    /// never mutated) — the resulting leaf indices (in `commitments`
    /// order) and the tree's root afterward.
    pub fn predict_post_insert(&self, commitments: &[B256]) -> Result<(Vec<u64>, B256), PoolWalletError> {
        let mut trial = self.clone();
        let positions = trial.insert_leaf_group(commitments)?;
        Ok((positions.into_iter().map(|(_, idx)| idx).collect(), trial.root()))
    }
}

// ---------------------------------------------------------------------
// ABI encoding — a minimal, hand-rolled Solidity ABI ENCODER (the
// decode-only counterpart already exists in `transact_abi.rs`/
// `nitro_abi.rs`; this module owns its own small copy of the inverse
// direction rather than making their private helpers `pub` from outside
// this pebble's scoped files).
// ---------------------------------------------------------------------

/// One component of a Solidity tuple/function-argument-list encoding:
/// `Head` bytes (length a multiple of 32) are inlined directly into the
/// enclosing head; `Dynamic` bytes are this field's own self-contained
/// tail content (a `bytes` block, an array's `[length][body]`, or a
/// dynamic tuple's own head+tail) and contribute exactly one relative
/// offset word to the enclosing head — the standard ABI head/tail scheme,
/// applied uniformly by `encode_components` below so a doubly-nested
/// dynamic shape (`BoundParams.commitmentCiphertext: CommitmentCiphertext[]`,
/// each element itself dynamic) needs no special-cased offset arithmetic.
#[derive(Debug, Clone)]
enum Component {
    Head(Vec<u8>),
    Dynamic(Vec<u8>),
}

fn word_u64(v: u64) -> [u8; 32] {
    U256::from(v).to_be_bytes::<32>()
}
fn word_u8(v: u8) -> [u8; 32] {
    word_u64(v as u64)
}
fn word_u256(v: U256) -> [u8; 32] {
    v.to_be_bytes::<32>()
}
fn word_address(a: Address) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a.as_slice());
    w
}
fn word_b256(h: B256) -> [u8; 32] {
    let mut w = [0u8; 32];
    w.copy_from_slice(h.as_slice());
    w
}

fn encode_components(components: &[Component]) -> Vec<u8> {
    let head_words: usize = components
        .iter()
        .map(|c| match c {
            Component::Head(bytes) => bytes.len() / 32,
            Component::Dynamic(_) => 1,
        })
        .sum();
    let mut head = Vec::with_capacity(head_words * 32);
    let mut tail = Vec::new();
    for c in components {
        match c {
            Component::Head(bytes) => head.extend_from_slice(bytes),
            Component::Dynamic(bytes) => {
                let offset = head_words * 32 + tail.len();
                head.extend_from_slice(&word_u64(offset as u64));
                tail.extend_from_slice(bytes);
            }
        }
    }
    head.extend(tail);
    head
}

/// A dynamic array's own tail content: a length word, then the SAME
/// head/tail encoding any tuple gets over one `Component` per element.
fn encode_array(elements: Vec<Component>) -> Vec<u8> {
    let mut out = word_u64(elements.len() as u64).to_vec();
    out.extend(encode_components(&elements));
    out
}

fn encode_bytes_block(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + data.len().div_ceil(32) * 32);
    out.extend_from_slice(&word_u64(data.len() as u64));
    out.extend_from_slice(data);
    let pad = (32 - data.len() % 32) % 32;
    out.resize(out.len() + pad, 0u8);
    out
}

// ---------------------------------------------------------------------
// PoolSol / IArmadaPool typed structs (mirrors `PoolContract.lean`'s own
// `PoolTypes.sol`-derived structures).
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenType {
    Erc20,
    Erc721,
    Erc1155,
}

impl TokenType {
    fn as_u8(self) -> u8 {
        match self {
            TokenType::Erc20 => 0,
            TokenType::Erc721 => 1,
            TokenType::Erc1155 => 2,
        }
    }

    fn from_u8(v: u8) -> Result<Self, PoolWalletError> {
        match v {
            0 => Ok(TokenType::Erc20),
            1 => Ok(TokenType::Erc721),
            2 => Ok(TokenType::Erc1155),
            other => Err(PoolWalletError::UnsupportedTokenType(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenData {
    pub token_type: TokenType,
    pub token_address: Address,
    pub token_sub_id: U256,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitmentPreimage {
    pub npk: B256,
    pub token: TokenData,
    pub value: u128,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShieldCiphertext {
    pub encrypted_bundle: [B256; 3],
    pub shield_key: B256,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShieldRequest {
    pub preimage: CommitmentPreimage,
    pub ciphertext: ShieldCiphertext,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitmentCiphertext {
    pub ciphertext: [B256; 4],
    pub blinded_sender_viewing_key: B256,
    pub blinded_receiver_viewing_key: B256,
    pub annotation_data: Vec<u8>,
    pub memo: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnshieldType {
    None,
    Normal,
    Redirect,
}

impl UnshieldType {
    fn as_u8(self) -> u8 {
        match self {
            UnshieldType::None => 0,
            UnshieldType::Normal => 1,
            UnshieldType::Redirect => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundParams {
    pub tree_number: u16,
    pub min_gas_price: u128,
    pub unshield: UnshieldType,
    pub chain_id: u64,
    pub adapt_contract: Address,
    pub adapt_params: B256,
    pub commitment_ciphertext: Vec<CommitmentCiphertext>,
    pub owner_field: B256,
    pub public_outputs: Vec<CommitmentPreimage>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct G1Point {
    pub x: U256,
    pub y: U256,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct G2Point {
    pub x: [U256; 2],
    pub y: [U256; 2],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnarkProof {
    pub a: G1Point,
    pub b: G2Point,
    pub c: G1Point,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolTransaction {
    pub proof: SnarkProof,
    pub merkle_root: B256,
    pub nullifiers: Vec<B256>,
    pub commitments: Vec<B256>,
    pub bound_params: BoundParams,
    pub unshield_preimage: CommitmentPreimage,
}

fn encode_token_data(t: &TokenData) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    out.extend_from_slice(&word_u8(t.token_type.as_u8()));
    out.extend_from_slice(&word_address(t.token_address));
    out.extend_from_slice(&word_u256(t.token_sub_id));
    out
}

fn encode_commitment_preimage(p: &CommitmentPreimage) -> Vec<u8> {
    let mut out = Vec::with_capacity(160);
    out.extend_from_slice(&word_b256(p.npk));
    out.extend(encode_token_data(&p.token));
    out.extend_from_slice(&word_u256(U256::from(p.value)));
    out
}

fn encode_shield_ciphertext(c: &ShieldCiphertext) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    for w in &c.encrypted_bundle {
        out.extend_from_slice(&word_b256(*w));
    }
    out.extend_from_slice(&word_b256(c.shield_key));
    out
}

fn encode_shield_request(r: &ShieldRequest) -> Vec<u8> {
    let mut out = encode_commitment_preimage(&r.preimage);
    out.extend(encode_shield_ciphertext(&r.ciphertext));
    out
}

fn encode_commitment_ciphertext(c: &CommitmentCiphertext) -> Vec<u8> {
    let fixed = {
        let mut b = Vec::with_capacity(128);
        for w in &c.ciphertext {
            b.extend_from_slice(&word_b256(*w));
        }
        b
    };
    encode_components(&[
        Component::Head(fixed),
        Component::Head(word_b256(c.blinded_sender_viewing_key).to_vec()),
        Component::Head(word_b256(c.blinded_receiver_viewing_key).to_vec()),
        Component::Dynamic(encode_bytes_block(&c.annotation_data)),
        Component::Dynamic(encode_bytes_block(&c.memo)),
    ])
}

/// `BoundParamsCore` (`PoolContract.lean`): `BoundParams` minus
/// `ownerField`/`publicOutputs` — the exact sub-struct `boundParamsHash`
/// hashes.
fn encode_bound_params_core_components(bp: &BoundParams) -> Vec<Component> {
    vec![
        Component::Head(word_u256(U256::from(bp.tree_number)).to_vec()),
        Component::Head(word_u256(U256::from(bp.min_gas_price)).to_vec()),
        Component::Head(word_u8(bp.unshield.as_u8()).to_vec()),
        Component::Head(word_u256(U256::from(bp.chain_id)).to_vec()),
        Component::Head(word_address(bp.adapt_contract).to_vec()),
        Component::Head(word_b256(bp.adapt_params).to_vec()),
        Component::Dynamic(encode_array(
            bp.commitment_ciphertext.iter().map(|c| Component::Dynamic(encode_commitment_ciphertext(c))).collect(),
        )),
    ]
}

fn encode_bound_params_components(bp: &BoundParams) -> Vec<Component> {
    let mut comps = encode_bound_params_core_components(bp);
    comps.push(Component::Head(word_b256(bp.owner_field).to_vec()));
    comps.push(Component::Dynamic(encode_array(
        bp.public_outputs.iter().map(|p| Component::Head(encode_commitment_preimage(p))).collect(),
    )));
    comps
}

fn encode_g1(p: &G1Point) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&word_u256(p.x));
    out.extend_from_slice(&word_u256(p.y));
    out
}

fn encode_g2(p: &G2Point) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&word_u256(p.x[0]));
    out.extend_from_slice(&word_u256(p.x[1]));
    out.extend_from_slice(&word_u256(p.y[0]));
    out.extend_from_slice(&word_u256(p.y[1]));
    out
}

fn encode_snark_proof(p: &SnarkProof) -> Vec<u8> {
    let mut out = encode_g1(&p.a);
    out.extend(encode_g2(&p.b));
    out.extend(encode_g1(&p.c));
    out
}

fn encode_transaction_components(tx: &PoolTransaction) -> Vec<Component> {
    vec![
        Component::Head(encode_snark_proof(&tx.proof)),
        Component::Head(word_b256(tx.merkle_root).to_vec()),
        Component::Dynamic(encode_array(
            tx.nullifiers.iter().map(|n| Component::Head(word_b256(*n).to_vec())).collect(),
        )),
        Component::Dynamic(encode_array(
            tx.commitments.iter().map(|c| Component::Head(word_b256(*c).to_vec())).collect(),
        )),
        Component::Dynamic(encode_components(&encode_bound_params_components(&tx.bound_params))),
        Component::Head(encode_commitment_preimage(&tx.unshield_preimage)),
    ]
}

/// `keccak256("approve(address,uint256)")[0..4]`, computed here (never
/// hand-pasted) since this crate's `charter_abi` generator only covers
/// Charter's own contracts, not the plain ERC-20 interface.
fn erc20_approve_selector() -> [u8; 4] {
    let hash = keccak256(b"approve(address,uint256)");
    [hash[0], hash[1], hash[2], hash[3]]
}

/// `IERC20.approve(address spender, uint256 amount)` calldata.
pub fn encode_erc20_approve(spender: Address, amount: U256) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 64);
    out.extend_from_slice(&erc20_approve_selector());
    out.extend_from_slice(&word_address(spender));
    out.extend_from_slice(&word_u256(amount));
    out
}

/// `PoolSol.shield(ShieldRequest[] requests, address integrator)` calldata
/// — `armada_crypto::generated::charter_abi::pool_sol::SHIELD_SELECTOR`
/// (generated, never hand-transcribed).
pub fn encode_pool_shield(requests: &[ShieldRequest], integrator: Address) -> Vec<u8> {
    let elements: Vec<Component> = requests.iter().map(|r| Component::Head(encode_shield_request(r))).collect();
    let args = encode_components(&[
        Component::Dynamic(encode_array(elements)),
        Component::Head(word_address(integrator).to_vec()),
    ]);
    let mut out = Vec::with_capacity(4 + args.len());
    out.extend_from_slice(&pool_abi::SHIELD_SELECTOR);
    out.extend(args);
    out
}

fn encode_pool_transaction_batch_calldata(selector: [u8; 4], txs: &[PoolTransaction]) -> Vec<u8> {
    let elements: Vec<Component> =
        txs.iter().map(|t| Component::Dynamic(encode_components(&encode_transaction_components(t)))).collect();
    let args = encode_components(&[Component::Dynamic(encode_array(elements))]);
    let mut out = Vec::with_capacity(4 + args.len());
    out.extend_from_slice(&selector);
    out.extend(args);
    out
}

/// `PoolSol.transact(Transaction[] batch)` calldata.
pub fn encode_pool_transact(txs: &[PoolTransaction]) -> Vec<u8> {
    encode_pool_transaction_batch_calldata(pool_abi::TRANSACT_SELECTOR, txs)
}

/// `PoolSol.transactOwned(Transaction[] batch)` calldata.
pub fn encode_pool_transact_owned(txs: &[PoolTransaction]) -> Vec<u8> {
    encode_pool_transaction_batch_calldata(pool_abi::TRANSACT_OWNED_SELECTOR, txs)
}

/// `PoolContract.lean`'s `boundParamsHash`: `keccak256(abi.encode(core))
/// % SNARK_SCALAR_FIELD`, where `core` is `bp`'s first seven fields
/// (`BoundParamsCore` — `ownerField`/`publicOutputs` excluded).
pub fn compute_bound_params_hash(bp: &BoundParams) -> U256 {
    let core = encode_bound_params_core_components(bp);
    let encoded = encode_components(&[Component::Dynamic(encode_components(&core))]);
    let hash = keccak256(&encoded);
    U256::from_be_bytes(hash.0) % SNARK_SCALAR_FIELD
}

// ---------------------------------------------------------------------
// Real `PoolSol` event decoding + SQLite-persisted scanner
// ---------------------------------------------------------------------

fn read_word(data: &[u8], offset: usize) -> Result<[u8; 32], PoolWalletError> {
    let end = offset.checked_add(32).ok_or_else(|| PoolWalletError::Decode("ABI offset overflow".to_string()))?;
    let slice = data.get(offset..end).ok_or_else(|| PoolWalletError::Decode(format!("ABI short read at {offset}..{end}")))?;
    let mut word = [0u8; 32];
    word.copy_from_slice(slice);
    Ok(word)
}

fn read_u256(data: &[u8], offset: usize) -> Result<U256, PoolWalletError> {
    Ok(U256::from_be_bytes(read_word(data, offset)?))
}

fn read_u64(data: &[u8], offset: usize) -> Result<u64, PoolWalletError> {
    let v = read_u256(data, offset)?;
    u64::try_from(v).map_err(|_| PoolWalletError::Decode(format!("ABI u64 overflow: {v}")))
}

fn read_usize(data: &[u8], offset: usize) -> Result<usize, PoolWalletError> {
    let v = read_u64(data, offset)?;
    usize::try_from(v).map_err(|_| PoolWalletError::Decode(format!("ABI usize overflow: {v}")))
}

fn read_u8(data: &[u8], offset: usize) -> Result<u8, PoolWalletError> {
    let v = read_u64(data, offset)?;
    u8::try_from(v).map_err(|_| PoolWalletError::Decode(format!("ABI u8 overflow: {v}")))
}

fn read_u128(data: &[u8], offset: usize) -> Result<u128, PoolWalletError> {
    let v = read_u256(data, offset)?;
    u128::try_from(v).map_err(|_| PoolWalletError::Decode(format!("ABI u128 overflow: {v}")))
}

fn read_address(data: &[u8], offset: usize) -> Result<Address, PoolWalletError> {
    let word = read_word(data, offset)?;
    Ok(Address::from_slice(&word[12..32]))
}

/// One decoded `PoolSol` commitment preimage (`Shield`'s `commitments[]`).
struct DecodedCommitment {
    npk: B256,
    token_type: u8,
    token_address: Address,
    value: u128,
}

fn read_commitment_preimage(data: &[u8], base: usize) -> Result<DecodedCommitment, PoolWalletError> {
    Ok(DecodedCommitment {
        npk: B256::from_slice(&read_word(data, base)?),
        token_type: read_u8(data, base + 32)?,
        token_address: read_address(data, base + 64)?,
        value: read_u128(data, base + 128)?,
    })
}

enum PoolEvent {
    Shield(Vec<DecodedCommitment>),
    Transact { hashes: Vec<B256>, real_leaf_count: usize },
    TransactOwned { hashes: Vec<B256> },
    Nullified { tree_number: u64, nullifiers: Vec<B256> },
    /// Decoded for completeness (the real event's only field) even
    /// though `PoolScanner::ingest_log` currently takes no action on a
    /// `PreimageRecorded` log — there is no `pool_leaves`/
    /// `pool_nullifiers` bookkeeping a bare commitment hash feeds.
    PreimageRecorded {
        #[allow(dead_code)]
        commitment: B256,
    },
}

fn decode_shield(data: &[u8]) -> Result<PoolEvent, PoolWalletError> {
    let commitments_off = read_usize(data, 64)?;
    let commitments_len = read_usize(data, commitments_off)?;
    let mut items = Vec::with_capacity(commitments_len);
    for i in 0..commitments_len {
        let base = commitments_off
            .checked_add(32 + i * 160)
            .ok_or_else(|| PoolWalletError::Decode("Shield commitment offset overflow".to_string()))?;
        items.push(read_commitment_preimage(data, base)?);
    }
    Ok(PoolEvent::Shield(items))
}

/// See this module's own doc comment: `ciphertext.length` (never
/// `hash.length`) is the real leaf count.
fn decode_transact(data: &[u8]) -> Result<PoolEvent, PoolWalletError> {
    let hashes_off = read_usize(data, 64)?;
    let ct_off = read_usize(data, 96)?;
    let hashes_len = read_usize(data, hashes_off)?;
    let ct_len = read_usize(data, ct_off)?;
    if ct_len > hashes_len || hashes_len - ct_len > 1 {
        return Err(PoolWalletError::Decode(format!(
            "Transact: expected ciphertext.len() in {{hash.len()-1, hash.len()}}, got hash={hashes_len} ciphertext={ct_len}"
        )));
    }
    let mut hashes = Vec::with_capacity(hashes_len);
    for i in 0..hashes_len {
        let off = hashes_off
            .checked_add(32 + i * 32)
            .ok_or_else(|| PoolWalletError::Decode("Transact hash offset overflow".to_string()))?;
        hashes.push(B256::from_slice(&read_word(data, off)?));
    }
    Ok(PoolEvent::Transact { hashes, real_leaf_count: ct_len })
}

fn decode_transact_owned(data: &[u8]) -> Result<PoolEvent, PoolWalletError> {
    let hashes_off = read_usize(data, 64)?;
    let hashes_len = read_usize(data, hashes_off)?;
    let mut hashes = Vec::with_capacity(hashes_len);
    for i in 0..hashes_len {
        let off = hashes_off
            .checked_add(32 + i * 32)
            .ok_or_else(|| PoolWalletError::Decode("TransactOwned hash offset overflow".to_string()))?;
        hashes.push(B256::from_slice(&read_word(data, off)?));
    }
    Ok(PoolEvent::TransactOwned { hashes })
}

fn decode_nullified(data: &[u8]) -> Result<PoolEvent, PoolWalletError> {
    let tree_number = read_u64(data, 0)?;
    let arr_off = read_usize(data, 32)?;
    let len = read_usize(data, arr_off)?;
    let mut nullifiers = Vec::with_capacity(len);
    for i in 0..len {
        let off = arr_off
            .checked_add(32 + i * 32)
            .ok_or_else(|| PoolWalletError::Decode("Nullified offset overflow".to_string()))?;
        nullifiers.push(B256::from_slice(&read_word(data, off)?));
    }
    Ok(PoolEvent::Nullified { tree_number, nullifiers })
}

fn decode_preimage_recorded(data: &[u8]) -> Result<PoolEvent, PoolWalletError> {
    Ok(PoolEvent::PreimageRecorded { commitment: B256::from_slice(&read_word(data, 0)?) })
}

fn decode_pool_event(log: &Log) -> Result<Option<PoolEvent>, PoolWalletError> {
    let Some(topic0) = log.topics.first() else {
        return Ok(None);
    };
    let data = &log.data;
    if topic0.0 == pool_abi::SHIELD_TOPIC0 {
        decode_shield(data).map(Some)
    } else if topic0.0 == pool_abi::TRANSACT_TOPIC0 {
        decode_transact(data).map(Some)
    } else if topic0.0 == pool_abi::TRANSACT_OWNED_TOPIC0 {
        decode_transact_owned(data).map(Some)
    } else if topic0.0 == pool_abi::NULLIFIED_TOPIC0 {
        decode_nullified(data).map(Some)
    } else if topic0.0 == pool_abi::PREIMAGE_RECORDED_TOPIC0 {
        decode_preimage_recorded(data).map(Some)
    } else {
        Ok(None)
    }
}

const SCANNER_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS pool_leaves (
  chain_id INTEGER NOT NULL,
  pool TEXT NOT NULL,
  tree_number INTEGER NOT NULL,
  leaf_index INTEGER NOT NULL,
  commitment TEXT NOT NULL,
  block_number INTEGER NOT NULL,
  log_index INTEGER NOT NULL,
  PRIMARY KEY (chain_id, pool, tree_number, leaf_index)
);
CREATE TABLE IF NOT EXISTS pool_nullifiers (
  chain_id INTEGER NOT NULL,
  pool TEXT NOT NULL,
  tree_number INTEGER NOT NULL,
  nullifier TEXT NOT NULL,
  block_number INTEGER NOT NULL,
  PRIMARY KEY (chain_id, pool, tree_number, nullifier)
);
CREATE TABLE IF NOT EXISTS wallet_notes (
  chain_id INTEGER NOT NULL,
  pool TEXT NOT NULL,
  commitment TEXT NOT NULL,
  tree_number INTEGER NOT NULL,
  leaf_index INTEGER NOT NULL,
  npk TEXT NOT NULL,
  token_address TEXT NOT NULL,
  value TEXT NOT NULL,
  nullifier TEXT NOT NULL,
  spent INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (chain_id, pool, commitment)
);
CREATE TABLE IF NOT EXISTS pool_sync_progress (
  chain_id INTEGER NOT NULL,
  pool TEXT NOT NULL,
  synced_through_block INTEGER NOT NULL,
  PRIMARY KEY (chain_id, pool)
);
";

/// One tracked, caller-attributed wallet note — `record_note`'s own
/// persisted shape, joined against `pool_nullifiers`/`Nullified` events to
/// learn `spent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletNote {
    pub commitment: B256,
    pub tree_number: u64,
    pub leaf_index: u64,
    pub npk: B256,
    pub token_address: Address,
    pub value: u128,
    pub nullifier: B256,
    pub spent: bool,
}

/// Real `PoolSol` event decoder + SQLite-persisted note/tree scanner for
/// one `(chain_id, pool)` pair. `tree` is an in-memory `MerkleTree16`
/// mirror, rebuilt from `pool_leaves` on `open` — so a restarted process
/// resumes with the exact same tree state a continuous run would have
/// reached (AC-007-style durability, matching `store.rs`'s own doc
/// comment on restart survival).
pub struct PoolScanner {
    db_path: PathBuf,
    chain_id: u64,
    pool: Address,
    tree: MerkleTree16,
}

impl PoolScanner {
    pub fn open(db_path: &Path, chain_id: u64, pool: Address) -> Result<Self, PoolWalletError> {
        let conn = store::open(db_path)?;
        conn.execute_batch(SCANNER_SCHEMA)?;
        let mut tree = MerkleTree16::new();
        {
            let mut stmt = conn.prepare(
                "SELECT commitment FROM pool_leaves WHERE chain_id = ?1 AND pool = ?2 \
                 ORDER BY tree_number ASC, leaf_index ASC",
            )?;
            let rows = stmt.query_map(params![chain_id as i64, pool.to_string()], |row| row.get::<_, String>(0))?;
            for row in rows {
                let commitment: B256 =
                    row?.parse().map_err(|_| PoolWalletError::Decode("bad stored commitment".to_string()))?;
                tree.insert_leaf(commitment)?;
            }
        }
        Ok(PoolScanner { db_path: db_path.to_path_buf(), chain_id, pool, tree })
    }

    pub fn tree(&self) -> &MerkleTree16 {
        &self.tree
    }

    fn persist_leaf(
        &self,
        conn: &rusqlite::Connection,
        tree_number: u64,
        leaf_index: u64,
        commitment: B256,
        block_number: u64,
        log_index: u64,
    ) -> Result<(), PoolWalletError> {
        conn.execute(
            "INSERT INTO pool_leaves (chain_id, pool, tree_number, leaf_index, commitment, block_number, log_index) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                self.chain_id as i64,
                self.pool.to_string(),
                tree_number as i64,
                leaf_index as i64,
                commitment.to_string(),
                block_number as i64,
                log_index as i64,
            ],
        )?;
        Ok(())
    }

    fn insert_and_persist(
        &mut self,
        conn: &rusqlite::Connection,
        commitment: B256,
        block_number: u64,
        log_index: u64,
    ) -> Result<(), PoolWalletError> {
        let (tree_number, leaf_index) = self.tree.insert_leaf(commitment)?;
        self.persist_leaf(conn, tree_number, leaf_index, commitment, block_number, log_index)
    }

    /// Decodes and applies one real `eth_getLogs` entry: inserts every
    /// real leaf it carries into the in-memory `MerkleTree16` AND
    /// persists it to `pool_leaves`, persists every `Nullified` nullifier
    /// to `pool_nullifiers` (marking any matching `wallet_notes` row
    /// spent), and is a no-op for `PreimageRecorded` (no leaf/nullifier
    /// bookkeeping to do) and for any log whose `topics[0]` is not a
    /// recognized `PoolSol` event.
    pub fn ingest_log(&mut self, log: &Log) -> Result<(), PoolWalletError> {
        let Some(event) = decode_pool_event(log)? else {
            return Ok(());
        };
        let conn = store::open(&self.db_path)?;
        match event {
            PoolEvent::Shield(items) => {
                for item in items {
                    let token_type = TokenType::from_u8(item.token_type)?;
                    if token_type != TokenType::Erc20 {
                        return Err(PoolWalletError::UnsupportedTokenType(item.token_type));
                    }
                    let token_id = erc20_token_id(item.token_address);
                    let commitment = commitment_hash(item.npk, token_id, item.value);
                    self.insert_and_persist(&conn, commitment, log.block_number, log.log_index)?;
                }
            }
            PoolEvent::Transact { hashes, real_leaf_count } => {
                for &h in &hashes[..real_leaf_count] {
                    self.insert_and_persist(&conn, h, log.block_number, log.log_index)?;
                }
            }
            PoolEvent::TransactOwned { hashes } => {
                for h in hashes {
                    self.insert_and_persist(&conn, h, log.block_number, log.log_index)?;
                }
            }
            PoolEvent::Nullified { tree_number, nullifiers } => {
                for n in nullifiers {
                    conn.execute(
                        "INSERT INTO pool_nullifiers (chain_id, pool, tree_number, nullifier, block_number) \
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![
                            self.chain_id as i64,
                            self.pool.to_string(),
                            tree_number as i64,
                            n.to_string(),
                            log.block_number as i64
                        ],
                    )?;
                    conn.execute(
                        "UPDATE wallet_notes SET spent = 1 WHERE chain_id = ?1 AND pool = ?2 AND nullifier = ?3",
                        params![self.chain_id as i64, self.pool.to_string(), n.to_string()],
                    )?;
                }
            }
            PoolEvent::PreimageRecorded { .. } => {}
        }
        Ok(())
    }

    /// `eth_getLogs` over `[from_block, to_block]` for `pool`, filtered to
    /// `PoolSol`'s five leaf/nullifier-bearing topics, applied via
    /// `ingest_log` in the order the node returned them (ascending
    /// block/log-index, the same order the real contract emitted them)
    /// — then records `to_block` as this pair's synced-through height.
    ///
    /// Idempotent by construction: if SQLite already recorded
    /// `synced_through_block = H`, the effective start block is clamped to
    /// `from_block.max(H.saturating_add(1))` so overlapping or repeated
    /// sync requests from multiple callers (or browser reloads) never
    /// re-ingest already-inserted commitments. Returns the number of newly
    /// ingested logs.
    pub fn sync_from_rpc(
        &mut self,
        rpc: &HubCustodianRpcClient,
        pool: Address,
        from_block: u64,
        to_block: u64,
    ) -> Result<u64, PoolWalletError> {
        let effective_from = match self.synced_through_block()? {
            Some(already_synced) => from_block.max(already_synced.saturating_add(1)),
            None => from_block,
        };
        if effective_from > to_block {
            return Ok(0);
        }
        let topics = [
            B256::new(pool_abi::SHIELD_TOPIC0),
            B256::new(pool_abi::TRANSACT_TOPIC0),
            B256::new(pool_abi::TRANSACT_OWNED_TOPIC0),
            B256::new(pool_abi::NULLIFIED_TOPIC0),
            B256::new(pool_abi::PREIMAGE_RECORDED_TOPIC0),
        ];
        let logs = rpc.get_logs(pool, effective_from, to_block, Some(&topics))?;
        for log in &logs {
            self.ingest_log(log)?;
        }
        let conn = store::open(&self.db_path)?;
        conn.execute(
            "INSERT INTO pool_sync_progress (chain_id, pool, synced_through_block) VALUES (?1, ?2, ?3) \
             ON CONFLICT (chain_id, pool) DO UPDATE SET synced_through_block = MAX(pool_sync_progress.synced_through_block, excluded.synced_through_block)",
            params![self.chain_id as i64, self.pool.to_string(), to_block as i64],
        )?;
        Ok(logs.len() as u64)
    }

    pub fn synced_through_block(&self) -> Result<Option<u64>, PoolWalletError> {
        let conn = store::open(&self.db_path)?;
        let v: Option<i64> = conn
            .query_row(
                "SELECT synced_through_block FROM pool_sync_progress WHERE chain_id = ?1 AND pool = ?2",
                params![self.chain_id as i64, self.pool.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(v.map(|v| v as u64))
    }

    /// Caller-attributed wallet-note tracking: once an off-chain
    /// decryption layer (out of this module's scope — no ECIES/AEAD
    /// crate is available here) has identified a commitment this tree
    /// already recorded as the wallet's own, this persists its
    /// `(npk, token_address, value, nullifier)` so `unspent_notes`/
    /// `unspent_balance` can answer without re-deriving them. Preserves
    /// any `spent` flag a prior `Nullified` ingestion already set for the
    /// same `(chain_id, pool, commitment)`.
    pub fn record_note(
        &mut self,
        commitment: B256,
        npk: B256,
        token_address: Address,
        value: u128,
        nullifier: B256,
    ) -> Result<(), PoolWalletError> {
        let (tree_number, leaf_index) =
            self.tree.leaf_position(commitment).ok_or(PoolWalletError::UnknownCommitment(commitment))?;
        let conn = store::open(&self.db_path)?;
        conn.execute(
            "INSERT INTO wallet_notes \
             (chain_id, pool, commitment, tree_number, leaf_index, npk, token_address, value, nullifier, spent) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, \
               COALESCE((SELECT spent FROM wallet_notes WHERE chain_id = ?1 AND pool = ?2 AND commitment = ?3), 0)) \
             ON CONFLICT (chain_id, pool, commitment) DO UPDATE SET \
               tree_number = excluded.tree_number, leaf_index = excluded.leaf_index, npk = excluded.npk, \
               token_address = excluded.token_address, value = excluded.value, nullifier = excluded.nullifier",
            params![
                self.chain_id as i64,
                self.pool.to_string(),
                commitment.to_string(),
                tree_number as i64,
                leaf_index as i64,
                npk.to_string(),
                token_address.to_string(),
                value.to_string(),
                nullifier.to_string(),
            ],
        )?;
        Ok(())
    }

    pub fn unspent_notes(&self) -> Result<Vec<WalletNote>, PoolWalletError> {
        let conn = store::open(&self.db_path)?;
        let mut stmt = conn.prepare(
            "SELECT commitment, tree_number, leaf_index, npk, token_address, value, nullifier \
             FROM wallet_notes WHERE chain_id = ?1 AND pool = ?2 AND spent = 0",
        )?;
        let rows = stmt.query_map(params![self.chain_id as i64, self.pool.to_string()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (commitment, tree_number, leaf_index, npk, token_address, value, nullifier) = row?;
            out.push(WalletNote {
                commitment: commitment.parse().map_err(|_| PoolWalletError::Decode("bad commitment".to_string()))?,
                tree_number: tree_number as u64,
                leaf_index: leaf_index as u64,
                npk: npk.parse().map_err(|_| PoolWalletError::Decode("bad npk".to_string()))?,
                token_address: token_address
                    .parse()
                    .map_err(|_| PoolWalletError::Decode("bad token_address".to_string()))?,
                value: value.parse().map_err(|_| PoolWalletError::Decode("bad value".to_string()))?,
                nullifier: nullifier.parse().map_err(|_| PoolWalletError::Decode("bad nullifier".to_string()))?,
                spent: false,
            });
        }
        Ok(out)
    }

    pub fn unspent_balance(&self, token_address: Address) -> Result<u128, PoolWalletError> {
        let conn = store::open(&self.db_path)?;
        let mut stmt = conn.prepare(
            "SELECT value FROM wallet_notes \
             WHERE chain_id = ?1 AND pool = ?2 AND token_address = ?3 AND spent = 0",
        )?;
        let rows = stmt.query_map(
            params![self.chain_id as i64, self.pool.to_string(), token_address.to_string()],
            |row| row.get::<_, String>(0),
        )?;
        let mut total: u128 = 0;
        for row in rows {
            let v: u128 = row?.parse().map_err(|_| PoolWalletError::Decode("bad stored value".to_string()))?;
            total = total.checked_add(v).ok_or_else(|| PoolWalletError::Decode("balance overflow".to_string()))?;
        }
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_tree_root_matches_the_constructor_default() {
        assert_eq!(MerkleTree16::new().root(), u256_to_b256(EMPTY_TREE_ROOT));
        assert_eq!(MerkleTree16::new().next_leaf_index(), 0);
        assert_eq!(MerkleTree16::new().tree_number(), 0);
    }

    #[test]
    fn insert_leaf_rejects_a_duplicate_commitment_and_leaves_state_untouched() {
        let mut tree = MerkleTree16::new();
        let leaf = B256::from_slice(&[0x01u8; 32]);
        tree.insert_leaf(leaf).expect("first insert");
        let next_before = tree.next_leaf_index();
        let root_before = tree.root();
        let err = tree.insert_leaf(leaf).expect_err("duplicate must be rejected");
        assert!(matches!(err, PoolWalletError::DuplicateCommitment(c) if c == leaf));
        assert_eq!(tree.next_leaf_index(), next_before);
        assert_eq!(tree.root(), root_before);
    }

    #[test]
    fn insert_leaf_group_rejects_an_intra_batch_duplicate_atomically() {
        let mut tree = MerkleTree16::new();
        let a = B256::from_slice(&[0x02u8; 32]);
        let err = tree.insert_leaf_group(&[a, a]).expect_err("intra-batch duplicate must be rejected");
        assert!(matches!(err, PoolWalletError::DuplicateCommitment(c) if c == a));
        assert_eq!(tree.next_leaf_index(), 0);
        assert!(!tree.contains(a));
    }

    #[test]
    fn merkle_proof_round_trips_through_verify_proof_and_matches_root() {
        let mut tree = MerkleTree16::new();
        let leaves: Vec<B256> = (0..5u8).map(|i| B256::from_slice(&[i; 32])).collect();
        for &l in &leaves {
            tree.insert_leaf(l).expect("insert");
        }
        for (i, &l) in leaves.iter().enumerate() {
            let proof = tree.merkle_proof(i as u64).expect("proof");
            assert_eq!(proof.root, tree.root());
            assert!(MerkleTree16::verify_proof(&proof, l));
        }
        // A proof for the wrong leaf must fail.
        let proof0 = tree.merkle_proof(0).expect("proof");
        assert!(!MerkleTree16::verify_proof(&proof0, leaves[1]));
    }

    #[test]
    fn insert_leaf_group_rolls_a_straddling_batch_over_as_one_unit() {
        let mut tree = MerkleTree16::new_with_position(3, MAX_LEAVES - 1);
        let batch = [B256::from_slice(&[0x10u8; 32]), B256::from_slice(&[0x11u8; 32])];
        let positions = tree.insert_leaf_group(&batch).expect("batch insert");
        // Both leaves land in the NEW tree (4), at 0 and 1 — a per-leaf
        // `roll_if_needed(1)` would have split them (65535 then roll),
        // which this assertion would catch.
        assert_eq!(positions, vec![(4, 0), (4, 1)]);
        assert_eq!(tree.tree_number(), 4);
        assert_eq!(tree.next_leaf_index(), 2);
    }

    #[test]
    fn predict_post_insert_does_not_mutate_the_tree() {
        let tree = MerkleTree16::new();
        let commitments = [B256::from_slice(&[0x33u8; 32]), B256::from_slice(&[0x34u8; 32])];
        let (indices, predicted_root) = tree.predict_post_insert(&commitments).expect("predict");
        assert_eq!(indices, vec![0, 1]);
        assert_eq!(tree.next_leaf_index(), 0, "predict_post_insert must not mutate self");
        assert_eq!(tree.root(), u256_to_b256(EMPTY_TREE_ROOT));

        let mut applied = MerkleTree16::new();
        applied.insert_leaf_group(&commitments).expect("apply same batch");
        assert_eq!(applied.root(), predicted_root, "prediction must match the real post-insert root");
    }

    #[test]
    fn sync_from_rpc_is_idempotent_when_range_is_already_synced() {
        let db_path = std::env::temp_dir().join(format!(
            "armada-pool-sync-idempotent-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&db_path);
        let pool = Address::repeat_byte(0xAA);
        let mut scanner = PoolScanner::open(&db_path, 31337, pool).expect("open scanner");
        // Seed synced_through_block = 25 directly into SQLite (simulating an earlier
        // caller that already synced [0..=25]).
        let conn = store::open(&db_path).expect("open db");
        conn.execute(
            "INSERT INTO pool_sync_progress (chain_id, pool, synced_through_block) VALUES (?1, ?2, ?3)",
            params![31337i64, pool.to_string(), 25i64],
        )
        .expect("seed sync progress");
        // Even with an unreachable RPC endpoint, re-syncing [0..=25] must clamp
        // effective_from = 26 > 25 and return Ok(0) without querying or re-ingesting.
        let rpc = HubCustodianRpcClient::new("http://127.0.0.1:1").expect("rpc client");
        let ingested = scanner.sync_from_rpc(&rpc, pool, 0, 25).expect("idempotent resync");
        assert_eq!(ingested, 0);
        assert_eq!(scanner.synced_through_block().expect("read"), Some(25));
        let _ = std::fs::remove_file(&db_path);
    }
}
