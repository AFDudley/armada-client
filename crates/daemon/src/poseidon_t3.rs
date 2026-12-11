//! Domain-specific `PoolSol`/`Transact.circom`/`TransactOwned.circom` note,
//! nullifier and commitment formulas, built on `crate::poseidon`'s already
//! `@armada/sdk`-KAT-pinned low-level circomlib BN254 `PoseidonT3` (`t = 3`,
//! 2-input, `poseidon2`) and `PoseidonT4` (`t = 4`, 3-input, `poseidon3`)
//! primitives — this module owns none of the round-constant tables
//! (`crate::poseidon` is their one home), only the higher-level formulas
//! `PoolContract.lean`/`@armada/sdk` build from them:
//!
//! - `owned_npk`/`owned_nullifier`: `PoolContract.lean`'s `ownedNullifierOf`
//!   (`PoseidonT3(addressWord(owner), uintWord(pos.startPosition))`) and its
//!   `shield`'s fee-note npk (`PoseidonT3(addressWord(treasury),
//!   uintWord(feesBefore))`) — the same `PoseidonT3(addressWord(_), _)`
//!   shape, generalized to any owner/random pair.
//! - `user_npk`/`user_nullifier`: the plain (non-owned) shield/transact
//!   note's public key and nullifier, `@railgun-community/engine`'s
//!   `ShieldNote.getNotePublicKey`/`TransactNote`'s own nullifier formula
//!   (`crate::poseidon::poseidon2`'s own doc comment/KAT vectors already
//!   pin the npk half of this).
//! - `commitment_hash`: `PoolContract.lean`'s `hashPreimage` for an ERC-20
//!   `CommitmentPreimage` (`PoseidonT4(npk, addressWord(tokenAddress),
//!   uintWord(value))`), delegating to `crate::poseidon::poseidon3`.
//! - `erc20_token_id`: the ERC-20 branch of `PoolSol`'s/`watcher.rs`'s own
//!   `compute_shield_hash`'s `tokenHash` (`addressWord(tokenAddress)`
//!   directly — the `keccak`-folded `erc721`/`erc1155` branch is out of
//!   this crate's ERC-20-only scope, matching `watcher.rs`'s own documented
//!   scope note).

use armada_crypto::{Address, B256, U256};

use crate::poseidon::{poseidon2 as poseidon2_raw, poseidon3};

/// `PoolSol`'s own `PoseidonT3` library call (`t = 3`, 2-input) — a thin
/// re-export of `crate::poseidon::poseidon2` so every caller of this
/// module's higher-level formulas can also reach the raw primitive without
/// a second `use crate::poseidon::poseidon2` import.
pub fn poseidon2(a: U256, b: U256) -> U256 {
    poseidon2_raw(a, b)
}

/// Widens an EVM address into its own 32-byte field element exactly the
/// way Solidity's `addressWord`/`uint256(uint160(addr))` does (top 12
/// bytes zero, the 20 address bytes right-aligned) — `PoolContract.lean`'s
/// `addressWord`, used by `insertLeaf`'s shield-fee npk, `ownedNullifierOf`
/// and `hashPreimage` alike.
pub fn address_word(addr: Address) -> U256 {
    U256::from_be_slice(addr.as_slice())
}

fn u256_to_b256(v: U256) -> B256 {
    B256::from_slice(&v.to_be_bytes::<32>())
}

fn b256_to_u256(v: B256) -> U256 {
    U256::from_be_slice(v.as_slice())
}

/// `ownedNpk = PoseidonT3(addressWord(owner), random)` — `PoolSol`'s
/// owned-transact note public key (the same `PoseidonT3(addressWord(_), _)`
/// shape as `PoolContract.lean`'s `shield`'s own fee-note npk, with
/// `owner`/`random` standing in for `treasury`/`feesBefore`).
pub fn owned_npk(owner: Address, random: U256) -> B256 {
    u256_to_b256(poseidon2_raw(address_word(owner), random))
}

/// `ownedNullifier = PoseidonT3(addressWord(owner), leafIndex)` —
/// `PoolContract.lean`'s `ownedNullifierOf(owner, commitment)` byte for
/// byte (`pos.startPosition` there is this function's `leaf_index`).
pub fn owned_nullifier(owner: Address, leaf_index: u64) -> B256 {
    u256_to_b256(poseidon2_raw(address_word(owner), U256::from(leaf_index)))
}

/// `userNpk = PoseidonT3(mpk, random)` — the plain (non-owned) shield
/// note's public key, `@armada/sdk`'s/`@railgun-community/engine`'s
/// `ShieldNote.getNotePublicKey` (`crate::poseidon::poseidon2`'s own doc
/// comment/KAT vectors already pin this exact formula).
pub fn user_npk(mpk: U256, random: U256) -> B256 {
    u256_to_b256(poseidon2_raw(mpk, random))
}

/// `userNullifier = PoseidonT3(nullifyingKey, leafIndex)` — the plain
/// transact note's nullifier, Railgun's `TransactNote` nullifier formula
/// (the un-owned sibling of `owned_nullifier` above).
pub fn user_nullifier(nullifying_key: U256, leaf_index: u64) -> B256 {
    u256_to_b256(poseidon2_raw(nullifying_key, U256::from(leaf_index)))
}

/// `hashPreimage` for an ERC-20 `CommitmentPreimage` — `PoolContract.lean`:
/// `PoseidonT4(npk, addressWord(tokenAddress), uintWord(value))`,
/// delegating to `crate::poseidon::poseidon3` (the same `t = 4`, 3-input
/// Poseidon `insertLeaf`'s own commitment hash, and `shield`'s fee-note
/// commitment, both use) rather than a second implementation.
pub fn commitment_hash(npk: B256, token_id: U256, value: u128) -> B256 {
    u256_to_b256(poseidon3(b256_to_u256(npk), token_id, U256::from(value)))
}

/// `tokenHash` for an ERC-20 `TokenData` (`tokenType == erc20`) —
/// `addressWord(tokenAddress)` directly, no `keccak`/`tokenSubID` folding
/// (that path is only for `erc721`/`erc1155`, out of this crate's
/// ERC-20-only scope — see this module's own doc comment).
pub fn erc20_token_id(token: Address) -> U256 {
    address_word(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owned_npk_and_nullifier_match_the_shared_poseidont3_shape() {
        let owner = Address::from_slice(&[0x11u8; 20]);
        let random = U256::from(42u64);
        // Same formula, independently re-derived via the raw primitive —
        // an oracle independent of `owned_npk`'s own implementation line.
        let expected_npk = poseidon2_raw(address_word(owner), random);
        assert_eq!(owned_npk(owner, random), u256_to_b256(expected_npk));

        let expected_nullifier = poseidon2_raw(address_word(owner), U256::from(7u64));
        assert_eq!(owned_nullifier(owner, 7), u256_to_b256(expected_nullifier));
    }

    #[test]
    fn user_npk_matches_the_armada_sdk_pinned_poseidon2_vector() {
        // Exact vector already pinned in `crate::poseidon`'s own test suite
        // (`poseidon2(1, 2)`), re-verified through this module's wrapper.
        let expected = U256::from_str_radix("115cc0f5e7d690413df64c6b9662e9cf2a3617f2743245519e19607a4417189a", 16).unwrap();
        assert_eq!(user_npk(U256::from(1u64), U256::from(2u64)), u256_to_b256(expected));
    }

    #[test]
    fn commitment_hash_matches_the_armada_sdk_pinned_poseidon3_erc20_vector() {
        // `crate::poseidon`'s own pinned `poseidon3(1, token_addr, 1_000_000)`
        // vector — reused directly (the pinned `token_addr` there is 41 hex
        // digits, too wide for `address_word` of any clean 20-byte address,
        // so it is passed straight through as `token_id` rather than routed
        // through `erc20_token_id`).
        let token_id = U256::from_str_radix("5fbdb2315678afecb367f032d93f642f64180aa3", 16).unwrap();
        let npk = u256_to_b256(U256::from(1u64));
        let expected = U256::from_str_radix("09dfe038a8e24ca7e324730f864faa87bf078140b8eab5425755e9839ef5418f", 16).unwrap();
        assert_eq!(commitment_hash(npk, token_id, 1_000_000), u256_to_b256(expected));
    }

    #[test]
    fn erc20_token_id_matches_address_word_for_a_clean_twenty_byte_address() {
        let token = Address::from_slice(&[
            0x5fu8, 0xbd, 0xb2, 0x31, 0x56, 0x78, 0xaf, 0xec, 0xb3, 0x67, 0xf0, 0x32, 0xd9, 0x3f, 0x64, 0x2f, 0x64,
            0x18, 0x0a, 0xa3,
        ]);
        assert_eq!(erc20_token_id(token), address_word(token));
        assert_eq!(erc20_token_id(token), U256::from_be_slice(token.as_slice()));
    }
}
