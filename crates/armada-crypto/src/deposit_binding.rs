//! `depositBinding(channelId, expectedHeld)` — real
//! `keccak256(abi.encode(bytes32, uint256))` via `alloy_primitives`,
//! matching `packages/contracts/src/encoders.ts::depositBinding`
//! (`ArmadaNitroAdjudicator.depositBinding`) and its `cast` ground-truth
//! vectors (AC-008):
//! `cast keccak $(cast abi-encode "f(bytes32,uint256)" <id> <held>)`.

use alloy_primitives::{keccak256, B256, U256};

/// A 32-byte channel id, kept as its wire type (never re-encoded through a
/// hex string inside the core — hex is a boundary concern, owned by
/// `crates/daemon`'s HTTP DTOs).
pub type ChannelId = [u8; 32];

/// `keccak256(abi.encode(bytes32 channelId, uint256 expectedHeld))`.
/// `(bytes32, uint256)` are both static ABI types, so `abi.encode` is a
/// plain 64-byte concatenation — `channelId` followed by `expectedHeld`
/// big-endian in 32 bytes — with no dynamic-offset table to build.
pub fn deposit_binding(channel_id: ChannelId, expected_held: U256) -> B256 {
    let mut encoded = [0u8; 64];
    encoded[..32].copy_from_slice(&channel_id);
    encoded[32..].copy_from_slice(&expected_held.to_be_bytes::<32>());
    keccak256(encoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::str::FromStr;

    fn channel_id(hex_str: &str) -> ChannelId {
        let bytes = hex::decode(hex_str).expect("valid hex");
        bytes.try_into().expect("32 bytes")
    }

    // Ground truth: `cast keccak $(cast abi-encode "f(bytes32,uint256)" <id> <held>)`
    // — the exact 3 vectors `packages/contracts/test/contracts.test.ts`
    // pins for the TypeScript `depositBinding` (AC-008 web/native parity).
    #[test]
    fn deposit_binding_matches_cast_ground_truth_vectors() {
        assert_eq!(
            deposit_binding(
                channel_id("0000000000000000000000000000000000000000000000000000000000000001"),
                U256::from(0u64),
            ),
            B256::from_str("0xada5013122d395ba3c54772283fb069b10426056ef8ca54750cb9bb552a59e7d")
                .expect("valid B256")
        );
        assert_eq!(
            deposit_binding(
                channel_id("1111111111111111111111111111111111111111111111111111111111111111"),
                U256::from(1_000_000u64),
            ),
            B256::from_str("0x9b768da0910cd9d678f93c1eb418dc9aa34d36b764aa640d1c73a8ffafd2a73d")
                .expect("valid B256")
        );
        assert_eq!(
            deposit_binding(
                channel_id("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"),
                U256::from(12_345_678_901_234_567_890u128),
            ),
            B256::from_str("0x762297eb23a3887d86100effe24c0f75971609caabcf761c4338be7606ee8e0a")
                .expect("valid B256")
        );
    }
}
