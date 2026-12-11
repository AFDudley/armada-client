//! Pure functional Aave v3 `StataToken` (`waUSDC`, ERC-4626) + `IPool` ABI
//! core: calldata encoders/decoders for the handful of entrypoints
//! `crates/daemon/src/hub_vault.rs` drives through a real 2-of-3 FROST-signed
//! `HubCustodianSol.execute(...)`, plus the typed `VaultSlippageBound`
//! (ADR-0017 Invariant I7: every vault action that can mint/redeem/convert a
//! value the chain itself determines carries an explicit, checked minimum
//! acceptable output) and the closed `HubVaultStep` plan builders those
//! calls are assembled from. Zero file/network I/O, zero hidden RNG — every
//! function here is a total, deterministic transition over its arguments,
//! mirroring `crate::hub_custodian`'s own "pure core next to the shell that
//! drives it" discipline.
//!
//! # Ground truth
//!
//! Every selector below is `keccak256("<canonical Solidity signature>")[0..4]`,
//! computed in this module's own `#[cfg(test)]` vectors — never a
//! hand-pasted magic number (mirrors `crate::hub_custodian::abi`'s own
//! generated-selector discipline, and `crates/daemon/src/pool_wallet.rs`'s
//! `erc20_approve_selector`'s identical "compute it, don't paste it"
//! pattern for a plain ERC-20/ERC-4626/Aave `IPool` interface this
//! workspace has no Charter-generated ABI for).
#![forbid(unsafe_code)]

use alloy_primitives::{keccak256, Address, U256};

fn selector(signature: &str) -> [u8; 4] {
    let hash = keccak256(signature.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

fn pad_address(addr: Address) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[12..].copy_from_slice(addr.as_slice());
    out
}

fn address_from_32(word: &[u8]) -> Address {
    Address::from_slice(&word[12..32])
}

fn selector_call(sel: [u8; 4], words: &[[u8; 32]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + words.len() * 32);
    out.extend_from_slice(&sel);
    for word in words {
        out.extend_from_slice(word);
    }
    out
}

// ---------------------------------------------------------------------
// ERC-20
// ---------------------------------------------------------------------

/// `approve(address,uint256)` — `0x095ea7b3`.
pub fn encode_erc20_approve(spender: Address, amount: U256) -> Vec<u8> {
    selector_call(selector("approve(address,uint256)"), &[pad_address(spender), amount.to_be_bytes::<32>()])
}

/// `balanceOf(address)` — `0x70a08231`.
pub fn encode_erc20_balance_of(account: Address) -> Vec<u8> {
    selector_call(selector("balanceOf(address)"), &[pad_address(account)])
}

// ---------------------------------------------------------------------
// ERC-4626 `StataToken` (`waUSDC`)
// ---------------------------------------------------------------------

/// `deposit(uint256,address)` — `0x6e553f65`.
pub fn encode_erc4626_deposit(assets: U256, receiver: Address) -> Vec<u8> {
    selector_call(selector("deposit(uint256,address)"), &[assets.to_be_bytes::<32>(), pad_address(receiver)])
}

/// `redeem(uint256,address,address)` — `0xba087652`.
pub fn encode_erc4626_redeem(shares: U256, receiver: Address, owner: Address) -> Vec<u8> {
    selector_call(
        selector("redeem(uint256,address,address)"),
        &[shares.to_be_bytes::<32>(), pad_address(receiver), pad_address(owner)],
    )
}

/// `previewDeposit(uint256)` — `0xef8b30f7`.
pub fn encode_erc4626_preview_deposit(assets: U256) -> Vec<u8> {
    selector_call(selector("previewDeposit(uint256)"), &[assets.to_be_bytes::<32>()])
}

/// `previewRedeem(uint256)` — `0x4cdad506`.
pub fn encode_erc4626_preview_redeem(shares: U256) -> Vec<u8> {
    selector_call(selector("previewRedeem(uint256)"), &[shares.to_be_bytes::<32>()])
}

/// `convertToAssets(uint256)` — `0x07a2d13a`.
pub fn encode_erc4626_convert_to_assets(shares: U256) -> Vec<u8> {
    selector_call(selector("convertToAssets(uint256)"), &[shares.to_be_bytes::<32>()])
}

/// `convertToShares(uint256)` — `0xc6e6f592`.
pub fn encode_erc4626_convert_to_shares(assets: U256) -> Vec<u8> {
    selector_call(selector("convertToShares(uint256)"), &[assets.to_be_bytes::<32>()])
}

/// `maxRedeem(address)` — `0xd905777e`.
pub fn encode_erc4626_max_redeem(owner: Address) -> Vec<u8> {
    selector_call(selector("maxRedeem(address)"), &[pad_address(owner)])
}

/// `asset()` — `0x38d52e0f`.
pub fn encode_erc4626_asset() -> Vec<u8> {
    selector("asset()").to_vec()
}

// ---------------------------------------------------------------------
// Aave v3 `IPool`
// ---------------------------------------------------------------------

/// `supply(address,uint256,address,uint16)` — `0x617ba037`.
pub fn encode_pool_supply(asset: Address, amount: U256, on_behalf_of: Address, referral_code: u16) -> Vec<u8> {
    selector_call(
        selector("supply(address,uint256,address,uint16)"),
        &[pad_address(asset), amount.to_be_bytes::<32>(), pad_address(on_behalf_of), U256::from(referral_code).to_be_bytes::<32>()],
    )
}

/// `borrow(address,uint256,uint256,uint16,address)` — `0xa415bcad`.
pub fn encode_pool_borrow(
    asset: Address,
    amount: U256,
    interest_rate_mode: U256,
    referral_code: u16,
    on_behalf_of: Address,
) -> Vec<u8> {
    selector_call(
        selector("borrow(address,uint256,uint256,uint16,address)"),
        &[
            pad_address(asset),
            amount.to_be_bytes::<32>(),
            interest_rate_mode.to_be_bytes::<32>(),
            U256::from(referral_code).to_be_bytes::<32>(),
            pad_address(on_behalf_of),
        ],
    )
}

/// `repay(address,uint256,uint256,address)` — `0x573ade81`.
pub fn encode_pool_repay(asset: Address, amount: U256, interest_rate_mode: U256, on_behalf_of: Address) -> Vec<u8> {
    selector_call(
        selector("repay(address,uint256,uint256,address)"),
        &[pad_address(asset), amount.to_be_bytes::<32>(), interest_rate_mode.to_be_bytes::<32>(), pad_address(on_behalf_of)],
    )
}

// ---------------------------------------------------------------------
// Return-value decoders
// ---------------------------------------------------------------------

/// Decodes a `uint256` return value.
pub fn decode_u256(ret: &[u8]) -> Option<U256> {
    if ret.len() < 32 {
        return None;
    }
    Some(U256::from_be_slice(&ret[..32]))
}

/// Decodes an `address` return value.
pub fn decode_address(ret: &[u8]) -> Option<Address> {
    if ret.len() < 32 {
        return None;
    }
    Some(address_from_32(&ret[..32]))
}

// ---------------------------------------------------------------------
// VaultSlippageBound (ADR-0017 Invariant I7)
// ---------------------------------------------------------------------

/// A pre-signed minimum-output slippage guard: `expected_output` is the
/// chain's own live preview (`previewDeposit`/`previewRedeem`/...) read
/// immediately before a vault action is planned, `max_slippage_bps` the
/// caller's tolerance (`10_000` = 100%). Illegal states this type makes
/// unrepresentable: a bound is never constructed from an already-checked
/// output, so every consumer must call `check_output` itself before
/// trusting a vault action's real result (ADR-0017 I7: fail closed on any
/// output below the computed minimum).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultSlippageBound {
    pub expected_output: U256,
    pub max_slippage_bps: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultSlippageError {
    /// `max_slippage_bps` exceeds `10_000` (100%) — not a valid tolerance,
    /// regardless of what the chain later returns.
    InvalidBps(u16),
    /// The real on-chain output fell below the computed minimum acceptable
    /// output for this bound.
    OutputBelowMinimum { actual: U256, min_acceptable: U256 },
}

impl std::fmt::Display for VaultSlippageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VaultSlippageError::InvalidBps(bps) => write!(f, "invalid max_slippage_bps {bps} (must be <= 10_000)"),
            VaultSlippageError::OutputBelowMinimum { actual, min_acceptable } => {
                write!(f, "vault output {actual} below minimum acceptable {min_acceptable}")
            }
        }
    }
}
impl std::error::Error for VaultSlippageError {}

const BPS_DENOMINATOR: u64 = 10_000;

impl VaultSlippageBound {
    /// `expected_output * (10_000 - max_slippage_bps) / 10_000` — the exact
    /// minimum output `check_output` enforces. `max_slippage_bps` above
    /// `10_000` is clamped to `10_000` here (yielding a minimum of zero)
    /// so this stays infallible; `check_output` is what rejects an invalid
    /// bound outright rather than silently treating it as "no minimum".
    pub fn min_acceptable_output(&self) -> U256 {
        let retained_bps = BPS_DENOMINATOR.saturating_sub(self.max_slippage_bps as u64);
        self.expected_output * U256::from(retained_bps) / U256::from(BPS_DENOMINATOR)
    }

    /// Fails closed (ADR-0017 I7) on an invalid `max_slippage_bps` or an
    /// `actual` output below `min_acceptable_output()` — the one gate every
    /// `crates/daemon/src/hub_vault.rs` vault action must pass before it
    /// reports success.
    pub fn check_output(&self, actual: U256) -> Result<(), VaultSlippageError> {
        if self.max_slippage_bps > BPS_DENOMINATOR as u16 {
            return Err(VaultSlippageError::InvalidBps(self.max_slippage_bps));
        }
        let min_acceptable = self.min_acceptable_output();
        if actual < min_acceptable {
            return Err(VaultSlippageError::OutputBelowMinimum { actual, min_acceptable });
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------
// HubVaultStep plan builders
// ---------------------------------------------------------------------

/// One `HubCustodianSol.execute(target, value, calldata, signature)` call's
/// `(target, value, calldata)` triple — `signature` is produced later, per
/// step, by `crates/daemon/src/hub_vault.rs::HubVaultClient::execute_frost_step`
/// (a step plan is pure and FROST-free; only the shell that drives it signs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubVaultStep {
    pub target: Address,
    pub value: U256,
    pub calldata: Vec<u8>,
}

/// Wraps `assets` of USDC held by `custodian` into `wa_usdc` shares, minted
/// back to `custodian`: `[approve(wa_usdc, 0), approve(wa_usdc, assets),
/// wa_usdc.deposit(assets, custodian)]` — the leading `approve(_, 0)` is an
/// exact `forceApprove` reset (ADR-0017 I7: never raise a nonzero allowance
/// on top of a nonzero one), never a plain unconditional `approve(assets)`.
pub fn plan_wrap_usdc_to_wausdc(usdc: Address, wa_usdc: Address, custodian: Address, assets: U256) -> Vec<HubVaultStep> {
    vec![
        HubVaultStep { target: usdc, value: U256::ZERO, calldata: encode_erc20_approve(wa_usdc, U256::ZERO) },
        HubVaultStep { target: usdc, value: U256::ZERO, calldata: encode_erc20_approve(wa_usdc, assets) },
        HubVaultStep { target: wa_usdc, value: U256::ZERO, calldata: encode_erc4626_deposit(assets, custodian) },
    ]
}

/// Redeems `shares` of `wa_usdc` held by `custodian` back into USDC, paid to
/// `custodian`: `[wa_usdc.redeem(shares, custodian, custodian)]` — no
/// `approve` step, since `redeem`'s `owner` is `custodian` itself (an
/// ERC-4626 vault burns its own caller's shares directly, no allowance
/// needed when `owner == msg.sender`).
pub fn plan_redeem_wausdc_to_usdc(wa_usdc: Address, custodian: Address, shares: U256) -> Vec<HubVaultStep> {
    vec![HubVaultStep {
        target: wa_usdc,
        value: U256::ZERO,
        calldata: encode_erc4626_redeem(shares, custodian, custodian),
    }]
}

/// Approves `pool` for exactly `amount` of `token` (reset-then-raise, same
/// I7 discipline as `plan_wrap_usdc_to_wausdc`) and then calls `pool` with
/// the caller-supplied, already-encoded `shield_calldata` — the plan never
/// inspects or re-encodes `shield_calldata` itself, since the exact
/// `PoolSol.shield(...)` payload shape lives in `crates/daemon/src/pool_wallet.rs`,
/// not here.
pub fn plan_approve_and_shield_token(token: Address, pool: Address, amount: U256, shield_calldata: Vec<u8>) -> Vec<HubVaultStep> {
    vec![
        HubVaultStep { target: token, value: U256::ZERO, calldata: encode_erc20_approve(pool, U256::ZERO) },
        HubVaultStep { target: token, value: U256::ZERO, calldata: encode_erc20_approve(pool, amount) },
        HubVaultStep { target: pool, value: U256::ZERO, calldata: shield_calldata },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::str::FromStr;

    fn addr(hex_str: &str) -> Address {
        Address::from_str(hex_str).expect("valid address")
    }

    fn usdc() -> Address {
        addr("0x1111111111111111111111111111111111111111")
    }
    fn wa_usdc() -> Address {
        addr("0x2222222222222222222222222222222222222222")
    }
    fn custodian() -> Address {
        addr("0x3333333333333333333333333333333333333333")
    }
    fn pool() -> Address {
        addr("0x4444444444444444444444444444444444444444")
    }

    // -- selectors, pinned against `keccak256("<sig>")` -----------------

    #[test]
    fn selectors_match_keccak256_signature_hashes() {
        assert_eq!(selector("approve(address,uint256)"), [0x09, 0x5e, 0xa7, 0xb3]);
        assert_eq!(selector("balanceOf(address)"), [0x70, 0xa0, 0x82, 0x31]);
        assert_eq!(selector("deposit(uint256,address)"), [0x6e, 0x55, 0x3f, 0x65]);
        assert_eq!(selector("redeem(uint256,address,address)"), [0xba, 0x08, 0x76, 0x52]);
        assert_eq!(selector("previewDeposit(uint256)"), [0xef, 0x8b, 0x30, 0xf7]);
        assert_eq!(selector("previewRedeem(uint256)"), [0x4c, 0xda, 0xd5, 0x06]);
        assert_eq!(selector("convertToAssets(uint256)"), [0x07, 0xa2, 0xd1, 0x3a]);
        assert_eq!(selector("convertToShares(uint256)"), [0xc6, 0xe6, 0xf5, 0x92]);
        assert_eq!(selector("maxRedeem(address)"), [0xd9, 0x05, 0x77, 0x7e]);
        assert_eq!(selector("asset()"), [0x38, 0xd5, 0x2e, 0x0f]);
        assert_eq!(selector("supply(address,uint256,address,uint16)"), [0x61, 0x7b, 0xa0, 0x37]);
        assert_eq!(selector("borrow(address,uint256,uint256,uint16,address)"), [0xa4, 0x15, 0xbc, 0xad]);
        assert_eq!(selector("repay(address,uint256,uint256,address)"), [0x57, 0x3a, 0xde, 0x81]);
    }

    // -- ABI encode/decode round trips -----------------------------------

    #[test]
    fn encode_erc20_approve_round_trips() {
        let calldata = encode_erc20_approve(wa_usdc(), U256::from(1_000_000u64));
        assert_eq!(calldata.len(), 4 + 64);
        assert_eq!(&calldata[0..4], &[0x09, 0x5e, 0xa7, 0xb3]);
        assert_eq!(decode_address(&calldata[4..36]), Some(wa_usdc()));
        assert_eq!(decode_u256(&calldata[36..68]), Some(U256::from(1_000_000u64)));
    }

    #[test]
    fn encode_erc20_balance_of_round_trips() {
        let calldata = encode_erc20_balance_of(custodian());
        assert_eq!(calldata.len(), 4 + 32);
        assert_eq!(&calldata[0..4], &[0x70, 0xa0, 0x82, 0x31]);
        assert_eq!(decode_address(&calldata[4..36]), Some(custodian()));
    }

    #[test]
    fn encode_erc4626_deposit_round_trips() {
        let calldata = encode_erc4626_deposit(U256::from(42u64), custodian());
        assert_eq!(&calldata[0..4], &[0x6e, 0x55, 0x3f, 0x65]);
        assert_eq!(decode_u256(&calldata[4..36]), Some(U256::from(42u64)));
        assert_eq!(decode_address(&calldata[36..68]), Some(custodian()));
    }

    #[test]
    fn encode_erc4626_redeem_round_trips() {
        let calldata = encode_erc4626_redeem(U256::from(7u64), custodian(), custodian());
        assert_eq!(&calldata[0..4], &[0xba, 0x08, 0x76, 0x52]);
        assert_eq!(decode_u256(&calldata[4..36]), Some(U256::from(7u64)));
        assert_eq!(decode_address(&calldata[36..68]), Some(custodian()));
        assert_eq!(decode_address(&calldata[68..100]), Some(custodian()));
    }

    #[test]
    fn encode_erc4626_preview_and_convert_calls_round_trip() {
        for (encode, sel) in [
            (encode_erc4626_preview_deposit as fn(U256) -> Vec<u8>, [0xef, 0x8b, 0x30, 0xf7]),
            (encode_erc4626_preview_redeem, [0x4c, 0xda, 0xd5, 0x06]),
            (encode_erc4626_convert_to_assets, [0x07, 0xa2, 0xd1, 0x3a]),
            (encode_erc4626_convert_to_shares, [0xc6, 0xe6, 0xf5, 0x92]),
        ] {
            let calldata = encode(U256::from(999u64));
            assert_eq!(&calldata[0..4], &sel);
            assert_eq!(decode_u256(&calldata[4..36]), Some(U256::from(999u64)));
        }
    }

    #[test]
    fn encode_erc4626_max_redeem_and_asset_round_trip() {
        let calldata = encode_erc4626_max_redeem(custodian());
        assert_eq!(&calldata[0..4], &[0xd9, 0x05, 0x77, 0x7e]);
        assert_eq!(decode_address(&calldata[4..36]), Some(custodian()));

        let asset_calldata = encode_erc4626_asset();
        assert_eq!(asset_calldata, vec![0x38, 0xd5, 0x2e, 0x0f]);
    }

    #[test]
    fn encode_pool_supply_round_trips() {
        let calldata = encode_pool_supply(usdc(), U256::from(5_000u64), custodian(), 7u16);
        assert_eq!(&calldata[0..4], &[0x61, 0x7b, 0xa0, 0x37]);
        assert_eq!(decode_address(&calldata[4..36]), Some(usdc()));
        assert_eq!(decode_u256(&calldata[36..68]), Some(U256::from(5_000u64)));
        assert_eq!(decode_address(&calldata[68..100]), Some(custodian()));
        assert_eq!(decode_u256(&calldata[100..132]), Some(U256::from(7u64)));
    }

    #[test]
    fn encode_pool_borrow_round_trips() {
        let calldata = encode_pool_borrow(usdc(), U256::from(1_000u64), U256::from(2u64), 3u16, custodian());
        assert_eq!(&calldata[0..4], &[0xa4, 0x15, 0xbc, 0xad]);
        assert_eq!(decode_address(&calldata[4..36]), Some(usdc()));
        assert_eq!(decode_u256(&calldata[36..68]), Some(U256::from(1_000u64)));
        assert_eq!(decode_u256(&calldata[68..100]), Some(U256::from(2u64)));
        assert_eq!(decode_u256(&calldata[100..132]), Some(U256::from(3u64)));
        assert_eq!(decode_address(&calldata[132..164]), Some(custodian()));
    }

    #[test]
    fn encode_pool_repay_round_trips() {
        let calldata = encode_pool_repay(usdc(), U256::from(1_000u64), U256::from(2u64), custodian());
        assert_eq!(&calldata[0..4], &[0x57, 0x3a, 0xde, 0x81]);
        assert_eq!(decode_address(&calldata[4..36]), Some(usdc()));
        assert_eq!(decode_u256(&calldata[36..68]), Some(U256::from(1_000u64)));
        assert_eq!(decode_u256(&calldata[68..100]), Some(U256::from(2u64)));
        assert_eq!(decode_address(&calldata[100..132]), Some(custodian()));
    }

    #[test]
    fn decode_u256_and_decode_address_reject_short_input() {
        assert_eq!(decode_u256(&[0u8; 31]), None);
        assert_eq!(decode_address(&[0u8; 31]), None);
    }

    // -- VaultSlippageBound boundary tests --------------------------------

    #[test]
    fn min_acceptable_output_computes_exact_bps_retention() {
        let bound = VaultSlippageBound { expected_output: U256::from(1_000_000u64), max_slippage_bps: 50 };
        // 1_000_000 * (10_000 - 50) / 10_000 = 995_000
        assert_eq!(bound.min_acceptable_output(), U256::from(995_000u64));
    }

    #[test]
    fn min_acceptable_output_at_zero_bps_requires_the_full_expected_output() {
        let bound = VaultSlippageBound { expected_output: U256::from(500u64), max_slippage_bps: 0 };
        assert_eq!(bound.min_acceptable_output(), U256::from(500u64));
    }

    #[test]
    fn min_acceptable_output_at_10_000_bps_requires_nothing() {
        let bound = VaultSlippageBound { expected_output: U256::from(500u64), max_slippage_bps: 10_000 };
        assert_eq!(bound.min_acceptable_output(), U256::ZERO);
    }

    #[test]
    fn check_output_accepts_exactly_the_minimum_and_above() {
        let bound = VaultSlippageBound { expected_output: U256::from(1_000_000u64), max_slippage_bps: 50 };
        assert!(bound.check_output(U256::from(995_000u64)).is_ok());
        assert!(bound.check_output(U256::from(995_001u64)).is_ok());
    }

    #[test]
    fn check_output_rejects_one_below_the_minimum() {
        let bound = VaultSlippageBound { expected_output: U256::from(1_000_000u64), max_slippage_bps: 50 };
        let err = bound.check_output(U256::from(994_999u64)).expect_err("below minimum must fail closed");
        assert_eq!(
            err,
            VaultSlippageError::OutputBelowMinimum {
                actual: U256::from(994_999u64),
                min_acceptable: U256::from(995_000u64)
            }
        );
    }

    #[test]
    fn check_output_rejects_max_slippage_bps_above_10_000() {
        let bound = VaultSlippageBound { expected_output: U256::from(1_000u64), max_slippage_bps: 10_001 };
        let err = bound.check_output(U256::from(1_000u64)).expect_err("invalid bps must fail closed");
        assert_eq!(err, VaultSlippageError::InvalidBps(10_001));
    }

    // -- HubVaultStep plan builders ---------------------------------------

    #[test]
    fn plan_wrap_usdc_to_wausdc_emits_reset_then_raise_then_deposit() {
        let steps = plan_wrap_usdc_to_wausdc(usdc(), wa_usdc(), custodian(), U256::from(123u64));
        assert_eq!(steps.len(), 3);
        assert_eq!(steps[0].target, usdc());
        assert_eq!(steps[0].calldata, encode_erc20_approve(wa_usdc(), U256::ZERO));
        assert_eq!(steps[1].target, usdc());
        assert_eq!(steps[1].calldata, encode_erc20_approve(wa_usdc(), U256::from(123u64)));
        assert_eq!(steps[2].target, wa_usdc());
        assert_eq!(steps[2].calldata, encode_erc4626_deposit(U256::from(123u64), custodian()));
        assert!(steps.iter().all(|s| s.value == U256::ZERO));
    }

    #[test]
    fn plan_redeem_wausdc_to_usdc_emits_a_single_redeem_call() {
        let steps = plan_redeem_wausdc_to_usdc(wa_usdc(), custodian(), U256::from(55u64));
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].target, wa_usdc());
        assert_eq!(steps[0].calldata, encode_erc4626_redeem(U256::from(55u64), custodian(), custodian()));
    }

    #[test]
    fn plan_approve_and_shield_token_emits_reset_then_raise_then_the_given_shield_calldata() {
        let shield_calldata = vec![0xaa, 0xbb, 0xcc, 0xdd];
        let steps = plan_approve_and_shield_token(wa_usdc(), pool(), U256::from(77u64), shield_calldata.clone());
        assert_eq!(steps.len(), 3);
        assert_eq!(steps[0].target, wa_usdc());
        assert_eq!(steps[0].calldata, encode_erc20_approve(pool(), U256::ZERO));
        assert_eq!(steps[1].target, wa_usdc());
        assert_eq!(steps[1].calldata, encode_erc20_approve(pool(), U256::from(77u64)));
        assert_eq!(steps[2].target, pool());
        assert_eq!(steps[2].calldata, shield_calldata);
    }
}
