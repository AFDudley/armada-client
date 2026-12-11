//! ADR-0017 Option 2 multi-asset `[USDC, waUSDC]` outcome parser, asset
//! allow-list, conservation and per-asset exit module (Wave A3) — a pure
//! functional, zero-I/O core over `crate::nitro_abi`'s `SingleAssetExit`/
//! `Allocation`/`VariablePart`/`ChannelSignature` types, ready to compose
//! directly with `core_model::hub_swap_step` and
//! `crate::nitro_peer::NitroPeerManager` in Wave B (never a network,
//! filesystem, or clock call anywhere below — `verify_quote_match`'s "now"
//! is an explicit `now_unix_secs: u64` parameter, never
//! `SystemTime::now()`).
//!
//! Five invariants this module enforces, fail-closed, never a best-effort
//! partial result:
//!
//! - **I1** (closed asset allow-list): `Option2AssetAllowList::classify`
//!   rejects any asset address not exactly equal to one of the listed
//!   addresses — a rebasing `aUSDC`/`stETH` impostor deployed at an
//!   unlisted address is refused exactly like any other unknown token,
//!   never accepted by name or behavior.
//! - **I2** (exact per-asset conservation across an atomic swap):
//!   `validate_atomic_swap` requires `before`/`after` to conserve BOTH
//!   assets' total raw units exactly, with non-zero, opposite-direction
//!   movement of the user's own share — never a one-legged or no-op
//!   "swap".
//! - **I3** (user-signs-first quote ordering): `verify_quote_match`/
//!   `verify_user_signed_first` require a live, matching quote AND a real
//!   ECDSA signature from the user's own address before a Hub co-signs —
//!   fails closed on an expired quote, a mismatched direction/amount, a
//!   forged signature, or a 96-byte FROST signature smuggled into the
//!   user's own slot.
//! - **I4** (raw units, never rates): `DualAssetBalances`/
//!   `parse_dual_asset_outcome` accumulate exact on-chain raw token units
//!   — no `f64`, no implicit rate conversion anywhere in this module.
//! - **I5** (independent per-asset exit): `find_asset_exit_index`/
//!   `encode_single_asset_exit_indices` locate one asset's own
//!   `assetIndex`/allocation indices so `AdjudicatorSol.transfer` can exit
//!   `USDC` and `waUSDC` completely independently of one another.

use std::collections::HashSet;

use armada_crypto::{Address, B256, U256};

use crate::nitro_abi::{Allocation, AssetMetadata, ChannelSignature, SingleAssetExit, VariablePart};
use crate::nitro_peer::verify_ecdsa_turn_sig;

/// Every fallible operation in this module fails closed into this one
/// error type — matches `crate::executor::ExecutorError`/
/// `armada_crypto::BackupError`'s own `struct FooError(pub String)`
/// convention (one error type per module, `Display` + `std::error::Error`,
/// never a second ad hoc shape).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Option2Error(pub String);

impl core::fmt::Display for Option2Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for Option2Error {}

// =====================================================================
// I1 — closed typed asset allow-list
// =====================================================================

/// The closed set of assets ADR-0017 Option 2 ever recognizes —
/// `weth`/`wst_eth` are `Option<Address>` because not every deployment
/// enables them, but `usdc`/`wa_usdc` are the two assets the dual-asset
/// swap outcome (`parse_dual_asset_outcome`/`build_dual_asset_outcome`)
/// below is scoped to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Option2AssetAllowList {
    pub usdc: Address,
    pub wa_usdc: Address,
    pub weth: Option<Address>,
    pub wst_eth: Option<Address>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AllowListedAsset {
    Usdc,
    WaUsdc,
    Weth,
    WstEth,
}

impl Option2AssetAllowList {
    /// Classifies `asset` against this closed allow-list (I1) — fails
    /// closed on the zero address, and on any address not exactly equal
    /// to one of `usdc`/`wa_usdc`/`weth`/`wst_eth`. A rebasing `aUSDC`/
    /// `stETH` impostor deployed at a different address is rejected here
    /// exactly like any other unknown token: I1 matches by exact listed
    /// address only, never by name or behavior.
    pub fn classify(&self, asset: Address) -> Result<AllowListedAsset, Option2Error> {
        if asset == Address::ZERO {
            return Err(Option2Error("asset allow-list: the zero address is never allow-listed (I1)".to_string()));
        }
        if asset == self.usdc {
            Ok(AllowListedAsset::Usdc)
        } else if asset == self.wa_usdc {
            Ok(AllowListedAsset::WaUsdc)
        } else if Some(asset) == self.weth {
            Ok(AllowListedAsset::Weth)
        } else if Some(asset) == self.wst_eth {
            Ok(AllowListedAsset::WstEth)
        } else {
            Err(Option2Error(format!("asset allow-list: {asset} is not allow-listed (I1)")))
        }
    }
}

fn u64_from_u256(asset: Address, amount: U256) -> Result<u64, Option2Error> {
    u64::try_from(amount).map_err(|_| Option2Error(format!("asset {asset}: amount {amount} overflows u64 (I4)")))
}

// =====================================================================
// I2/I4 — parsed multi-asset two-party balance snapshot
// =====================================================================

/// Exact raw token units (never rates — I4) held by the user and the Hub
/// across the two Option 2 dual-asset legs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DualAssetBalances {
    pub user_usdc: u64,
    pub hub_usdc: u64,
    pub user_wa_usdc: u64,
    pub hub_wa_usdc: u64,
}

/// Parses `outcome` (a Nitro `VariablePart.outcome`, i.e. one
/// `SingleAssetExit` per asset) into `DualAssetBalances`, fail-closed:
///
/// - Rejects duplicate `SingleAssetExit`s for the same asset.
/// - Rejects any asset not in `allow_list` (I1) — including an
///   allow-listed `Weth`/`WstEth` leg, since this parser's whole outcome
///   shape is scoped to exactly `[USDC, waUSDC]`, never a third asset.
/// - Rejects any non-zero allocation whose `destination` is neither
///   `user_dest` nor `hub_dest` (no value leak); a zero-amount allocation
///   to an unrecognized destination is harmless dust, not a leak.
/// - Rejects any `U256` amount overflowing `u64`, regardless of
///   destination.
/// - Accumulates exact raw token units (I4) for `Usdc` and `WaUsdc` into
///   `DualAssetBalances`.
pub fn parse_dual_asset_outcome(
    allow_list: &Option2AssetAllowList,
    user_dest: B256,
    hub_dest: B256,
    outcome: &[SingleAssetExit],
) -> Result<DualAssetBalances, Option2Error> {
    let mut seen: HashSet<AllowListedAsset> = HashSet::new();
    let mut balances = DualAssetBalances::default();

    for exit in outcome {
        let classified = allow_list.classify(exit.asset)?;
        if !seen.insert(classified) {
            return Err(Option2Error(format!("duplicate SingleAssetExit for asset {} (I1)", exit.asset)));
        }
        let (user_field, hub_field) = match classified {
            AllowListedAsset::Usdc => (&mut balances.user_usdc, &mut balances.hub_usdc),
            AllowListedAsset::WaUsdc => (&mut balances.user_wa_usdc, &mut balances.hub_wa_usdc),
            AllowListedAsset::Weth | AllowListedAsset::WstEth => {
                return Err(Option2Error(format!(
                    "asset {} is allow-listed as {classified:?}, but this outcome is scoped to exactly [USDC, waUSDC]",
                    exit.asset
                )));
            }
        };

        for alloc in &exit.allocations {
            let amount = u64_from_u256(exit.asset, alloc.amount)?;
            if alloc.destination == user_dest {
                *user_field = user_field
                    .checked_add(amount)
                    .ok_or_else(|| Option2Error(format!("asset {}: user allocation overflows u64 accumulation", exit.asset)))?;
            } else if alloc.destination == hub_dest {
                *hub_field = hub_field
                    .checked_add(amount)
                    .ok_or_else(|| Option2Error(format!("asset {}: hub allocation overflows u64 accumulation", exit.asset)))?;
            } else if amount != 0 {
                return Err(Option2Error(format!(
                    "asset {}: non-zero allocation of {amount} to destination {} is neither user_dest nor hub_dest — value leak",
                    exit.asset, alloc.destination
                )));
            }
        }
    }

    Ok(balances)
}

/// Builds the canonical two-`SingleAssetExit` outcome `[usdc, wa_usdc]`
/// (deterministic order, always both present) from `balances` — the
/// exact inverse of `parse_dual_asset_outcome`: calling
/// `parse_dual_asset_outcome` on this function's output with the same
/// `allow_list.usdc == usdc`/`allow_list.wa_usdc == wa_usdc`/`user_dest`/
/// `hub_dest` reproduces `balances` exactly.
pub fn build_dual_asset_outcome(
    usdc: Address,
    wa_usdc: Address,
    user_dest: B256,
    hub_dest: B256,
    balances: DualAssetBalances,
    allocation_type: u8,
) -> Vec<SingleAssetExit> {
    let make_exit = |asset: Address, user_amount: u64, hub_amount: u64| SingleAssetExit {
        asset,
        asset_metadata: AssetMetadata { asset_type: 0, metadata: Vec::new() },
        allocations: vec![
            Allocation { destination: user_dest, amount: U256::from(user_amount), allocation_type, metadata: Vec::new() },
            Allocation { destination: hub_dest, amount: U256::from(hub_amount), allocation_type, metadata: Vec::new() },
        ],
    };
    vec![
        make_exit(usdc, balances.user_usdc, balances.hub_usdc),
        make_exit(wa_usdc, balances.user_wa_usdc, balances.hub_wa_usdc),
    ]
}

// =====================================================================
// I2 — pure atomic swap validator
// =====================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwapDirection {
    UsdcToWaUsdc,
    WaUsdcToUsdc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtomicSwapDelta {
    pub direction: SwapDirection,
    pub amount_in: u64,
    pub amount_out: u64,
}

/// Validates that `before -> after` is a real atomic two-asset swap (I2):
///
/// - Exact conservation of BOTH assets' total raw units
///   (`user + hub` unchanged for `Usdc` AND for `WaUsdc`).
/// - Non-zero movement of the user's own share of both assets, in
///   opposite directions — rejects a one-legged swap (only one asset
///   moved), a no-op (neither moved), and a same-direction move (both
///   grew or both shrank, which conservation alone would not catch if the
///   Hub's side moved the same way).
pub fn validate_atomic_swap(before: DualAssetBalances, after: DualAssetBalances) -> Result<AtomicSwapDelta, Option2Error> {
    let before_usdc_total = before
        .user_usdc
        .checked_add(before.hub_usdc)
        .ok_or_else(|| Option2Error("USDC total overflows u64 (before)".to_string()))?;
    let after_usdc_total = after
        .user_usdc
        .checked_add(after.hub_usdc)
        .ok_or_else(|| Option2Error("USDC total overflows u64 (after)".to_string()))?;
    if before_usdc_total != after_usdc_total {
        return Err(Option2Error(format!(
            "USDC not conserved across swap: before total {before_usdc_total} != after total {after_usdc_total} (I2)"
        )));
    }

    let before_wa_total = before
        .user_wa_usdc
        .checked_add(before.hub_wa_usdc)
        .ok_or_else(|| Option2Error("waUSDC total overflows u64 (before)".to_string()))?;
    let after_wa_total = after
        .user_wa_usdc
        .checked_add(after.hub_wa_usdc)
        .ok_or_else(|| Option2Error("waUSDC total overflows u64 (after)".to_string()))?;
    if before_wa_total != after_wa_total {
        return Err(Option2Error(format!(
            "waUSDC not conserved across swap: before total {before_wa_total} != after total {after_wa_total} (I2)"
        )));
    }

    let user_usdc_delta = after.user_usdc as i128 - before.user_usdc as i128;
    let user_wa_usdc_delta = after.user_wa_usdc as i128 - before.user_wa_usdc as i128;

    if user_usdc_delta == 0 || user_wa_usdc_delta == 0 {
        return Err(Option2Error(
            "atomic swap must move the user's share of BOTH assets — rejects a one-legged or no-op swap (I2)".to_string(),
        ));
    }
    if user_usdc_delta.signum() == user_wa_usdc_delta.signum() {
        return Err(Option2Error(
            "atomic swap must move the user's two asset shares in opposite directions (I2)".to_string(),
        ));
    }

    let (direction, amount_in, amount_out) = if user_usdc_delta < 0 {
        (SwapDirection::UsdcToWaUsdc, (-user_usdc_delta) as u64, user_wa_usdc_delta as u64)
    } else {
        (SwapDirection::WaUsdcToUsdc, (-user_wa_usdc_delta) as u64, user_usdc_delta as u64)
    };

    Ok(AtomicSwapDelta { direction, amount_in, amount_out })
}

// =====================================================================
// I3 — quote registry entry & user-signs-first ordering validator
// =====================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapQuote {
    pub channel_id: B256,
    pub direction: SwapDirection,
    pub amount_in: u64,
    pub amount_out: u64,
    pub expires_at_unix_secs: u64,
}

/// Pure: `now_unix_secs` is an explicit parameter, never an ambient
/// clock read. Fails closed on an expired quote, or a direction/amount
/// mismatch against the actually-executed `delta` (I3).
pub fn verify_quote_match(quote: &SwapQuote, delta: &AtomicSwapDelta, now_unix_secs: u64) -> Result<(), Option2Error> {
    if now_unix_secs > quote.expires_at_unix_secs {
        return Err(Option2Error(format!(
            "quote expired: now {now_unix_secs} > expires_at {} (I3)",
            quote.expires_at_unix_secs
        )));
    }
    if quote.direction != delta.direction {
        return Err(Option2Error("quote direction does not match the executed swap's direction (I3)".to_string()));
    }
    if quote.amount_in != delta.amount_in || quote.amount_out != delta.amount_out {
        return Err(Option2Error(format!(
            "quote amounts do not match the executed swap: quote({} in, {} out) != executed({} in, {} out) (I3)",
            quote.amount_in, quote.amount_out, delta.amount_in, delta.amount_out
        )));
    }
    Ok(())
}

/// Delegates to `crate::nitro_peer::verify_ecdsa_turn_sig` — fails closed
/// (I3) on a missing/forged user signature or a 96-byte FROST signature
/// smuggled into the user's own slot (`verify_ecdsa_turn_sig` itself
/// rejects any 96-byte `raw` as not ECDSA-recoverable before attempting
/// recovery, per its own doc comment).
pub fn verify_user_signed_first(
    channel_id: B256,
    vp: &VariablePart,
    user_addr: Address,
    user_sig: &ChannelSignature,
) -> Result<(), Option2Error> {
    if !verify_ecdsa_turn_sig(channel_id, vp, user_sig, user_addr) {
        return Err(Option2Error(format!(
            "user-signs-first ordering violated: {user_sig:?} does not verify as a real ECDSA signature from {user_addr} over this turn (I3)"
        )));
    }
    Ok(())
}

// =====================================================================
// I5 — independent per-asset exit helper
// =====================================================================

/// Locates `asset`'s exact `assetIndex` into `outcome` for
/// `AdjudicatorSol.transfer(assetIndex, ...)` (I5) — `USDC` and `waUSDC`
/// each get their own index so either can exit completely independently
/// of the other.
pub fn find_asset_exit_index(outcome: &[SingleAssetExit], asset: Address) -> Result<usize, Option2Error> {
    outcome
        .iter()
        .position(|exit| exit.asset == asset)
        .ok_or_else(|| Option2Error(format!("asset {asset} has no SingleAssetExit in this outcome (I5)")))
}

/// Returns the allocation indices within `outcome[asset_index]` whose
/// `destination` matches `destination` — the exact index set a single
/// `assetIndex`'s own `transfer` call needs, independent of any other
/// asset's allocation layout (I5).
pub fn encode_single_asset_exit_indices(
    outcome: &[SingleAssetExit],
    asset_index: usize,
    destination: B256,
) -> Result<Vec<U256>, Option2Error> {
    let exit = outcome.get(asset_index).ok_or_else(|| {
        Option2Error(format!("asset_index {asset_index} out of bounds for outcome of length {} (I5)", outcome.len()))
    })?;
    Ok(exit
        .allocations
        .iter()
        .enumerate()
        .filter(|(_, alloc)| alloc.destination == destination)
        .map(|(i, _)| U256::from(i as u64))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use armada_crypto::{PersonaSigningKey, Zeroizing};
    use crate::nitro_peer::sign_variable_part;

    fn allow_list() -> Option2AssetAllowList {
        Option2AssetAllowList {
            usdc: Address::from([0x01; 20]),
            wa_usdc: Address::from([0x02; 20]),
            weth: Some(Address::from([0x03; 20])),
            wst_eth: Some(Address::from([0x04; 20])),
        }
    }

    fn user_dest() -> B256 {
        B256::from([0xaa; 32])
    }

    fn hub_dest() -> B256 {
        B256::from([0xbb; 32])
    }

    // -----------------------------------------------------------------
    // I1
    // -----------------------------------------------------------------

    #[test]
    fn build_then_parse_round_trips_losslessly() {
        let allow = allow_list();
        let balances = DualAssetBalances { user_usdc: 1_000_000, hub_usdc: 500_000, user_wa_usdc: 250_000, hub_wa_usdc: 750_000 };
        let outcome = build_dual_asset_outcome(allow.usdc, allow.wa_usdc, user_dest(), hub_dest(), balances, 0);
        let parsed = parse_dual_asset_outcome(&allow, user_dest(), hub_dest(), &outcome).expect("parses");
        assert_eq!(parsed, balances);
    }

    #[test]
    fn parse_rejects_unlisted_rebasing_token_stand_in() {
        let allow = allow_list();
        // A rebasing `aUSDC` impostor deployed at an address NOT on the
        // allow-list — I1 must reject it exactly like any other unknown
        // token, never accept it because it "looks like USDC".
        let a_usdc = Address::from([0xee; 20]);
        let outcome = vec![SingleAssetExit {
            asset: a_usdc,
            asset_metadata: AssetMetadata { asset_type: 0, metadata: Vec::new() },
            allocations: vec![Allocation { destination: user_dest(), amount: U256::from(1u64), allocation_type: 0, metadata: Vec::new() }],
        }];
        let err = parse_dual_asset_outcome(&allow, user_dest(), hub_dest(), &outcome).unwrap_err();
        assert!(err.0.contains("I1"), "unexpected error: {err}");
    }

    #[test]
    fn classify_rejects_zero_address() {
        assert!(allow_list().classify(Address::ZERO).is_err());
    }

    #[test]
    fn parse_rejects_duplicate_asset_exits() {
        let allow = allow_list();
        let one_leg = SingleAssetExit {
            asset: allow.usdc,
            asset_metadata: AssetMetadata { asset_type: 0, metadata: Vec::new() },
            allocations: vec![Allocation { destination: user_dest(), amount: U256::from(1u64), allocation_type: 0, metadata: Vec::new() }],
        };
        let outcome = vec![one_leg.clone(), one_leg];
        assert!(parse_dual_asset_outcome(&allow, user_dest(), hub_dest(), &outcome).is_err());
    }

    #[test]
    fn parse_rejects_non_zero_allocation_to_unknown_destination() {
        let allow = allow_list();
        let outcome = vec![SingleAssetExit {
            asset: allow.usdc,
            asset_metadata: AssetMetadata { asset_type: 0, metadata: Vec::new() },
            allocations: vec![Allocation {
                destination: B256::from([0xcc; 32]), // neither user_dest nor hub_dest
                amount: U256::from(1u64),
                allocation_type: 0,
                metadata: Vec::new(),
            }],
        }];
        assert!(parse_dual_asset_outcome(&allow, user_dest(), hub_dest(), &outcome).is_err());
    }

    #[test]
    fn parse_rejects_amount_overflowing_u64() {
        let allow = allow_list();
        let outcome = vec![SingleAssetExit {
            asset: allow.usdc,
            asset_metadata: AssetMetadata { asset_type: 0, metadata: Vec::new() },
            allocations: vec![Allocation { destination: user_dest(), amount: U256::MAX, allocation_type: 0, metadata: Vec::new() }],
        }];
        assert!(parse_dual_asset_outcome(&allow, user_dest(), hub_dest(), &outcome).is_err());
    }

    // -----------------------------------------------------------------
    // I2
    // -----------------------------------------------------------------

    #[test]
    fn validate_atomic_swap_accepts_usdc_to_wa_usdc() {
        let before = DualAssetBalances { user_usdc: 1000, hub_usdc: 0, user_wa_usdc: 0, hub_wa_usdc: 500 };
        let after = DualAssetBalances { user_usdc: 900, hub_usdc: 100, user_wa_usdc: 50, hub_wa_usdc: 450 };
        let delta = validate_atomic_swap(before, after).expect("valid swap");
        assert_eq!(delta, AtomicSwapDelta { direction: SwapDirection::UsdcToWaUsdc, amount_in: 100, amount_out: 50 });
    }

    #[test]
    fn validate_atomic_swap_accepts_wa_usdc_to_usdc() {
        let before = DualAssetBalances { user_usdc: 0, hub_usdc: 1000, user_wa_usdc: 500, hub_wa_usdc: 0 };
        let after = DualAssetBalances { user_usdc: 200, hub_usdc: 800, user_wa_usdc: 400, hub_wa_usdc: 100 };
        let delta = validate_atomic_swap(before, after).expect("valid swap");
        assert_eq!(delta, AtomicSwapDelta { direction: SwapDirection::WaUsdcToUsdc, amount_in: 100, amount_out: 200 });
    }

    #[test]
    fn validate_atomic_swap_rejects_created_usdc() {
        let before = DualAssetBalances { user_usdc: 1000, hub_usdc: 0, user_wa_usdc: 0, hub_wa_usdc: 500 };
        // 100 extra USDC appeared from nowhere.
        let after = DualAssetBalances { user_usdc: 1100, hub_usdc: 0, user_wa_usdc: 50, hub_wa_usdc: 450 };
        assert!(validate_atomic_swap(before, after).is_err());
    }

    #[test]
    fn validate_atomic_swap_rejects_lost_wa_usdc() {
        let before = DualAssetBalances { user_usdc: 1000, hub_usdc: 0, user_wa_usdc: 0, hub_wa_usdc: 500 };
        // 50 waUSDC vanished (totals 450 instead of 500).
        let after = DualAssetBalances { user_usdc: 900, hub_usdc: 100, user_wa_usdc: 50, hub_wa_usdc: 400 };
        assert!(validate_atomic_swap(before, after).is_err());
    }

    #[test]
    fn validate_atomic_swap_rejects_one_legged_swap() {
        let before = DualAssetBalances { user_usdc: 1000, hub_usdc: 0, user_wa_usdc: 0, hub_wa_usdc: 500 };
        // USDC moved, waUSDC untouched.
        let after = DualAssetBalances { user_usdc: 900, hub_usdc: 100, user_wa_usdc: 0, hub_wa_usdc: 500 };
        assert!(validate_atomic_swap(before, after).is_err());
    }

    #[test]
    fn validate_atomic_swap_rejects_no_op() {
        let before = DualAssetBalances { user_usdc: 1000, hub_usdc: 0, user_wa_usdc: 0, hub_wa_usdc: 500 };
        assert!(validate_atomic_swap(before, before).is_err());
    }

    // -----------------------------------------------------------------
    // I3
    // -----------------------------------------------------------------

    fn sample_quote() -> SwapQuote {
        SwapQuote {
            channel_id: B256::from([0x01; 32]),
            direction: SwapDirection::UsdcToWaUsdc,
            amount_in: 100,
            amount_out: 50,
            expires_at_unix_secs: 1_000,
        }
    }

    #[test]
    fn verify_quote_match_rejects_expired_quote() {
        let quote = sample_quote();
        let delta = AtomicSwapDelta { direction: SwapDirection::UsdcToWaUsdc, amount_in: 100, amount_out: 50 };
        assert!(verify_quote_match(&quote, &delta, 1_001).is_err());
        assert!(verify_quote_match(&quote, &delta, 999).is_ok());
    }

    #[test]
    fn verify_quote_match_rejects_amount_mismatch() {
        let quote = sample_quote();
        let delta = AtomicSwapDelta { direction: SwapDirection::UsdcToWaUsdc, amount_in: 100, amount_out: 49 };
        assert!(verify_quote_match(&quote, &delta, 500).is_err());
    }

    #[test]
    fn verify_quote_match_rejects_direction_mismatch() {
        let quote = sample_quote();
        let delta = AtomicSwapDelta { direction: SwapDirection::WaUsdcToUsdc, amount_in: 100, amount_out: 50 };
        assert!(verify_quote_match(&quote, &delta, 500).is_err());
    }

    fn sample_vp() -> VariablePart {
        VariablePart { outcome: Vec::new(), app_data: vec![9, 9, 9], turn_num: 1, is_final: false }
    }

    #[test]
    fn verify_user_signed_first_accepts_a_real_user_ecdsa_signature() {
        let channel_id = B256::from([0x22; 32]);
        let vp = sample_vp();
        let key = [0x11u8; 32];
        let signing_key = PersonaSigningKey::from_key_material(Zeroizing::new(key)).unwrap();
        let sig = sign_variable_part(&key, channel_id, &vp).expect("signs");
        assert!(verify_user_signed_first(channel_id, &vp, signing_key.address, &sig).is_ok());
    }

    #[test]
    fn verify_user_signed_first_rejects_a_forged_signature() {
        let channel_id = B256::from([0x22; 32]);
        let vp = sample_vp();
        let key_a = [0x11u8; 32];
        let key_b = [0x33u8; 32];
        let address_b = PersonaSigningKey::from_key_material(Zeroizing::new(key_b)).unwrap().address;
        // `sig` is signed by `key_a`'s address, never `address_b`.
        let sig = sign_variable_part(&key_a, channel_id, &vp).expect("signs");
        assert!(verify_user_signed_first(channel_id, &vp, address_b, &sig).is_err());
    }

    #[test]
    fn verify_user_signed_first_rejects_a_frost_signature_in_the_user_slot() {
        let channel_id = B256::from([0x22; 32]);
        let vp = sample_vp();
        // A 96-byte FROST `GroupSignature` smuggled into a plain-EOA
        // user signature slot must never verify as that user's ECDSA sig.
        let sig = ChannelSignature { v: 0, r: B256::ZERO, s: B256::ZERO, raw: vec![0u8; 96] };
        assert!(verify_user_signed_first(channel_id, &vp, Address::ZERO, &sig).is_err());
    }

    // -----------------------------------------------------------------
    // I5
    // -----------------------------------------------------------------

    #[test]
    fn find_asset_exit_index_locates_usdc_and_wa_usdc_independently() {
        let allow = allow_list();
        let balances = DualAssetBalances { user_usdc: 100, hub_usdc: 200, user_wa_usdc: 10, hub_wa_usdc: 20 };
        let outcome = build_dual_asset_outcome(allow.usdc, allow.wa_usdc, user_dest(), hub_dest(), balances, 0);

        let usdc_idx = find_asset_exit_index(&outcome, allow.usdc).expect("found");
        let wa_usdc_idx = find_asset_exit_index(&outcome, allow.wa_usdc).expect("found");
        assert_eq!(usdc_idx, 0);
        assert_eq!(wa_usdc_idx, 1);

        let usdc_user_indices = encode_single_asset_exit_indices(&outcome, usdc_idx, user_dest()).expect("ok");
        let wa_usdc_hub_indices = encode_single_asset_exit_indices(&outcome, wa_usdc_idx, hub_dest()).expect("ok");
        assert_eq!(usdc_user_indices, vec![U256::from(0u64)]);
        assert_eq!(wa_usdc_hub_indices, vec![U256::from(1u64)]);
    }

    #[test]
    fn find_asset_exit_index_rejects_unknown_asset() {
        let outcome: Vec<SingleAssetExit> = Vec::new();
        assert!(find_asset_exit_index(&outcome, Address::ZERO).is_err());
    }

    #[test]
    fn encode_single_asset_exit_indices_rejects_out_of_bounds_asset_index() {
        let outcome: Vec<SingleAssetExit> = Vec::new();
        assert!(encode_single_asset_exit_indices(&outcome, 0, user_dest()).is_err());
    }
}
