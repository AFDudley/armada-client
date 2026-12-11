# ADR-0017 Option 2: Hub yield and swaps as multi-asset channel state

Wave A1 (W9/A1), AC-040/AC-041/AC-042/AC-043. Working note for the invariant
-first, pure functional, composable specification of ADR-0017 Option 2 —
`USDC <-> waUSDC` atomic swaps under one `ConsensusApp` multi-asset channel —
and its proved Lean 4 core.

## What this is

ADR-0017 Option 2 treats Hub yield and swaps as ordinary multi-asset channel
state: a channel carries BOTH a USDC ledger and a `waUSDC` (Aave v3 ERC-4626
share) ledger for both the user and the Hub, and an entry/exit swap is an
ordinary signed channel turn that moves value between the two ledgers —
never an on-chain AMM trade, never a price oracle call. The Hub's own
`waUSDC` position (and its USDC replenished by redeeming it) back every
swap; the channel itself never custodies Aave directly.

## Invariants (I1-I7)

- **I1 (allow-listed assets)** — a swap channel only ever holds a fixed,
  closed set of assets.
- **I2 (atomic dual-asset conservation)** — an accepted entry or exit swap
  conserves both the USDC total and the `waUSDC` total exactly; value moves
  between the user's and the Hub's side of one ledger, never created or
  destroyed, and never leaks across ledgers.
- **I3 (strict user-signs-first and quote-expiry ordering)** — the Hub may
  never countersign a swap turn before the user signs it, and an expired
  quote may never be accepted, regardless of amounts.
- **I4 (non-rebasing)** — every asset the channel holds settles to a fixed
  balance a signed turn can state exactly; a rebasing balance that drifts
  between turns with no channel-signed event is not representable.
- **I5 (independent per-asset exit)** — a user holding `waUSDC` in-channel
  can always leave with `waUSDC` directly, independent of any other user's
  exit and independent of Aave v3 redemption liquidity.
- **I6** — (reserved; covered jointly by I2/I3's ordering and conservation
  guarantees for this wave's scope.)
- **I7 (ERC-4626 minimum-output slippage guard)** — every off-channel Aave
  v3 vault operation (`StataToken.deposit`/`redeem`) is paired with a
  pre-signed minimum-output check, and a direct `waUSDC` channel exit never
  depends on that check succeeding.

## The proved core

`lean/ArmadaClient/Spec/HubSwap.lean` specifies the closed state space
(`HubSwapState`/`HubSwapEvent`/`HubSwapEffect`) and the total, pure
`hubSwapStep` transition function, mirroring the closed-ADT + total-step
style of `lean/ArmadaClient/Spec/MetaLeX.lean`. Nine theorems, zero `sorry`,
zero extra axioms beyond Lean's core `propext`/`Classical.choice`/
`Quot.sound`:

1. `hubSwap_rejects_hub_first_entry` / `hubSwap_rejects_hub_first_exit` (I3)
2. `hubSwap_rejects_expired_entry` / `hubSwap_rejects_expired_exit` (I3)
3. `hubSwap_entry_conserves_both_assets` / `hubSwap_exit_conserves_both_assets` (I2)
4. `hubSwap_direct_wausdc_exit_unconditional` (I5/I7)
5. `hubSwap_vault_rejects_slippage` (I7)
6. `hubSwap_turns_monotonic`

`scripts/emit_core_model.py` now also parses `HubSwap.lean` and emits
`HubSwapState`/`HubSwapEvent`/`HubSwapEffect`/`hub_swap_step` into
`crates/core-model/src/generated.rs` deterministically (`--check` verifies
zero drift). `lean/ArmadaClient/HubSwapConformance.lean` and
`crates/core-model/tests/hub_swap_conformance.rs` differentially replay 48
generated traces through the Lean and Rust cores and assert byte-for-byte
agreement on every step, mirroring the Stage 3 (M1) MetaLeX conformance
harness.

### Naming note: the `swap`-prefixed constructors

`HubSwapState::SwapIdle`/`SwapFunded`, `HubSwapRejection::SwapZeroAmount`,
and `HubSwapEffect::SwapNone`/`SwapReject` carry a `swap`-prefixed name
rather than the bare `idle`/`funded`/`zeroAmount`/`none`/`reject` a reader
might otherwise expect. `scripts/emit_core_model.py` resolves a bare
`.ctor` pattern to its owning ADT by constructor name alone across every
ADT it parses across `Types.lean`/`MetaLeX.lean`/`HubSwap.lean`; those five
names already belong to `ClientMode`/`EngagementState`/`RejectionReason`/
`ClientEffect` respectively, so reusing them in `HubSwap.lean` would have
silently resolved to the wrong ADT's Rust variant. This is the same
collision `ArmadaClient.Spec.MetaLeX.EngagementEffect.refuse` already
documents for `reject`/`refuse`.

## Scope boundary

Live PoS Geth + Lighthouse E2E verification against a real Aave v3
deployment and a live on-chain borrower (AC-043) is out of scope for this
wave; AC-043 is filed at `check` rung against this note for when that
fixturenet environment is wired up.
