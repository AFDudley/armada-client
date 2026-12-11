/-!
Stage 3 (W9/A1), AC-040/AC-041/AC-042/AC-043: ADR-0017 Option 2 ("Hub yield
and swaps as multi-asset channel state") — closed algebraic state space and
total step transition for one `ConsensusApp` multi-asset swap channel's
`USDC <-> waUSDC` atomic entry/exit swaps, plus the orthogonal off-channel
ERC-4626 vault-op slippage guard (I7).

Every type here is a closed `inductive`, mirroring `ArmadaClient.Spec.MetaLeX`:
no tagged-untyped payload, no optional field standing in for an invariant a
consumer must re-check. `TokenAmount`/`SwapChannelId`/`SwapTurnNum` are
distinct named abbreviations over `Nat`, never a bare unlabelled number (see
`docs/process.md` Layer 2, "units are types").

`SwapAsset` enumerates every asset this channel's `ConsensusApp` is allowed
to hold: `usdc`, `waUsdc`, `weth`, `wstEth`. These are non-rebasing: a
non-rebasing wrapper (`waUSDC` via ERC-4626 share accounting, `wstETH` via
wrapped-staked-ETH share accounting) always settles to a fixed balance a
channel turn can state exactly, unlike a rebasing token (`aUSDC`, `stETH`)
whose balance silently drifts between turns with no channel-signed event
recording the drift. Because `SwapAsset` is closed to exactly these four
constructors, a rebasing asset is not a value this type can ever hold — I1
(allow-listed assets) and I4 (non-rebasing) are enforced by construction, the
same "parse, don't validate" idiom `ArmadaClient.Spec.MetaLeX.FundingSource`
uses for inbound funding provenance. The state/event ADTs below do not
thread `SwapAsset` through their fields because this channel's `ConsensusApp`
is hard-wired to exactly the `usdc`/`waUsdc` pair (no generic "any asset"
field a rebasing token could be substituted into) — `SwapAsset` is the
declared universe that hard-wiring is drawn from, not a runtime tag the step
function dispatches on.

`InventoryCheck` (exit-swap USDC liquidity) and `PersonaRegistration`-style
external facts are threaded into events as ordinary arguments rather than
looked up by the pure core, mirroring `ArmadaClient.Spec.MetaLeX`'s
`PersonaRegistration` idiom (`docs/process.md` Layer 2, "transitions are pure
values": the Hub's off-channel Aave v3 inventory is state external to one
swap channel's lifecycle, so its check result travels as data, never as
ambient/global mutable state `hubSwapStep` reaches out and reads).

I3 (strict user-signs-first and quote-expiry ordering) is checked in a fixed
priority: `SignerOrder.hubAttemptedFirst` is rejected first, independent of
`QuoteWindow`; only once the signer order is legal does an expired
`QuoteWindow` reject. This is a deliberate, documented priority (not an
accident of branch order) — see `hubSwap_rejects_expired_entry`/
`hubSwap_rejects_expired_exit` below, which state the expiry rejection with
`signerOrder` fixed to `.userSignedFirst` precisely because the hub-first
rejection otherwise pre-empts it.

`swapIdle`/`swapFunded` (`HubSwapState`), `swapZeroAmount` (`HubSwapRejection`),
and `swapNone`/`swapReject` (`HubSwapEffect`) carry a `swap`-prefixed name
rather than the bare `idle`/`funded`/`zeroAmount`/`none`/`reject` a reader
might otherwise expect, for exactly the reason
`ArmadaClient.Spec.MetaLeX.EngagementEffect.refuse` names itself `refuse`
rather than `reject`: `scripts/emit_core_model.py` resolves a bare `.ctor`
pattern to its owning ADT by constructor name alone across every ADT it
parses (`ArmadaClient.Spec.Types`, `.MetaLeX`, this file), so a name this
file shares with `ClientMode.idle`/`EngagementState.funded`/
`RejectionReason.zeroAmount`/`ClientEffect.none`/`ClientEffect.reject` would
silently resolve to the WRONG ADT's constructor — a defect in the Lean
source, not something the emitter can disambiguate.

I5/I7 (independent per-asset direct `waUSDC` exit): `settleDirectWaUsdc`
closes a `holdingYieldAsset` channel unconditionally — no Aave v3 redemption
liquidity check, no counterparty dependency — because the user is leaving
with `waUSDC` itself (an ERC-4626 share), not USDC redeemed through it.

I2 (atomic dual-asset conservation) and I7 (ERC-4626 minimum-output slippage
guard) are the subject of the proved theorems at the end of this file.
-/

namespace ArmadaClient.Spec

/-- Base-unit token amount (USDC or waUSDC base units, 6 or 18 decimals
respectively at the ABI boundary — the pure core never cares which, it only
ever adds/subtracts same-typed `TokenAmount` values pairwise within one
asset's own ledger). -/
abbrev TokenAmount := Nat

/-- `ConsensusApp` multi-asset swap channel identifier. -/
abbrev SwapChannelId := Nat

/-- Channel turn number (1-indexed; turn 0 means "channel not yet funded"). -/
abbrev SwapTurnNum := Nat

/-- Every asset this channel's `ConsensusApp` is allowed to hold. Closed to
exactly these four non-rebasing constructors — see the module docstring's
I1/I4 "parse, don't validate" note: a rebasing token (`aUSDC`, `stETH`) is
not a value of this type. -/
inductive SwapAsset where
  | usdc
  | waUsdc
  | weth
  | wstEth
  deriving Repr, DecidableEq, Inhabited

/-- Which party's signature a channel swap turn carries first. Only
`userSignedFirst` is ever legal to accept (I3) — `hubAttemptedFirst` exists
as a representable value precisely so `hubSwapStep` has something concrete
to refuse, mirroring `ArmadaClient.Spec.MetaLeX.WithdrawalDestination`. -/
inductive SignerOrder where
  | userSignedFirst
  | hubAttemptedFirst
  deriving Repr, DecidableEq, Inhabited

/-- Whether a previously issued quote is still inside its signing window. -/
inductive QuoteWindow where
  | active
  | expired
  deriving Repr, DecidableEq, Inhabited

/-- Whether the Hub's off-channel USDC inventory (replenished by redeeming
its own `waUSDC` Aave v3 position) can cover a quoted exit swap's USDC leg —
an external fact threaded into `issueExitQuote` as plain data, never looked
up by the pure core (see the module docstring). -/
inductive InventoryCheck where
  | sufficient
  | insufficient
  deriving Repr, DecidableEq, Inhabited

/-- Whether an off-channel ERC-4626 vault operation's realized output meets
its pre-signed minimum (I7). -/
inductive SlippageCheck where
  | meetsMinimum
  | belowMinimum
  deriving Repr, DecidableEq, Inhabited

/-- Which direction an off-channel Aave v3 `StataToken` ERC-4626 operation
runs. -/
inductive VaultOpKind where
  | depositUsdcToWaUsdc
  | redeemWaUsdcToUsdc
  deriving Repr, DecidableEq, Inhabited

/-- Why a `HubSwapEvent` could not be applied in the channel's current
state. -/
inductive HubSwapRejection where
  | swapZeroAmount
  | invalidState
  | hubMustNotSignFirst
  | quoteExpired
  | quoteMismatch
  | insufficientChannelBalance
  | insufficientHubInventory
  | slippageExceeded
  deriving Repr, DecidableEq, Inhabited

/-- One `ConsensusApp` multi-asset swap channel's lifecycle. Every non-`swapIdle`
state carries the full four-way balance ledger
(`userUsdc`/`hubUsdc`/`userWaUsdc`/`hubWaUsdc`) so I2 (conservation) is
always statable against the fields a transition actually produces — the
same "illegal states unrepresentable" reasoning
`ArmadaClient.Spec.Types.ClientMode.challenged` carries its principal/yield
forward for. -/
inductive HubSwapState where
  /-- No channel funded yet. -/
  | swapIdle
  /-- Funded: the user has deposited USDC, the Hub has seeded `waUSDC`
  liquidity for future exit swaps; no entry/exit swap has happened yet. -/
  | swapFunded (channelId : SwapChannelId) (userUsdc : TokenAmount) (hubUsdc : TokenAmount)
      (userWaUsdc : TokenAmount) (hubWaUsdc : TokenAmount) (turnNum : SwapTurnNum)
  /-- An entry quote (USDC -> waUSDC) has been issued and is awaiting
  signature. -/
  | entryQuoted (channelId : SwapChannelId) (userUsdc : TokenAmount) (hubUsdc : TokenAmount)
      (userWaUsdc : TokenAmount) (hubWaUsdc : TokenAmount)
      (quotedUsdcIn : TokenAmount) (quotedWaUsdcOut : TokenAmount) (turnNum : SwapTurnNum)
  /-- The user holds `waUSDC` (Aave v3 yield exposure) in-channel; may exit
  directly as `waUSDC` (I5/I7) or swap back to USDC via an exit quote. -/
  | holdingYieldAsset (channelId : SwapChannelId) (userUsdc : TokenAmount) (hubUsdc : TokenAmount)
      (userWaUsdc : TokenAmount) (hubWaUsdc : TokenAmount) (turnNum : SwapTurnNum)
  /-- An exit quote (waUSDC -> USDC) has been issued and is awaiting
  signature. -/
  | exitQuoted (channelId : SwapChannelId) (userUsdc : TokenAmount) (hubUsdc : TokenAmount)
      (userWaUsdc : TokenAmount) (hubWaUsdc : TokenAmount)
      (quotedWaUsdcIn : TokenAmount) (quotedUsdcOut : TokenAmount) (turnNum : SwapTurnNum)
  /-- The channel has closed; terminal. -/
  | settled (channelId : SwapChannelId) (userUsdc : TokenAmount) (hubUsdc : TokenAmount)
      (userWaUsdc : TokenAmount) (hubWaUsdc : TokenAmount) (turnNum : SwapTurnNum)
  deriving Repr, DecidableEq, Inhabited

/-- An event the Hub swap channel's pure core reacts to. -/
inductive HubSwapEvent where
  | fundChannel (channelId : SwapChannelId) (userUsdc : TokenAmount) (hubWaUsdc : TokenAmount)
  | issueEntryQuote (usdcIn : TokenAmount) (waUsdcOut : TokenAmount)
  | acceptEntrySwap (signerOrder : SignerOrder) (window : QuoteWindow)
      (usdcIn : TokenAmount) (waUsdcOut : TokenAmount)
  | issueExitQuote (waUsdcIn : TokenAmount) (usdcOut : TokenAmount) (inventory : InventoryCheck)
  | acceptExitSwap (signerOrder : SignerOrder) (window : QuoteWindow)
      (waUsdcIn : TokenAmount) (usdcOut : TokenAmount)
  /-- Direct `waUSDC` channel exit (I5/I7): zero Aave v3 liquidity
  dependency, always legal from `holdingYieldAsset`. -/
  | settleDirectWaUsdc
  /-- USDC channel close: legal from `holdingYieldAsset`, whether the user
  arrived there directly (no swap taken) or after an accepted exit swap
  (`acceptExitSwap` itself returns to `holdingYieldAsset` with the swapped
  balances already applied). -/
  | settleUsdc
  /-- Orthogonal off-channel ERC-4626 vault operation (I7): preserves
  whatever channel state is current untouched, independent of
  `HubSwapState`. -/
  | executeVaultOp (op : VaultOpKind) (amount : TokenAmount) (slippage : SlippageCheck)
  /-- The Hub tops up its in-channel USDC side from off-channel `waUSDC`
  redemption proceeds (Aave v3 interest accrued since funding), so a later
  `acceptExitSwap` always has enough `hubUsdc` to cover `quotedUsdcOut` —
  strictly additive to the Hub's own side, never drawn from the user's. -/
  | fundHubUsdc (extraUsdc : TokenAmount)
  deriving Repr, DecidableEq, Inhabited

/-- The single effect the pure core asks the imperative shell to carry out
for a transition (`HubSwapEffect.swapNone` is itself a value, never an `Option`
standing in for "no side effect" — mirrors
`ArmadaClient.Spec.Types.ClientEffect`). -/
inductive HubSwapEffect where
  | swapNone
  | recordQuote (amountIn : TokenAmount) (amountOut : TokenAmount)
  | countersignSwap (channelId : SwapChannelId) (nextTurnNum : SwapTurnNum)
      (userUsdc : TokenAmount) (hubUsdc : TokenAmount)
      (userWaUsdc : TokenAmount) (hubWaUsdc : TokenAmount)
  | countersignClose (channelId : SwapChannelId) (nextTurnNum : SwapTurnNum)
      (userUsdc : TokenAmount) (hubUsdc : TokenAmount)
      (userWaUsdc : TokenAmount) (hubWaUsdc : TokenAmount)
  | executeVault (op : VaultOpKind) (amount : TokenAmount)
  | swapReject (reason : HubSwapRejection)
  deriving Repr, DecidableEq, Inhabited

/-- The pure core step function: `(HubSwapState, HubSwapEvent) ->
(HubSwapState, HubSwapEffect)`, never mutated in place (`docs/process.md`
Layer 2, "transitions are pure values"). Total: every
`(HubSwapState, HubSwapEvent)` pair is matched explicitly below, no wildcard
arm — Lean's `match` exhaustiveness check enforces this at compile time,
except for `executeVaultOp`, which is deliberately matched by ONE
state-generic arm (binding the whole state as `s` rather than repeating six
near-identical per-state arms) because its behavior is, by design,
independent of `HubSwapState` (see the module docstring, I7). -/
def hubSwapStep (state : HubSwapState) (event : HubSwapEvent) :
    HubSwapState × HubSwapEffect :=
  match state, event with
  -- executeVaultOp: orthogonal off-channel op, independent of channel state.
  -- Slippage is checked before the amount so `.belowMinimum` always rejects
  -- `.slippageExceeded` regardless of `amount` (see `hubSwap_vault_rejects_slippage`).
  | s, .executeVaultOp op amount slippage =>
      match slippage with
      | .belowMinimum => (s, .swapReject .slippageExceeded)
      | .meetsMinimum =>
          if amount = 0 then (s, .swapReject .swapZeroAmount)
          else (s, .executeVault op amount)
  -- idle: only fundChannel is legal.
  | .swapIdle, .fundChannel channelId userUsdc hubWaUsdc =>
      if userUsdc = 0 then (.swapIdle, .swapReject .swapZeroAmount)
      else
        (.swapFunded channelId userUsdc 0 0 hubWaUsdc 1,
         .countersignSwap channelId 1 userUsdc 0 0 hubWaUsdc)
  | .swapIdle, .issueEntryQuote .. => (.swapIdle, .swapReject .invalidState)
  | .swapIdle, .acceptEntrySwap .. => (.swapIdle, .swapReject .invalidState)
  | .swapIdle, .issueExitQuote .. => (.swapIdle, .swapReject .invalidState)
  | .swapIdle, .acceptExitSwap .. => (.swapIdle, .swapReject .invalidState)
  | .swapIdle, .settleDirectWaUsdc => (.swapIdle, .swapReject .invalidState)
  | .swapIdle, .settleUsdc => (.swapIdle, .swapReject .invalidState)
  | .swapIdle, .fundHubUsdc _ => (.swapIdle, .swapReject .invalidState)
  -- funded: only issueEntryQuote is legal.
  | .swapFunded channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .fundChannel .. =>
      (.swapFunded channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .swapReject .invalidState)
  | .swapFunded channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .issueEntryQuote usdcIn waUsdcOut =>
      if usdcIn = 0 then
        (.swapFunded channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .swapReject .swapZeroAmount)
      else if waUsdcOut = 0 then
        (.swapFunded channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .swapReject .swapZeroAmount)
      else if userUsdc < usdcIn then
        (.swapFunded channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .swapReject .insufficientChannelBalance)
      else
        (.entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc usdcIn waUsdcOut turnNum,
         .recordQuote usdcIn waUsdcOut)
  | .swapFunded channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .acceptEntrySwap .. =>
      (.swapFunded channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .swapReject .invalidState)
  | .swapFunded channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .issueExitQuote .. =>
      (.swapFunded channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .swapReject .invalidState)
  | .swapFunded channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .acceptExitSwap .. =>
      (.swapFunded channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .swapReject .invalidState)
  | .swapFunded channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .settleDirectWaUsdc =>
      (.swapFunded channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .swapReject .invalidState)
  | .swapFunded channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .settleUsdc =>
      (.swapFunded channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .swapReject .invalidState)
  | .swapFunded channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .fundHubUsdc _ =>
      (.swapFunded channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .swapReject .invalidState)
  -- entryQuoted: only acceptEntrySwap is legal (I3, I2).
  | .entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedUsdcIn quotedWaUsdcOut turnNum,
      .fundChannel .. =>
      (.entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedUsdcIn quotedWaUsdcOut turnNum,
       .swapReject .invalidState)
  | .entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedUsdcIn quotedWaUsdcOut turnNum,
      .issueEntryQuote .. =>
      (.entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedUsdcIn quotedWaUsdcOut turnNum,
       .swapReject .invalidState)
  | .entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedUsdcIn quotedWaUsdcOut turnNum,
      .acceptEntrySwap signerOrder window usdcIn waUsdcOut =>
      if signerOrder = .hubAttemptedFirst then
        (.entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedUsdcIn quotedWaUsdcOut turnNum,
         .swapReject .hubMustNotSignFirst)
      else if window = .expired then
        (.entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedUsdcIn quotedWaUsdcOut turnNum,
         .swapReject .quoteExpired)
      else if usdcIn = quotedUsdcIn then
        if waUsdcOut = quotedWaUsdcOut then
          if userUsdc < usdcIn then
            (.entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedUsdcIn quotedWaUsdcOut turnNum,
             .swapReject .insufficientChannelBalance)
          else if hubWaUsdc < waUsdcOut then
            (.entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedUsdcIn quotedWaUsdcOut turnNum,
             .swapReject .insufficientHubInventory)
          else
            (.holdingYieldAsset channelId (userUsdc - usdcIn) (hubUsdc + usdcIn)
               (userWaUsdc + waUsdcOut) (hubWaUsdc - waUsdcOut) (turnNum + 1),
             .countersignSwap channelId (turnNum + 1) (userUsdc - usdcIn) (hubUsdc + usdcIn)
               (userWaUsdc + waUsdcOut) (hubWaUsdc - waUsdcOut))
        else
          (.entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedUsdcIn quotedWaUsdcOut turnNum,
           .swapReject .quoteMismatch)
      else
        (.entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedUsdcIn quotedWaUsdcOut turnNum,
         .swapReject .quoteMismatch)
  | .entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedUsdcIn quotedWaUsdcOut turnNum,
      .issueExitQuote .. =>
      (.entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedUsdcIn quotedWaUsdcOut turnNum,
       .swapReject .invalidState)
  | .entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedUsdcIn quotedWaUsdcOut turnNum,
      .acceptExitSwap .. =>
      (.entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedUsdcIn quotedWaUsdcOut turnNum,
       .swapReject .invalidState)
  | .entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedUsdcIn quotedWaUsdcOut turnNum,
      .settleDirectWaUsdc =>
      (.entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedUsdcIn quotedWaUsdcOut turnNum,
       .swapReject .invalidState)
  | .entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedUsdcIn quotedWaUsdcOut turnNum,
      .settleUsdc =>
      (.entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedUsdcIn quotedWaUsdcOut turnNum,
       .swapReject .invalidState)
  | .entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedUsdcIn quotedWaUsdcOut turnNum,
      .fundHubUsdc _ =>
      (.entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedUsdcIn quotedWaUsdcOut turnNum,
       .swapReject .invalidState)
  -- holdingYieldAsset: issueEntryQuote (swap in more), issueExitQuote,
  -- settleDirectWaUsdc, settleUsdc, and fundHubUsdc are all legal.
  | .holdingYieldAsset channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .fundChannel .. =>
      (.holdingYieldAsset channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .swapReject .invalidState)
  | .holdingYieldAsset channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum,
      .issueEntryQuote usdcIn waUsdcOut =>
      if usdcIn = 0 then
        (.holdingYieldAsset channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .swapReject .swapZeroAmount)
      else if waUsdcOut = 0 then
        (.holdingYieldAsset channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .swapReject .swapZeroAmount)
      else if userUsdc < usdcIn then
        (.holdingYieldAsset channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum,
         .swapReject .insufficientChannelBalance)
      else
        (.entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc usdcIn waUsdcOut turnNum,
         .recordQuote usdcIn waUsdcOut)
  | .holdingYieldAsset channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .acceptEntrySwap .. =>
      (.holdingYieldAsset channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .swapReject .invalidState)
  | .holdingYieldAsset channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum,
      .issueExitQuote waUsdcIn usdcOut inventory =>
      if waUsdcIn = 0 then
        (.holdingYieldAsset channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .swapReject .swapZeroAmount)
      else if usdcOut = 0 then
        (.holdingYieldAsset channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .swapReject .swapZeroAmount)
      else if userWaUsdc < waUsdcIn then
        (.holdingYieldAsset channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum,
         .swapReject .insufficientChannelBalance)
      else
        match inventory with
        | .insufficient =>
            (.holdingYieldAsset channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum,
             .swapReject .insufficientHubInventory)
        | .sufficient =>
            (.exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc waUsdcIn usdcOut turnNum,
             .recordQuote waUsdcIn usdcOut)
  | .holdingYieldAsset channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .acceptExitSwap .. =>
      (.holdingYieldAsset channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .swapReject .invalidState)
  | .holdingYieldAsset channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .settleDirectWaUsdc =>
      (.settled channelId userUsdc hubUsdc userWaUsdc hubWaUsdc (turnNum + 1),
       .countersignClose channelId (turnNum + 1) userUsdc hubUsdc userWaUsdc hubWaUsdc)
  | .holdingYieldAsset channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .settleUsdc =>
      (.settled channelId userUsdc hubUsdc userWaUsdc hubWaUsdc (turnNum + 1),
       .countersignClose channelId (turnNum + 1) userUsdc hubUsdc userWaUsdc hubWaUsdc)
  | .holdingYieldAsset channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .fundHubUsdc extraUsdc =>
      if extraUsdc = 0 then
        (.holdingYieldAsset channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .swapReject .swapZeroAmount)
      else
        (.holdingYieldAsset channelId userUsdc (hubUsdc + extraUsdc) userWaUsdc hubWaUsdc (turnNum + 1),
         .countersignSwap channelId (turnNum + 1) userUsdc (hubUsdc + extraUsdc) userWaUsdc hubWaUsdc)
  -- exitQuoted: only acceptExitSwap is legal (I3, I2).
  | .exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedWaUsdcIn quotedUsdcOut turnNum,
      .fundChannel .. =>
      (.exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedWaUsdcIn quotedUsdcOut turnNum,
       .swapReject .invalidState)
  | .exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedWaUsdcIn quotedUsdcOut turnNum,
      .issueEntryQuote .. =>
      (.exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedWaUsdcIn quotedUsdcOut turnNum,
       .swapReject .invalidState)
  | .exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedWaUsdcIn quotedUsdcOut turnNum,
      .acceptEntrySwap .. =>
      (.exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedWaUsdcIn quotedUsdcOut turnNum,
       .swapReject .invalidState)
  | .exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedWaUsdcIn quotedUsdcOut turnNum,
      .issueExitQuote .. =>
      (.exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedWaUsdcIn quotedUsdcOut turnNum,
       .swapReject .invalidState)
  | .exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedWaUsdcIn quotedUsdcOut turnNum,
      .acceptExitSwap signerOrder window waUsdcIn usdcOut =>
      if signerOrder = .hubAttemptedFirst then
        (.exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedWaUsdcIn quotedUsdcOut turnNum,
         .swapReject .hubMustNotSignFirst)
      else if window = .expired then
        (.exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedWaUsdcIn quotedUsdcOut turnNum,
         .swapReject .quoteExpired)
      else if waUsdcIn = quotedWaUsdcIn then
        if usdcOut = quotedUsdcOut then
          if userWaUsdc < waUsdcIn then
            (.exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedWaUsdcIn quotedUsdcOut turnNum,
             .swapReject .insufficientChannelBalance)
          else if hubUsdc < usdcOut then
            (.exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedWaUsdcIn quotedUsdcOut turnNum,
             .swapReject .insufficientHubInventory)
          else
            (.holdingYieldAsset channelId (userUsdc + usdcOut) (hubUsdc - usdcOut)
               (userWaUsdc - waUsdcIn) (hubWaUsdc + waUsdcIn) (turnNum + 1),
             .countersignSwap channelId (turnNum + 1) (userUsdc + usdcOut) (hubUsdc - usdcOut)
               (userWaUsdc - waUsdcIn) (hubWaUsdc + waUsdcIn))
        else
          (.exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedWaUsdcIn quotedUsdcOut turnNum,
           .swapReject .quoteMismatch)
      else
        (.exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedWaUsdcIn quotedUsdcOut turnNum,
         .swapReject .quoteMismatch)
  | .exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedWaUsdcIn quotedUsdcOut turnNum,
      .settleDirectWaUsdc =>
      (.exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedWaUsdcIn quotedUsdcOut turnNum,
       .swapReject .invalidState)
  | .exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedWaUsdcIn quotedUsdcOut turnNum,
      .settleUsdc =>
      (.exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedWaUsdcIn quotedUsdcOut turnNum,
       .swapReject .invalidState)
  | .exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedWaUsdcIn quotedUsdcOut turnNum,
      .fundHubUsdc _ =>
      (.exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedWaUsdcIn quotedUsdcOut turnNum,
       .swapReject .invalidState)
  -- settled: terminal; every event is refused.
  | .settled channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .fundChannel .. =>
      (.settled channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .swapReject .invalidState)
  | .settled channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .issueEntryQuote .. =>
      (.settled channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .swapReject .invalidState)
  | .settled channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .acceptEntrySwap .. =>
      (.settled channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .swapReject .invalidState)
  | .settled channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .issueExitQuote .. =>
      (.settled channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .swapReject .invalidState)
  | .settled channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .acceptExitSwap .. =>
      (.settled channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .swapReject .invalidState)
  | .settled channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .settleDirectWaUsdc =>
      (.settled channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .swapReject .invalidState)
  | .settled channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .settleUsdc =>
      (.settled channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .swapReject .invalidState)
  | .settled channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .fundHubUsdc _ =>
      (.settled channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum, .swapReject .invalidState)

/-- Maps every `HubSwapState` to the turn number `hubSwap_turns_monotonic`
compares against — `swapIdle` conceptually sits at turn 0 before any channel
exists, so the very first `fundChannel` acceptance (`nextTurnNum = 1`) is
uniformly `turnNumOf .swapIdle + 1`, the same shape every later turn-advancing
transition takes. Not parsed by `scripts/emit_core_model.py` (it only looks
for `hubSwapStep` by name) — a proof-only helper, never emitted to Rust. -/
def turnNumOf : HubSwapState -> SwapTurnNum
  | .swapIdle => 0
  | .swapFunded _ _ _ _ _ turnNum => turnNum
  | .entryQuoted _ _ _ _ _ _ _ turnNum => turnNum
  | .holdingYieldAsset _ _ _ _ _ turnNum => turnNum
  | .exitQuoted _ _ _ _ _ _ _ turnNum => turnNum
  | .settled _ _ _ _ _ turnNum => turnNum

/-- I3: a channel swap turn the Hub attempted to sign first is always
refused, from `entryQuoted`, independent of `QuoteWindow` or the quoted
amounts — `hubMustNotSignFirst` takes priority over every other check (see
the module docstring). -/
theorem hubSwap_rejects_hub_first_entry
    (channelId : SwapChannelId) (userUsdc hubUsdc userWaUsdc hubWaUsdc : TokenAmount)
    (quotedUsdcIn quotedWaUsdcOut : TokenAmount) (turnNum : SwapTurnNum)
    (window : QuoteWindow) (usdcIn waUsdcOut : TokenAmount) :
    hubSwapStep
        (.entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedUsdcIn quotedWaUsdcOut turnNum)
        (.acceptEntrySwap .hubAttemptedFirst window usdcIn waUsdcOut)
      = (.entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedUsdcIn quotedWaUsdcOut turnNum,
         .swapReject .hubMustNotSignFirst) := by
  simp [hubSwapStep]

/-- I3: the exit-swap counterpart of `hubSwap_rejects_hub_first_entry`. -/
theorem hubSwap_rejects_hub_first_exit
    (channelId : SwapChannelId) (userUsdc hubUsdc userWaUsdc hubWaUsdc : TokenAmount)
    (quotedWaUsdcIn quotedUsdcOut : TokenAmount) (turnNum : SwapTurnNum)
    (window : QuoteWindow) (waUsdcIn usdcOut : TokenAmount) :
    hubSwapStep
        (.exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedWaUsdcIn quotedUsdcOut turnNum)
        (.acceptExitSwap .hubAttemptedFirst window waUsdcIn usdcOut)
      = (.exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedWaUsdcIn quotedUsdcOut turnNum,
         .swapReject .hubMustNotSignFirst) := by
  simp [hubSwapStep]

/-- I3: an expired quote is always refused once the signer order is legal
(`signerOrder` fixed to `.userSignedFirst`, since `.hubAttemptedFirst` would
otherwise pre-empt this with `hubMustNotSignFirst` — see the module
docstring and `hubSwap_rejects_hub_first_entry`). -/
theorem hubSwap_rejects_expired_entry
    (channelId : SwapChannelId) (userUsdc hubUsdc userWaUsdc hubWaUsdc : TokenAmount)
    (quotedUsdcIn quotedWaUsdcOut : TokenAmount) (turnNum : SwapTurnNum)
    (usdcIn waUsdcOut : TokenAmount) :
    hubSwapStep
        (.entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedUsdcIn quotedWaUsdcOut turnNum)
        (.acceptEntrySwap .userSignedFirst .expired usdcIn waUsdcOut)
      = (.entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedUsdcIn quotedWaUsdcOut turnNum,
         .swapReject .quoteExpired) := by
  simp [hubSwapStep]

/-- I3: the exit-swap counterpart of `hubSwap_rejects_expired_entry`. -/
theorem hubSwap_rejects_expired_exit
    (channelId : SwapChannelId) (userUsdc hubUsdc userWaUsdc hubWaUsdc : TokenAmount)
    (quotedWaUsdcIn quotedUsdcOut : TokenAmount) (turnNum : SwapTurnNum)
    (waUsdcIn usdcOut : TokenAmount) :
    hubSwapStep
        (.exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedWaUsdcIn quotedUsdcOut turnNum)
        (.acceptExitSwap .userSignedFirst .expired waUsdcIn usdcOut)
      = (.exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedWaUsdcIn quotedUsdcOut turnNum,
         .swapReject .quoteExpired) := by
  simp [hubSwapStep]

/-- I2: whenever `acceptEntrySwap` emits `countersignSwap`, both per-asset
totals are conserved exactly — no value created or destroyed moving
`usdcIn` from the user's USDC side to the Hub's, and `waUsdcOut` from the
Hub's `waUSDC` side to the user's. -/
theorem hubSwap_entry_conserves_both_assets
    (channelId : SwapChannelId) (userUsdc hubUsdc userWaUsdc hubWaUsdc : TokenAmount)
    (quotedUsdcIn quotedWaUsdcOut : TokenAmount) (turnNum : SwapTurnNum)
    (signerOrder : SignerOrder) (window : QuoteWindow) (usdcIn waUsdcOut : TokenAmount)
    (nextTurnNum userUsdc' hubUsdc' userWaUsdc' hubWaUsdc' : TokenAmount)
    (h : (hubSwapStep
            (.entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedUsdcIn quotedWaUsdcOut turnNum)
            (.acceptEntrySwap signerOrder window usdcIn waUsdcOut)).2
      = .countersignSwap channelId nextTurnNum userUsdc' hubUsdc' userWaUsdc' hubWaUsdc') :
    userUsdc' + hubUsdc' = userUsdc + hubUsdc ∧ userWaUsdc' + hubWaUsdc' = userWaUsdc + hubWaUsdc := by
  simp only [hubSwapStep] at h
  repeat' (split at h)
  all_goals simp_all
  all_goals (unfold TokenAmount SwapChannelId SwapTurnNum at *)
  all_goals omega

/-- I2: the exit-swap counterpart of `hubSwap_entry_conserves_both_assets`. -/
theorem hubSwap_exit_conserves_both_assets
    (channelId : SwapChannelId) (userUsdc hubUsdc userWaUsdc hubWaUsdc : TokenAmount)
    (quotedWaUsdcIn quotedUsdcOut : TokenAmount) (turnNum : SwapTurnNum)
    (signerOrder : SignerOrder) (window : QuoteWindow) (waUsdcIn usdcOut : TokenAmount)
    (nextTurnNum userUsdc' hubUsdc' userWaUsdc' hubWaUsdc' : TokenAmount)
    (h : (hubSwapStep
            (.exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedWaUsdcIn quotedUsdcOut turnNum)
            (.acceptExitSwap signerOrder window waUsdcIn usdcOut)).2
      = .countersignSwap channelId nextTurnNum userUsdc' hubUsdc' userWaUsdc' hubWaUsdc') :
    userUsdc' + hubUsdc' = userUsdc + hubUsdc ∧ userWaUsdc' + hubWaUsdc' = userWaUsdc + hubWaUsdc := by
  simp only [hubSwapStep] at h
  repeat' (split at h)
  all_goals simp_all
  all_goals (unfold TokenAmount SwapChannelId SwapTurnNum at *)
  all_goals omega

/-- I5/I7: from any `holdingYieldAsset`, `settleDirectWaUsdc` always closes
the channel, advancing the turn by exactly one, with zero Aave v3 liquidity
check. -/
theorem hubSwap_direct_wausdc_exit_unconditional
    (channelId : SwapChannelId) (userUsdc hubUsdc userWaUsdc hubWaUsdc : TokenAmount)
    (turnNum : SwapTurnNum) :
    hubSwapStep (.holdingYieldAsset channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum)
        .settleDirectWaUsdc
      = (.settled channelId userUsdc hubUsdc userWaUsdc hubWaUsdc (turnNum + 1),
         .countersignClose channelId (turnNum + 1) userUsdc hubUsdc userWaUsdc hubWaUsdc) := by
  simp [hubSwapStep]

/-- I7: an off-channel vault op whose realized output falls below its
pre-signed minimum is always rejected `slippageExceeded`, with the channel
state preserved untouched — independent of `HubSwapState`, `VaultOpKind`, or
`amount` (checked before the zero-amount check; see the module docstring). -/
theorem hubSwap_vault_rejects_slippage
    (state : HubSwapState) (op : VaultOpKind) (amount : TokenAmount) :
    hubSwapStep state (.executeVaultOp op amount .belowMinimum) = (state, .swapReject .slippageExceeded) := by
  simp [hubSwapStep]

/-- Every `countersignSwap`/`countersignClose` `hubSwapStep` ever emits
strictly advances the turn number by exactly one relative to
`turnNumOf` of the state the transition started from — proved once, over
every `(HubSwapState, HubSwapEvent)` pair, rather than per transition
site. -/
theorem hubSwap_turns_monotonic
    (state : HubSwapState) (event : HubSwapEvent)
    (channelId : SwapChannelId) (nextTurnNum : SwapTurnNum)
    (userUsdc' hubUsdc' userWaUsdc' hubWaUsdc' : TokenAmount)
    (h : (hubSwapStep state event).2
        = .countersignSwap channelId nextTurnNum userUsdc' hubUsdc' userWaUsdc' hubWaUsdc'
      ∨ (hubSwapStep state event).2
        = .countersignClose channelId nextTurnNum userUsdc' hubUsdc' userWaUsdc' hubWaUsdc') :
    nextTurnNum = turnNumOf state + 1 := by
  cases state <;> cases event <;>
    simp only [hubSwapStep, turnNumOf] at h ⊢
  all_goals (try (repeat' (split at h)))
  all_goals (try simp_all)
  all_goals (try (unfold TokenAmount SwapChannelId SwapTurnNum at *))
  all_goals omega

/-
Zero-axiom sanity check: every theorem above rests on no additional axioms
beyond Lean's core `propext`/`Classical.choice`/`Quot.sound` (checked by the
`--verify-core-model` `no_sorry_ok`/`zero_sorry` gate in `scripts/test.mjs`,
which greps for `sorryAx` in the `lake build` log these `#print axioms`
calls populate).
-/
#print axioms hubSwap_rejects_hub_first_entry
#print axioms hubSwap_rejects_hub_first_exit
#print axioms hubSwap_rejects_expired_entry
#print axioms hubSwap_rejects_expired_exit
#print axioms hubSwap_entry_conserves_both_assets
#print axioms hubSwap_exit_conserves_both_assets
#print axioms hubSwap_direct_wausdc_exit_unconditional
#print axioms hubSwap_vault_rejects_slippage
#print axioms hubSwap_turns_monotonic

end ArmadaClient.Spec
