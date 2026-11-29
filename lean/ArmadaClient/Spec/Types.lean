/-!
Stage 0 (S0-1) closed algebraic state space for the `@armada-client/lean`
shield -> HubCustodian yield -> SHIELD settle -> unshield pipeline, with the
Nitro watchtower challenge/response loop folded in.

Every type here is a closed `inductive`: no tagged-untyped payload, no
optional field standing in for an invariant a consumer must re-check. Units
(`Amount`, `ChannelId`, `TurnNum`) are distinct named abbreviations over `Nat`
so a quantity never travels as a bare, unlabelled number through the pipeline
below (see `docs/process.md` Layer 2 — "units are types").

Field-shape note (documented deviation): `ClientMode.challenged` and
`ClientMode.settling` additionally carry the channel's `principal`/`accruedYield`
(resp. settled `total`) alongside the fields the originating pebble text named.
Without that, once a challenge is registered the only remaining state would be
`channelId` and `challengeTurn` — the channel's value would be unrepresentable
for the rest of its lifetime, and `settleShield`/`machineInvariant` could not
state "total value conserved" because the value needed to state it would
already have been discarded one transition earlier. Carrying the fields is the
direct consequence of "illegal states unrepresentable": a `challenged` state
that cannot settle for the correct amount is the illegal state.
-/

namespace ArmadaClient.Spec

/-- Base-unit shielded amount (USDC base units). A bare `Nat`, wrapped so a
quantity is never passed as an unlabelled number — see `docs/process.md`
Layer 2, "units are types". -/
abbrev Amount := Nat

/-- Nitro/HubCustodian yield-channel identifier. -/
abbrev ChannelId := Nat

/-- Channel turn number (`ArmadaNitroAdjudicator` state-channel turn). -/
abbrev TurnNum := Nat

/-- Why a `ClientEvent` could not be applied in the client's current mode. -/
inductive RejectionReason where
  | zeroAmount
  | insufficientBalance
  | channelAlreadyOpen
  | noActiveChannel
  | staleTurn
  | invalidTransition
  deriving Repr, DecidableEq, Inhabited

/-- The client's mode in the shield -> yield -> settle -> unshield pipeline.
Exactly one inhabitant exists per reachable configuration: there is no
separate boolean or discriminator that could disagree with which constructor
is present. -/
inductive ClientMode where
  /-- Nothing shielded yet. -/
  | idle
  /-- Funds shielded, not committed to a yield channel. -/
  | shielded (balance : Amount)
  /-- Funds committed to an open `HubCustodian` yield channel. -/
  | channelOpen (channelId : ChannelId) (principal : Amount)
      (accruedYield : Amount) (turnNum : TurnNum)
  /-- A stale-turn challenge was registered on-chain against the channel; the
  watchtower has decided how (or whether) to respond. Carries the channel's
  value forward so settlement after a dispute is still conservative. -/
  | challenged (channelId : ChannelId) (challengeTurn : TurnNum)
      (principal : Amount) (accruedYield : Amount)
  /-- `SHIELD` settle submitted, on-chain conclusion pending; carries the
  already-computed conclusive total so the eventual return to `shielded` adds
  exactly that amount and nothing else. -/
  | settling (channelId : ChannelId) (total : Amount)
  /-- Full balance unshielded; the pipeline's terminal mode. -/
  | unshielded
  deriving Repr, DecidableEq, Inhabited

/-- An event the client's pure core reacts to. -/
inductive ClientEvent where
  | shield (amount : Amount)
  | openYieldChannel (channelId : ChannelId) (amount : Amount)
  | accrueYield (delta : Amount)
  | challengeRegistered (challengeTurn : TurnNum)
  | settleShield
  | unshield (amount : Amount)
  deriving Repr, DecidableEq, Inhabited

/-- The single effect the pure core asks the imperative shell to carry out
for a transition (`ClientEffect.none` is itself a value, never an `Option`
standing in for "no side effect"). -/
inductive ClientEffect where
  | none
  | submitShield (amount : Amount)
  | submitDepositFromNote (channelId : ChannelId) (amount : Amount)
  | submitCheckpoint (channelId : ChannelId) (heldTurn : TurnNum)
  | submitConcludeShield (channelId : ChannelId) (total : Amount)
  | submitUnshield (amount : Amount)
  | reject (reason : RejectionReason)
  deriving Repr, DecidableEq, Inhabited

/-- What the Nitro watchtower decides to do about a registered challenge,
given the turn it currently holds versus the turn the challenge names. -/
inductive WatchtowerDecision where
  | ignoreCurrent
  | respondCheckpoint (heldTurn : TurnNum)
  deriving Repr, DecidableEq, Inhabited

end ArmadaClient.Spec
