import ArmadaClient.Spec.Types

/-!
Stage 0 (S0-1), Stratum 4: the pure, total step function for the shield ->
HubCustodian yield -> watchtower checkpoint -> SHIELD settle -> unshield
pipeline.

`step` is total: every `(ClientMode, ClientEvent)` pair has a defined result
(Lean's `match` exhaustiveness check enforces this at compile time — there is
no partial function, no `panic`, no `Option` standing in for "not handled").
An event that does not apply to the current mode produces
`ClientEffect.reject reason` for the most specific `RejectionReason` that
applies, and leaves `mode` unchanged.
-/

namespace ArmadaClient.Spec

/-- The Nitro watchtower's pure decision: compare the turn a registered
challenge names against the turn the watchtower currently holds. Only a
challenge that is *stale relative to what the watchtower holds*
(`challengeTurn < heldTurn`) needs a checkpoint response. -/
def watchtowerDecide (heldTurn challengeTurn : TurnNum) : WatchtowerDecision :=
  if challengeTurn < heldTurn then
    .respondCheckpoint heldTurn
  else
    .ignoreCurrent

/-- The pure core step function: `(ClientMode, ClientEvent) -> (ClientMode,
ClientEffect)`, never mutated in place — see `docs/process.md` Layer 2,
"transitions are pure values". -/
def step (mode : ClientMode) (event : ClientEvent) : ClientMode × ClientEffect :=
  match mode, event with
  -- shield: idle or already-shielded balance increases by `amount`.
  | .idle, .shield amount =>
      if amount = 0 then (.idle, .reject .zeroAmount)
      else (.shielded amount, .submitShield amount)
  | .shielded balance, .shield amount =>
      if amount = 0 then (.shielded balance, .reject .zeroAmount)
      else (.shielded (balance + amount), .submitShield amount)
  -- openYieldChannel: Stage 0 only supports committing the *entire* shielded
  -- balance into one channel (no partial commit, no concurrent channels).
  | .shielded balance, .openYieldChannel channelId amount =>
      if amount = 0 then (.shielded balance, .reject .zeroAmount)
      else if amount > balance then (.shielded balance, .reject .insufficientBalance)
      else if amount < balance then (.shielded balance, .reject .invalidTransition)
      else (.channelOpen channelId amount 0 1, .submitDepositFromNote channelId amount)
  | .channelOpen channelId principal accruedYield turnNum, .openYieldChannel _ _ =>
      (.channelOpen channelId principal accruedYield turnNum, .reject .channelAlreadyOpen)
  -- accrueYield: only while a channel is open; bumps the turn forward.
  | .channelOpen channelId principal accruedYield turnNum, .accrueYield delta =>
      (.channelOpen channelId principal (accruedYield + delta) (turnNum + 1), .none)
  -- challengeRegistered: only while a channel is open. The watchtower
  -- responds with a checkpoint iff the challenge is stale relative to the
  -- held turn; otherwise there is nothing to dispute and the mode is
  -- unchanged — the challenge is not against this client's current state.
  | .channelOpen channelId principal accruedYield turnNum, .challengeRegistered challengeTurn =>
      match watchtowerDecide turnNum challengeTurn with
      | .respondCheckpoint heldTurn =>
          (.challenged channelId challengeTurn principal accruedYield, .submitCheckpoint channelId heldTurn)
      | .ignoreCurrent =>
          (.channelOpen channelId principal accruedYield turnNum, .none)
  | .challenged channelId challengeTurn principal accruedYield, .challengeRegistered _ =>
      (.challenged channelId challengeTurn principal accruedYield, .reject .staleTurn)
  -- settleShield: from an undisputed open channel, settle directly back to
  -- `shielded`, conserving principal + accruedYield exactly.
  | .channelOpen channelId principal accruedYield _, .settleShield =>
      (.shielded (principal + accruedYield), .submitConcludeShield channelId (principal + accruedYield))
  -- settleShield: from a disputed channel, the conclusive total is already
  -- computed and submitted, but settlement is pending the dispute window —
  -- the mode moves to `settling`, carrying that total forward untouched.
  | .challenged channelId _ principal accruedYield, .settleShield =>
      (.settling channelId (principal + accruedYield), .submitConcludeShield channelId (principal + accruedYield))
  -- settleShield: finalizes a pending settlement once its dispute window has
  -- resolved, returning exactly the already-computed total to `shielded`.
  | .settling _ total, .settleShield =>
      (.shielded total, .none)
  -- unshield: only from a shielded balance.
  | .shielded balance, .unshield amount =>
      if amount = 0 then (.shielded balance, .reject .zeroAmount)
      else if amount > balance then (.shielded balance, .reject .insufficientBalance)
      else if amount = balance then (.unshielded, .submitUnshield amount)
      else (.shielded (balance - amount), .submitUnshield amount)
  -- Everything else: the event has no active channel/balance to act on in
  -- this mode, or (settling + non-settleShield) is not supported in Stage 0.
  | .idle, .openYieldChannel .. => (.idle, .reject .noActiveChannel)
  | .idle, .accrueYield _ => (.idle, .reject .noActiveChannel)
  | .idle, .challengeRegistered _ => (.idle, .reject .noActiveChannel)
  | .idle, .settleShield => (.idle, .reject .noActiveChannel)
  | .idle, .unshield _ => (.idle, .reject .noActiveChannel)
  | .shielded balance, .accrueYield _ => (.shielded balance, .reject .noActiveChannel)
  | .shielded balance, .challengeRegistered _ => (.shielded balance, .reject .noActiveChannel)
  | .shielded balance, .settleShield => (.shielded balance, .reject .noActiveChannel)
  | .channelOpen channelId principal accruedYield turnNum, .shield _ =>
      (.channelOpen channelId principal accruedYield turnNum, .reject .invalidTransition)
  | .channelOpen channelId principal accruedYield turnNum, .unshield _ =>
      (.channelOpen channelId principal accruedYield turnNum, .reject .invalidTransition)
  | .challenged channelId challengeTurn principal accruedYield, .shield _ =>
      (.challenged channelId challengeTurn principal accruedYield, .reject .invalidTransition)
  | .challenged channelId challengeTurn principal accruedYield, .openYieldChannel .. =>
      (.challenged channelId challengeTurn principal accruedYield, .reject .channelAlreadyOpen)
  | .challenged channelId challengeTurn principal accruedYield, .accrueYield _ =>
      (.challenged channelId challengeTurn principal accruedYield, .reject .invalidTransition)
  | .challenged channelId challengeTurn principal accruedYield, .unshield _ =>
      (.challenged channelId challengeTurn principal accruedYield, .reject .noActiveChannel)
  | .settling channelId total, .shield _ =>
      (.settling channelId total, .reject .invalidTransition)
  | .settling channelId total, .openYieldChannel .. =>
      (.settling channelId total, .reject .channelAlreadyOpen)
  | .settling channelId total, .accrueYield _ =>
      (.settling channelId total, .reject .invalidTransition)
  | .settling channelId total, .challengeRegistered _ =>
      (.settling channelId total, .reject .invalidTransition)
  | .settling channelId total, .unshield _ =>
      (.settling channelId total, .reject .noActiveChannel)
  | .unshielded, .shield amount =>
      if amount = 0 then (.unshielded, .reject .zeroAmount)
      else (.shielded amount, .submitShield amount)
  | .unshielded, .openYieldChannel .. => (.unshielded, .reject .noActiveChannel)
  | .unshielded, .accrueYield _ => (.unshielded, .reject .noActiveChannel)
  | .unshielded, .challengeRegistered _ => (.unshielded, .reject .noActiveChannel)
  | .unshielded, .settleShield => (.unshielded, .reject .noActiveChannel)
  | .unshielded, .unshield _ => (.unshielded, .reject .noActiveChannel)

end ArmadaClient.Spec
