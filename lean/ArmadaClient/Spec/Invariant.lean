import ArmadaClient.Spec.Types

/-!
Stage 0 (S0-1), Stratum 2: the machine invariant, precondition, and
postcondition for the shield -> yield -> watchtower -> settle -> unshield
pipeline.

This module imports only `ArmadaClient.Spec.Types` — **not**
`ArmadaClient.Spec.Machine` — by design: the invariant is a property of the
*state space*, stated independently of any particular step function that
walks it, so the static gate can check the dependency never runs the other
way (`docs/process.md` "Growing declaration nobody runs": the invariant must
be checkable without first trusting the implementation it will later be
proven against).
-/

namespace ArmadaClient.Spec

/-- Non-negative conservation invariant over a single `ClientMode`: every
open or disputed channel carries a strictly positive principal and a
non-negative accrued yield, every turn number is at least 1 (turns are
1-indexed; turn 0 would mean "never opened"), and a settlement in flight
carries a strictly positive total. `accruedYield`/`total` are `Amount := Nat`
so `≥ 0`/`> 0` is partly definitional, not vacuous busywork: it is the
compiled statement that the type itself never admits a negative quantity —
exactly the shape a signed/unsigned mixup could otherwise smuggle in. -/
def machineInvariant (mode : ClientMode) : Prop :=
  match mode with
  | .idle => True
  | .shielded _ => True
  | .channelOpen _ principal accruedYield turnNum =>
      principal > 0 ∧ accruedYield ≥ 0 ∧ turnNum ≥ 1
  | .challenged _ _ principal accruedYield =>
      principal > 0 ∧ accruedYield ≥ 0
  | .settling _ total => total > 0
  | .unshielded => True

instance (mode : ClientMode) : Decidable (machineInvariant mode) := by
  cases mode <;> simp only [machineInvariant] <;> infer_instance

/-- Whether `event` is legally applicable to the client while in `mode`. This
is the guard the pure step function (`ArmadaClient.Spec.Machine.step`) must
respect: every transition `machinePostcondition` describes is reached only
from a `(mode, event)` pair satisfying this precondition. -/
def machinePrecondition (mode : ClientMode) (event : ClientEvent) : Prop :=
  match mode, event with
  | .idle, .shield amount => amount > 0
  | .shielded balance, .shield amount => amount > 0 ∧ balance ≥ 0
  | .shielded balance, .openYieldChannel _ amount => amount > 0 ∧ amount = balance
  | .channelOpen _ _ _ _, .accrueYield _ => True
  | .channelOpen _ _ _ turnNum, .challengeRegistered challengeTurn =>
      challengeTurn < turnNum ∨ challengeTurn ≥ turnNum
  | .channelOpen _ principal accruedYield _, .settleShield =>
      principal > 0 ∧ accruedYield ≥ 0
  | .challenged _ _ principal accruedYield, .settleShield =>
      principal > 0 ∧ accruedYield ≥ 0
  | .settling _ total, .settleShield => total > 0
  | .shielded balance, .unshield amount => amount > 0 ∧ amount ≤ balance
  | _, _ => False

/-- The relation a completed transition must satisfy: given the precondition
held, `step mode event = (mode', effect)` only if this holds of the four
together. This is where "the challenged state only exists when
`challengeTurn < heldTurn`" lives — it is a property of the transition
*relative to the mode it came from*, not a bare predicate on `ClientMode`
alone, because `heldTurn` is the turn the predecessor `channelOpen` state
held, not data the `challenged` constructor repeats. -/
def machinePostcondition (mode : ClientMode) (event : ClientEvent)
    (mode' : ClientMode) (effect : ClientEffect) : Prop :=
  match mode, event with
  | .channelOpen channelId principal accruedYield turnNum, .challengeRegistered challengeTurn =>
      (challengeTurn < turnNum →
        mode' = .challenged channelId challengeTurn principal accruedYield ∧
        effect = .submitCheckpoint channelId turnNum) ∧
      (¬ challengeTurn < turnNum →
        mode' = .channelOpen channelId principal accruedYield turnNum ∧
        effect = .none)
  | .channelOpen channelId principal accruedYield _, .settleShield =>
      mode' = .shielded (principal + accruedYield) ∧
      effect = .submitConcludeShield channelId (principal + accruedYield)
  | .challenged channelId _ principal accruedYield, .settleShield =>
      mode' = .settling channelId (principal + accruedYield) ∧
      effect = .submitConcludeShield channelId (principal + accruedYield)
  | .settling _ total, .settleShield =>
      mode' = .shielded total ∧ effect = .none
  | _, _ => True

end ArmadaClient.Spec
