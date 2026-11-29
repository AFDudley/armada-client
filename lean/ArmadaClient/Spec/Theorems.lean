import ArmadaClient.Spec.Types
import ArmadaClient.Spec.Invariant
import ArmadaClient.Spec.Machine

/-!
Stage 0 (S0-1), Stratum 5: invariant preservation and reachability ("can
happen") theorems for the shield -> HubCustodian yield -> watchtower
checkpoint -> SHIELD settle -> unshield pipeline.

Zero `sorry`, zero `admit`, clean `#print axioms` (checked below and by the
`--verify-core-model` `no_sorry_ok`/`lean_ok` gates in `scripts/test.mjs`).

Tactic note: `Amount`/`ChannelId`/`TurnNum` are `abbrev`s for `Nat` (so a
quantity is never a bare, unlabelled number at the type level — see
`ArmadaClient.Spec.Types`), but `omega` does not look through an `abbrev` on
its own when deciding whether a hypothesis is linear-arithmetic-shaped; every
proof below that calls `omega` runs `unfold Amount ChannelId TurnNum at *`
immediately first so the goal is plain `Nat` by the time `omega` inspects it.
-/

namespace ArmadaClient.Spec

/-- `machineInvariant` is preserved by every legal transition: if the
precondition held for `(mode, event)` and the invariant held of `mode`, the
invariant holds of the mode `step` produces. Proven for every reachable
`(mode, event)` pair — not just the canonical tour — by case analysis over
the finitely many `ClientMode`/`ClientEvent` constructors. -/
theorem step_preserves_invariant (mode : ClientMode) (event : ClientEvent)
    (hpre : machinePrecondition mode event) (hinv : machineInvariant mode) :
    machineInvariant (step mode event).1 := by
  cases mode <;> cases event <;>
    simp only [machinePrecondition, machineInvariant] at hpre hinv <;>
    simp only [step, watchtowerDecide] <;>
    (try split) <;> (try split) <;> (try split) <;> (try split) <;>
    simp_all [machineInvariant] <;>
    (try unfold Amount at *) <;> (try unfold ChannelId at *) <;> (try unfold TurnNum at *) <;>
    omega

/-- The watchtower's decision, and the mode/effect `step` produces for
`challengeRegistered`, agree with `machinePostcondition`: the client enters
`challenged` with a checkpoint submission iff the registered challenge turn
is strictly behind the turn the watchtower holds; otherwise the channel is
untouched. This is the precise, provable form of "the challenged state only
exists when `challengeTurn < heldTurn`". -/
theorem challenge_postcondition
    (channelId : ChannelId) (principal accruedYield turnNum challengeTurn : Nat) :
    machinePostcondition (.channelOpen channelId principal accruedYield turnNum)
      (.challengeRegistered challengeTurn)
      (step (.channelOpen channelId principal accruedYield turnNum)
        (.challengeRegistered challengeTurn)).1
      (step (.channelOpen channelId principal accruedYield turnNum)
        (.challengeRegistered challengeTurn)).2 := by
  by_cases h : challengeTurn < turnNum
  · simp [machinePostcondition, step, watchtowerDecide, h]
  · simp [machinePostcondition, step, watchtowerDecide, h]

/-- `step` satisfies `machinePostcondition` for both `settleShield`
transitions that conserve value (undisputed settle, and dispute settle into
`settling`) and for the `settling -> shielded` finalization. -/
theorem settle_postcondition_open
    (channelId : ChannelId) (principal accruedYield turnNum : Nat) :
    machinePostcondition (.channelOpen channelId principal accruedYield turnNum)
      .settleShield
      (step (.channelOpen channelId principal accruedYield turnNum) .settleShield).1
      (step (.channelOpen channelId principal accruedYield turnNum) .settleShield).2 := by
  simp [machinePostcondition, step]

theorem settle_postcondition_challenged
    (channelId challengeTurn principal accruedYield : Nat) :
    machinePostcondition (.challenged channelId challengeTurn principal accruedYield)
      .settleShield
      (step (.challenged channelId challengeTurn principal accruedYield) .settleShield).1
      (step (.challenged channelId challengeTurn principal accruedYield) .settleShield).2 := by
  simp [machinePostcondition, step]

theorem settle_postcondition_settling (channelId total : Nat) :
    machinePostcondition (.settling channelId total) .settleShield
      (step (.settling channelId total) .settleShield).1
      (step (.settling channelId total) .settleShield).2 := by
  simp [machinePostcondition, step]

/-- Reachability ("can happen"): the full `shield -> openYieldChannel ->
accrueYield -> challengeRegistered -> settleShield -> settleShield ->
unshield` tour is executable from `idle`, touches every `ClientMode`
constructor, and conserves value exactly — the amount finally unshielded
equals the original shielded amount plus the accrued yield, with no value
created or destroyed along the way. Universally quantified over the shield
amount, the yield delta, and the challenge turn (not just one concrete
numeral), and provable by computing `step` on both watchtower branches. -/
theorem shield_yield_watchtower_settle_unshield_tour
    (amount delta challengeTurn : Nat) (hamount : amount > 0) :
    let m0 := ClientMode.idle
    let m1 := (step m0 (.shield amount)).1
    let e1 := (step m0 (.shield amount)).2
    let m2 := (step m1 (.openYieldChannel 0 amount)).1
    let e2 := (step m1 (.openYieldChannel 0 amount)).2
    let m3 := (step m2 (.accrueYield delta)).1
    let e3 := (step m2 (.accrueYield delta)).2
    let m4 := (step m3 (.challengeRegistered challengeTurn)).1
    let e4 := (step m3 (.challengeRegistered challengeTurn)).2
    let m5 := (step m4 .settleShield).1
    let m6 := (step m5 .settleShield).1
    let m7 := (step m6 (.unshield (amount + delta))).1
    let e7 := (step m6 (.unshield (amount + delta))).2
    m1 = .shielded amount ∧ e1 = .submitShield amount ∧
    m2 = .channelOpen 0 amount 0 1 ∧ e2 = .submitDepositFromNote 0 amount ∧
    m3 = .channelOpen 0 amount delta 2 ∧ e3 = .none ∧
    (challengeTurn < 2 →
      m4 = .challenged 0 challengeTurn amount delta ∧ e4 = .submitCheckpoint 0 2) ∧
    (¬ challengeTurn < 2 →
      m4 = .channelOpen 0 amount delta 2 ∧ e4 = .none) ∧
    m6 = .shielded (amount + delta) ∧
    m7 = .unshielded ∧ e7 = .submitUnshield (amount + delta) := by
  intro m0 m1 e1 m2 e2 m3 e3 m4 e4 m5 m6 m7 e7
  have h1 : step ClientMode.idle (ClientEvent.shield amount)
      = (ClientMode.shielded amount, ClientEffect.submitShield amount) := by
    simp only [step]; (try split) <;> simp_all <;> omega
  have h2 : step (ClientMode.shielded amount) (ClientEvent.openYieldChannel 0 amount)
      = (ClientMode.channelOpen 0 amount 0 1, ClientEffect.submitDepositFromNote 0 amount) := by
    simp only [step]; (try split) <;> (try split) <;> (try split) <;> simp_all <;> omega
  have h3 : step (ClientMode.channelOpen 0 amount 0 1) (ClientEvent.accrueYield delta)
      = (ClientMode.channelOpen 0 amount delta 2, ClientEffect.none) := by
    simp [step]
  by_cases hct : challengeTurn < 2
  · have h4 : step (ClientMode.channelOpen 0 amount delta 2) (ClientEvent.challengeRegistered challengeTurn)
        = (ClientMode.challenged 0 challengeTurn amount delta, ClientEffect.submitCheckpoint 0 2) := by
      simp [step, watchtowerDecide, hct]
    have h5 : step (ClientMode.challenged 0 challengeTurn amount delta) ClientEvent.settleShield
        = (ClientMode.settling 0 (amount + delta), ClientEffect.submitConcludeShield 0 (amount + delta)) := by
      simp only [step]
    have h6 : step (ClientMode.settling 0 (amount + delta)) ClientEvent.settleShield
        = (ClientMode.shielded (amount + delta), ClientEffect.none) := by
      simp only [step]
    have h7 : step (ClientMode.shielded (amount + delta)) (ClientEvent.unshield (amount + delta))
        = (ClientMode.unshielded, ClientEffect.submitUnshield (amount + delta)) := by
      simp only [step]; (try split) <;> (try split) <;> (try split) <;> simp_all <;> omega
    simp only [m0, m1, e1, m2, e2, m3, e3, m4, e4, m5, m6, m7, e7, h1, h2, h3, h4, h5, h6, h7]
    exact ⟨trivial, trivial, trivial, trivial, trivial, trivial,
      fun _ => ⟨trivial, trivial⟩, fun hc => absurd hct hc, trivial, trivial, trivial⟩
  · have h4 : step (ClientMode.channelOpen 0 amount delta 2) (ClientEvent.challengeRegistered challengeTurn)
        = (ClientMode.channelOpen 0 amount delta 2, ClientEffect.none) := by
      simp [step, watchtowerDecide, hct]
    have h5 : step (ClientMode.channelOpen 0 amount delta 2) ClientEvent.settleShield
        = (ClientMode.shielded (amount + delta), ClientEffect.submitConcludeShield 0 (amount + delta)) := by
      simp only [step]
    have h6 : step (ClientMode.shielded (amount + delta)) ClientEvent.settleShield
        = (ClientMode.shielded (amount + delta), ClientEffect.reject RejectionReason.noActiveChannel) := by
      simp only [step]
    have h7 : step (ClientMode.shielded (amount + delta)) (ClientEvent.unshield (amount + delta))
        = (ClientMode.unshielded, ClientEffect.submitUnshield (amount + delta)) := by
      simp only [step]; (try split) <;> (try split) <;> (try split) <;> simp_all <;> omega
    simp only [m0, m1, e1, m2, e2, m3, e3, m4, e4, m5, m6, m7, e7, h1, h2, h3, h4, h5, h6, h7]
    exact ⟨trivial, trivial, trivial, trivial, trivial, trivial,
      fun hc => absurd hc hct, fun _ => ⟨trivial, trivial⟩, trivial, trivial, trivial⟩

/-
Zero-axiom sanity check: `step` and the theorems above rest on no
additional axioms beyond Lean's core `propext`/`Classical.choice`/`Quot.sound`
(the three the kernel itself may report for any proof using `omega`/`simp`;
the oracle's `no_sorry_ok`/`boundary_ok` checks confirm no `sorryAx`).
-/
#print axioms step_preserves_invariant
#print axioms challenge_postcondition
#print axioms settle_postcondition_open
#print axioms settle_postcondition_challenged
#print axioms settle_postcondition_settling
#print axioms shield_yield_watchtower_settle_unshield_tour

end ArmadaClient.Spec
