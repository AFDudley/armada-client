/-!
Stage 3 (M1), AC-036/AC-038: closed algebraic state space and total step
transition for one MetaLeX engagement's lifecycle, covering key-index
monotonic non-reuse (`EngagementKind.ephemeral`), durable persona
disjointness (`EngagementKind.durable`), and funding provenance (strict
inbound source, strict outbound destination).

Every type here is a closed `inductive`, mirroring `ArmadaClient.Spec.Types`:
no tagged-untyped payload, no optional field standing in for an invariant a
consumer must re-check (`docs/process.md` Layer 2, "units are types" /
"no tagged-untyped payloads"). `EngagementIndex`/`PersonaId` are distinct
named abbreviations over `Nat`, never a bare unlabelled number.

Inbound funding provenance (AC-038) is enforced BY CONSTRUCTION: `FundingSource`
is a closed three-constructor type (`privacyPool`, `relayer`,
`armadaNitroHub`), so every value `engagementStep` ever receives already IS
one of the three legal origins — there is no fourth, illegal source to
reject at runtime, because the boundary that builds a `FundingSource`
refuses anything else before `engagementStep` ever sees it ("parse, don't
validate"). Outbound provenance is the opposite case: `WithdrawalDestination`
MUST keep `external` as a representable constructor (a caller can always ask
to withdraw elsewhere), so `engagementStep` explicitly rejects it — the
illegal destination is representable, so the step function is the place that
refuses it, matching the `challenged`/`watchtowerDecide` precedent in
`ArmadaClient.Spec.Machine`.
-/

namespace ArmadaClient.Spec

/-- MetaLeX engagement key index (1-indexed; strictly increasing for a given
ephemeral engagement — see `docs/process.md` Layer 2, "units are types"). -/
abbrev EngagementIndex := Nat

/-- Durable persona identifier, opaque on-chain id assigned by one of the
MetaLeX registry contracts (`CyberAgreementRegistry`, `RoundManager`,
`DealManager`). -/
abbrev PersonaId := Nat

/-- Which MetaLeX registry contract a durable persona is registered under. -/
inductive PersonaKind where
  | cyberAgreement
  | round
  | deal
  deriving Repr, DecidableEq, Inhabited

/-- Whether a MetaLeX engagement key is single-use (`ephemeral`, its index
must strictly increase every re-issuance and is never reused) or long-lived
(`durable`, bound for its whole life to one `PersonaKind`/`PersonaId`). -/
inductive EngagementKind where
  | ephemeral
  | durable
  deriving Repr, DecidableEq, Inhabited

/-- Where inbound MetaLeX engagement funding may legally originate. Closed:
every value of this type already IS a legal source (see the module
docstring's "parse, don't validate" note). -/
inductive FundingSource where
  | privacyPool
  | relayer
  | armadaNitroHub
  deriving Repr, DecidableEq, Inhabited

/-- Where an outbound MetaLeX engagement return would be sent. `external`
exists so the illegal destination is a constructible value `engagementStep`
must explicitly reject, not an absent case the type system silently rules
out — see the module docstring. -/
inductive WithdrawalDestination where
  | zeroZk
  | external
  deriving Repr, DecidableEq, Inhabited

/-- Whether a durable `PersonaId` is already recorded under some
`PersonaKind` in the global MetaLeX persona registry — an explicit query
result threaded into `engagementStep` as an ordinary argument, mirroring
`docs/process.md` Layer 2 "transitions are pure values": the registry is
state external to one engagement's lifecycle, so its lookup result travels
as data, never as ambient/global mutable state the function reaches out and
reads (the same idiom `ArmadaClient.Spec.Machine.step` uses for the
watchtower's `heldTurn`). -/
inductive PersonaRegistration where
  | unregistered
  | registeredAs (kind : PersonaKind)
  deriving Repr, DecidableEq, Inhabited

/-- Why an `EngagementEvent` could not be applied in the engagement's
current state. -/
inductive EngagementRejection where
  | ephemeralIndexNotMonotonic
  | engagementKindMismatch
  | personaKindMismatch
  | outboundNotZeroZk
  | noActiveEngagement
  | engagementAlreadyFunded
  deriving Repr, DecidableEq, Inhabited

/-- One MetaLeX engagement's lifecycle. `ephemeralIssued` carries the
highest index issued so far (the high-water mark non-reuse is checked
against — no full issued-index set needed, same "transitions are pure
values" economy `ArmadaClient.Spec.Types.ClientMode.channelOpen` uses for
`turnNum`). `durableBound` carries the one `PersonaKind`/`PersonaId` this
engagement is permanently bound to. -/
inductive EngagementState where
  | fresh
  | ephemeralIssued (index : EngagementIndex)
  | durableBound (kind : PersonaKind) (id : PersonaId)
  | funded (kind : EngagementKind) (source : FundingSource)
  | returned
  deriving Repr, DecidableEq, Inhabited

/-- An event the MetaLeX engagement core reacts to. -/
inductive EngagementEvent where
  | issueEphemeral (index : EngagementIndex)
  | registerDurable (existing : PersonaRegistration) (kind : PersonaKind) (id : PersonaId)
  | fundInbound (source : FundingSource)
  | returnOutbound (destination : WithdrawalDestination)
  deriving Repr, DecidableEq, Inhabited

/-- The single effect the pure core asks the imperative shell to carry out
for a transition (`EngagementEffect.none` is itself a value, never an
`Option` standing in for "no side effect" — mirrors
`ArmadaClient.Spec.Types.ClientEffect`). Named `refuse` rather than
`reject` so it never collides with `ClientEffect.reject` when both ADT
universes are combined by `scripts/emit_core_model.py` into one Rust
module — the emitter resolves a bare `.ctor` pattern by constructor name
alone, so two different ADTs sharing a constructor name is a defect in the
Lean source, not something the emitter can disambiguate. -/
inductive EngagementEffect where
  | deriveEphemeralKey (index : EngagementIndex)
  | bindDurablePersona (kind : PersonaKind) (id : PersonaId)
  | acceptInboundFunding (source : FundingSource)
  | submitOutboundReturn
  | refuse (reason : EngagementRejection)
  deriving Repr, DecidableEq, Inhabited

/-- The pure core step function: `(EngagementState, EngagementEvent) ->
(EngagementState, EngagementEffect)`, never mutated in place (`docs/
process.md` Layer 2, "transitions are pure values"). Total: every
`(EngagementState, EngagementEvent)` pair is matched explicitly below, no
wildcard arm — Lean's `match` exhaustiveness check enforces this at compile
time. -/
def engagementStep (state : EngagementState) (event : EngagementEvent) :
    EngagementState × EngagementEffect :=
  match state, event with
  -- fresh: the engagement's very first event picks its kind.
  | .fresh, .issueEphemeral index =>
      if index > 0 then (.ephemeralIssued index, .deriveEphemeralKey index)
      else (.fresh, .refuse .ephemeralIndexNotMonotonic)
  | .fresh, .registerDurable existing kind id =>
      match existing with
      | .unregistered => (.durableBound kind id, .bindDurablePersona kind id)
      | .registeredAs existingKind =>
          if existingKind = kind then (.durableBound kind id, .bindDurablePersona kind id)
          else (.fresh, .refuse .personaKindMismatch)
  | .fresh, .fundInbound _ => (.fresh, .refuse .noActiveEngagement)
  | .fresh, .returnOutbound _ => (.fresh, .refuse .noActiveEngagement)
  -- ephemeralIssued: re-issuance must strictly increase the index (monotonic
  -- non-reuse); funding is legal once a key exists; durable registration and
  -- a bare unshielded return are not.
  | .ephemeralIssued prevIndex, .issueEphemeral index =>
      if index > prevIndex then (.ephemeralIssued index, .deriveEphemeralKey index)
      else (.ephemeralIssued prevIndex, .refuse .ephemeralIndexNotMonotonic)
  | .ephemeralIssued prevIndex, .registerDurable .. =>
      (.ephemeralIssued prevIndex, .refuse .engagementKindMismatch)
  | .ephemeralIssued _, .fundInbound source =>
      (.funded .ephemeral source, .acceptInboundFunding source)
  | .ephemeralIssued prevIndex, .returnOutbound _ =>
      (.ephemeralIssued prevIndex, .refuse .noActiveEngagement)
  -- durableBound: re-registering the SAME kind/id is idempotent; any other
  -- kind/id is disjointness violation. Ephemeral issuance and a bare return
  -- are not legal on a durable-bound engagement.
  | .durableBound kind id, .issueEphemeral _ =>
      (.durableBound kind id, .refuse .engagementKindMismatch)
  | .durableBound kind id, .registerDurable _existing kindArg idArg =>
      if kindArg = kind then
        (if idArg = id then (.durableBound kind id, .bindDurablePersona kind id)
         else (.durableBound kind id, .refuse .personaKindMismatch))
      else (.durableBound kind id, .refuse .personaKindMismatch)
  | .durableBound _kind _id, .fundInbound source =>
      (.funded .durable source, .acceptInboundFunding source)
  | .durableBound kind id, .returnOutbound _ =>
      (.durableBound kind id, .refuse .noActiveEngagement)
  -- funded: already funded, so re-issuance/re-registration/re-funding are
  -- all illegal; the only legal event left is the outbound return, which
  -- (AC-038) is only ever accepted to `zeroZk`.
  | .funded ekind source, .issueEphemeral _ =>
      (.funded ekind source, .refuse .engagementAlreadyFunded)
  | .funded ekind source, .registerDurable .. =>
      (.funded ekind source, .refuse .engagementAlreadyFunded)
  | .funded ekind source, .fundInbound _ =>
      (.funded ekind source, .refuse .engagementAlreadyFunded)
  | .funded ekind source, .returnOutbound destination =>
      match destination with
      | .zeroZk => (.returned, .submitOutboundReturn)
      | .external => (.funded ekind source, .refuse .outboundNotZeroZk)
  -- returned: terminal; every event is refused.
  | .returned, .issueEphemeral _ => (.returned, .refuse .noActiveEngagement)
  | .returned, .registerDurable .. => (.returned, .refuse .noActiveEngagement)
  | .returned, .fundInbound _ => (.returned, .refuse .noActiveEngagement)
  | .returned, .returnOutbound _ => (.returned, .refuse .noActiveEngagement)

/-- AC-036 (non-reuse): an `issueEphemeral` event the engagement actually
ACCEPTS (its effect is `deriveEphemeralKey index`, not a rejection) always
carries an index strictly greater than the previously issued one — so no
ephemeral key index is ever issued twice. Stated on the EFFECT rather than
the resulting state: when `index = prevIndex` the rejected branch's state
(`.ephemeralIssued prevIndex`) happens to coincide with `.ephemeralIssued
index` too, so only the effect tells acceptance and rejection apart. -/
theorem issue_ephemeral_accepted_strictly_increases
    (prevIndex index : EngagementIndex)
    (h : (engagementStep (.ephemeralIssued prevIndex) (.issueEphemeral index)).2
      = .deriveEphemeralKey index) :
    index > prevIndex := by
  by_cases hc : index > prevIndex
  · exact hc
  · simp [engagementStep, hc] at h

/-- AC-036 (non-reuse, rejection form): an index that does not strictly
increase the engagement's high-water mark is always rejected, and the
engagement's recorded index stays exactly where it was. -/
theorem issue_ephemeral_rejects_non_increasing
    (prevIndex index : EngagementIndex) (h : index ≤ prevIndex) :
    engagementStep (.ephemeralIssued prevIndex) (.issueEphemeral index)
      = (.ephemeralIssued prevIndex, .refuse .ephemeralIndexNotMonotonic) := by
  have hc : ¬ index > prevIndex := by unfold EngagementIndex at *; omega
  simp [engagementStep, hc]

/-- AC-036 (disjointness): `registerDurable` accepted against a
`durableBound` engagement only ever reproduces the engagement's own
`(kind, id)` — any other `(kind', id')` is rejected with
`personaKindMismatch`, never silently rebound. This is the precise form of
"a durable persona is permanently bound to one kind/id": the only
`(kind', id')` the engagement ever accepts afterward is its own. -/
theorem durable_bound_rejects_foreign_persona
    (kind : PersonaKind) (id : PersonaId) (existing : PersonaRegistration)
    (kindArg : PersonaKind) (idArg : PersonaId)
    (hforeign : kindArg ≠ kind ∨ idArg ≠ id) :
    engagementStep (.durableBound kind id) (.registerDurable existing kindArg idArg)
      = (.durableBound kind id, .refuse .personaKindMismatch) := by
  rcases hforeign with hf | hf
  · simp [engagementStep, hf]
  · by_cases hk : kindArg = kind
    · simp [engagementStep, hk, hf]
    · simp [engagementStep, hk]

/-- AC-038 (inbound provenance, by construction): `fundInbound` always
emits `acceptInboundFunding` for exactly the `FundingSource` it was given —
there is no branch that substitutes or rejects a different source, because
`FundingSource`'s three constructors are already the full set of legal
origins (`privacyPool`, `relayer`, `armadaNitroHub`); an illegal source is
not a value this theorem's `source` can ever be. -/
theorem fund_inbound_accepts_exactly_its_source
    (prevIndex : EngagementIndex) (source : FundingSource) :
    (engagementStep (.ephemeralIssued prevIndex) (.fundInbound source)).2
      = .acceptInboundFunding source := by
  simp [engagementStep]

/-- AC-038 (outbound provenance): a funded engagement's outbound return
succeeds (reaches `.returned` with `submitOutboundReturn`) if and only if
the destination is `zeroZk`; any other destination is rejected and the
engagement stays `funded`. -/
theorem return_outbound_succeeds_iff_zero_zk
    (ekind : EngagementKind) (source : FundingSource)
    (destination : WithdrawalDestination) :
    (engagementStep (.funded ekind source) (.returnOutbound destination)).1 = .returned
      <-> destination = .zeroZk := by
  constructor
  · intro h
    cases destination with
    | zeroZk => rfl
    | external => simp [engagementStep] at h
  · intro h
    subst h
    simp [engagementStep]

/-
Zero-axiom sanity check: every theorem above rests on no additional
axioms beyond Lean's core `propext`/`Classical.choice`/`Quot.sound` (checked
by the `--verify-core-model` `no_sorry_ok`/`zero_sorry` gate in
`scripts/test.mjs`, which greps for `sorryAx` in the `lake build` log these
`#print axioms` calls populate). -/
#print axioms issue_ephemeral_accepted_strictly_increases
#print axioms issue_ephemeral_rejects_non_increasing
#print axioms durable_bound_rejects_foreign_persona
#print axioms fund_inbound_accepts_exactly_its_source
#print axioms return_outbound_succeeds_iff_zero_zk

end ArmadaClient.Spec
