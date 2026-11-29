/-!
Stage 0 Lean 4.35.0 smoke module for `@armada-client/lean`.

Defines the first closed domain type for the client spec: a placeholder
`StageZero` marker type proving the Lean 4.35.0 + `lake build` pipeline
compiles end to end (hermetic Nix pin: `nix/lean.nix`). Later strata replace
this with the real typed client spec domain — see docs referenced from
`ArmadaClient.lean`.
-/

namespace ArmadaClient.Spec

/-- Stage 0 closed marker type: exactly one inhabitant, nothing tagged or
optional. Grown into the real spec domain in a later stratum. -/
inductive StageZero where
  | ready
  deriving Repr, DecidableEq, Inhabited

end ArmadaClient.Spec
