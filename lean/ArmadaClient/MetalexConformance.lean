import ArmadaClient.Spec.MetaLeX

/-!
Stage 3 (M1), AC-038 differential conformance harness, Lean side: a dumb
stdin-driven interpreter, NOT a trace generator — mirrors
`ArmadaClient.Conformance` (Stage 1, S1-2) but for the MetaLeX engagement
core. `crates/core-model/tests/metalex_conformance.rs` is the single place
that invents trace content; this executable just replays whatever trace
text it is handed down stdin through the real `engagementStep` function and
echoes back the exact wire JSON the Rust test's own encoder would produce
for the resulting `(EngagementState, EngagementEffect)` pair, so the Rust
test can byte-for-byte compare its own encoding against this process's
output for the identical trace.

Protocol (line-oriented text, not JSON — keeps this side a plain
string-split, no JSON library needed):

```
BEGIN
ISSUE <index>
REGISTER <UNREG|REG_CYBER|REG_ROUND|REG_DEAL> <CYBER|ROUND|DEAL> <id>
FUND <PRIVACY_POOL|RELAYER|NITRO_HUB>
RETURN <ZEROZK|EXTERNAL>
...
END
BEGIN
...
END
```

For every event line between a `BEGIN`/`END` pair, this prints one output
line `<state_json>|<effect_json>` (split on the first `|` by the reader);
`BEGIN`/`END` are echoed back verbatim so the two streams re-synchronize
trace-by-trace even if a future trace count changes. The running
`EngagementState` resets to `.fresh` on every `BEGIN`.
-/

namespace ArmadaClient.MetalexConformance

open ArmadaClient.Spec

/-- Exact same compact JSON text as the Rust test's own `encode_kind`. -/
def encodePersonaKind : PersonaKind -> String
  | .cyberAgreement => "CyberAgreement"
  | .round => "Round"
  | .deal => "Deal"

/-- Exact same compact JSON text as the Rust test's own `encode_engagement_kind`. -/
def encodeEngagementKind : EngagementKind -> String
  | .ephemeral => "Ephemeral"
  | .durable => "Durable"

/-- Exact same compact JSON text as the Rust test's own `encode_source`. -/
def encodeFundingSource : FundingSource -> String
  | .privacyPool => "PrivacyPool"
  | .relayer => "Relayer"
  | .armadaNitroHub => "ArmadaNitroHub"

/-- Exact same compact JSON text as the Rust test's own `encode_rejection`. -/
def encodeEngagementRejection : EngagementRejection -> String
  | .ephemeralIndexNotMonotonic => "EphemeralIndexNotMonotonic"
  | .engagementKindMismatch => "EngagementKindMismatch"
  | .personaKindMismatch => "PersonaKindMismatch"
  | .outboundNotZeroZk => "OutboundNotZeroZk"
  | .noActiveEngagement => "NoActiveEngagement"
  | .engagementAlreadyFunded => "EngagementAlreadyFunded"

/-- Exact same compact JSON text as the Rust test's own `encode_state`
(no whitespace, field order matches the Rust encoder exactly). -/
def encodeState : EngagementState -> String
  | .fresh => "{\"type\":\"Fresh\"}"
  | .ephemeralIssued index =>
      "{\"type\":\"EphemeralIssued\",\"index\":" ++ toString index ++ "}"
  | .durableBound kind id =>
      "{\"type\":\"DurableBound\",\"kind\":\"" ++ encodePersonaKind kind
        ++ "\",\"id\":" ++ toString id ++ "}"
  | .funded kind source =>
      "{\"type\":\"Funded\",\"kind\":\"" ++ encodeEngagementKind kind
        ++ "\",\"source\":\"" ++ encodeFundingSource source ++ "\"}"
  | .returned => "{\"type\":\"Returned\"}"

/-- Exact same compact JSON text as the Rust test's own `encode_effect`
(no whitespace, field order matches the Rust encoder exactly). -/
def encodeEffect : EngagementEffect -> String
  | .deriveEphemeralKey index =>
      "{\"type\":\"DeriveEphemeralKey\",\"index\":" ++ toString index ++ "}"
  | .bindDurablePersona kind id =>
      "{\"type\":\"BindDurablePersona\",\"kind\":\"" ++ encodePersonaKind kind
        ++ "\",\"id\":" ++ toString id ++ "}"
  | .acceptInboundFunding source =>
      "{\"type\":\"AcceptInboundFunding\",\"source\":\"" ++ encodeFundingSource source ++ "\"}"
  | .submitOutboundReturn => "{\"type\":\"SubmitOutboundReturn\"}"
  | .refuse reason =>
      "{\"type\":\"Refuse\",\"reason\":\"" ++ encodeEngagementRejection reason ++ "\"}"

/-- Parse one `REGISTER` event's existing-registration token. -/
def parseExisting (token : String) : PersonaRegistration :=
  match token with
  | "UNREG" => .unregistered
  | "REG_CYBER" => .registeredAs .cyberAgreement
  | "REG_ROUND" => .registeredAs .round
  | "REG_DEAL" => .registeredAs .deal
  | other => panic! s!"metalex conformance: malformed existing-registration token {other}"

/-- Parse a `PersonaKind` token. -/
def parsePersonaKind (token : String) : PersonaKind :=
  match token with
  | "CYBER" => .cyberAgreement
  | "ROUND" => .round
  | "DEAL" => .deal
  | other => panic! s!"metalex conformance: malformed persona-kind token {other}"

/-- Parse a `FundingSource` token. -/
def parseFundingSource (token : String) : FundingSource :=
  match token with
  | "PRIVACY_POOL" => .privacyPool
  | "RELAYER" => .relayer
  | "NITRO_HUB" => .armadaNitroHub
  | other => panic! s!"metalex conformance: malformed funding-source token {other}"

/-- Parse a `WithdrawalDestination` token. -/
def parseDestination (token : String) : WithdrawalDestination :=
  match token with
  | "ZEROZK" => .zeroZk
  | "EXTERNAL" => .external
  | other => panic! s!"metalex conformance: malformed destination token {other}"

/-- Parse one event line (already split on whitespace) into an
`EngagementEvent`. Internal-only protocol from a trusted sibling test
process, not untrusted input — a malformed line is a hard `panic!`, not
something to tolerate. -/
def parseEvent (tokens : List String) : EngagementEvent :=
  match tokens with
  | ["ISSUE", index] => .issueEphemeral index.toNat!
  | ["REGISTER", existing, kind, id] =>
      .registerDurable (parseExisting existing) (parsePersonaKind kind) id.toNat!
  | ["FUND", source] => .fundInbound (parseFundingSource source)
  | ["RETURN", destination] => .returnOutbound (parseDestination destination)
  | other => panic! s!"metalex conformance: malformed event line {other}"

/-- Process the full stdin payload, threading a running `EngagementState`
that resets to `.fresh` on every `BEGIN`, accumulating output lines. -/
def processLines (lines : List String) : List String :=
  go lines EngagementState.fresh #[]
where
  go : List String -> EngagementState -> Array String -> List String
  | [], _, acc => acc.toList
  | line :: rest, state, acc =>
      if line == "BEGIN" then
        go rest EngagementState.fresh (acc.push "BEGIN")
      else if line == "END" then
        go rest state (acc.push "END")
      else if line.isEmpty then
        go rest state acc
      else
        let tokens := line.splitOn " "
        let event := parseEvent tokens
        let (nextState, effect) := ArmadaClient.Spec.engagementStep state event
        let outLine := encodeState nextState ++ "|" ++ encodeEffect effect
        go rest nextState (acc.push outLine)

end ArmadaClient.MetalexConformance

def main : IO Unit := do
  let input <- (<- IO.getStdin).readToEnd
  let lines := (input.splitOn "\n").filter (fun l => !l.isEmpty)
  let outLines := ArmadaClient.MetalexConformance.processLines lines
  IO.println (String.intercalate "\n" outLines)
