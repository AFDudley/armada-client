import ArmadaClient.Spec.Types
import ArmadaClient.Spec.Machine

/-!
Stage 1 (S1-2) conformance harness, Lean side: a dumb stdin-driven
interpreter, NOT a trace generator. `crates/daemon/tests/conformance.rs` is
the single place that invents trace content; this executable just replays
whatever trace text it is handed down stdin through the real `step`
function and echoes back the exact wire JSON `crates/daemon/src/dto.rs`
would produce for the resulting `(ClientMode, ClientEffect)` pair, so the
Rust test can byte-for-byte compare its own `dto::encode_mode`/
`dto::encode_effect` output against this process's output for the identical
trace.

Protocol (line-oriented text, not JSON — keeps this side a plain
string-split, no JSON library needed):

```
BEGIN
SHIELD <amount>
OPEN <channel_id> <amount>
ACCRUE <delta>
CHALLENGE <turn>
SETTLE
UNSHIELD <amount>
...
END
BEGIN
...
END
```

For every event line between a `BEGIN`/`END` pair, this prints one output
line `<mode_json>|<effect_json>` (split on the first `|` by the reader);
`BEGIN`/`END` are echoed back verbatim so the two streams re-synchronize
trace-by-trace even if a future trace count changes. The running
`ClientMode` resets to `.idle` on every `BEGIN`.
-/

namespace ArmadaClient.Conformance

open ArmadaClient.Spec

/-- Exact same compact JSON text as `crates/daemon/src/dto.rs::encode_reason`
(field value only — the enclosing `"reason":"..."` quoting happens in
`encodeEffect`). -/
def encodeReason : RejectionReason -> String
  | .zeroAmount => "ZeroAmount"
  | .insufficientBalance => "InsufficientBalance"
  | .channelAlreadyOpen => "ChannelAlreadyOpen"
  | .noActiveChannel => "NoActiveChannel"
  | .staleTurn => "StaleTurn"
  | .invalidTransition => "InvalidTransition"

/-- Exact same compact JSON text as `crates/daemon/src/dto.rs::encode_mode`
(no whitespace, field order matches `dto.rs` exactly). -/
def encodeMode : ClientMode -> String
  | .idle => "{\"type\":\"Idle\"}"
  | .shielded balance =>
      "{\"type\":\"Shielded\",\"balance\":" ++ toString balance ++ "}"
  | .channelOpen channelId principal accruedYield turnNum =>
      "{\"type\":\"ChannelOpen\",\"channel_id\":" ++ toString channelId
        ++ ",\"principal\":" ++ toString principal
        ++ ",\"accrued_yield\":" ++ toString accruedYield
        ++ ",\"turn_num\":" ++ toString turnNum ++ "}"
  | .challenged channelId challengeTurn principal accruedYield =>
      "{\"type\":\"Challenged\",\"channel_id\":" ++ toString channelId
        ++ ",\"challenge_turn\":" ++ toString challengeTurn
        ++ ",\"principal\":" ++ toString principal
        ++ ",\"accrued_yield\":" ++ toString accruedYield ++ "}"
  | .settling channelId total =>
      "{\"type\":\"Settling\",\"channel_id\":" ++ toString channelId
        ++ ",\"total\":" ++ toString total ++ "}"
  | .unshielded => "{\"type\":\"Unshielded\"}"

/-- Exact same compact JSON text as `crates/daemon/src/dto.rs::encode_effect`
(no whitespace, field order matches `dto.rs` exactly). -/
def encodeEffect : ClientEffect -> String
  | .none => "{\"type\":\"None\"}"
  | .submitShield amount =>
      "{\"type\":\"SubmitShield\",\"amount\":" ++ toString amount ++ "}"
  | .submitDepositFromNote channelId amount =>
      "{\"type\":\"SubmitDepositFromNote\",\"channel_id\":" ++ toString channelId
        ++ ",\"amount\":" ++ toString amount ++ "}"
  | .submitCheckpoint channelId heldTurn =>
      "{\"type\":\"SubmitCheckpoint\",\"channel_id\":" ++ toString channelId
        ++ ",\"held_turn\":" ++ toString heldTurn ++ "}"
  | .submitConcludeShield channelId total =>
      "{\"type\":\"SubmitConcludeShield\",\"channel_id\":" ++ toString channelId
        ++ ",\"total\":" ++ toString total ++ "}"
  | .submitUnshield amount =>
      "{\"type\":\"SubmitUnshield\",\"amount\":" ++ toString amount ++ "}"
  | .reject reason =>
      "{\"type\":\"Reject\",\"reason\":\"" ++ encodeReason reason ++ "\"}"

/-- Parse one event line (already split on whitespace) into a `ClientEvent`.
Internal-only protocol from a trusted sibling test process, not untrusted
input — a malformed line is a hard `panic!`, not something to tolerate. -/
def parseEvent (tokens : List String) : ClientEvent :=
  match tokens with
  | ["SHIELD", amount] => .shield amount.toNat!
  | ["OPEN", channelId, amount] => .openYieldChannel channelId.toNat! amount.toNat!
  | ["ACCRUE", delta] => .accrueYield delta.toNat!
  | ["CHALLENGE", turn] => .challengeRegistered turn.toNat!
  | ["SETTLE"] => .settleShield
  | ["UNSHIELD", amount] => .unshield amount.toNat!
  | other => panic! s!"conformance: malformed event line {other}"

/-- Process the full stdin payload, threading a running `ClientMode` that
resets to `.idle` on every `BEGIN`, accumulating output lines. -/
def processLines (lines : List String) : List String :=
  go lines ClientMode.idle #[]
where
  go : List String -> ClientMode -> Array String -> List String
  | [], _, acc => acc.toList
  | line :: rest, mode, acc =>
      if line == "BEGIN" then
        go rest ClientMode.idle (acc.push "BEGIN")
      else if line == "END" then
        go rest mode (acc.push "END")
      else if line.isEmpty then
        go rest mode acc
      else
        let tokens := line.splitOn " "
        let event := parseEvent tokens
        let (nextMode, effect) := ArmadaClient.Spec.step mode event
        let outLine := encodeMode nextMode ++ "|" ++ encodeEffect effect
        go rest nextMode (acc.push outLine)

end ArmadaClient.Conformance

def main : IO Unit := do
  let input <- (<- IO.getStdin).readToEnd
  let lines := (input.splitOn "\n").filter (fun l => !l.isEmpty)
  let outLines := ArmadaClient.Conformance.processLines lines
  IO.println (String.intercalate "\n" outLines)
