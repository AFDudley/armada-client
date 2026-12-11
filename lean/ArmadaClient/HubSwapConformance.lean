import ArmadaClient.Spec.HubSwap

/-!
Stage 3 (W9/A1), AC-040 differential conformance harness, Lean side: a dumb
stdin-driven interpreter, NOT a trace generator — mirrors
`ArmadaClient.MetalexConformance` but for the Option 2 Hub swap channel core.
`crates/core-model/tests/hub_swap_conformance.rs` is the single place that
invents trace content; this executable just replays whatever trace text it
is handed down stdin through the real `hubSwapStep` function and echoes
back the exact wire JSON the Rust test's own encoder would produce for the
resulting `(HubSwapState, HubSwapEffect)` pair, so the Rust test can
byte-for-byte compare its own encoding against this process's output for
the identical trace.

Protocol (line-oriented text, not JSON — keeps this side a plain
string-split, no JSON library needed):

```
BEGIN
FUND <channelId> <userUsdc> <hubWaUsdc>
ISSUE_ENTRY <usdcIn> <waUsdcOut>
ACCEPT_ENTRY <USER_FIRST|HUB_FIRST> <ACTIVE|EXPIRED> <usdcIn> <waUsdcOut>
ISSUE_EXIT <waUsdcIn> <usdcOut> <SUFFICIENT|INSUFFICIENT>
ACCEPT_EXIT <USER_FIRST|HUB_FIRST> <ACTIVE|EXPIRED> <waUsdcIn> <usdcOut>
SETTLE_DIRECT
SETTLE_USDC
VAULT_OP <DEPOSIT|REDEEM> <amount> <MEETS|BELOW>
FUND_HUB <extraUsdc>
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
`HubSwapState` resets to `.swapIdle` on every `BEGIN`.
-/

namespace ArmadaClient.HubSwapConformance

open ArmadaClient.Spec

/-- Exact same compact JSON text as the Rust test's own `encode_asset_kind`. -/
def encodeVaultOpKind : VaultOpKind -> String
  | .depositUsdcToWaUsdc => "DepositUsdcToWaUsdc"
  | .redeemWaUsdcToUsdc => "RedeemWaUsdcToUsdc"

/-- Exact same compact JSON text as the Rust test's own `encode_rejection`. -/
def encodeHubSwapRejection : HubSwapRejection -> String
  | .swapZeroAmount => "ZeroAmount"
  | .invalidState => "InvalidState"
  | .hubMustNotSignFirst => "HubMustNotSignFirst"
  | .quoteExpired => "QuoteExpired"
  | .quoteMismatch => "QuoteMismatch"
  | .insufficientChannelBalance => "InsufficientChannelBalance"
  | .insufficientHubInventory => "InsufficientHubInventory"
  | .slippageExceeded => "SlippageExceeded"

/-- Exact same compact JSON text as the Rust test's own `encode_state`
(no whitespace, field order matches the Rust encoder exactly). -/
def encodeState : HubSwapState -> String
  | .swapIdle => "{\"type\":\"Idle\"}"
  | .swapFunded channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum =>
      "{\"type\":\"Funded\",\"channel_id\":" ++ toString channelId
        ++ ",\"user_usdc\":" ++ toString userUsdc
        ++ ",\"hub_usdc\":" ++ toString hubUsdc
        ++ ",\"user_wa_usdc\":" ++ toString userWaUsdc
        ++ ",\"hub_wa_usdc\":" ++ toString hubWaUsdc
        ++ ",\"turn_num\":" ++ toString turnNum ++ "}"
  | .entryQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedUsdcIn quotedWaUsdcOut turnNum =>
      "{\"type\":\"EntryQuoted\",\"channel_id\":" ++ toString channelId
        ++ ",\"user_usdc\":" ++ toString userUsdc
        ++ ",\"hub_usdc\":" ++ toString hubUsdc
        ++ ",\"user_wa_usdc\":" ++ toString userWaUsdc
        ++ ",\"hub_wa_usdc\":" ++ toString hubWaUsdc
        ++ ",\"quoted_usdc_in\":" ++ toString quotedUsdcIn
        ++ ",\"quoted_wa_usdc_out\":" ++ toString quotedWaUsdcOut
        ++ ",\"turn_num\":" ++ toString turnNum ++ "}"
  | .holdingYieldAsset channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum =>
      "{\"type\":\"HoldingYieldAsset\",\"channel_id\":" ++ toString channelId
        ++ ",\"user_usdc\":" ++ toString userUsdc
        ++ ",\"hub_usdc\":" ++ toString hubUsdc
        ++ ",\"user_wa_usdc\":" ++ toString userWaUsdc
        ++ ",\"hub_wa_usdc\":" ++ toString hubWaUsdc
        ++ ",\"turn_num\":" ++ toString turnNum ++ "}"
  | .exitQuoted channelId userUsdc hubUsdc userWaUsdc hubWaUsdc quotedWaUsdcIn quotedUsdcOut turnNum =>
      "{\"type\":\"ExitQuoted\",\"channel_id\":" ++ toString channelId
        ++ ",\"user_usdc\":" ++ toString userUsdc
        ++ ",\"hub_usdc\":" ++ toString hubUsdc
        ++ ",\"user_wa_usdc\":" ++ toString userWaUsdc
        ++ ",\"hub_wa_usdc\":" ++ toString hubWaUsdc
        ++ ",\"quoted_wa_usdc_in\":" ++ toString quotedWaUsdcIn
        ++ ",\"quoted_usdc_out\":" ++ toString quotedUsdcOut
        ++ ",\"turn_num\":" ++ toString turnNum ++ "}"
  | .settled channelId userUsdc hubUsdc userWaUsdc hubWaUsdc turnNum =>
      "{\"type\":\"Settled\",\"channel_id\":" ++ toString channelId
        ++ ",\"user_usdc\":" ++ toString userUsdc
        ++ ",\"hub_usdc\":" ++ toString hubUsdc
        ++ ",\"user_wa_usdc\":" ++ toString userWaUsdc
        ++ ",\"hub_wa_usdc\":" ++ toString hubWaUsdc
        ++ ",\"turn_num\":" ++ toString turnNum ++ "}"

/-- Exact same compact JSON text as the Rust test's own `encode_effect`
(no whitespace, field order matches the Rust encoder exactly). -/
def encodeEffect : HubSwapEffect -> String
  | .swapNone => "{\"type\":\"None\"}"
  | .recordQuote amountIn amountOut =>
      "{\"type\":\"RecordQuote\",\"amount_in\":" ++ toString amountIn
        ++ ",\"amount_out\":" ++ toString amountOut ++ "}"
  | .countersignSwap channelId nextTurnNum userUsdc hubUsdc userWaUsdc hubWaUsdc =>
      "{\"type\":\"CountersignSwap\",\"channel_id\":" ++ toString channelId
        ++ ",\"next_turn_num\":" ++ toString nextTurnNum
        ++ ",\"user_usdc\":" ++ toString userUsdc
        ++ ",\"hub_usdc\":" ++ toString hubUsdc
        ++ ",\"user_wa_usdc\":" ++ toString userWaUsdc
        ++ ",\"hub_wa_usdc\":" ++ toString hubWaUsdc ++ "}"
  | .countersignClose channelId nextTurnNum userUsdc hubUsdc userWaUsdc hubWaUsdc =>
      "{\"type\":\"CountersignClose\",\"channel_id\":" ++ toString channelId
        ++ ",\"next_turn_num\":" ++ toString nextTurnNum
        ++ ",\"user_usdc\":" ++ toString userUsdc
        ++ ",\"hub_usdc\":" ++ toString hubUsdc
        ++ ",\"user_wa_usdc\":" ++ toString userWaUsdc
        ++ ",\"hub_wa_usdc\":" ++ toString hubWaUsdc ++ "}"
  | .executeVault op amount =>
      "{\"type\":\"ExecuteVault\",\"op\":\"" ++ encodeVaultOpKind op
        ++ "\",\"amount\":" ++ toString amount ++ "}"
  | .swapReject reason =>
      "{\"type\":\"Reject\",\"reason\":\"" ++ encodeHubSwapRejection reason ++ "\"}"

/-- Parse a `SignerOrder` token. -/
def parseSignerOrder (token : String) : SignerOrder :=
  match token with
  | "USER_FIRST" => .userSignedFirst
  | "HUB_FIRST" => .hubAttemptedFirst
  | other => panic! s!"hub swap conformance: malformed signer-order token {other}"

/-- Parse a `QuoteWindow` token. -/
def parseQuoteWindow (token : String) : QuoteWindow :=
  match token with
  | "ACTIVE" => .active
  | "EXPIRED" => .expired
  | other => panic! s!"hub swap conformance: malformed quote-window token {other}"

/-- Parse an `InventoryCheck` token. -/
def parseInventoryCheck (token : String) : InventoryCheck :=
  match token with
  | "SUFFICIENT" => .sufficient
  | "INSUFFICIENT" => .insufficient
  | other => panic! s!"hub swap conformance: malformed inventory-check token {other}"

/-- Parse a `VaultOpKind` token. -/
def parseVaultOpKind (token : String) : VaultOpKind :=
  match token with
  | "DEPOSIT" => .depositUsdcToWaUsdc
  | "REDEEM" => .redeemWaUsdcToUsdc
  | other => panic! s!"hub swap conformance: malformed vault-op token {other}"

/-- Parse a `SlippageCheck` token. -/
def parseSlippageCheck (token : String) : SlippageCheck :=
  match token with
  | "MEETS" => .meetsMinimum
  | "BELOW" => .belowMinimum
  | other => panic! s!"hub swap conformance: malformed slippage token {other}"

/-- Parse one event line (already split on whitespace) into a
`HubSwapEvent`. Internal-only protocol from a trusted sibling test process,
not untrusted input — a malformed line is a hard `panic!`, not something to
tolerate. -/
def parseEvent (tokens : List String) : HubSwapEvent :=
  match tokens with
  | ["FUND", channelId, userUsdc, hubWaUsdc] =>
      .fundChannel channelId.toNat! userUsdc.toNat! hubWaUsdc.toNat!
  | ["ISSUE_ENTRY", usdcIn, waUsdcOut] => .issueEntryQuote usdcIn.toNat! waUsdcOut.toNat!
  | ["ACCEPT_ENTRY", signerOrder, window, usdcIn, waUsdcOut] =>
      .acceptEntrySwap (parseSignerOrder signerOrder) (parseQuoteWindow window)
        usdcIn.toNat! waUsdcOut.toNat!
  | ["ISSUE_EXIT", waUsdcIn, usdcOut, inventory] =>
      .issueExitQuote waUsdcIn.toNat! usdcOut.toNat! (parseInventoryCheck inventory)
  | ["ACCEPT_EXIT", signerOrder, window, waUsdcIn, usdcOut] =>
      .acceptExitSwap (parseSignerOrder signerOrder) (parseQuoteWindow window)
        waUsdcIn.toNat! usdcOut.toNat!
  | ["SETTLE_DIRECT"] => .settleDirectWaUsdc
  | ["SETTLE_USDC"] => .settleUsdc
  | ["VAULT_OP", op, amount, slippage] =>
      .executeVaultOp (parseVaultOpKind op) amount.toNat! (parseSlippageCheck slippage)
  | ["FUND_HUB", extraUsdc] => .fundHubUsdc extraUsdc.toNat!
  | other => panic! s!"hub swap conformance: malformed event line {other}"

/-- Process the full stdin payload, threading a running `HubSwapState` that
resets to `.swapIdle` on every `BEGIN`, accumulating output lines. -/
def processLines (lines : List String) : List String :=
  go lines HubSwapState.swapIdle #[]
where
  go : List String -> HubSwapState -> Array String -> List String
  | [], _, acc => acc.toList
  | line :: rest, state, acc =>
      if line == "BEGIN" then
        go rest HubSwapState.swapIdle (acc.push "BEGIN")
      else if line == "END" then
        go rest state (acc.push "END")
      else if line.isEmpty then
        go rest state acc
      else
        let tokens := line.splitOn " "
        let event := parseEvent tokens
        let (nextState, effect) := ArmadaClient.Spec.hubSwapStep state event
        let outLine := encodeState nextState ++ "|" ++ encodeEffect effect
        go rest nextState (acc.push outLine)

end ArmadaClient.HubSwapConformance

def main : IO Unit := do
  let input <- (<- IO.getStdin).readToEnd
  let lines := (input.splitOn "\n").filter (fun l => !l.isEmpty)
  let outLines := ArmadaClient.HubSwapConformance.processLines lines
  IO.println (String.intercalate "\n" outLines)
