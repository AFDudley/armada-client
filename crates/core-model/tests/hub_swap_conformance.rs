//! Stage 3 (W9/A1), AC-040 Lean/Rust differential conformance harness for the
//! ADR-0017 Option 2 Hub swap channel core — mirrors
//! `crates/core-model/tests/metalex_conformance.rs` (Stage 3, M1) but for
//! `core_model::hub_swap_step`.
//!
//! This file is the ONLY place that invents trace content: it
//! deterministically generates a fixed set of multi-step
//! `core_model::HubSwapEvent` traces, replays them twice — once through
//! `core_model::hub_swap_step` directly (computing this file's own
//! `encode_state`/`encode_effect` wire strings) and once through the
//! prebuilt Lean executable (`lean/.lake/build/bin/hubSwapConformance`, a
//! dumb stdin-driven interpreter, NOT a second trace generator) — and
//! asserts the two encodings are byte-for-byte identical at every step of
//! every trace.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use core_model::{
    HubSwapEffect, HubSwapEvent, HubSwapRejection, HubSwapState, InventoryCheck, QuoteWindow,
    SignerOrder, SlippageCheck, VaultOpKind, hub_swap_step,
};

/// Which of the fixed scenario shapes a given trace follows. Every category
/// I1-I7 names is covered by at least one variant: I3 (hub-first and
/// expired-quote rejection on both entry and exit swaps), I2 (dual-asset
/// conservation on accepted entry and exit swaps), I5/I7 (unconditional
/// direct `waUSDC` exit), I7 (vault-op slippage guard, zero-amount
/// rejection), zero-amount/insufficient-balance/insufficient-hub-inventory
/// rejections at every stage they apply, and terminal-state rejection.
#[derive(Clone, Copy)]
enum Variant {
    /// fund -> quote entry -> accept entry -> settle direct `waUSDC`.
    EntryThenDirectExit,
    /// fund -> quote entry -> reject hub-first -> accept entry -> settle USDC.
    EntryHubFirstThenAccept,
    /// fund -> quote entry -> reject expired -> accept entry -> settle USDC.
    EntryExpiredThenAccept,
    /// fund -> quote entry -> reject mismatched amount -> accept entry ->
    /// settle direct `waUSDC`.
    EntryMismatchThenAccept,
    /// fund -> entry swap -> quote exit -> accept exit -> settle USDC
    /// (full round trip; I2 conservation on both swap legs).
    FullExitCycle,
    /// fund -> entry swap -> quote exit -> reject hub-first -> reject
    /// expired -> accept exit -> settle USDC.
    ExitHubFirstAndExpiredThenAccept,
    /// fund -> entry swap -> quote exit (insufficient inventory hint,
    /// rejected) -> top up Hub USDC -> quote exit again -> accept -> settle.
    ExitInsufficientInventoryThenFundHubThenRetry,
    /// Orthogonal off-channel vault ops from `idle`: a successful deposit, a
    /// slippage rejection (independent of `amount`), and a zero-amount
    /// rejection.
    VaultOpSuccessAndRejections,
    /// fund rejects zero amount; entry quote rejects zero `usdcIn` and zero
    /// `waUsdcOut`; then a legal cycle to direct exit.
    ZeroAmountRejectionsThenCycle,
    /// entry quote rejects over-balance `usdcIn`; exit quote rejects
    /// over-balance `waUsdcIn`; then a legal cycle to settle USDC.
    InsufficientChannelBalanceThenCycle,
    /// A full cycle to `settled`, then every channel event is rejected
    /// `invalidState` except `executeVaultOp`, which still succeeds.
    TerminalStateRejectsEverything,
    /// fund -> entry quote with `waUsdcOut` exceeding the Hub's seeded
    /// `waUSDC` -> accept rejects `insufficientHubInventory` (I2's
    /// counterpart check at accept time, independent of the issue-time
    /// `InventoryCheck` hint used for exits).
    EntryAcceptInsufficientHubInventory,
}

const VARIANT_COUNT: u64 = 12;

impl Variant {
    fn for_index(i: u64) -> Variant {
        match i % VARIANT_COUNT {
            0 => Variant::EntryThenDirectExit,
            1 => Variant::EntryHubFirstThenAccept,
            2 => Variant::EntryExpiredThenAccept,
            3 => Variant::EntryMismatchThenAccept,
            4 => Variant::FullExitCycle,
            5 => Variant::ExitHubFirstAndExpiredThenAccept,
            6 => Variant::ExitInsufficientInventoryThenFundHubThenRetry,
            7 => Variant::VaultOpSuccessAndRejections,
            8 => Variant::ZeroAmountRejectionsThenCycle,
            9 => Variant::InsufficientChannelBalanceThenCycle,
            10 => Variant::TerminalStateRejectsEverything,
            _ => Variant::EntryAcceptInsufficientHubInventory,
        }
    }
}

/// The single parametrized trace-template function: pure function of
/// `(variant, index)`, no RNG, no clock.
fn build_trace(variant: Variant, index: u64) -> Vec<HubSwapEvent> {
    use HubSwapEvent::*;
    let channel_id = index;
    let user_usdc_deposit = 1_000 + index;
    let hub_wa_usdc_seed = 2_000 + index;
    let usdc_in = 50 + (index % 30) + 1;
    let wa_usdc_out = 40 + (index % 20) + 1;

    match variant {
        Variant::EntryThenDirectExit => vec![
            FundChannel { channel_id, user_usdc: user_usdc_deposit, hub_wa_usdc: hub_wa_usdc_seed },
            IssueEntryQuote { usdc_in, wa_usdc_out },
            AcceptEntrySwap {
                signer_order: SignerOrder::UserSignedFirst,
                window: QuoteWindow::Active,
                usdc_in,
                wa_usdc_out,
            },
            SettleDirectWaUsdc,
        ],
        Variant::EntryHubFirstThenAccept => vec![
            FundChannel { channel_id, user_usdc: user_usdc_deposit, hub_wa_usdc: hub_wa_usdc_seed },
            IssueEntryQuote { usdc_in, wa_usdc_out },
            AcceptEntrySwap {
                signer_order: SignerOrder::HubAttemptedFirst,
                window: QuoteWindow::Active,
                usdc_in,
                wa_usdc_out,
            },
            AcceptEntrySwap {
                signer_order: SignerOrder::UserSignedFirst,
                window: QuoteWindow::Active,
                usdc_in,
                wa_usdc_out,
            },
            SettleUsdc,
        ],
        Variant::EntryExpiredThenAccept => vec![
            FundChannel { channel_id, user_usdc: user_usdc_deposit, hub_wa_usdc: hub_wa_usdc_seed },
            IssueEntryQuote { usdc_in, wa_usdc_out },
            AcceptEntrySwap {
                signer_order: SignerOrder::UserSignedFirst,
                window: QuoteWindow::Expired,
                usdc_in,
                wa_usdc_out,
            },
            AcceptEntrySwap {
                signer_order: SignerOrder::UserSignedFirst,
                window: QuoteWindow::Active,
                usdc_in,
                wa_usdc_out,
            },
            SettleUsdc,
        ],
        Variant::EntryMismatchThenAccept => vec![
            FundChannel { channel_id, user_usdc: user_usdc_deposit, hub_wa_usdc: hub_wa_usdc_seed },
            IssueEntryQuote { usdc_in, wa_usdc_out },
            AcceptEntrySwap {
                signer_order: SignerOrder::UserSignedFirst,
                window: QuoteWindow::Active,
                usdc_in: usdc_in + 1,
                wa_usdc_out,
            },
            AcceptEntrySwap {
                signer_order: SignerOrder::UserSignedFirst,
                window: QuoteWindow::Active,
                usdc_in,
                wa_usdc_out,
            },
            SettleDirectWaUsdc,
        ],
        Variant::FullExitCycle => vec![
            FundChannel { channel_id, user_usdc: user_usdc_deposit, hub_wa_usdc: hub_wa_usdc_seed },
            IssueEntryQuote { usdc_in, wa_usdc_out },
            AcceptEntrySwap {
                signer_order: SignerOrder::UserSignedFirst,
                window: QuoteWindow::Active,
                usdc_in,
                wa_usdc_out,
            },
            IssueExitQuote {
                wa_usdc_in: wa_usdc_out,
                usdc_out: usdc_in,
                inventory: InventoryCheck::Sufficient,
            },
            AcceptExitSwap {
                signer_order: SignerOrder::UserSignedFirst,
                window: QuoteWindow::Active,
                wa_usdc_in: wa_usdc_out,
                usdc_out: usdc_in,
            },
            SettleUsdc,
        ],
        Variant::ExitHubFirstAndExpiredThenAccept => vec![
            FundChannel { channel_id, user_usdc: user_usdc_deposit, hub_wa_usdc: hub_wa_usdc_seed },
            IssueEntryQuote { usdc_in, wa_usdc_out },
            AcceptEntrySwap {
                signer_order: SignerOrder::UserSignedFirst,
                window: QuoteWindow::Active,
                usdc_in,
                wa_usdc_out,
            },
            IssueExitQuote {
                wa_usdc_in: wa_usdc_out,
                usdc_out: usdc_in,
                inventory: InventoryCheck::Sufficient,
            },
            AcceptExitSwap {
                signer_order: SignerOrder::HubAttemptedFirst,
                window: QuoteWindow::Active,
                wa_usdc_in: wa_usdc_out,
                usdc_out: usdc_in,
            },
            AcceptExitSwap {
                signer_order: SignerOrder::UserSignedFirst,
                window: QuoteWindow::Expired,
                wa_usdc_in: wa_usdc_out,
                usdc_out: usdc_in,
            },
            AcceptExitSwap {
                signer_order: SignerOrder::UserSignedFirst,
                window: QuoteWindow::Active,
                wa_usdc_in: wa_usdc_out,
                usdc_out: usdc_in,
            },
            SettleUsdc,
        ],
        Variant::ExitInsufficientInventoryThenFundHubThenRetry => vec![
            FundChannel { channel_id, user_usdc: user_usdc_deposit, hub_wa_usdc: hub_wa_usdc_seed },
            IssueEntryQuote { usdc_in, wa_usdc_out },
            AcceptEntrySwap {
                signer_order: SignerOrder::UserSignedFirst,
                window: QuoteWindow::Active,
                usdc_in,
                wa_usdc_out,
            },
            IssueExitQuote {
                wa_usdc_in: wa_usdc_out,
                usdc_out: usdc_in,
                inventory: InventoryCheck::Insufficient,
            },
            FundHubUsdc { extra_usdc: 5 + (index % 7) + 1 },
            IssueExitQuote {
                wa_usdc_in: wa_usdc_out,
                usdc_out: usdc_in,
                inventory: InventoryCheck::Sufficient,
            },
            AcceptExitSwap {
                signer_order: SignerOrder::UserSignedFirst,
                window: QuoteWindow::Active,
                wa_usdc_in: wa_usdc_out,
                usdc_out: usdc_in,
            },
            SettleUsdc,
        ],
        Variant::VaultOpSuccessAndRejections => vec![
            ExecuteVaultOp {
                op: VaultOpKind::DepositUsdcToWaUsdc,
                amount: 10 + index,
                slippage: SlippageCheck::MeetsMinimum,
            },
            ExecuteVaultOp {
                op: VaultOpKind::RedeemWaUsdcToUsdc,
                amount: 10 + index,
                slippage: SlippageCheck::BelowMinimum,
            },
            ExecuteVaultOp {
                op: VaultOpKind::DepositUsdcToWaUsdc,
                amount: 0,
                slippage: SlippageCheck::MeetsMinimum,
            },
        ],
        Variant::ZeroAmountRejectionsThenCycle => vec![
            FundChannel { channel_id, user_usdc: 0, hub_wa_usdc: hub_wa_usdc_seed },
            FundChannel { channel_id, user_usdc: user_usdc_deposit, hub_wa_usdc: hub_wa_usdc_seed },
            IssueEntryQuote { usdc_in: 0, wa_usdc_out },
            IssueEntryQuote { usdc_in, wa_usdc_out: 0 },
            IssueEntryQuote { usdc_in, wa_usdc_out },
            AcceptEntrySwap {
                signer_order: SignerOrder::UserSignedFirst,
                window: QuoteWindow::Active,
                usdc_in,
                wa_usdc_out,
            },
            FundHubUsdc { extra_usdc: 0 },
            SettleDirectWaUsdc,
        ],
        Variant::InsufficientChannelBalanceThenCycle => vec![
            FundChannel { channel_id, user_usdc: user_usdc_deposit, hub_wa_usdc: hub_wa_usdc_seed },
            IssueEntryQuote { usdc_in: user_usdc_deposit + 1, wa_usdc_out },
            IssueEntryQuote { usdc_in, wa_usdc_out },
            AcceptEntrySwap {
                signer_order: SignerOrder::UserSignedFirst,
                window: QuoteWindow::Active,
                usdc_in,
                wa_usdc_out,
            },
            IssueExitQuote {
                wa_usdc_in: wa_usdc_out + 1,
                usdc_out: usdc_in,
                inventory: InventoryCheck::Sufficient,
            },
            IssueExitQuote {
                wa_usdc_in: wa_usdc_out,
                usdc_out: usdc_in,
                inventory: InventoryCheck::Sufficient,
            },
            AcceptExitSwap {
                signer_order: SignerOrder::UserSignedFirst,
                window: QuoteWindow::Active,
                wa_usdc_in: wa_usdc_out,
                usdc_out: usdc_in,
            },
            SettleUsdc,
        ],
        Variant::TerminalStateRejectsEverything => vec![
            FundChannel { channel_id, user_usdc: user_usdc_deposit, hub_wa_usdc: hub_wa_usdc_seed },
            IssueEntryQuote { usdc_in, wa_usdc_out },
            AcceptEntrySwap {
                signer_order: SignerOrder::UserSignedFirst,
                window: QuoteWindow::Active,
                usdc_in,
                wa_usdc_out,
            },
            SettleDirectWaUsdc,
            FundChannel { channel_id, user_usdc: user_usdc_deposit, hub_wa_usdc: hub_wa_usdc_seed },
            IssueEntryQuote { usdc_in, wa_usdc_out },
            AcceptEntrySwap {
                signer_order: SignerOrder::UserSignedFirst,
                window: QuoteWindow::Active,
                usdc_in,
                wa_usdc_out,
            },
            IssueExitQuote { wa_usdc_in: 1, usdc_out: 1, inventory: InventoryCheck::Sufficient },
            AcceptExitSwap {
                signer_order: SignerOrder::UserSignedFirst,
                window: QuoteWindow::Active,
                wa_usdc_in: 1,
                usdc_out: 1,
            },
            SettleUsdc,
            FundHubUsdc { extra_usdc: 1 },
            ExecuteVaultOp {
                op: VaultOpKind::DepositUsdcToWaUsdc,
                amount: 1 + index,
                slippage: SlippageCheck::MeetsMinimum,
            },
        ],
        Variant::EntryAcceptInsufficientHubInventory => {
            let hub_wa_usdc_small = 5 + (index % 3);
            let wa_usdc_out_big = hub_wa_usdc_small + 50;
            vec![
                FundChannel { channel_id, user_usdc: user_usdc_deposit, hub_wa_usdc: hub_wa_usdc_small },
                IssueEntryQuote { usdc_in, wa_usdc_out: wa_usdc_out_big },
                AcceptEntrySwap {
                    signer_order: SignerOrder::UserSignedFirst,
                    window: QuoteWindow::Active,
                    usdc_in,
                    wa_usdc_out: wa_usdc_out_big,
                },
            ]
        }
    }
}

/// Deterministic generation of >= 40 multi-step traces: pure function of
/// the loop index, no RNG, no clock.
fn generate_traces() -> Vec<Vec<HubSwapEvent>> {
    (0..48u64).map(|i| build_trace(Variant::for_index(i), i + 1)).collect()
}

fn encode_signer_order(signer_order: SignerOrder) -> &'static str {
    match signer_order {
        SignerOrder::UserSignedFirst => "USER_FIRST",
        SignerOrder::HubAttemptedFirst => "HUB_FIRST",
    }
}

fn encode_quote_window(window: QuoteWindow) -> &'static str {
    match window {
        QuoteWindow::Active => "ACTIVE",
        QuoteWindow::Expired => "EXPIRED",
    }
}

fn encode_inventory_check(inventory: InventoryCheck) -> &'static str {
    match inventory {
        InventoryCheck::Sufficient => "SUFFICIENT",
        InventoryCheck::Insufficient => "INSUFFICIENT",
    }
}

fn encode_vault_op_token(op: VaultOpKind) -> &'static str {
    match op {
        VaultOpKind::DepositUsdcToWaUsdc => "DEPOSIT",
        VaultOpKind::RedeemWaUsdcToUsdc => "REDEEM",
    }
}

fn encode_slippage_token(slippage: SlippageCheck) -> &'static str {
    match slippage {
        SlippageCheck::MeetsMinimum => "MEETS",
        SlippageCheck::BelowMinimum => "BELOW",
    }
}

fn encode_vault_op_kind(op: VaultOpKind) -> &'static str {
    match op {
        VaultOpKind::DepositUsdcToWaUsdc => "DepositUsdcToWaUsdc",
        VaultOpKind::RedeemWaUsdcToUsdc => "RedeemWaUsdcToUsdc",
    }
}

fn encode_rejection(reason: HubSwapRejection) -> &'static str {
    match reason {
        HubSwapRejection::SwapZeroAmount => "ZeroAmount",
        HubSwapRejection::InvalidState => "InvalidState",
        HubSwapRejection::HubMustNotSignFirst => "HubMustNotSignFirst",
        HubSwapRejection::QuoteExpired => "QuoteExpired",
        HubSwapRejection::QuoteMismatch => "QuoteMismatch",
        HubSwapRejection::InsufficientChannelBalance => "InsufficientChannelBalance",
        HubSwapRejection::InsufficientHubInventory => "InsufficientHubInventory",
        HubSwapRejection::SlippageExceeded => "SlippageExceeded",
    }
}

/// Exact same compact JSON text as `lean/ArmadaClient/HubSwapConformance.lean`
/// `encodeState` (no whitespace, field order matches exactly).
fn encode_state(state: &HubSwapState) -> String {
    match state {
        HubSwapState::SwapIdle => "{\"type\":\"Idle\"}".to_string(),
        HubSwapState::SwapFunded { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num } => format!(
            "{{\"type\":\"Funded\",\"channel_id\":{channel_id},\"user_usdc\":{user_usdc},\"hub_usdc\":{hub_usdc},\"user_wa_usdc\":{user_wa_usdc},\"hub_wa_usdc\":{hub_wa_usdc},\"turn_num\":{turn_num}}}"
        ),
        HubSwapState::EntryQuoted {
            channel_id,
            user_usdc,
            hub_usdc,
            user_wa_usdc,
            hub_wa_usdc,
            quoted_usdc_in,
            quoted_wa_usdc_out,
            turn_num,
        } => format!(
            "{{\"type\":\"EntryQuoted\",\"channel_id\":{channel_id},\"user_usdc\":{user_usdc},\"hub_usdc\":{hub_usdc},\"user_wa_usdc\":{user_wa_usdc},\"hub_wa_usdc\":{hub_wa_usdc},\"quoted_usdc_in\":{quoted_usdc_in},\"quoted_wa_usdc_out\":{quoted_wa_usdc_out},\"turn_num\":{turn_num}}}"
        ),
        HubSwapState::HoldingYieldAsset { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num } => format!(
            "{{\"type\":\"HoldingYieldAsset\",\"channel_id\":{channel_id},\"user_usdc\":{user_usdc},\"hub_usdc\":{hub_usdc},\"user_wa_usdc\":{user_wa_usdc},\"hub_wa_usdc\":{hub_wa_usdc},\"turn_num\":{turn_num}}}"
        ),
        HubSwapState::ExitQuoted {
            channel_id,
            user_usdc,
            hub_usdc,
            user_wa_usdc,
            hub_wa_usdc,
            quoted_wa_usdc_in,
            quoted_usdc_out,
            turn_num,
        } => format!(
            "{{\"type\":\"ExitQuoted\",\"channel_id\":{channel_id},\"user_usdc\":{user_usdc},\"hub_usdc\":{hub_usdc},\"user_wa_usdc\":{user_wa_usdc},\"hub_wa_usdc\":{hub_wa_usdc},\"quoted_wa_usdc_in\":{quoted_wa_usdc_in},\"quoted_usdc_out\":{quoted_usdc_out},\"turn_num\":{turn_num}}}"
        ),
        HubSwapState::Settled { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num } => format!(
            "{{\"type\":\"Settled\",\"channel_id\":{channel_id},\"user_usdc\":{user_usdc},\"hub_usdc\":{hub_usdc},\"user_wa_usdc\":{user_wa_usdc},\"hub_wa_usdc\":{hub_wa_usdc},\"turn_num\":{turn_num}}}"
        ),
    }
}

/// Exact same compact JSON text as `lean/ArmadaClient/HubSwapConformance.lean`
/// `encodeEffect` (no whitespace, field order matches exactly).
fn encode_effect(effect: &HubSwapEffect) -> String {
    match effect {
        HubSwapEffect::SwapNone => "{\"type\":\"None\"}".to_string(),
        HubSwapEffect::RecordQuote { amount_in, amount_out } => {
            format!("{{\"type\":\"RecordQuote\",\"amount_in\":{amount_in},\"amount_out\":{amount_out}}}")
        }
        HubSwapEffect::CountersignSwap { channel_id, next_turn_num, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc } => format!(
            "{{\"type\":\"CountersignSwap\",\"channel_id\":{channel_id},\"next_turn_num\":{next_turn_num},\"user_usdc\":{user_usdc},\"hub_usdc\":{hub_usdc},\"user_wa_usdc\":{user_wa_usdc},\"hub_wa_usdc\":{hub_wa_usdc}}}"
        ),
        HubSwapEffect::CountersignClose { channel_id, next_turn_num, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc } => format!(
            "{{\"type\":\"CountersignClose\",\"channel_id\":{channel_id},\"next_turn_num\":{next_turn_num},\"user_usdc\":{user_usdc},\"hub_usdc\":{hub_usdc},\"user_wa_usdc\":{user_wa_usdc},\"hub_wa_usdc\":{hub_wa_usdc}}}"
        ),
        HubSwapEffect::ExecuteVault { op, amount } => {
            format!("{{\"type\":\"ExecuteVault\",\"op\":\"{}\",\"amount\":{amount}}}", encode_vault_op_kind(*op))
        }
        HubSwapEffect::SwapReject { reason } => {
            format!("{{\"type\":\"Reject\",\"reason\":\"{}\"}}", encode_rejection(*reason))
        }
    }
}

/// The single textual encoding of a `HubSwapEvent` for the stdin
/// protocol — derived directly from the same `HubSwapEvent` value the
/// Rust-side replay consumes, so there is no second place that could drift
/// from it.
fn event_line(event: &HubSwapEvent) -> String {
    match event {
        HubSwapEvent::FundChannel { channel_id, user_usdc, hub_wa_usdc } => {
            format!("FUND {channel_id} {user_usdc} {hub_wa_usdc}")
        }
        HubSwapEvent::IssueEntryQuote { usdc_in, wa_usdc_out } => {
            format!("ISSUE_ENTRY {usdc_in} {wa_usdc_out}")
        }
        HubSwapEvent::AcceptEntrySwap { signer_order, window, usdc_in, wa_usdc_out } => format!(
            "ACCEPT_ENTRY {} {} {usdc_in} {wa_usdc_out}",
            encode_signer_order(*signer_order),
            encode_quote_window(*window)
        ),
        HubSwapEvent::IssueExitQuote { wa_usdc_in, usdc_out, inventory } => format!(
            "ISSUE_EXIT {wa_usdc_in} {usdc_out} {}",
            encode_inventory_check(*inventory)
        ),
        HubSwapEvent::AcceptExitSwap { signer_order, window, wa_usdc_in, usdc_out } => format!(
            "ACCEPT_EXIT {} {} {wa_usdc_in} {usdc_out}",
            encode_signer_order(*signer_order),
            encode_quote_window(*window)
        ),
        HubSwapEvent::SettleDirectWaUsdc => "SETTLE_DIRECT".to_string(),
        HubSwapEvent::SettleUsdc => "SETTLE_USDC".to_string(),
        HubSwapEvent::ExecuteVaultOp { op, amount, slippage } => format!(
            "VAULT_OP {} {amount} {}",
            encode_vault_op_token(*op),
            encode_slippage_token(*slippage)
        ),
        HubSwapEvent::FundHubUsdc { extra_usdc } => format!("FUND_HUB {extra_usdc}"),
    }
}

fn encode_stdin_payload(traces: &[Vec<HubSwapEvent>]) -> String {
    let mut out = String::new();
    for trace in traces {
        out.push_str("BEGIN\n");
        for event in trace {
            out.push_str(&event_line(event));
            out.push('\n');
        }
        out.push_str("END\n");
    }
    out
}

/// Replay one trace through `core_model::hub_swap_step` from
/// `HubSwapState::SwapIdle`, returning this file's own wire strings for
/// every step.
fn rust_replay(trace: &[HubSwapEvent]) -> Vec<(String, String)> {
    let mut state = HubSwapState::SwapIdle;
    let mut out = Vec::with_capacity(trace.len());
    for event in trace {
        let (next_state, effect) = hub_swap_step(state, *event);
        state = next_state;
        out.push((encode_state(&state), encode_effect(&effect)));
    }
    out
}

#[test]
fn lean_and_rust_hub_swap_cores_agree_on_every_generated_trace() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let lean_dir = repo_root.join("lean");
    let lean_bin = lean_dir.join(".lake/build/bin/hubSwapConformance");
    if !lean_bin.exists() {
        // The orchestrator (`scripts/test.mjs`) normally runs `lake build`
        // before this test via `runLeanBuild()`, but a bare `cargo test
        // --manifest-path crates/core-model/Cargo.toml` never calls into
        // `lean/` at all. Build the one executable this test needs
        // directly rather than depend on caller ordering.
        let build = Command::new("lake")
            .args(["build", "hubSwapConformance"])
            .current_dir(&lean_dir)
            .output()
            .unwrap_or_else(|e| panic!("hub swap conformance harness: failed to run `lake build hubSwapConformance` in {}: {e}", lean_dir.display()));
        assert!(
            build.status.success(),
            "hub swap conformance harness: `lake build hubSwapConformance` failed in {}\nstdout:\n{}\nstderr:\n{}",
            lean_dir.display(),
            String::from_utf8_lossy(&build.stdout),
            String::from_utf8_lossy(&build.stderr)
        );
    }
    assert!(
        lean_bin.exists(),
        "hub swap conformance harness: `lake build hubSwapConformance` reported success but {} still does not exist",
        lean_bin.display()
    );

    let traces = generate_traces();
    assert!(
        traces.len() >= 40,
        "hub swap conformance harness: generated only {} traces, need >= 40",
        traces.len()
    );

    let stdin_payload = encode_stdin_payload(&traces);

    let mut child = Command::new(&lean_bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("hub swap conformance harness: failed to spawn {}: {e}", lean_bin.display()));

    // Write stdin on a separate thread so a full pipe buffer on either side
    // can never deadlock this process against the child.
    let mut stdin = child.stdin.take().expect("child stdin");
    let writer = std::thread::spawn(move || {
        stdin.write_all(stdin_payload.as_bytes()).expect("write stdin to Lean hub swap conformance process");
    });

    let output = child.wait_with_output().expect("wait for Lean hub swap conformance process");
    writer.join().expect("stdin writer thread panicked");

    assert!(
        output.status.success(),
        "hub swap conformance harness: Lean conformance process exited with {:?}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("Lean hub swap conformance stdout is valid UTF-8");
    let mut lean_lines = stdout.lines();

    for (trace_index, trace) in traces.iter().enumerate() {
        let begin = lean_lines.next().unwrap_or_else(|| {
            panic!("hub swap conformance harness: trace {trace_index}: Lean stdout ended before BEGIN")
        });
        assert_eq!(
            begin, "BEGIN",
            "hub swap conformance harness: trace {trace_index}: expected BEGIN, got {begin:?} (streams desynchronized)"
        );

        let rust_steps = rust_replay(trace);
        for (step_index, (rust_state_json, rust_effect_json)) in rust_steps.iter().enumerate() {
            let lean_line = lean_lines.next().unwrap_or_else(|| {
                panic!(
                    "hub swap conformance harness: trace {trace_index}, step {step_index}: Lean stdout ended \
                     before expected event-result line"
                )
            });
            let (lean_state_json, lean_effect_json) = lean_line.split_once('|').unwrap_or_else(|| {
                panic!(
                    "hub swap conformance harness: trace {trace_index}, step {step_index}: malformed Lean output \
                     line (no '|' separator): {lean_line:?}"
                )
            });
            assert_eq!(
                lean_state_json, rust_state_json,
                "hub swap conformance harness: trace {trace_index}, step {step_index}: state mismatch\n  lean: {lean_state_json}\n  rust: {rust_state_json}"
            );
            assert_eq!(
                lean_effect_json, rust_effect_json,
                "hub swap conformance harness: trace {trace_index}, step {step_index}: effect mismatch\n  lean: {lean_effect_json}\n  rust: {rust_effect_json}"
            );
        }

        let end = lean_lines.next().unwrap_or_else(|| {
            panic!("hub swap conformance harness: trace {trace_index}: Lean stdout ended before END")
        });
        assert_eq!(
            end, "END",
            "hub swap conformance harness: trace {trace_index}: expected END, got {end:?} (streams desynchronized)"
        );
    }

    assert!(
        lean_lines.next().is_none(),
        "hub swap conformance harness: Lean stdout has trailing output after the last expected trace"
    );

    eprintln!(
        "hub swap conformance harness: {} traces, {} total steps, Lean and Rust cores agree byte-for-byte",
        traces.len(),
        traces.iter().map(|t| t.len()).sum::<usize>()
    );
}
