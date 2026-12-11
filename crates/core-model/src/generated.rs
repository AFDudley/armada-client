// GENERATED FILE — do not hand-edit.
//
// Emitted from `lean/ArmadaClient/Spec/Types.lean`,
// `lean/ArmadaClient/Spec/Machine.lean`, and
// `lean/ArmadaClient/Spec/MetaLeX.lean` by `scripts/emit_core_model.py`.
// Regenerate with `python3 scripts/emit_core_model.py`; verify zero drift
// with `python3 scripts/emit_core_model.py --check`.
//
// Stage 0 (S0-1) pure core: the shield -> HubCustodian yield -> watchtower
// checkpoint -> SHIELD settle -> unshield state machine. Stage 3 (M1) adds
// the MetaLeX engagement core: key-index monotonic non-reuse, durable
// persona disjointness, and inbound/outbound funding provenance
// (`EngagementState`/`EngagementEvent`/`EngagementEffect`/`engagement_step`).
// The crate's `#![no_std]`/`#![forbid(unsafe_code)]` attributes live in
// `src/lib.rs` (the crate root) — an inner attribute only takes effect
// there, never in a submodule, so this generated module declares no crate
// attributes of its own (see `docs/process.md` Layer 2): no ambient IO, no
// clock, no filesystem, no network, no randomness — every value this
// module's functions produce is a pure function of its explicit arguments.

use alloc::vec::Vec;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectionReason {
    ZeroAmount,
    InsufficientBalance,
    ChannelAlreadyOpen,
    NoActiveChannel,
    StaleTurn,
    InvalidTransition,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientMode {
    Idle,
    Shielded { balance: u64 },
    ChannelOpen { channel_id: u64, principal: u64, accrued_yield: u64, turn_num: u64 },
    Challenged { channel_id: u64, challenge_turn: u64, principal: u64, accrued_yield: u64 },
    Settling { channel_id: u64, total: u64 },
    Unshielded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientEvent {
    Shield { amount: u64 },
    OpenYieldChannel { channel_id: u64, amount: u64 },
    AccrueYield { delta: u64 },
    ChallengeRegistered { challenge_turn: u64 },
    SettleShield,
    Unshield { amount: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientEffect {
    None,
    SubmitShield { amount: u64 },
    SubmitDepositFromNote { channel_id: u64, amount: u64 },
    SubmitCheckpoint { channel_id: u64, held_turn: u64 },
    SubmitConcludeShield { channel_id: u64, total: u64 },
    SubmitUnshield { amount: u64 },
    Reject { reason: RejectionReason },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchtowerDecision {
    IgnoreCurrent,
    RespondCheckpoint { held_turn: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersonaKind {
    CyberAgreement,
    Round,
    Deal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngagementKind {
    Ephemeral,
    Durable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FundingSource {
    PrivacyPool,
    Relayer,
    ArmadaNitroHub,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WithdrawalDestination {
    ZeroZk,
    External,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersonaRegistration {
    Unregistered,
    RegisteredAs { kind: PersonaKind },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngagementRejection {
    EphemeralIndexNotMonotonic,
    EngagementKindMismatch,
    PersonaKindMismatch,
    OutboundNotZeroZk,
    NoActiveEngagement,
    EngagementAlreadyFunded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngagementState {
    Fresh,
    EphemeralIssued { index: u64 },
    DurableBound { kind: PersonaKind, id: u64 },
    Funded { kind: EngagementKind, source: FundingSource },
    Returned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngagementEvent {
    IssueEphemeral { index: u64 },
    RegisterDurable { existing: PersonaRegistration, kind: PersonaKind, id: u64 },
    FundInbound { source: FundingSource },
    ReturnOutbound { destination: WithdrawalDestination },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngagementEffect {
    DeriveEphemeralKey { index: u64 },
    BindDurablePersona { kind: PersonaKind, id: u64 },
    AcceptInboundFunding { source: FundingSource },
    SubmitOutboundReturn,
    Refuse { reason: EngagementRejection },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwapAsset {
    Usdc,
    WaUsdc,
    Weth,
    WstEth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerOrder {
    UserSignedFirst,
    HubAttemptedFirst,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuoteWindow {
    Active,
    Expired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InventoryCheck {
    Sufficient,
    Insufficient,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlippageCheck {
    MeetsMinimum,
    BelowMinimum,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultOpKind {
    DepositUsdcToWaUsdc,
    RedeemWaUsdcToUsdc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HubSwapRejection {
    SwapZeroAmount,
    InvalidState,
    HubMustNotSignFirst,
    QuoteExpired,
    QuoteMismatch,
    InsufficientChannelBalance,
    InsufficientHubInventory,
    SlippageExceeded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HubSwapState {
    SwapIdle,
    SwapFunded { channel_id: u64, user_usdc: u64, hub_usdc: u64, user_wa_usdc: u64, hub_wa_usdc: u64, turn_num: u64 },
    EntryQuoted { channel_id: u64, user_usdc: u64, hub_usdc: u64, user_wa_usdc: u64, hub_wa_usdc: u64, quoted_usdc_in: u64, quoted_wa_usdc_out: u64, turn_num: u64 },
    HoldingYieldAsset { channel_id: u64, user_usdc: u64, hub_usdc: u64, user_wa_usdc: u64, hub_wa_usdc: u64, turn_num: u64 },
    ExitQuoted { channel_id: u64, user_usdc: u64, hub_usdc: u64, user_wa_usdc: u64, hub_wa_usdc: u64, quoted_wa_usdc_in: u64, quoted_usdc_out: u64, turn_num: u64 },
    Settled { channel_id: u64, user_usdc: u64, hub_usdc: u64, user_wa_usdc: u64, hub_wa_usdc: u64, turn_num: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HubSwapEvent {
    FundChannel { channel_id: u64, user_usdc: u64, hub_wa_usdc: u64 },
    IssueEntryQuote { usdc_in: u64, wa_usdc_out: u64 },
    AcceptEntrySwap { signer_order: SignerOrder, window: QuoteWindow, usdc_in: u64, wa_usdc_out: u64 },
    IssueExitQuote { wa_usdc_in: u64, usdc_out: u64, inventory: InventoryCheck },
    AcceptExitSwap { signer_order: SignerOrder, window: QuoteWindow, wa_usdc_in: u64, usdc_out: u64 },
    SettleDirectWaUsdc,
    SettleUsdc,
    ExecuteVaultOp { op: VaultOpKind, amount: u64, slippage: SlippageCheck },
    FundHubUsdc { extra_usdc: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HubSwapEffect {
    SwapNone,
    RecordQuote { amount_in: u64, amount_out: u64 },
    CountersignSwap { channel_id: u64, next_turn_num: u64, user_usdc: u64, hub_usdc: u64, user_wa_usdc: u64, hub_wa_usdc: u64 },
    CountersignClose { channel_id: u64, next_turn_num: u64, user_usdc: u64, hub_usdc: u64, user_wa_usdc: u64, hub_wa_usdc: u64 },
    ExecuteVault { op: VaultOpKind, amount: u64 },
    SwapReject { reason: HubSwapRejection },
}

/// The Nitro watchtower's pure decision -- see `lean/ArmadaClient/Spec/Machine.lean` `watchtowerDecide`.
pub fn watchtower_decide(held_turn: u64, challenge_turn: u64) -> WatchtowerDecision {
    if challenge_turn < held_turn { WatchtowerDecision::RespondCheckpoint { held_turn } } else { WatchtowerDecision::IgnoreCurrent }
}

/// The pure core step function -- see `lean/ArmadaClient/Spec/Machine.lean` `step`. Total: every `(ClientMode, ClientEvent)` pair is matched explicitly, no wildcard arm.
pub fn step(mode: ClientMode, event: ClientEvent) -> (ClientMode, ClientEffect) {
    match (mode, event) {
    (ClientMode::Idle, ClientEvent::Shield { amount, .. }) => { if amount == 0u64 { (ClientMode::Idle, ClientEffect::Reject { reason: RejectionReason::ZeroAmount }) } else { (ClientMode::Shielded { balance: amount }, ClientEffect::SubmitShield { amount }) } },
    (ClientMode::Shielded { balance, .. }, ClientEvent::Shield { amount, .. }) => { if amount == 0u64 { (ClientMode::Shielded { balance }, ClientEffect::Reject { reason: RejectionReason::ZeroAmount }) } else { (ClientMode::Shielded { balance: (balance + amount) }, ClientEffect::SubmitShield { amount }) } },
    (ClientMode::Shielded { balance, .. }, ClientEvent::OpenYieldChannel { channel_id, amount, .. }) => { if amount == 0u64 { (ClientMode::Shielded { balance }, ClientEffect::Reject { reason: RejectionReason::ZeroAmount }) } else { if amount > balance { (ClientMode::Shielded { balance }, ClientEffect::Reject { reason: RejectionReason::InsufficientBalance }) } else { if amount < balance { (ClientMode::Shielded { balance }, ClientEffect::Reject { reason: RejectionReason::InvalidTransition }) } else { (ClientMode::ChannelOpen { channel_id, principal: amount, accrued_yield: 0u64, turn_num: 1u64 }, ClientEffect::SubmitDepositFromNote { channel_id, amount }) } } } },
    (ClientMode::ChannelOpen { channel_id, principal, accrued_yield, turn_num, .. }, ClientEvent::OpenYieldChannel { channel_id: _, amount: _, .. }) => { (ClientMode::ChannelOpen { channel_id, principal, accrued_yield, turn_num }, ClientEffect::Reject { reason: RejectionReason::ChannelAlreadyOpen }) },
    (ClientMode::ChannelOpen { channel_id, principal, accrued_yield, turn_num, .. }, ClientEvent::AccrueYield { delta, .. }) => { (ClientMode::ChannelOpen { channel_id, principal, accrued_yield: (accrued_yield + delta), turn_num: (turn_num + 1u64) }, ClientEffect::None) },
    (ClientMode::ChannelOpen { channel_id, principal, accrued_yield, turn_num, .. }, ClientEvent::ChallengeRegistered { challenge_turn, .. }) => { match watchtower_decide(turn_num, challenge_turn) {
    WatchtowerDecision::RespondCheckpoint { held_turn, .. } => { (ClientMode::Challenged { channel_id, challenge_turn, principal, accrued_yield }, ClientEffect::SubmitCheckpoint { channel_id, held_turn }) },
    WatchtowerDecision::IgnoreCurrent => { (ClientMode::ChannelOpen { channel_id, principal, accrued_yield, turn_num }, ClientEffect::None) },
} },
    (ClientMode::Challenged { channel_id, challenge_turn, principal, accrued_yield, .. }, ClientEvent::ChallengeRegistered { challenge_turn: _, .. }) => { (ClientMode::Challenged { channel_id, challenge_turn, principal, accrued_yield }, ClientEffect::Reject { reason: RejectionReason::StaleTurn }) },
    (ClientMode::ChannelOpen { channel_id, principal, accrued_yield, turn_num: _, .. }, ClientEvent::SettleShield) => { (ClientMode::Shielded { balance: (principal + accrued_yield) }, ClientEffect::SubmitConcludeShield { channel_id, total: (principal + accrued_yield) }) },
    (ClientMode::Challenged { channel_id, challenge_turn: _, principal, accrued_yield, .. }, ClientEvent::SettleShield) => { (ClientMode::Settling { channel_id, total: (principal + accrued_yield) }, ClientEffect::SubmitConcludeShield { channel_id, total: (principal + accrued_yield) }) },
    (ClientMode::Settling { channel_id: _, total, .. }, ClientEvent::SettleShield) => { (ClientMode::Shielded { balance: total }, ClientEffect::None) },
    (ClientMode::Shielded { balance, .. }, ClientEvent::Unshield { amount, .. }) => { if amount == 0u64 { (ClientMode::Shielded { balance }, ClientEffect::Reject { reason: RejectionReason::ZeroAmount }) } else { if amount > balance { (ClientMode::Shielded { balance }, ClientEffect::Reject { reason: RejectionReason::InsufficientBalance }) } else { if amount == balance { (ClientMode::Unshielded, ClientEffect::SubmitUnshield { amount }) } else { (ClientMode::Shielded { balance: (balance - amount) }, ClientEffect::SubmitUnshield { amount }) } } } },
    (ClientMode::Idle, ClientEvent::OpenYieldChannel { channel_id: _, .. }) => { (ClientMode::Idle, ClientEffect::Reject { reason: RejectionReason::NoActiveChannel }) },
    (ClientMode::Idle, ClientEvent::AccrueYield { delta: _, .. }) => { (ClientMode::Idle, ClientEffect::Reject { reason: RejectionReason::NoActiveChannel }) },
    (ClientMode::Idle, ClientEvent::ChallengeRegistered { challenge_turn: _, .. }) => { (ClientMode::Idle, ClientEffect::Reject { reason: RejectionReason::NoActiveChannel }) },
    (ClientMode::Idle, ClientEvent::SettleShield) => { (ClientMode::Idle, ClientEffect::Reject { reason: RejectionReason::NoActiveChannel }) },
    (ClientMode::Idle, ClientEvent::Unshield { amount: _, .. }) => { (ClientMode::Idle, ClientEffect::Reject { reason: RejectionReason::NoActiveChannel }) },
    (ClientMode::Shielded { balance, .. }, ClientEvent::AccrueYield { delta: _, .. }) => { (ClientMode::Shielded { balance }, ClientEffect::Reject { reason: RejectionReason::NoActiveChannel }) },
    (ClientMode::Shielded { balance, .. }, ClientEvent::ChallengeRegistered { challenge_turn: _, .. }) => { (ClientMode::Shielded { balance }, ClientEffect::Reject { reason: RejectionReason::NoActiveChannel }) },
    (ClientMode::Shielded { balance, .. }, ClientEvent::SettleShield) => { (ClientMode::Shielded { balance }, ClientEffect::Reject { reason: RejectionReason::NoActiveChannel }) },
    (ClientMode::ChannelOpen { channel_id, principal, accrued_yield, turn_num, .. }, ClientEvent::Shield { amount: _, .. }) => { (ClientMode::ChannelOpen { channel_id, principal, accrued_yield, turn_num }, ClientEffect::Reject { reason: RejectionReason::InvalidTransition }) },
    (ClientMode::ChannelOpen { channel_id, principal, accrued_yield, turn_num, .. }, ClientEvent::Unshield { amount: _, .. }) => { (ClientMode::ChannelOpen { channel_id, principal, accrued_yield, turn_num }, ClientEffect::Reject { reason: RejectionReason::InvalidTransition }) },
    (ClientMode::Challenged { channel_id, challenge_turn, principal, accrued_yield, .. }, ClientEvent::Shield { amount: _, .. }) => { (ClientMode::Challenged { channel_id, challenge_turn, principal, accrued_yield }, ClientEffect::Reject { reason: RejectionReason::InvalidTransition }) },
    (ClientMode::Challenged { channel_id, challenge_turn, principal, accrued_yield, .. }, ClientEvent::OpenYieldChannel { channel_id: _, .. }) => { (ClientMode::Challenged { channel_id, challenge_turn, principal, accrued_yield }, ClientEffect::Reject { reason: RejectionReason::ChannelAlreadyOpen }) },
    (ClientMode::Challenged { channel_id, challenge_turn, principal, accrued_yield, .. }, ClientEvent::AccrueYield { delta: _, .. }) => { (ClientMode::Challenged { channel_id, challenge_turn, principal, accrued_yield }, ClientEffect::Reject { reason: RejectionReason::InvalidTransition }) },
    (ClientMode::Challenged { channel_id, challenge_turn, principal, accrued_yield, .. }, ClientEvent::Unshield { amount: _, .. }) => { (ClientMode::Challenged { channel_id, challenge_turn, principal, accrued_yield }, ClientEffect::Reject { reason: RejectionReason::NoActiveChannel }) },
    (ClientMode::Settling { channel_id, total, .. }, ClientEvent::Shield { amount: _, .. }) => { (ClientMode::Settling { channel_id, total }, ClientEffect::Reject { reason: RejectionReason::InvalidTransition }) },
    (ClientMode::Settling { channel_id, total, .. }, ClientEvent::OpenYieldChannel { channel_id: _, .. }) => { (ClientMode::Settling { channel_id, total }, ClientEffect::Reject { reason: RejectionReason::ChannelAlreadyOpen }) },
    (ClientMode::Settling { channel_id, total, .. }, ClientEvent::AccrueYield { delta: _, .. }) => { (ClientMode::Settling { channel_id, total }, ClientEffect::Reject { reason: RejectionReason::InvalidTransition }) },
    (ClientMode::Settling { channel_id, total, .. }, ClientEvent::ChallengeRegistered { challenge_turn: _, .. }) => { (ClientMode::Settling { channel_id, total }, ClientEffect::Reject { reason: RejectionReason::InvalidTransition }) },
    (ClientMode::Settling { channel_id, total, .. }, ClientEvent::Unshield { amount: _, .. }) => { (ClientMode::Settling { channel_id, total }, ClientEffect::Reject { reason: RejectionReason::NoActiveChannel }) },
    (ClientMode::Unshielded, ClientEvent::Shield { amount, .. }) => { if amount == 0u64 { (ClientMode::Unshielded, ClientEffect::Reject { reason: RejectionReason::ZeroAmount }) } else { (ClientMode::Shielded { balance: amount }, ClientEffect::SubmitShield { amount }) } },
    (ClientMode::Unshielded, ClientEvent::OpenYieldChannel { channel_id: _, .. }) => { (ClientMode::Unshielded, ClientEffect::Reject { reason: RejectionReason::NoActiveChannel }) },
    (ClientMode::Unshielded, ClientEvent::AccrueYield { delta: _, .. }) => { (ClientMode::Unshielded, ClientEffect::Reject { reason: RejectionReason::NoActiveChannel }) },
    (ClientMode::Unshielded, ClientEvent::ChallengeRegistered { challenge_turn: _, .. }) => { (ClientMode::Unshielded, ClientEffect::Reject { reason: RejectionReason::NoActiveChannel }) },
    (ClientMode::Unshielded, ClientEvent::SettleShield) => { (ClientMode::Unshielded, ClientEffect::Reject { reason: RejectionReason::NoActiveChannel }) },
    (ClientMode::Unshielded, ClientEvent::Unshield { amount: _, .. }) => { (ClientMode::Unshielded, ClientEffect::Reject { reason: RejectionReason::NoActiveChannel }) },
}
}

/// Stratum 7 — the computed minimal transition tour: one canonical event
/// sequence from `ClientMode::Idle` that touches every `ClientMode` and
/// `ClientEvent` constructor at least once (shield, open, accrue, a
/// challenge the watchtower disputes, settle through a dispute, settle
/// finalization, unshield). Computed here (not hand-drawn elsewhere) so the
/// Rust property tests and the Lean reachability theorem
/// (`shield_yield_watchtower_settle_unshield_tour`) walk the identical path.
pub fn minimal_tour_events(amount: u64, delta: u64, challenge_turn: u64) -> Vec<ClientEvent> {
    alloc::vec![
        ClientEvent::Shield { amount },
        ClientEvent::OpenYieldChannel { channel_id: 0, amount },
        ClientEvent::AccrueYield { delta },
        ClientEvent::ChallengeRegistered { challenge_turn },
        ClientEvent::SettleShield,
        ClientEvent::SettleShield,
        ClientEvent::Unshield { amount: amount + delta },
    ]
}

/// Run a sequence of events from a starting mode, returning the final mode
/// and the effect emitted by each step (exhaustive match over
/// `ClientEffect` — see `effect_is_reject`, which the Stratum 5 mutation
/// gate relies on to prove the match is genuinely exhaustive).
pub fn run_tour(mut mode: ClientMode, events: &[ClientEvent]) -> (ClientMode, Vec<ClientEffect>) {
    let mut effects = Vec::with_capacity(events.len());
    for event in events {
        let (next_mode, effect) = step(mode, *event);
        mode = next_mode;
        effects.push(effect);
    }
    (mode, effects)
}

/// Exhaustive match over every `ClientEffect` variant: whether the effect is
/// a rejection. Exhaustive by construction (no wildcard arm) so that an
/// unhandled variant is a compile error — this is exactly the match the
/// Stratum 5 mutation gate mutates against (`scripts/test.mjs
/// --verify-core-model`, "inject an unhandled `ClientEffect` variant, assert
/// `cargo check` fails with a non-exhaustive-match error").
pub fn effect_is_reject(effect: &ClientEffect) -> bool {
    match effect {
        ClientEffect::None => false,
        ClientEffect::SubmitShield { .. } => false,
        ClientEffect::SubmitDepositFromNote { .. } => false,
        ClientEffect::SubmitCheckpoint { .. } => false,
        ClientEffect::SubmitConcludeShield { .. } => false,
        ClientEffect::SubmitUnshield { .. } => false,
        ClientEffect::Reject { .. } => true,
    }
}

/// The MetaLeX engagement core's pure step function -- see `lean/ArmadaClient/Spec/MetaLeX.lean` `engagementStep`. Total: every `(EngagementState, EngagementEvent)` pair is matched explicitly, no wildcard arm — this is the Stage 3 (M1) AC-036 non-reuse/disjointness and AC-038 funding-provenance core.
pub fn engagement_step(state: EngagementState, event: EngagementEvent) -> (EngagementState, EngagementEffect) {
    match (state, event) {
    (EngagementState::Fresh, EngagementEvent::IssueEphemeral { index, .. }) => { if index > 0u64 { (EngagementState::EphemeralIssued { index }, EngagementEffect::DeriveEphemeralKey { index }) } else { (EngagementState::Fresh, EngagementEffect::Refuse { reason: EngagementRejection::EphemeralIndexNotMonotonic }) } },
    (EngagementState::Fresh, EngagementEvent::RegisterDurable { existing, kind, id, .. }) => { match existing {
    PersonaRegistration::Unregistered => { (EngagementState::DurableBound { kind, id }, EngagementEffect::BindDurablePersona { kind, id }) },
    PersonaRegistration::RegisteredAs { kind: existing_kind, .. } => { if existing_kind == kind { (EngagementState::DurableBound { kind, id }, EngagementEffect::BindDurablePersona { kind, id }) } else { (EngagementState::Fresh, EngagementEffect::Refuse { reason: EngagementRejection::PersonaKindMismatch }) } },
} },
    (EngagementState::Fresh, EngagementEvent::FundInbound { source: _, .. }) => { (EngagementState::Fresh, EngagementEffect::Refuse { reason: EngagementRejection::NoActiveEngagement }) },
    (EngagementState::Fresh, EngagementEvent::ReturnOutbound { destination: _, .. }) => { (EngagementState::Fresh, EngagementEffect::Refuse { reason: EngagementRejection::NoActiveEngagement }) },
    (EngagementState::EphemeralIssued { index: prev_index, .. }, EngagementEvent::IssueEphemeral { index, .. }) => { if index > prev_index { (EngagementState::EphemeralIssued { index }, EngagementEffect::DeriveEphemeralKey { index }) } else { (EngagementState::EphemeralIssued { index: prev_index }, EngagementEffect::Refuse { reason: EngagementRejection::EphemeralIndexNotMonotonic }) } },
    (EngagementState::EphemeralIssued { index: prev_index, .. }, EngagementEvent::RegisterDurable { existing: _, .. }) => { (EngagementState::EphemeralIssued { index: prev_index }, EngagementEffect::Refuse { reason: EngagementRejection::EngagementKindMismatch }) },
    (EngagementState::EphemeralIssued { index: _, .. }, EngagementEvent::FundInbound { source, .. }) => { (EngagementState::Funded { kind: EngagementKind::Ephemeral, source }, EngagementEffect::AcceptInboundFunding { source }) },
    (EngagementState::EphemeralIssued { index: prev_index, .. }, EngagementEvent::ReturnOutbound { destination: _, .. }) => { (EngagementState::EphemeralIssued { index: prev_index }, EngagementEffect::Refuse { reason: EngagementRejection::NoActiveEngagement }) },
    (EngagementState::DurableBound { kind, id, .. }, EngagementEvent::IssueEphemeral { index: _, .. }) => { (EngagementState::DurableBound { kind, id }, EngagementEffect::Refuse { reason: EngagementRejection::EngagementKindMismatch }) },
    (EngagementState::DurableBound { kind, id, .. }, EngagementEvent::RegisterDurable { existing: _existing, kind: kind_arg, id: id_arg, .. }) => { if kind_arg == kind { if id_arg == id { (EngagementState::DurableBound { kind, id }, EngagementEffect::BindDurablePersona { kind, id }) } else { (EngagementState::DurableBound { kind, id }, EngagementEffect::Refuse { reason: EngagementRejection::PersonaKindMismatch }) } } else { (EngagementState::DurableBound { kind, id }, EngagementEffect::Refuse { reason: EngagementRejection::PersonaKindMismatch }) } },
    (EngagementState::DurableBound { kind: _kind, id: _id, .. }, EngagementEvent::FundInbound { source, .. }) => { (EngagementState::Funded { kind: EngagementKind::Durable, source }, EngagementEffect::AcceptInboundFunding { source }) },
    (EngagementState::DurableBound { kind, id, .. }, EngagementEvent::ReturnOutbound { destination: _, .. }) => { (EngagementState::DurableBound { kind, id }, EngagementEffect::Refuse { reason: EngagementRejection::NoActiveEngagement }) },
    (EngagementState::Funded { kind: ekind, source, .. }, EngagementEvent::IssueEphemeral { index: _, .. }) => { (EngagementState::Funded { kind: ekind, source }, EngagementEffect::Refuse { reason: EngagementRejection::EngagementAlreadyFunded }) },
    (EngagementState::Funded { kind: ekind, source, .. }, EngagementEvent::RegisterDurable { existing: _, .. }) => { (EngagementState::Funded { kind: ekind, source }, EngagementEffect::Refuse { reason: EngagementRejection::EngagementAlreadyFunded }) },
    (EngagementState::Funded { kind: ekind, source, .. }, EngagementEvent::FundInbound { source: _, .. }) => { (EngagementState::Funded { kind: ekind, source }, EngagementEffect::Refuse { reason: EngagementRejection::EngagementAlreadyFunded }) },
    (EngagementState::Funded { kind: ekind, source, .. }, EngagementEvent::ReturnOutbound { destination, .. }) => { match destination {
    WithdrawalDestination::ZeroZk => { (EngagementState::Returned, EngagementEffect::SubmitOutboundReturn) },
    WithdrawalDestination::External => { (EngagementState::Funded { kind: ekind, source }, EngagementEffect::Refuse { reason: EngagementRejection::OutboundNotZeroZk }) },
} },
    (EngagementState::Returned, EngagementEvent::IssueEphemeral { index: _, .. }) => { (EngagementState::Returned, EngagementEffect::Refuse { reason: EngagementRejection::NoActiveEngagement }) },
    (EngagementState::Returned, EngagementEvent::RegisterDurable { existing: _, .. }) => { (EngagementState::Returned, EngagementEffect::Refuse { reason: EngagementRejection::NoActiveEngagement }) },
    (EngagementState::Returned, EngagementEvent::FundInbound { source: _, .. }) => { (EngagementState::Returned, EngagementEffect::Refuse { reason: EngagementRejection::NoActiveEngagement }) },
    (EngagementState::Returned, EngagementEvent::ReturnOutbound { destination: _, .. }) => { (EngagementState::Returned, EngagementEffect::Refuse { reason: EngagementRejection::NoActiveEngagement }) },
}
}

/// ADR-0017 Option 2 Hub swap channel core's pure step function -- see `lean/ArmadaClient/Spec/HubSwap.lean` `hubSwapStep`. Total: every `(HubSwapState, HubSwapEvent)` pair is matched explicitly, no wildcard arm (except the single state-generic `executeVaultOp` arm, deliberately uniform across every `HubSwapState` by design) — this is the Stage 3 (W9/A1) AC-040 multi-asset swap/inventory core.
pub fn hub_swap_step(state: HubSwapState, event: HubSwapEvent) -> (HubSwapState, HubSwapEffect) {
    match (state, event) {
    (s, HubSwapEvent::ExecuteVaultOp { op, amount, slippage, .. }) => { match slippage {
    SlippageCheck::BelowMinimum => { (s, HubSwapEffect::SwapReject { reason: HubSwapRejection::SlippageExceeded }) },
    SlippageCheck::MeetsMinimum => { if amount == 0u64 { (s, HubSwapEffect::SwapReject { reason: HubSwapRejection::SwapZeroAmount }) } else { (s, HubSwapEffect::ExecuteVault { op, amount }) } },
} },
    (HubSwapState::SwapIdle, HubSwapEvent::FundChannel { channel_id, user_usdc, hub_wa_usdc, .. }) => { if user_usdc == 0u64 { (HubSwapState::SwapIdle, HubSwapEffect::SwapReject { reason: HubSwapRejection::SwapZeroAmount }) } else { (HubSwapState::SwapFunded { channel_id, user_usdc, hub_usdc: 0u64, user_wa_usdc: 0u64, hub_wa_usdc, turn_num: 1u64 }, HubSwapEffect::CountersignSwap { channel_id, next_turn_num: 1u64, user_usdc, hub_usdc: 0u64, user_wa_usdc: 0u64, hub_wa_usdc }) } },
    (HubSwapState::SwapIdle, HubSwapEvent::IssueEntryQuote { usdc_in: _, .. }) => { (HubSwapState::SwapIdle, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::SwapIdle, HubSwapEvent::AcceptEntrySwap { signer_order: _, .. }) => { (HubSwapState::SwapIdle, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::SwapIdle, HubSwapEvent::IssueExitQuote { wa_usdc_in: _, .. }) => { (HubSwapState::SwapIdle, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::SwapIdle, HubSwapEvent::AcceptExitSwap { signer_order: _, .. }) => { (HubSwapState::SwapIdle, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::SwapIdle, HubSwapEvent::SettleDirectWaUsdc) => { (HubSwapState::SwapIdle, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::SwapIdle, HubSwapEvent::SettleUsdc) => { (HubSwapState::SwapIdle, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::SwapIdle, HubSwapEvent::FundHubUsdc { extra_usdc: _, .. }) => { (HubSwapState::SwapIdle, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::SwapFunded { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num, .. }, HubSwapEvent::FundChannel { channel_id: _, .. }) => { (HubSwapState::SwapFunded { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::SwapFunded { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num, .. }, HubSwapEvent::IssueEntryQuote { usdc_in, wa_usdc_out, .. }) => { if usdc_in == 0u64 { (HubSwapState::SwapFunded { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::SwapZeroAmount }) } else { if wa_usdc_out == 0u64 { (HubSwapState::SwapFunded { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::SwapZeroAmount }) } else { if user_usdc < usdc_in { (HubSwapState::SwapFunded { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InsufficientChannelBalance }) } else { (HubSwapState::EntryQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_usdc_in: usdc_in, quoted_wa_usdc_out: wa_usdc_out, turn_num }, HubSwapEffect::RecordQuote { amount_in: usdc_in, amount_out: wa_usdc_out }) } } } },
    (HubSwapState::SwapFunded { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num, .. }, HubSwapEvent::AcceptEntrySwap { signer_order: _, .. }) => { (HubSwapState::SwapFunded { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::SwapFunded { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num, .. }, HubSwapEvent::IssueExitQuote { wa_usdc_in: _, .. }) => { (HubSwapState::SwapFunded { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::SwapFunded { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num, .. }, HubSwapEvent::AcceptExitSwap { signer_order: _, .. }) => { (HubSwapState::SwapFunded { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::SwapFunded { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num, .. }, HubSwapEvent::SettleDirectWaUsdc) => { (HubSwapState::SwapFunded { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::SwapFunded { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num, .. }, HubSwapEvent::SettleUsdc) => { (HubSwapState::SwapFunded { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::SwapFunded { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num, .. }, HubSwapEvent::FundHubUsdc { extra_usdc: _, .. }) => { (HubSwapState::SwapFunded { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::EntryQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_usdc_in, quoted_wa_usdc_out, turn_num, .. }, HubSwapEvent::FundChannel { channel_id: _, .. }) => { (HubSwapState::EntryQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_usdc_in, quoted_wa_usdc_out, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::EntryQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_usdc_in, quoted_wa_usdc_out, turn_num, .. }, HubSwapEvent::IssueEntryQuote { usdc_in: _, .. }) => { (HubSwapState::EntryQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_usdc_in, quoted_wa_usdc_out, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::EntryQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_usdc_in, quoted_wa_usdc_out, turn_num, .. }, HubSwapEvent::AcceptEntrySwap { signer_order, window, usdc_in, wa_usdc_out, .. }) => { if signer_order == SignerOrder::HubAttemptedFirst { (HubSwapState::EntryQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_usdc_in, quoted_wa_usdc_out, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::HubMustNotSignFirst }) } else { if window == QuoteWindow::Expired { (HubSwapState::EntryQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_usdc_in, quoted_wa_usdc_out, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::QuoteExpired }) } else { if usdc_in == quoted_usdc_in { if wa_usdc_out == quoted_wa_usdc_out { if user_usdc < usdc_in { (HubSwapState::EntryQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_usdc_in, quoted_wa_usdc_out, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InsufficientChannelBalance }) } else { if hub_wa_usdc < wa_usdc_out { (HubSwapState::EntryQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_usdc_in, quoted_wa_usdc_out, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InsufficientHubInventory }) } else { (HubSwapState::HoldingYieldAsset { channel_id, user_usdc: (user_usdc - usdc_in), hub_usdc: (hub_usdc + usdc_in), user_wa_usdc: (user_wa_usdc + wa_usdc_out), hub_wa_usdc: (hub_wa_usdc - wa_usdc_out), turn_num: (turn_num + 1u64) }, HubSwapEffect::CountersignSwap { channel_id, next_turn_num: (turn_num + 1u64), user_usdc: (user_usdc - usdc_in), hub_usdc: (hub_usdc + usdc_in), user_wa_usdc: (user_wa_usdc + wa_usdc_out), hub_wa_usdc: (hub_wa_usdc - wa_usdc_out) }) } } } else { (HubSwapState::EntryQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_usdc_in, quoted_wa_usdc_out, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::QuoteMismatch }) } } else { (HubSwapState::EntryQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_usdc_in, quoted_wa_usdc_out, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::QuoteMismatch }) } } } },
    (HubSwapState::EntryQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_usdc_in, quoted_wa_usdc_out, turn_num, .. }, HubSwapEvent::IssueExitQuote { wa_usdc_in: _, .. }) => { (HubSwapState::EntryQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_usdc_in, quoted_wa_usdc_out, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::EntryQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_usdc_in, quoted_wa_usdc_out, turn_num, .. }, HubSwapEvent::AcceptExitSwap { signer_order: _, .. }) => { (HubSwapState::EntryQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_usdc_in, quoted_wa_usdc_out, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::EntryQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_usdc_in, quoted_wa_usdc_out, turn_num, .. }, HubSwapEvent::SettleDirectWaUsdc) => { (HubSwapState::EntryQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_usdc_in, quoted_wa_usdc_out, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::EntryQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_usdc_in, quoted_wa_usdc_out, turn_num, .. }, HubSwapEvent::SettleUsdc) => { (HubSwapState::EntryQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_usdc_in, quoted_wa_usdc_out, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::EntryQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_usdc_in, quoted_wa_usdc_out, turn_num, .. }, HubSwapEvent::FundHubUsdc { extra_usdc: _, .. }) => { (HubSwapState::EntryQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_usdc_in, quoted_wa_usdc_out, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::HoldingYieldAsset { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num, .. }, HubSwapEvent::FundChannel { channel_id: _, .. }) => { (HubSwapState::HoldingYieldAsset { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::HoldingYieldAsset { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num, .. }, HubSwapEvent::IssueEntryQuote { usdc_in, wa_usdc_out, .. }) => { if usdc_in == 0u64 { (HubSwapState::HoldingYieldAsset { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::SwapZeroAmount }) } else { if wa_usdc_out == 0u64 { (HubSwapState::HoldingYieldAsset { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::SwapZeroAmount }) } else { if user_usdc < usdc_in { (HubSwapState::HoldingYieldAsset { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InsufficientChannelBalance }) } else { (HubSwapState::EntryQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_usdc_in: usdc_in, quoted_wa_usdc_out: wa_usdc_out, turn_num }, HubSwapEffect::RecordQuote { amount_in: usdc_in, amount_out: wa_usdc_out }) } } } },
    (HubSwapState::HoldingYieldAsset { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num, .. }, HubSwapEvent::AcceptEntrySwap { signer_order: _, .. }) => { (HubSwapState::HoldingYieldAsset { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::HoldingYieldAsset { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num, .. }, HubSwapEvent::IssueExitQuote { wa_usdc_in, usdc_out, inventory, .. }) => { if wa_usdc_in == 0u64 { (HubSwapState::HoldingYieldAsset { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::SwapZeroAmount }) } else { if usdc_out == 0u64 { (HubSwapState::HoldingYieldAsset { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::SwapZeroAmount }) } else { if user_wa_usdc < wa_usdc_in { (HubSwapState::HoldingYieldAsset { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InsufficientChannelBalance }) } else { match inventory {
    InventoryCheck::Insufficient => { (HubSwapState::HoldingYieldAsset { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InsufficientHubInventory }) },
    InventoryCheck::Sufficient => { (HubSwapState::ExitQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_wa_usdc_in: wa_usdc_in, quoted_usdc_out: usdc_out, turn_num }, HubSwapEffect::RecordQuote { amount_in: wa_usdc_in, amount_out: usdc_out }) },
} } } } },
    (HubSwapState::HoldingYieldAsset { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num, .. }, HubSwapEvent::AcceptExitSwap { signer_order: _, .. }) => { (HubSwapState::HoldingYieldAsset { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::HoldingYieldAsset { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num, .. }, HubSwapEvent::SettleDirectWaUsdc) => { (HubSwapState::Settled { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num: (turn_num + 1u64) }, HubSwapEffect::CountersignClose { channel_id, next_turn_num: (turn_num + 1u64), user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc }) },
    (HubSwapState::HoldingYieldAsset { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num, .. }, HubSwapEvent::SettleUsdc) => { (HubSwapState::Settled { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num: (turn_num + 1u64) }, HubSwapEffect::CountersignClose { channel_id, next_turn_num: (turn_num + 1u64), user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc }) },
    (HubSwapState::HoldingYieldAsset { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num, .. }, HubSwapEvent::FundHubUsdc { extra_usdc, .. }) => { if extra_usdc == 0u64 { (HubSwapState::HoldingYieldAsset { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::SwapZeroAmount }) } else { (HubSwapState::HoldingYieldAsset { channel_id, user_usdc, hub_usdc: (hub_usdc + extra_usdc), user_wa_usdc, hub_wa_usdc, turn_num: (turn_num + 1u64) }, HubSwapEffect::CountersignSwap { channel_id, next_turn_num: (turn_num + 1u64), user_usdc, hub_usdc: (hub_usdc + extra_usdc), user_wa_usdc, hub_wa_usdc }) } },
    (HubSwapState::ExitQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_wa_usdc_in, quoted_usdc_out, turn_num, .. }, HubSwapEvent::FundChannel { channel_id: _, .. }) => { (HubSwapState::ExitQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_wa_usdc_in, quoted_usdc_out, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::ExitQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_wa_usdc_in, quoted_usdc_out, turn_num, .. }, HubSwapEvent::IssueEntryQuote { usdc_in: _, .. }) => { (HubSwapState::ExitQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_wa_usdc_in, quoted_usdc_out, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::ExitQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_wa_usdc_in, quoted_usdc_out, turn_num, .. }, HubSwapEvent::AcceptEntrySwap { signer_order: _, .. }) => { (HubSwapState::ExitQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_wa_usdc_in, quoted_usdc_out, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::ExitQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_wa_usdc_in, quoted_usdc_out, turn_num, .. }, HubSwapEvent::IssueExitQuote { wa_usdc_in: _, .. }) => { (HubSwapState::ExitQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_wa_usdc_in, quoted_usdc_out, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::ExitQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_wa_usdc_in, quoted_usdc_out, turn_num, .. }, HubSwapEvent::AcceptExitSwap { signer_order, window, wa_usdc_in, usdc_out, .. }) => { if signer_order == SignerOrder::HubAttemptedFirst { (HubSwapState::ExitQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_wa_usdc_in, quoted_usdc_out, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::HubMustNotSignFirst }) } else { if window == QuoteWindow::Expired { (HubSwapState::ExitQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_wa_usdc_in, quoted_usdc_out, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::QuoteExpired }) } else { if wa_usdc_in == quoted_wa_usdc_in { if usdc_out == quoted_usdc_out { if user_wa_usdc < wa_usdc_in { (HubSwapState::ExitQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_wa_usdc_in, quoted_usdc_out, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InsufficientChannelBalance }) } else { if hub_usdc < usdc_out { (HubSwapState::ExitQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_wa_usdc_in, quoted_usdc_out, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InsufficientHubInventory }) } else { (HubSwapState::HoldingYieldAsset { channel_id, user_usdc: (user_usdc + usdc_out), hub_usdc: (hub_usdc - usdc_out), user_wa_usdc: (user_wa_usdc - wa_usdc_in), hub_wa_usdc: (hub_wa_usdc + wa_usdc_in), turn_num: (turn_num + 1u64) }, HubSwapEffect::CountersignSwap { channel_id, next_turn_num: (turn_num + 1u64), user_usdc: (user_usdc + usdc_out), hub_usdc: (hub_usdc - usdc_out), user_wa_usdc: (user_wa_usdc - wa_usdc_in), hub_wa_usdc: (hub_wa_usdc + wa_usdc_in) }) } } } else { (HubSwapState::ExitQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_wa_usdc_in, quoted_usdc_out, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::QuoteMismatch }) } } else { (HubSwapState::ExitQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_wa_usdc_in, quoted_usdc_out, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::QuoteMismatch }) } } } },
    (HubSwapState::ExitQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_wa_usdc_in, quoted_usdc_out, turn_num, .. }, HubSwapEvent::SettleDirectWaUsdc) => { (HubSwapState::ExitQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_wa_usdc_in, quoted_usdc_out, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::ExitQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_wa_usdc_in, quoted_usdc_out, turn_num, .. }, HubSwapEvent::SettleUsdc) => { (HubSwapState::ExitQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_wa_usdc_in, quoted_usdc_out, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::ExitQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_wa_usdc_in, quoted_usdc_out, turn_num, .. }, HubSwapEvent::FundHubUsdc { extra_usdc: _, .. }) => { (HubSwapState::ExitQuoted { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, quoted_wa_usdc_in, quoted_usdc_out, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::Settled { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num, .. }, HubSwapEvent::FundChannel { channel_id: _, .. }) => { (HubSwapState::Settled { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::Settled { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num, .. }, HubSwapEvent::IssueEntryQuote { usdc_in: _, .. }) => { (HubSwapState::Settled { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::Settled { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num, .. }, HubSwapEvent::AcceptEntrySwap { signer_order: _, .. }) => { (HubSwapState::Settled { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::Settled { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num, .. }, HubSwapEvent::IssueExitQuote { wa_usdc_in: _, .. }) => { (HubSwapState::Settled { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::Settled { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num, .. }, HubSwapEvent::AcceptExitSwap { signer_order: _, .. }) => { (HubSwapState::Settled { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::Settled { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num, .. }, HubSwapEvent::SettleDirectWaUsdc) => { (HubSwapState::Settled { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::Settled { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num, .. }, HubSwapEvent::SettleUsdc) => { (HubSwapState::Settled { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
    (HubSwapState::Settled { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num, .. }, HubSwapEvent::FundHubUsdc { extra_usdc: _, .. }) => { (HubSwapState::Settled { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num }, HubSwapEffect::SwapReject { reason: HubSwapRejection::InvalidState }) },
}
}
