//! Stage 3 (M1), AC-038 Lean/Rust differential conformance harness for the
//! MetaLeX engagement core — mirrors `crates/daemon/tests/conformance.rs`
//! (Stage 1, S1-2) but for `core_model::engagement_step`.
//!
//! This file is the ONLY place that invents trace content: it
//! deterministically generates a fixed set of multi-step
//! `core_model::EngagementEvent` traces, replays them twice — once through
//! `core_model::engagement_step` directly (computing this file's own
//! `encode_state`/`encode_effect` wire strings) and once through the
//! prebuilt Lean executable (`lean/.lake/build/bin/metalexConformance`, a
//! dumb stdin-driven interpreter, NOT a second trace generator) — and
//! asserts the two encodings are byte-for-byte identical at every step of
//! every trace. This is what rules out the Lean and Rust sides silently
//! drifting onto different trace sets while both still claim "the same
//! traces": there is exactly one function below that decides what a trace
//! contains, and both replays consume its output.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use core_model::{
    EngagementEffect, EngagementEvent, EngagementKind, EngagementRejection, EngagementState,
    FundingSource, PersonaKind, PersonaRegistration, WithdrawalDestination, engagement_step,
};

/// Which of the fixed scenario shapes a given trace follows. Every category
/// AC-036/AC-038 names is covered by at least one variant: ephemeral
/// monotonic non-reuse (accepted re-issuance, rejected non-increasing
/// re-issuance), durable persona disjointness (idempotent same-persona
/// re-registration, rejected foreign kind, rejected foreign id), inbound
/// funding from every legal `FundingSource`, and outbound return (accepted
/// to `zeroZk`, rejected to `external`).
#[derive(Clone, Copy)]
enum Variant {
    /// issue -> re-issue higher (accepted) -> re-issue same (rejected) ->
    /// fund -> reject external return -> accept zeroZk return.
    EphemeralNonReuseThenFundReturn,
    /// register durable -> idempotent re-register same persona -> fund ->
    /// zeroZk return.
    DurablePersonaThenFundReturn,
    /// register durable -> reject a foreign kind -> reject a foreign id ->
    /// fund -> zeroZk return.
    DurableDisjointnessRejections,
    /// issue -> fund from each legal source in turn (only the first fund
    /// succeeds; the rest hit `EngagementAlreadyFunded`) -> zeroZk return.
    FundEverySourceThenReturn,
}

impl Variant {
    fn for_index(i: u64) -> Variant {
        match i % 4 {
            0 => Variant::EphemeralNonReuseThenFundReturn,
            1 => Variant::DurablePersonaThenFundReturn,
            2 => Variant::DurableDisjointnessRejections,
            _ => Variant::FundEverySourceThenReturn,
        }
    }
}

const PERSONA_KINDS: [PersonaKind; 3] = [PersonaKind::CyberAgreement, PersonaKind::Round, PersonaKind::Deal];
const FUNDING_SOURCES: [FundingSource; 3] =
    [FundingSource::PrivacyPool, FundingSource::Relayer, FundingSource::ArmadaNitroHub];

/// The single parametrized trace-template function: pure function of
/// `(variant, index, persona_id)`, no RNG, no clock.
fn build_trace(variant: Variant, index: u64, persona_id: u64) -> Vec<EngagementEvent> {
    use EngagementEvent::*;
    let kind = PERSONA_KINDS[(persona_id as usize) % PERSONA_KINDS.len()];
    let other_kind = PERSONA_KINDS[(persona_id as usize + 1) % PERSONA_KINDS.len()];
    let source = FUNDING_SOURCES[(index as usize) % FUNDING_SOURCES.len()];
    match variant {
        Variant::EphemeralNonReuseThenFundReturn => vec![
            IssueEphemeral { index },
            IssueEphemeral { index: index + 1 },
            IssueEphemeral { index },
            FundInbound { source },
            ReturnOutbound { destination: WithdrawalDestination::External },
            ReturnOutbound { destination: WithdrawalDestination::ZeroZk },
        ],
        Variant::DurablePersonaThenFundReturn => vec![
            RegisterDurable { existing: PersonaRegistration::Unregistered, kind, id: persona_id },
            RegisterDurable { existing: PersonaRegistration::RegisteredAs { kind }, kind, id: persona_id },
            FundInbound { source },
            ReturnOutbound { destination: WithdrawalDestination::ZeroZk },
        ],
        Variant::DurableDisjointnessRejections => vec![
            RegisterDurable { existing: PersonaRegistration::Unregistered, kind, id: persona_id },
            RegisterDurable {
                existing: PersonaRegistration::RegisteredAs { kind },
                kind: other_kind,
                id: persona_id,
            },
            RegisterDurable {
                existing: PersonaRegistration::RegisteredAs { kind },
                kind,
                id: persona_id + 1,
            },
            FundInbound { source },
            ReturnOutbound { destination: WithdrawalDestination::ZeroZk },
        ],
        Variant::FundEverySourceThenReturn => {
            let mut events = vec![IssueEphemeral { index: index + 1 }];
            for s in FUNDING_SOURCES {
                events.push(FundInbound { source: s });
            }
            events.push(ReturnOutbound { destination: WithdrawalDestination::ZeroZk });
            events
        }
    }
}

/// Deterministic generation of >= 40 multi-step traces: pure function of
/// the loop index, no RNG, no clock.
fn generate_traces() -> Vec<Vec<EngagementEvent>> {
    (0..40u64)
        .map(|i| build_trace(Variant::for_index(i), i + 1, i + 1))
        .collect()
}

fn encode_persona_kind(kind: PersonaKind) -> &'static str {
    match kind {
        PersonaKind::CyberAgreement => "CyberAgreement",
        PersonaKind::Round => "Round",
        PersonaKind::Deal => "Deal",
    }
}

fn encode_engagement_kind(kind: EngagementKind) -> &'static str {
    match kind {
        EngagementKind::Ephemeral => "Ephemeral",
        EngagementKind::Durable => "Durable",
    }
}

fn encode_source(source: FundingSource) -> &'static str {
    match source {
        FundingSource::PrivacyPool => "PrivacyPool",
        FundingSource::Relayer => "Relayer",
        FundingSource::ArmadaNitroHub => "ArmadaNitroHub",
    }
}

fn encode_rejection(reason: EngagementRejection) -> &'static str {
    match reason {
        EngagementRejection::EphemeralIndexNotMonotonic => "EphemeralIndexNotMonotonic",
        EngagementRejection::EngagementKindMismatch => "EngagementKindMismatch",
        EngagementRejection::PersonaKindMismatch => "PersonaKindMismatch",
        EngagementRejection::OutboundNotZeroZk => "OutboundNotZeroZk",
        EngagementRejection::NoActiveEngagement => "NoActiveEngagement",
        EngagementRejection::EngagementAlreadyFunded => "EngagementAlreadyFunded",
    }
}

/// Exact same compact JSON text as `lean/ArmadaClient/MetalexConformance.lean`
/// `encodeState` (no whitespace, field order matches exactly).
fn encode_state(state: &EngagementState) -> String {
    match state {
        EngagementState::Fresh => "{\"type\":\"Fresh\"}".to_string(),
        EngagementState::EphemeralIssued { index } => {
            format!("{{\"type\":\"EphemeralIssued\",\"index\":{index}}}")
        }
        EngagementState::DurableBound { kind, id } => {
            format!("{{\"type\":\"DurableBound\",\"kind\":\"{}\",\"id\":{id}}}", encode_persona_kind(*kind))
        }
        EngagementState::Funded { kind, source } => format!(
            "{{\"type\":\"Funded\",\"kind\":\"{}\",\"source\":\"{}\"}}",
            encode_engagement_kind(*kind),
            encode_source(*source)
        ),
        EngagementState::Returned => "{\"type\":\"Returned\"}".to_string(),
    }
}

/// Exact same compact JSON text as `lean/ArmadaClient/MetalexConformance.lean`
/// `encodeEffect` (no whitespace, field order matches exactly).
fn encode_effect(effect: &EngagementEffect) -> String {
    match effect {
        EngagementEffect::DeriveEphemeralKey { index } => {
            format!("{{\"type\":\"DeriveEphemeralKey\",\"index\":{index}}}")
        }
        EngagementEffect::BindDurablePersona { kind, id } => {
            format!("{{\"type\":\"BindDurablePersona\",\"kind\":\"{}\",\"id\":{id}}}", encode_persona_kind(*kind))
        }
        EngagementEffect::AcceptInboundFunding { source } => {
            format!("{{\"type\":\"AcceptInboundFunding\",\"source\":\"{}\"}}", encode_source(*source))
        }
        EngagementEffect::SubmitOutboundReturn => "{\"type\":\"SubmitOutboundReturn\"}".to_string(),
        EngagementEffect::Refuse { reason } => {
            format!("{{\"type\":\"Refuse\",\"reason\":\"{}\"}}", encode_rejection(*reason))
        }
    }
}

/// The single textual encoding of an `EngagementEvent` for the stdin
/// protocol — derived directly from the same `EngagementEvent` value the
/// Rust-side replay consumes, so there is no second place that could drift
/// from it.
fn event_line(event: &EngagementEvent) -> String {
    match event {
        EngagementEvent::IssueEphemeral { index } => format!("ISSUE {index}"),
        EngagementEvent::RegisterDurable { existing, kind, id } => {
            let existing_token = match existing {
                PersonaRegistration::Unregistered => "UNREG".to_string(),
                PersonaRegistration::RegisteredAs { kind } => {
                    format!("REG_{}", encode_persona_kind(*kind).to_uppercase())
                }
            };
            format!("REGISTER {existing_token} {} {id}", encode_persona_kind(*kind).to_uppercase())
        }
        EngagementEvent::FundInbound { source } => {
            let token = match source {
                FundingSource::PrivacyPool => "PRIVACY_POOL",
                FundingSource::Relayer => "RELAYER",
                FundingSource::ArmadaNitroHub => "NITRO_HUB",
            };
            format!("FUND {token}")
        }
        EngagementEvent::ReturnOutbound { destination } => {
            let token = match destination {
                WithdrawalDestination::ZeroZk => "ZEROZK",
                WithdrawalDestination::External => "EXTERNAL",
            };
            format!("RETURN {token}")
        }
    }
}

fn encode_stdin_payload(traces: &[Vec<EngagementEvent>]) -> String {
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

/// Replay one trace through `core_model::engagement_step` from
/// `EngagementState::Fresh`, returning this file's own wire strings for
/// every step.
fn rust_replay(trace: &[EngagementEvent]) -> Vec<(String, String)> {
    let mut state = EngagementState::Fresh;
    let mut out = Vec::with_capacity(trace.len());
    for event in trace {
        let (next_state, effect) = engagement_step(state, *event);
        state = next_state;
        out.push((encode_state(&state), encode_effect(&effect)));
    }
    out
}

#[test]
fn lean_and_rust_metalex_cores_agree_on_every_generated_trace() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let lean_dir = repo_root.join("lean");
    let lean_bin = lean_dir.join(".lake/build/bin/metalexConformance");
    if !lean_bin.exists() {
        // The orchestrator (`scripts/test.mjs`) normally runs `lake build`
        // before this test via `runLeanBuild()`, but a bare `cargo test
        // --manifest-path crates/core-model/Cargo.toml` never calls into
        // `lean/` at all. Build the one executable this test needs
        // directly rather than depend on caller ordering.
        let build = Command::new("lake")
            .args(["build", "metalexConformance"])
            .current_dir(&lean_dir)
            .output()
            .unwrap_or_else(|e| panic!("metalex conformance harness: failed to run `lake build metalexConformance` in {}: {e}", lean_dir.display()));
        assert!(
            build.status.success(),
            "metalex conformance harness: `lake build metalexConformance` failed in {}\nstdout:\n{}\nstderr:\n{}",
            lean_dir.display(),
            String::from_utf8_lossy(&build.stdout),
            String::from_utf8_lossy(&build.stderr)
        );
    }
    assert!(
        lean_bin.exists(),
        "metalex conformance harness: `lake build metalexConformance` reported success but {} still does not exist",
        lean_bin.display()
    );

    let traces = generate_traces();
    assert!(
        traces.len() >= 40,
        "metalex conformance harness: generated only {} traces, need >= 40",
        traces.len()
    );

    let stdin_payload = encode_stdin_payload(&traces);

    let mut child = Command::new(&lean_bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("metalex conformance harness: failed to spawn {}: {e}", lean_bin.display()));

    // Write stdin on a separate thread so a full pipe buffer on either side
    // can never deadlock this process against the child.
    let mut stdin = child.stdin.take().expect("child stdin");
    let writer = std::thread::spawn(move || {
        stdin.write_all(stdin_payload.as_bytes()).expect("write stdin to Lean metalex conformance process");
    });

    let output = child.wait_with_output().expect("wait for Lean metalex conformance process");
    writer.join().expect("stdin writer thread panicked");

    assert!(
        output.status.success(),
        "metalex conformance harness: Lean conformance process exited with {:?}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("Lean metalex conformance stdout is valid UTF-8");
    let mut lean_lines = stdout.lines();

    for (trace_index, trace) in traces.iter().enumerate() {
        let begin = lean_lines.next().unwrap_or_else(|| {
            panic!("metalex conformance harness: trace {trace_index}: Lean stdout ended before BEGIN")
        });
        assert_eq!(
            begin, "BEGIN",
            "metalex conformance harness: trace {trace_index}: expected BEGIN, got {begin:?} (streams desynchronized)"
        );

        let rust_steps = rust_replay(trace);
        for (step_index, (rust_state_json, rust_effect_json)) in rust_steps.iter().enumerate() {
            let lean_line = lean_lines.next().unwrap_or_else(|| {
                panic!(
                    "metalex conformance harness: trace {trace_index}, step {step_index}: Lean stdout ended \
                     before expected event-result line"
                )
            });
            let (lean_state_json, lean_effect_json) = lean_line.split_once('|').unwrap_or_else(|| {
                panic!(
                    "metalex conformance harness: trace {trace_index}, step {step_index}: malformed Lean output \
                     line (no '|' separator): {lean_line:?}"
                )
            });
            assert_eq!(
                lean_state_json, rust_state_json,
                "metalex conformance harness: trace {trace_index}, step {step_index}: state mismatch\n  lean: {lean_state_json}\n  rust: {rust_state_json}"
            );
            assert_eq!(
                lean_effect_json, rust_effect_json,
                "metalex conformance harness: trace {trace_index}, step {step_index}: effect mismatch\n  lean: {lean_effect_json}\n  rust: {rust_effect_json}"
            );
        }

        let end = lean_lines.next().unwrap_or_else(|| {
            panic!("metalex conformance harness: trace {trace_index}: Lean stdout ended before END")
        });
        assert_eq!(
            end, "END",
            "metalex conformance harness: trace {trace_index}: expected END, got {end:?} (streams desynchronized)"
        );
    }

    assert!(
        lean_lines.next().is_none(),
        "metalex conformance harness: Lean stdout has trailing output after the last expected trace"
    );

    eprintln!(
        "metalex conformance harness: {} traces, {} total steps, Lean and Rust cores agree byte-for-byte",
        traces.len(),
        traces.iter().map(|t| t.len()).sum::<usize>()
    );
}
