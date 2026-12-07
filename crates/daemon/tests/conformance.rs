//! Stage 1 (S1-2) Lean/Rust conformance harness.
//!
//! This file is the ONLY place that invents trace content: it deterministically
//! generates >= 100 multi-step `core_model::ClientEvent` traces, replays them
//! twice — once through `core_model::step` directly (computing the exact wire
//! strings `dto::encode_mode`/`dto::encode_effect` would produce) and once
//! through the prebuilt Lean executable (`lean/.lake/build/bin/conformance`,
//! a dumb stdin-driven interpreter, NOT a second trace generator) — and
//! asserts the two encodings are byte-for-byte identical at every step of
//! every trace. This is what rules out the Lean and Rust sides silently
//! drifting onto different trace sets while both still claim "the same
//! traces": there is exactly one function below that decides what a trace
//! contains, and both replays consume its output.
//!
//! `crates/daemon` is this test's own crate (`armada_daemon`); `core_model`
//! is reached via `armada_daemon::core_model` (see `src/lib.rs`'s
//! `pub use core_model;`) rather than a new `[dev-dependencies]` entry.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use armada_daemon::core_model::{ClientEvent, ClientMode};
use armada_daemon::{core_model, dto};

/// Which of the fixed scenario shapes a given trace follows. Every category
/// the assignment requires is covered by at least one variant:
/// shield, openYieldChannel, accrueYield, a STALE challengeRegistered
/// (SubmitCheckpoint), a CURRENT/non-stale challengeRegistered (None, stays
/// ChannelOpen), settleShield direct-from-ChannelOpen, settleShield through
/// Challenged -> Settling (two SettleShield events in a row), unshield, and
/// every rejection (zero-amount shield, zero-amount unshield, over-balance
/// unshield, ChannelAlreadyOpen, StaleTurn, NoActiveChannel).
#[derive(Clone, Copy)]
enum Variant {
    /// shield -> open -> accrue -> STALE challenge (checkpoint) -> settle
    /// through Challenged -> Settling (two SettleShield in a row) -> full
    /// unshield.
    StaleDisputeSettle,
    /// shield -> open -> accrue -> CURRENT challenge (ignored, stays
    /// ChannelOpen) -> settle directly from ChannelOpen -> partial unshield.
    CurrentDirectSettlePartialUnshield,
    /// Every rejection in one trace: zero-amount shield, zero-amount
    /// unshield, over-balance unshield, ChannelAlreadyOpen, StaleTurn (a
    /// second ChallengeRegistered while already Challenged), NoActiveChannel
    /// (Unshield while Challenged), then settles clean.
    RejectionsBundle,
    /// shield -> open -> several accrues -> CURRENT challenge (ignored) ->
    /// more accrual -> settle directly from ChannelOpen -> full unshield.
    LongAccrualDirectSettle,
}

impl Variant {
    fn for_index(i: u64) -> Variant {
        match i % 4 {
            0 => Variant::StaleDisputeSettle,
            1 => Variant::CurrentDirectSettlePartialUnshield,
            2 => Variant::RejectionsBundle,
            _ => Variant::LongAccrualDirectSettle,
        }
    }
}

/// The single parametrized trace-template function: pure function of
/// `(variant, amount, delta, challenge_turn)`, no RNG, no clock.
fn build_trace(variant: Variant, amount: u64, delta: u64, challenge_turn: u64) -> Vec<ClientEvent> {
    use ClientEvent::*;
    match variant {
        Variant::StaleDisputeSettle => {
            // turn_num is 1 after OpenYieldChannel, 2 after one AccrueYield.
            let turn_num_after_accrue = 2u64;
            let stale_turn = challenge_turn % turn_num_after_accrue; // always < turn_num_after_accrue
            let settled_balance = amount + delta;
            vec![
                Shield { amount },
                OpenYieldChannel { channel_id: 1, amount },
                AccrueYield { delta },
                ChallengeRegistered { challenge_turn: stale_turn },
                SettleShield,
                SettleShield,
                Unshield { amount: settled_balance },
            ]
        }
        Variant::CurrentDirectSettlePartialUnshield => {
            let turn_num_after_accrue = 2u64;
            let current_turn = turn_num_after_accrue + (challenge_turn % 10); // always >= turn_num_after_accrue
            vec![
                Shield { amount },
                OpenYieldChannel { channel_id: 1, amount },
                AccrueYield { delta },
                ChallengeRegistered { challenge_turn: current_turn },
                SettleShield,
                Unshield { amount },
            ]
        }
        Variant::RejectionsBundle => {
            // turn_num is 1 right after OpenYieldChannel (no accrue in this
            // variant), so a `stale_turn` of exactly 0 is always < 1,
            // always stale. Pre-existing baseline fix (unrelated to this
            // pebble): `challenge_turn % 1`/`(challenge_turn + 1) % 1` are
            // both ALWAYS 0 regardless of `challenge_turn` — a
            // `clippy::modulo_one` deny-lint violation, written out
            // directly since that was always this code's actual value.
            let stale_turn = 0;
            let stale_turn_again = 0;
            vec![
                Shield { amount: 0 },               // ZeroAmount, stays Idle
                Shield { amount },                  // succeeds -> Shielded { amount }
                Unshield { amount: 0 },              // ZeroAmount, stays Shielded { amount }
                Unshield { amount: amount + 1 },     // InsufficientBalance, stays Shielded { amount }
                OpenYieldChannel { channel_id: 1, amount },
                OpenYieldChannel { channel_id: 2, amount }, // ChannelAlreadyOpen
                ChallengeRegistered { challenge_turn: stale_turn }, // -> Challenged, SubmitCheckpoint
                ChallengeRegistered { challenge_turn: stale_turn_again }, // -> StaleTurn
                Unshield { amount },                // Challenged + Unshield -> NoActiveChannel
                SettleShield,                        // Challenged -> Settling
                SettleShield,                        // Settling -> Shielded { amount }
            ]
        }
        Variant::LongAccrualDirectSettle => {
            let current_turn = 4 + (challenge_turn % 10); // turn_num is 4 after three accrues
            let settled_balance = amount + delta * 4;
            vec![
                Shield { amount },
                OpenYieldChannel { channel_id: 1, amount },
                AccrueYield { delta },
                AccrueYield { delta },
                AccrueYield { delta },
                ChallengeRegistered { challenge_turn: current_turn }, // ignored, stays ChannelOpen
                AccrueYield { delta },
                SettleShield, // direct from ChannelOpen
                Unshield { amount: settled_balance },
            ]
        }
    }
}

/// Deterministic generation of >= 100 multi-step traces: pure function of
/// the loop index, no RNG, no clock.
fn generate_traces() -> Vec<Vec<ClientEvent>> {
    (0..130u64)
        .map(|i| {
            let variant = Variant::for_index(i);
            let amount = 11 + i * 7;
            let delta = i % 13;
            let challenge_turn = (i * 3 + 5) % 13;
            build_trace(variant, amount, delta, challenge_turn)
        })
        .collect()
}

/// The single textual encoding of a `ClientEvent` for the stdin protocol —
/// derived directly from the same `ClientEvent` value the Rust-side replay
/// consumes, so there is no second place that could drift from it.
fn event_line(event: &ClientEvent) -> String {
    match *event {
        ClientEvent::Shield { amount } => format!("SHIELD {amount}"),
        ClientEvent::OpenYieldChannel { channel_id, amount } => format!("OPEN {channel_id} {amount}"),
        ClientEvent::AccrueYield { delta } => format!("ACCRUE {delta}"),
        ClientEvent::ChallengeRegistered { challenge_turn } => format!("CHALLENGE {challenge_turn}"),
        ClientEvent::SettleShield => "SETTLE".to_string(),
        ClientEvent::Unshield { amount } => format!("UNSHIELD {amount}"),
    }
}

fn encode_stdin_payload(traces: &[Vec<ClientEvent>]) -> String {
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

/// Replay one trace through `core_model::step` from `ClientMode::Idle`,
/// returning the exact wire strings `dto::encode_mode`/`dto::encode_effect`
/// would produce for every step.
fn rust_replay(trace: &[ClientEvent]) -> Vec<(String, String)> {
    let mut mode = ClientMode::Idle;
    let mut out = Vec::with_capacity(trace.len());
    for event in trace {
        let (next_mode, effect) = core_model::step(mode, *event);
        mode = next_mode;
        out.push((dto::encode_mode(&mode).to_json(), dto::encode_effect(&effect).to_json()));
    }
    out
}

#[test]
fn lean_and_rust_cores_agree_on_every_generated_trace() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let lean_dir = repo_root.join("lean");
    let lean_bin = lean_dir.join(".lake/build/bin/conformance");
    if !lean_bin.exists() {
        // The orchestrator (`scripts/test.mjs`) normally runs `lake build`
        // before this test via `runLeanBuild()`, but a bare `cargo test
        // --manifest-path crates/daemon/Cargo.toml` (e.g. `--verify-stage1-rust`,
        // or this file run directly) never calls into `lean/` at all. Build
        // the one executable this test needs directly rather than depend on
        // caller ordering: `lean_exe conformance` carries `@[default_target]`
        // (`lean/lakefile.lean`), so `lake build conformance` alone produces
        // the exact binary this test spawns below.
        let build = Command::new("lake")
            .args(["build", "conformance"])
            .current_dir(&lean_dir)
            .output()
            .unwrap_or_else(|e| panic!("conformance harness: failed to run `lake build conformance` in {}: {e}", lean_dir.display()));
        assert!(
            build.status.success(),
            "conformance harness: `lake build conformance` failed in {}\nstdout:\n{}\nstderr:\n{}",
            lean_dir.display(),
            String::from_utf8_lossy(&build.stdout),
            String::from_utf8_lossy(&build.stderr)
        );
    }
    assert!(
        lean_bin.exists(),
        "conformance harness: `lake build conformance` reported success but {} still does not exist",
        lean_bin.display()
    );

    let traces = generate_traces();
    assert!(
        traces.len() >= 100,
        "conformance harness: generated only {} traces, need >= 100",
        traces.len()
    );

    let stdin_payload = encode_stdin_payload(&traces);

    let mut child = Command::new(&lean_bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("conformance harness: failed to spawn {}: {e}", lean_bin.display()));

    // Write stdin on a separate thread so a full pipe buffer on either side
    // can never deadlock this process against the child.
    let mut stdin = child.stdin.take().expect("child stdin");
    let writer = std::thread::spawn(move || {
        stdin.write_all(stdin_payload.as_bytes()).expect("write stdin to Lean conformance process");
    });

    let output = child.wait_with_output().expect("wait for Lean conformance process");
    writer.join().expect("stdin writer thread panicked");

    assert!(
        output.status.success(),
        "conformance harness: Lean conformance process exited with {:?}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("Lean conformance stdout is valid UTF-8");
    let mut lean_lines = stdout.lines();

    for (trace_index, trace) in traces.iter().enumerate() {
        let begin = lean_lines.next().unwrap_or_else(|| {
            panic!("conformance harness: trace {trace_index}: Lean stdout ended before BEGIN")
        });
        assert_eq!(
            begin, "BEGIN",
            "conformance harness: trace {trace_index}: expected BEGIN, got {begin:?} (streams desynchronized)"
        );

        let rust_steps = rust_replay(trace);
        for (step_index, (rust_mode_json, rust_effect_json)) in rust_steps.iter().enumerate() {
            let lean_line = lean_lines.next().unwrap_or_else(|| {
                panic!(
                    "conformance harness: trace {trace_index}, step {step_index}: Lean stdout ended \
                     before expected event-result line"
                )
            });
            let (lean_mode_json, lean_effect_json) = lean_line.split_once('|').unwrap_or_else(|| {
                panic!(
                    "conformance harness: trace {trace_index}, step {step_index}: malformed Lean output \
                     line (no '|' separator): {lean_line:?}"
                )
            });
            assert_eq!(
                lean_mode_json, rust_mode_json,
                "conformance harness: trace {trace_index}, step {step_index}: mode mismatch\n  lean: {lean_mode_json}\n  rust: {rust_mode_json}"
            );
            assert_eq!(
                lean_effect_json, rust_effect_json,
                "conformance harness: trace {trace_index}, step {step_index}: effect mismatch\n  lean: {lean_effect_json}\n  rust: {rust_effect_json}"
            );
        }

        let end = lean_lines.next().unwrap_or_else(|| {
            panic!("conformance harness: trace {trace_index}: Lean stdout ended before END")
        });
        assert_eq!(
            end, "END",
            "conformance harness: trace {trace_index}: expected END, got {end:?} (streams desynchronized)"
        );
    }

    assert!(
        lean_lines.next().is_none(),
        "conformance harness: Lean stdout has trailing output after the last expected trace"
    );

    eprintln!(
        "conformance harness: {} traces, {} total steps, Lean and Rust cores agree byte-for-byte",
        traces.len(),
        traces.iter().map(|t| t.len()).sum::<usize>()
    );
}
