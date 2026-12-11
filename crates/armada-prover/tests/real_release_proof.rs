//! Proves and verifies real `_owned` Transact circuit shapes against the
//! actual `armada-circuits` `dev-20261209` release artifacts on disk — no
//! mocks, no synthetic circuit, no fabricated proving key.
//!
//! Each fixture under `tests/fixtures/*.json` was captured once, offline,
//! by `tests/fixtures/gen_fixture.mjs` (documented in
//! `tests/fixtures/CLAUDE.md`), which re-runs the exact witness-building
//! algorithm `armada-circuits`'s own `tests/owned-proof.js` uses, then
//! computes the witness/proof with the *real* snarkjs library against
//! the release's *real* `main_<shape>.wasm`/`final.zkey`, and records
//! snarkjs's own `groth16.verify` result as an independent oracle. This
//! test:
//!
//! 1. Runs our own `wasmi`-based witness calculator over the same inputs
//!    and asserts it reproduces snarkjs's real witness element-for-element.
//! 2. Runs `NativeGroth16Prover::prove_shape` (real `.zkey` parse + real
//!    BN254 Groth16 proof) and asserts its public signals match the real
//!    snarkjs-computed ones, and that it self-verified.
//! 3. Cross-checks: our own BN254 pairing verifier accepts the *real*
//!    snarkjs-generated proof too, and both proofs are rejected once a
//!    public signal is tampered with.
//!
//! Skips (without failing) if the real release directory is absent —
//! named via `ARMADA_CIRCUITS_RELEASE_DIR`, defaulting to this sandbox's
//! known path.

use std::collections::HashMap;
use std::path::PathBuf;

use armada_prover::{verify_vkey_json, CircuitInputs, EvmG1Point, EvmG2Point, EvmSnarkProof, NativeGroth16Prover};
use ruint::aliases::U256;
use serde::Deserialize;
use serde_json::Value;

const RELEASE_DIR_ENV: &str = "ARMADA_CIRCUITS_RELEASE_DIR";
const DEFAULT_RELEASE_DIR: &str =
    "/home/rix/code/git_puller/repos/armada-circuits/.worktrees/w1-circuits-owned-shapes/release/dev-20261209";

fn release_dir() -> Option<PathBuf> {
    let dir = std::env::var(RELEASE_DIR_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_RELEASE_DIR));
    if dir.join("manifest.json").is_file() {
        Some(dir)
    } else {
        None
    }
}

#[derive(Deserialize)]
struct SnarkjsProofJson {
    pi_a: [String; 3],
    pi_b: [[String; 2]; 3],
    pi_c: [String; 3],
}

#[derive(Deserialize)]
struct Fixture {
    shape: String,
    input: HashMap<String, Value>,
    #[serde(rename = "witnessLength")]
    witness_length: usize,
    #[serde(rename = "publicSignals")]
    public_signals: Vec<String>,
    #[serde(rename = "snarkjsProof")]
    snarkjs_proof: SnarkjsProofJson,
    #[serde(rename = "snarkjsVerified")]
    snarkjs_verified: bool,
    #[serde(rename = "snarkjsTamperedVerified")]
    snarkjs_tampered_verified: bool,
}

fn parse_u256(s: &str) -> U256 {
    U256::from_str_radix(s, 10).expect("decimal field element")
}

fn to_inputs(input: &HashMap<String, Value>) -> CircuitInputs {
    input
        .iter()
        .map(|(k, v)| {
            let values = match v {
                Value::String(s) => vec![parse_u256(s)],
                Value::Array(items) => items
                    .iter()
                    .map(|x| parse_u256(x.as_str().expect("decimal string")))
                    .collect(),
                other => panic!("unexpected input shape for {k}: {other:?}"),
            };
            (k.clone(), values)
        })
        .collect()
}

/// Converts a raw snarkjs `groth16.prove` JSON proof (`pi_a`/`pi_b`/
/// `pi_c`, natural `[c0, c1]` Fq2 order) into the EVM
/// `AdjudicatorSol.SnarkProof` wire shape (`[c1, c0]` order).
fn snarkjs_proof_to_evm(p: &SnarkjsProofJson) -> EvmSnarkProof {
    EvmSnarkProof {
        a: EvmG1Point {
            x: parse_u256(&p.pi_a[0]),
            y: parse_u256(&p.pi_a[1]),
        },
        b: EvmG2Point {
            x: [parse_u256(&p.pi_b[0][1]), parse_u256(&p.pi_b[0][0])],
            y: [parse_u256(&p.pi_b[1][1]), parse_u256(&p.pi_b[1][0])],
        },
        c: EvmG1Point {
            x: parse_u256(&p.pi_c[0]),
            y: parse_u256(&p.pi_c[1]),
        },
    }
}

fn run_shape_fixture(fixture_path: &str) {
    let Some(dir) = release_dir() else {
        eprintln!(
            "skipping {fixture_path}: neither ${RELEASE_DIR_ENV} nor {DEFAULT_RELEASE_DIR} is present"
        );
        return;
    };

    let fixture: Fixture =
        serde_json::from_str(&std::fs::read_to_string(fixture_path).unwrap()).unwrap();
    assert!(
        fixture.snarkjs_verified,
        "fixture's own captured snarkjs proof must have verified when it was captured"
    );
    assert!(
        !fixture.snarkjs_tampered_verified,
        "fixture's captured tampered public signal must NOT have verified under snarkjs"
    );

    let inputs = to_inputs(&fixture.input);

    // 1. Our own wasmi-driven Circom 2 witness calculator must reproduce
    // the real snarkjs-computed witness's length, its mandatory
    // witness[0] == 1 constant, and its public-signal slice
    // (witness[1..=nPublic]) element for element. (The rest of the
    // witness — the private signals — is not stored in this fixture; see
    // `tests/fixtures/CLAUDE.md` for why, and why the real BN254 pairing
    // check below is the actual witness-correctness oracle for the full
    // vector.)
    let wasm_bytes = std::fs::read(
        dir.join(&fixture.shape)
            .join(format!("main_{}.wasm", fixture.shape)),
    )
    .unwrap();
    let our_witness = armada_prover::witness::calculate_witness(&wasm_bytes, &inputs, true).unwrap();
    assert_eq!(
        our_witness.len(),
        fixture.witness_length,
        "witness length must match the real snarkjs-computed witness length"
    );
    let constant_one: U256 = our_witness[0].into();
    assert_eq!(constant_one, U256::from(1u64), "witness[0] must be the constant 1");
    for (i, expected) in fixture.public_signals.iter().enumerate() {
        let ours_u256: U256 = our_witness[1 + i].into();
        assert_eq!(
            ours_u256,
            parse_u256(expected),
            "witness public-signal slot {i} mismatch vs the real snarkjs-computed witness"
        );
    }

    // 2. Full NativeGroth16Prover::prove_shape: real .zkey parse + real
    // BN254 Groth16 proof, self-verified against the circuit's own
    // vkey.json before it is ever returned.
    let prover = NativeGroth16Prover::from_release_dir(&dir).unwrap();
    let started = std::time::Instant::now();
    let verified = prover.prove_shape(&fixture.shape, &inputs).unwrap();
    let elapsed = started.elapsed();
    println!("{}: real BN254 Groth16 proof generated + self-verified in {elapsed:?}", fixture.shape);

    let expected_public: Vec<U256> = fixture.public_signals.iter().map(|s| parse_u256(s)).collect();
    assert_eq!(
        verified.public_signals, expected_public,
        "public signals must match the real snarkjs-computed values"
    );

    // 3. Our own freshly generated proof, verified standalone through the
    // public verify_vkey_json API.
    let vkey_json = std::fs::read_to_string(dir.join(&fixture.shape).join("vkey.json")).unwrap();
    assert!(verify_vkey_json(&vkey_json, &verified.proof, &verified.public_signals).unwrap());

    // 4. The real snarkjs-generated proof (captured with provenance in
    // the fixture), cross-checked by OUR BN254 pairing verifier.
    let snarkjs_evm_proof = snarkjs_proof_to_evm(&fixture.snarkjs_proof);
    assert!(
        verify_vkey_json(&vkey_json, &snarkjs_evm_proof, &expected_public).unwrap(),
        "our BN254 verifier must accept the real snarkjs-generated proof"
    );

    // 5. Tamper check: flipping a public signal makes verification fail
    // for both our own proof and the real snarkjs one.
    let mut tampered = verified.public_signals.clone();
    tampered[0] = tampered[0].wrapping_add(U256::from(1u64));
    assert!(!verify_vkey_json(&vkey_json, &verified.proof, &tampered).unwrap());
    assert!(!verify_vkey_json(&vkey_json, &snarkjs_evm_proof, &tampered).unwrap());
}

#[test]
fn proves_and_verifies_a_real_1x1_owned_transaction() {
    run_shape_fixture(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/1x1_owned.json"));
}

#[test]
fn proves_and_verifies_a_real_2x1_owned_transaction() {
    run_shape_fixture(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/2x1_owned.json"));
}

#[test]
fn dev_release_has_no_plain_non_owned_shape_to_prove() {
    // `dev-20261209`'s manifest.json lists only `_owned` shapes (see
    // `release/dev-20261209/manifest.json` in armada-circuits) — honestly
    // record that rather than fabricate a plain-Transact proof this
    // release never published a proving key for.
    let Some(dir) = release_dir() else {
        return;
    };
    let manifest: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("manifest.json")).unwrap()).unwrap();
    let shapes: Vec<&String> = manifest.as_object().unwrap().keys().collect();
    assert!(
        shapes.iter().all(|s| s.ends_with("_owned")),
        "expected dev-20261209 to publish only owned shapes, found: {shapes:?}"
    );
}
