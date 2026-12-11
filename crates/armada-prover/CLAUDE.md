# armada-prover

Native pure-Rust BN254 Groth16 prover for the zero-Node Linux
`armada-daemon`. Given an `armada-circuits` release directory (real
`main_<shape>.wasm` + `final.zkey` + `vkey.json`, SHA-256 verified against
the release `manifest.json`), this crate:

1. Runs the circuit's own compiled Circom 2 wasm witness calculator
   (`src/witness.rs`, via `wasmi` — a pure-Rust interpreter, no JIT/C
   toolchain) to turn typed named circuit inputs into the full witness
   vector.
2. Parses the snarkjs binary `.zkey` Groth16 proving key (`src/zkey.rs`)
   directly into `ark-groth16` types.
3. Computes a real BN254 Groth16 proof (`ark-groth16` + `ark-bn254`) and
   exposes it in the exact EVM/`AdjudicatorSol.SnarkProof` G2 coordinate
   order (`src/lib.rs::EvmSnarkProof`), and verifies proofs via a real
   BN254 pairing check against a snarkjs `vkey.json`.

See `src/CLAUDE.md` for the module layout and `tests/fixtures/CLAUDE.md`
for how the integration-test fixtures were captured.

## Scope boundary

This crate owns only itself: it does not touch `crates/daemon/src/`,
`apps/`, or `packages/`. It is a library; wiring it into the daemon's own
prover adapter (`packages/rust-core/src/prover.rs::ProverAdapter`) is a
separate, later integration step owned by whoever does that wiring.

## Zero mocks, zero fake proofs, zero Node in production

Every proof this crate produces is a real BN254 Groth16 proof over a real
circuit's real proving key — there is no stub/mock prover path. Node only
ever appears in this crate's *test fixture generator*
(`tests/fixtures/gen_fixture.mjs`, run once offline to capture real snarkjs
output with provenance); nothing under `src/` invokes Node, a subprocess,
or any non-Rust runtime.
