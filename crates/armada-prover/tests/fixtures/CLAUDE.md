# armada-prover/tests/fixtures

Real, provenance-tracked test fixtures for `tests/real_release_proof.rs` —
not synthetic data, not golden values this crate's own code produced.

## What's here

- `1x1_owned.json`, `2x1_owned.json` — one fixture per real `_owned`
  Transact circuit shape, captured once against the actual
  `armada-circuits` `dev-20261209` release artifacts (the same
  `main_<shape>.wasm`/`final.zkey`/`vkey.json` `NativeGroth16Prover`
  loads at `/home/rix/code/git_puller/repos/armada-circuits/.worktrees/
  w1-circuits-owned-shapes/release/dev-20261209/`). Each fixture holds:
  - `input` — the exact named Circom signal map (`merkleRoot`,
    `nullifiers`, `randomIn`, `pathElements`, ... — a real, Poseidon/
    sparse-Merkle-consistent witness, not hand-waved numbers) fed to both
    this crate's own witness calculator and snarkjs's.
  - `witnessLength` — the real snarkjs-computed witness vector's length
    (used as a cheap sanity bound; the full 11k-22k-element vector itself
    is **not** committed — see "Why no full witness" below).
  - `publicSignals` — the real snarkjs-computed public signals for this
    witness.
  - `snarkjsProof`/`snarkjsVerified`/`snarkjsTamperedVerified` — a real
    `snarkjs.groth16.prove` proof over the real `final.zkey`, snarkjs's
    own `groth16.verify` result for it (`true`), and the same check again
    with one public signal flipped (`false`) — captured once, offline,
    and asserted as preconditions at the top of
    `real_release_proof.rs::run_shape_fixture` (if either ever reads back
    differently, the fixture itself — not just this crate's code — is
    suspect).
- `gen_fixture.mjs` — the exact, standalone (no repo edits to
  `armada-circuits`) Node script that produced both fixtures, run via
  `node gen_fixture.mjs <shape> <n> <m> <releaseDir> <outFile>`. It
  reimplements `armada-circuits`'s own `tests/owned-proof.js`
  `buildOwnedWitness` sparse-Merkle-witness algorithm (same Poseidon
  hashing, same owner/random/boundParamsHash test values) against
  `armada-circuits`'s real `circomlibjs`/`snarkjs` installs, so the
  witness this crate's Rust code consumes is the same shape a real
  `armada-circuits` test run would produce — not an ad hoc fixture
  invented for this crate alone.

## Why no full witness

The full element-wise witness (11,345 elements for `1x1_owned`, 21,959
for `2x1_owned`) **was** diffed against this crate's own
`witness::calculate_witness` output, element for element, when these
fixtures were captured — that comparison is real, it was just not left
committed: at ~75 bytes/element in decimal JSON it would be 0.9-1.7 MB,
over this repo's `check-added-large-files --maxkb=1000` pre-commit gate.
What stays committed instead:

1. `witnessLength`, plus `witness[0] == 1` and the public-signal slice
   (`witness[1..=nPublic]`, already present as `publicSignals`) — checked
   element-for-element in `real_release_proof.rs`.
2. The real BN254 pairing check (`verify_vkey_json` against the shape's
   own `vkey.json`) on a proof built from this crate's own full computed
   witness. Groth16 soundness means a wrong *private* witness element
   could not produce a proof that pairing-verifies against the real
   `final.zkey`/`vkey.json` except with negligible probability — so this
   is strictly stronger evidence of full-witness correctness than a
   string comparison against one other implementation's output would be,
   not a weaker substitute for one.

## Regenerating

Re-run `gen_fixture.mjs` from a directory whose `node_modules` resolves
`snarkjs`/`circomlibjs` (e.g. a scratch directory, or `armada-circuits`
itself without modifying it — `gen_fixture.mjs` only ever reads from it).
`node gen_fixture.mjs <shape> <n> <m> <releaseDir> <outFile>` where `n`/`m`
is the shape's nullifier/commitment count (see `OWNED_SHAPES` in
`armada-circuits`'s `tests/lib/owned-circuit.js`).
