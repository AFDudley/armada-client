# armada-prover/src

- `manifest.rs` — `ReleaseManifest`: parses an `armada-circuits` release's
  `manifest.json` (`{"<shape>": {"wasm": <sha256 hex>, "zkey": <sha256
  hex>, "vkey": <sha256 hex>}}`) and `load_verified_artifacts` reads
  `<dir>/<shape>/main_<shape>.wasm`, `<dir>/<shape>/final.zkey`,
  `<dir>/<shape>/vkey.json` off disk, hashing each with
  `armada_crypto::sha256` and refusing (fail-closed) a missing shape or a
  digest mismatch before anything downstream ever sees the bytes.
- `witness.rs` — `CircomWitnessCalculator`: instantiates the circuit's own
  compiled Circom 2 `main_<shape>.wasm` in `wasmi` and drives its exported
  `init`/`getFieldNumLen32`/`getRawPrime`/`writeSharedRWMemory`/
  `setInputSignal`/`getWitnessSize`/`getWitness`/`readSharedRWMemory`
  functions exactly as the circuit's own JS witness calculator
  (`circom_runtime`/snarkjs) does, to turn named `CircuitInputs` into the
  full witness vector (`Vec<ark_bn254::Fr>`). Input signal names are
  addressed by the same 64-bit FNV-1a hash circom's own runtime uses.
- `zkey.rs` — `read_zkey`: parses the snarkjs binary `.zkey` Groth16
  section layout (header/IC/Coefs/PointsA/B1/B2/C/H — see the module's own
  doc comment for the exact section IDs) directly into
  `ark_groth16::ProvingKey<Bn254>` + `ark_relations::r1cs::
  ConstraintMatrices<Fr>`, which `ark_groth16::Groth16::
  create_proof_with_reduction_and_matrices` consumes unmodified.
- `lib.rs` — the public API: `NativeGroth16Prover::from_release_dir`,
  `prove_shape`, `verify_vkey_json`, and the EVM-ready `EvmSnarkProof`
  (`AdjudicatorSol.SnarkProof`'s exact `G1Point`/`G2Point` layout, G2
  `[c1, c0]` coordinate order per EIP-197/snarkjs).

Comments in each module link back to the concrete real-world format
(snarkjs/circom source behavior) they implement; there is no vendored copy
of `ark-circom`/`wasmer` anywhere in this crate — see the top-of-file
comment in `../Cargo.toml` for why.
