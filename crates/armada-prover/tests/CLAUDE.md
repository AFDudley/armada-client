# crates/armada-prover/tests

Integration tests exercising `armada-prover`'s public API end to end.

- `real_release_proof.rs` — proves and verifies real `_owned` Transact
  circuit shapes against the real `armada-circuits` `dev-20261209` release
  artifacts, cross-checked against a real captured `snarkjs` proof. Skips
  (does not fail) when neither `$ARMADA_CIRCUITS_RELEASE_DIR` nor this
  sandbox's known default release path is present. See
  `fixtures/CLAUDE.md` for how its fixtures were captured.
