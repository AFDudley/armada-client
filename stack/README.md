# stack/ — armada-client pod + e2e-relay job (P1-09) + zero-Node Rust production image (S2-2)

This directory holds the container build and the two runtime units the
reducer deploys into the stack:

- **Image** `cerc-armada-client`: Node 18.20.4 + the built repo
  (`stack/container-build/cerc-armada-client/Dockerfile`, `build.sh`).
- **Pod `armada-relayer`**: runs `armada-client daemon` with a config
  generated (P1-05, without `--host`) from the environment manifest.
- **Job `armada-e2e-relay`: runs the 8-step relay check
  (`apps/daemon/e2e/relay.ts`) inside that image.

## TARGET env

`TARGET` selects the manifest: `fixturenet` (default) or `sepolia`.
On `sepolia` the job uses no `testAccounts` and reads keys from mounted
files.

## Run

```sh
cd stack/container-build/cerc-armada-client
./build.sh          # builds the image
run-job armada-e2e-relay
```

## Notes
- The e2e job drives the built daemon and CLI against the relayer pod.
- Step 7 (negative branch) must fail when the fee check is disabled in a
  scratch copy (rebuild, rerun, revert) — see P1-09 acceptance.

## Zero-Node Rust production runtime (S2-2)

`stack/container-build/cerc-armada-client/Dockerfile.rust` is the
production replacement for the Node image above: a three-stage build
(Rust builder for `crates/daemon`'s `armada-daemon` binary, Node builder
for `apps/web`'s static browser assets only, `debian:bookworm-slim` +
`libsqlite3-0` runtime) whose final stage runs ONLY the compiled
`armada-daemon` binary — no `node`, `npm`, or `node_modules` anywhere in
it. Build it with:

```sh
cd stack/container-build/cerc-armada-client
./build.sh --rust          # builds cerc-armada-client-rust:latest
```

The same standalone binary + static web assets this image bakes in are
also produced as a portable Linux x64 tarball by
`scripts/package-rust-linux.mjs` (delegate via
`scripts/package-linux.mjs --rust --out-dir <dir>`); both are verified
end-to-end (extracted-binary E2E: AC-009 relayer-disabled default,
shield -> openYieldChannel -> accrueYield -> stale `ChallengeRegistered`
auto-checkpoint -> settleShield -> backup export/restore -> unshield) by
`node scripts/test.mjs --verify-production-pack`.

