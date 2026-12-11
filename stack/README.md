# stack/ — zero-Node Rust production image (S2-2)

This directory holds the container build for the pod the reducer deploys
into the stack:

- **Image** `cerc-armada-client`: the zero-Node production runtime
  (`stack/container-build/cerc-armada-client/Dockerfile.rust`, `build.sh`).
- **Pod `armada-relayer`**: runs `armada-daemon` with a config generated
  from the environment manifest.

Post-Wave-7 consolidation deleted the Phase 1 Node `armada-client` image
(`Dockerfile`, P1-09) and its `armada-e2e-relay` job (which drove the
deprecated Node `apps/daemon` reference implementation via
`apps/daemon/e2e/relay.ts`) — `crates/daemon`'s standalone binary is now
the sole daemon implementation this stack runs.

## Zero-Node Rust production runtime (S2-2)

`stack/container-build/cerc-armada-client/Dockerfile.rust` is a
three-stage build (Rust builder for `crates/daemon`'s `armada-daemon`
binary, Node builder for `apps/web`'s static browser assets only,
`debian:bookworm-slim` + `libsqlite3-0` runtime) whose final stage runs
ONLY the compiled `armada-daemon` binary — no `node`, `npm`, or
`node_modules` anywhere in it. Build it with:

```sh
cd stack/container-build/cerc-armada-client
./build.sh          # builds cerc-armada-client:latest
```

The same standalone binary + static web assets this image bakes in are
also produced as a portable Linux x64 tarball by
`scripts/package-rust-linux.mjs`; both are verified end-to-end
(extracted-binary E2E: AC-009 relayer-disabled default, shield ->
openYieldChannel -> accrueYield -> stale `ChallengeRegistered`
auto-checkpoint -> settleShield -> backup export/restore -> unshield) by
`node scripts/test.mjs --verify-production-pack`.
