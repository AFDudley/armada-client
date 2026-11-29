# stack/ — armada-client pod + e2e-relay job (P1-09)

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
