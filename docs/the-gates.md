# Repository Gates

Authoritative reference for the commit-boundary and acceptance gates in
`armada-client`.

## `invariant-amendment-guard`

- **Hook ID**: `invariant-amendment-guard` (wired in `.pre-commit-config.yaml`, `stages: [pre-commit]`, `pass_filenames: false`, `always_run: true`)
- **Entrypoint**: [`scripts/gates/check_invariant_amendment.py`](../scripts/gates/check_invariant_amendment.py)
- **Delegation**: delegates strictly to `exophial gate check-amendment --repo <root>`
- **Purpose**: verifies that `.exophial/invariants.ir.json` amendments conform to authorized amendment modes (`extend`, `conflict`, `revise`), enforces the diff guard against unauthorized invariant mutations, and confirms `exophial intake --amend` wiring.

## Exophial Vendored Pre-Commit Hooks

- `claude-md-coverage` (`exophial-check-claude-md`): requires every newly introduced source directory to carry a directory-scoped `CLAUDE.md`.
- `reroute-main-commit` (`exophial-reroute-main-commit`): prevents direct commits onto `main` from non-integrator processes.
- `red-before-green-pre-push` (`exophial-red-before-green`): verifies newly added tests fail on the parent commit before the fix lands.
- `tdd-trailer` ([`scripts/git-hooks/tdd-trailer.sh`](../scripts/git-hooks/tdd-trailer.sh)): requires every commit message to carry a `Tested-Behavior:` or `TDD-Exempt:` trailer.
- `check-subtree-edits` (`exophial-check-subtree-edits`): enforces `git-subtree-dir:` trailers on subtree edits.
- `session-trailer` (`exophial-session-trailer`): stamps commits with the originating `Session-Id:`.

## Language & Verification Gates

- **Build & Test Gate**: `npm run check` (`tsc -b && node scripts/test.mjs`) inside the Nix flake gate environment (`flake.nix`, `nix/gate.nix`).
- **Registry & Provenance Check**: `node scripts/test.mjs --verify-registry` and `node scripts/config-from-manifest.mjs --check-onboarding`.
- **Linting & Formatting**: `eslint --fix --max-warnings=0` and `prettier --write` on `.ts`/`.tsx`/`.js`/`.mjs`/`.cjs` files.
