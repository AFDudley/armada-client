# scripts/gates/

Pre-commit and commit-boundary gate wrappers for `armada-client`.

- `check_invariant_amendment.py` — thin wrapper delegating strictly to
  `exophial gate check-amendment --repo <root>`, wired as
  `invariant-amendment-guard` in `.pre-commit-config.yaml` and documented in
  [`../../docs/the-gates.md`](../../docs/the-gates.md).
