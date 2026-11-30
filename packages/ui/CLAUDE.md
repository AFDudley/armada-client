# packages/ui — Shared UI view-models (`@armada-client/ui`)

Strict-TS ESM package. Pure, platform-agnostic view-models shared by
`apps/web`, `apps/consumer`, and `apps/institutional` — zero `node:*`
imports, zero React/Expo dependency, zero secret material in any exported
shape (no root secret, mnemonic, spend key, or MPC share ever appears in a
view-model field).

- `balance.ts` — `UsdcMicros` (base-unit newtype) and `formatUsdcBalance`
  (fixed 2-decimal or full 6-decimal display, integer arithmetic only).
- `workflow.ts` — `transitionWorkflow`: the shield -> yield -> unshield
  workflow as a pure, total `(WorkflowState, WorkflowEvent) -> WorkflowState`
  machine. An illegal event never throws; it reports a typed `failed` state.
- `backup-prompt.ts` — `transitionBackupPrompt`: the encrypted-backup prompt
  lifecycle (not-prompted -> prompting -> confirmed/dismissed/failed),
  carrying only a wallet id.
- `watchtower-banner.ts` — `bannerForAlerts` / `dismissBanner`: picks the
  single highest-severity, most-recent watchtower alert to surface.
- `approval-card.ts` — `InstitutionalApprovalCard`, `approveCard`,
  `rejectCard`, `digestPreviewFromBytes`: the Hardened Co-Signer's
  pending-spend-intent approval queue card, showing only a truncated digest
  preview for on-screen comparison.

`node scripts/verify-mobile.mjs` builds this package (`tsc -b`) and runs its
`node:test` suite as part of the mobile verification report.
