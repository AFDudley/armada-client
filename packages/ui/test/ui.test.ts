import * as assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  approveCard,
  bannerForAlerts,
  digestPreviewFromBytes,
  dismissBanner,
  formatUsdcBalance,
  INITIAL_BACKUP_PROMPT_STATE,
  INITIAL_WORKFLOW_STATE,
  rejectCard,
  transitionBackupPrompt,
  transitionWorkflow,
  usdcMicros,
  type InstitutionalApprovalCard,
  type WatchtowerAlert,
} from "../src/index.js";

describe("formatUsdcBalance", () => {
  it("formats whole and fractional USDC with thousands separators", () => {
    assert.equal(formatUsdcBalance(usdcMicros(1_234_560_000n)), "1,234.56");
    assert.equal(formatUsdcBalance(usdcMicros(0n)), "0.00");
  });

  it("rounds to 2 decimals without a float on the base-unit value, carrying on overflow", () => {
    assert.equal(formatUsdcBalance(usdcMicros(999_999n)), "1.00");
  });

  it("prints full 6-decimal precision on request", () => {
    assert.equal(formatUsdcBalance(usdcMicros(1_000_001n), { fullPrecision: true }), "1.000001");
  });

  it("rejects a negative value at construction", () => {
    assert.throws(() => usdcMicros(-1n), RangeError);
  });
});

describe("transitionWorkflow (shield -> yield -> unshield)", () => {
  it("walks the happy path end to end", () => {
    const amount = usdcMicros(5_000_000n);
    let state = INITIAL_WORKFLOW_STATE;
    state = transitionWorkflow(state, { type: "start-shield", amount });
    assert.deepEqual(state, { kind: "shielding", amount });
    state = transitionWorkflow(state, { type: "shield-confirmed" });
    assert.deepEqual(state, { kind: "shielded", amount });
    state = transitionWorkflow(state, { type: "start-yield" });
    assert.deepEqual(state, { kind: "yielding", amount });
    state = transitionWorkflow(state, { type: "yield-confirmed" });
    assert.deepEqual(state, { kind: "yielded", amount });
    state = transitionWorkflow(state, { type: "start-unshield" });
    assert.deepEqual(state, { kind: "unshielding", amount });
    state = transitionWorkflow(state, { type: "unshield-confirmed" });
    assert.deepEqual(state, { kind: "unshielded", amount });
  });

  it("never throws on an illegal event; reports a typed failed state instead", () => {
    const state = transitionWorkflow(INITIAL_WORKFLOW_STATE, { type: "unshield-confirmed" });
    assert.deepEqual(state, { kind: "failed", step: "shield", reason: "illegal-transition" });
  });

  it("reports a rejected shield distinctly from an illegal transition", () => {
    const amount = usdcMicros(1n);
    const shielding = transitionWorkflow(INITIAL_WORKFLOW_STATE, { type: "start-shield", amount });
    const failed = transitionWorkflow(shielding, { type: "shield-failed" });
    assert.deepEqual(failed, { kind: "failed", step: "shield", reason: "shield-rejected" });
  });
});

describe("transitionBackupPrompt", () => {
  it("walks prompt -> confirm and carries only the wallet id, never secret material", () => {
    let state = transitionBackupPrompt(INITIAL_BACKUP_PROMPT_STATE, { type: "prompt", walletId: "w-1" });
    assert.deepEqual(state, { kind: "prompting", walletId: "w-1" });
    state = transitionBackupPrompt(state, { type: "confirm" });
    assert.deepEqual(state, { kind: "confirmed", walletId: "w-1" });
    assert.ok(!("rootSecret" in state) && !("mnemonic" in state));
  });
});

describe("bannerForAlerts / dismissBanner", () => {
  const alerts: WatchtowerAlert[] = [
    { id: "a1", severity: "warning", message: "reorg depth 2", observedAtBlock: 100 },
    { id: "a2", severity: "critical", message: "double-spend attempt", observedAtBlock: 90 },
    { id: "a3", severity: "info", message: "checkpoint advanced", observedAtBlock: 110 },
  ];

  it("surfaces the highest-severity alert regardless of recency", () => {
    const model = bannerForAlerts(alerts);
    assert.equal(model.visible, true);
    assert.equal(model.alert?.id, "a2");
  });

  it("is invisible with zero alerts", () => {
    assert.deepEqual(bannerForAlerts([]), { visible: false, alert: null });
  });

  it("dismiss hides the banner but preserves the last alert", () => {
    const model = dismissBanner(bannerForAlerts(alerts));
    assert.equal(model.visible, false);
    assert.equal(model.alert?.id, "a2");
  });
});

describe("InstitutionalApprovalCard", () => {
  const base: InstitutionalApprovalCard = {
    intentId: "intent-1",
    destination: "0x0000000000000000000000000000000000000001",
    amountMicros: usdcMicros(10_000_000n),
    status: "pending",
    quorumProgress: { collected: 1, threshold: 2 },
    digestPreview: digestPreviewFromBytes(new Uint8Array(32).fill(7)),
  };

  it("derives an 8-hex-char digest preview from the first 4 bytes", () => {
    assert.equal(base.digestPreview, "07070707");
  });

  it("approves once the threshold is reached", () => {
    const approved = approveCard(base);
    assert.equal(approved.status, "approved");
    assert.equal(approved.quorumProgress.collected, 2);
  });

  it("rejecting is terminal: a rejected card ignores further approve calls", () => {
    const rejected = rejectCard(base);
    assert.equal(rejected.status, "rejected");
    assert.deepEqual(approveCard(rejected), rejected);
  });
});
