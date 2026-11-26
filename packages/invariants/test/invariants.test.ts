import * as assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  INVARIANT_IDS,
  isRelayerEnabledByConfig,
  lookupInvariantById,
  reserveNullifierIds,
  validateStaticFeeSchedule,
  verifyInvariantRegistry,
} from "../src/index.js";

describe("@armada-client/invariants", () => {
  it("verifies the canonical single-root AC-000..AC-012 registry", () => {
    const result = verifyInvariantRegistry();
    assert.equal(result.ok, true);
    assert.equal(result.rootId, "AC-000");
    assert.equal(result.count, INVARIANT_IDS.length);
    assert.equal(result.count, 13);
    assert.equal(lookupInvariantById("AC-000").parent, null);
    assert.equal(lookupInvariantById("AC-011").parent, "AC-007");
    assert.equal(lookupInvariantById("AC-012").parent, "AC-004");
  });

  it("enforces D11 relayer disabled by default", () => {
    assert.equal(isRelayerEnabledByConfig(undefined), false);
    assert.equal(isRelayerEnabledByConfig({}), false);
    assert.equal(isRelayerEnabledByConfig({ enabled: false }), false);
    assert.equal(isRelayerEnabledByConfig({ enabled: true }), true);
  });

  it("rejects duplicate nullifier reservations (AC-011)", () => {
    const first = reserveNullifierIds(new Set(), ["0x01", "0x02"]);
    assert.equal(first.size, 2);
    assert.throws(
      () => reserveNullifierIds(first, ["0x02"]),
      /already reserved/,
    );
  });

  it("validates static decimal USDC fee schedules (AC-005)", () => {
    assert.equal(
      validateStaticFeeSchedule({ transfer: "5000", unshield: "5000" }),
      true,
    );
    assert.equal(
      validateStaticFeeSchedule({ transfer: "-1", unshield: "5000" }),
      false,
    );
    assert.equal(
      validateStaticFeeSchedule({ transfer: "5.5", unshield: "5000" }),
      false,
    );
  });
});
