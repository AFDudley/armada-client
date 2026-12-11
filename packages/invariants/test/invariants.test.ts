import * as assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  INVARIANT_IDS,
  type InvariantId,
  isRelayerEnabledByConfig,
  lookupInvariantById,
  reserveNullifierIds,
  validateStaticFeeSchedule,
  verifyInvariantRegistry,
} from "../src/index.js";

describe("@armada-client/invariants", () => {
  it("verifies the canonical single-root AC-000..AC-043 registry", () => {
    const result = verifyInvariantRegistry();
    assert.equal(result.ok, true);
    assert.equal(result.rootId, "AC-000");
    assert.equal(result.count, INVARIANT_IDS.length);
    assert.equal(result.count, 40);
    assert.equal(lookupInvariantById("AC-000").parent, null);
    assert.equal(lookupInvariantById("AC-001").parent, "AC-000");
    assert.equal(lookupInvariantById("AC-007").parent, "AC-000");
    assert.equal(lookupInvariantById("AC-011").parent, "AC-007");
    assert.equal(lookupInvariantById("AC-012").parent, "AC-004");
    assert.equal(lookupInvariantById("AC-030").parent, "AC-006");
    assert.equal(lookupInvariantById("AC-031").parent, "AC-027");

    const expectedParents: ReadonlyArray<readonly [InvariantId, InvariantId]> =
      [
        ["AC-013", "AC-002"],
        ["AC-014", "AC-013"],
        ["AC-015", "AC-013"],
        ["AC-016", "AC-013"],
        ["AC-017", "AC-013"],
        ["AC-018", "AC-013"],
        ["AC-019", "AC-013"],
        ["AC-020", "AC-019"],
        ["AC-021", "AC-013"],
        ["AC-022", "AC-013"],
        ["AC-023", "AC-022"],
        ["AC-024", "AC-013"],
        ["AC-025", "AC-000"],
        ["AC-026", "AC-025"],
        ["AC-027", "AC-022"],
        ["AC-028", "AC-001"],
        ["AC-029", "AC-025"],
        ["AC-030", "AC-006"],
        ["AC-031", "AC-027"],
        ["AC-036", "AC-000"],
        ["AC-037", "AC-036"],
        ["AC-038", "AC-036"],
        ["AC-039", "AC-004"],
        ["AC-040", "AC-000"],
        ["AC-041", "AC-040"],
        ["AC-042", "AC-031"],
        ["AC-043", "AC-040"],
      ];

    for (const [id, parent] of expectedParents) {
      assert.equal(lookupInvariantById(id).parent, parent);
    }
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

  it("matches .exophial/invariants.ir.json 1-to-1 with zero drift", () => {
    const testDir = dirname(fileURLToPath(import.meta.url));
    const repoRoot = resolve(testDir, "../../..");
    const ir = JSON.parse(
      readFileSync(resolve(repoRoot, ".exophial/invariants.ir.json"), "utf8"),
    ) as {
      records: ReadonlyArray<{
        id: InvariantId;
        ace: string;
        parent: InvariantId | null;
        rung: string;
        stage: string;
        module: string;
        proof_ref: string | null;
      }>;
    };
    const genHeader = readFileSync(
      resolve(repoRoot, "packages/invariants/src/invariants_gen.ts"),
      "utf8",
    )
      .split(/\r?\n/)
      .slice(0, 4)
      .join("\n");
    assert.match(
      genHeader,
      new RegExp(`root=AC-000, count=${ir.records.length}`),
    );
    assert.equal(INVARIANT_IDS.length, ir.records.length);
    for (const rec of ir.records) {
      const bound = lookupInvariantById(rec.id);
      assert.equal(bound.ace, rec.ace);
      assert.equal(bound.parent, rec.parent);
      assert.equal(bound.rung, rec.rung);
      assert.equal(bound.stage, rec.stage);
      assert.equal(bound.module, rec.module);
      assert.equal(bound.proofRef, rec.proof_ref);
    }
  });
});
