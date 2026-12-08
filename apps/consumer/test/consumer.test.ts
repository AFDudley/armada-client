import * as assert from "node:assert/strict";
import { describe, it } from "node:test";
import { InMemorySqlExecutor } from "../../../packages/core/dist/index.js";
import { MpcQuorumCustody, type CustodyProvider } from "../../../packages/custody/dist/index.js";
import { INITIAL_WORKFLOW_STATE, usdcMicros } from "../../../packages/ui/dist/index.js";
import { HUB_CUSTODIAN_OPERATION_HASH_SELECTOR } from "../../../packages/contracts/dist/hub-custodian.js";
import {
  buildConsumerSpendRequest,
  createMobileBackup,
  dispatchWorkflowEvent,
  INITIAL_ONBOARDING_STATE,
  openMobileChainStorage,
  restoreMobileBackup,
  transitionOnboarding,
} from "../src/index.js";

describe("onboarding (consumer)", () => {
  it("walks create -> backup-prompt -> ready without ever carrying secret material", () => {
    let state = transitionOnboarding(INITIAL_ONBOARDING_STATE, { type: "start-new" });
    assert.deepEqual(state, { kind: "creating" });
    state = transitionOnboarding(state, { type: "wallet-created", walletId: "wallet-1" });
    assert.deepEqual(state, { kind: "backup-prompt", walletId: "wallet-1" });
    state = transitionOnboarding(state, { type: "backup-confirmed" });
    assert.deepEqual(state, { kind: "ready", walletId: "wallet-1" });
    assert.ok(!("rootSecret" in state) && !("mnemonic" in state));
  });

  it("walks restore-failed to a typed failure reason", () => {
    let state = transitionOnboarding(INITIAL_ONBOARDING_STATE, { type: "start-restore" });
    state = transitionOnboarding(state, { type: "restore-failed", reason: "invalid-passphrase" });
    assert.deepEqual(state, { kind: "failed", reason: "invalid-passphrase" });
  });
});

describe("backup-parity (AC-019, AC-020)", () => {
  it("round-trips a mobile backup envelope through the same AES-256-GCM envelope packages/core defines", () => {
    const payload = { rootSecret: new Uint8Array(32).fill(5), creationBlock: 42n };
    const blob = createMobileBackup(payload, "correct-horse-battery-staple", { iterations: 1000 });
    const restored = restoreMobileBackup(blob, "correct-horse-battery-staple");
    assert.deepEqual(restored, payload);
  });

  it("fails closed on a wrong passphrase", () => {
    const payload = { rootSecret: new Uint8Array(32).fill(5), creationBlock: 42n };
    const blob = createMobileBackup(payload, "correct-horse-battery-staple", { iterations: 1000 });
    assert.throws(() => restoreMobileBackup(blob, "wrong-passphrase"));
  });
});

describe("storage-reset (chain-state-only, SPEC D8)", () => {
  it("preserves a non-chain-state key across a namespace-mismatch reset", async () => {
    const sql = new InMemorySqlExecutor();
    const namespaceA = { schemaVersion: 1, chainId: 1, poolAddress: "0xpool", deployBlock: 100 };
    const storage = await openMobileChainStorage(sql, namespaceA);
    await storage.put("custody:key-blob", new Uint8Array([1, 2, 3]));
    await storage.put("merkle:root", new Uint8Array([9, 9, 9]));

    const namespaceB = { ...namespaceA, chainId: 2 };
    const resetStorage = await openMobileChainStorage(sql, namespaceB);

    assert.deepEqual(await resetStorage.get("custody:key-blob"), new Uint8Array([1, 2, 3]));
    assert.equal(await resetStorage.get("merkle:root"), undefined);
  });
});

describe("screen-controller (shield/yield/unshield wired to custody)", () => {
  function operatorPreviewOnlyCustody(): CustodyProvider {
    return new MpcQuorumCustody({
      quorum: {
        members: [{ id: "a", role: "hardened-co-signer" }, { id: "b", role: "hardened-co-signer" }],
        groupPublicKeyHex: "0xpub",
        groupViewingKey: new Uint8Array(32),
        evmAddress: "0x0000000000000000000000000000000000000001",
        threshold: 2,
        shareEpoch: 1,
      },
      role: "operator",
      policy: { maxTxAmount: 1_000_000n, allowedTokens: [1], allowedDestinations: ["0x1"], minQuorum: 2 },
    });
  }

  it("folds a signing failure back through the pure reducer as a typed *-failed event", async () => {
    const custody = operatorPreviewOnlyCustody(); // operator refuses every signing call (AC-026)
    const amount = usdcMicros(1_000_000n);
    let state = INITIAL_WORKFLOW_STATE;
    state = await dispatchWorkflowEvent(custody, state, { type: "start-shield", amount }, () => ({
      to: "0x1",
      data: "0x",
    }));
    assert.deepEqual(state, { kind: "failed", step: "shield", reason: "shield-rejected" });
  });
});

describe("buildConsumerSpendRequest (pebble arc-016 — real HubCustodian/pool/adjudicator calldata)", () => {
  const ownerAddress = "0x1234567890123456789012345678901234567890" as const;
  const contracts = {
    pool: "0x1111111111111111111111111111111111111111",
    adjudicator: "0x2222222222222222222222222222222222222222",
    hubCustodian: "0x3333333333333333333333333333333333333333",
    chainId: 31337n,
  } as const;

  it("shielding targets the pool with real non-0x ABI-encoded calldata", () => {
    const state = { kind: "shielding", amount: usdcMicros(1_000_000n) } as const;
    const req = buildConsumerSpendRequest(state, { ownerAddress, contracts });
    assert.notEqual(req.to, "0x0000000000000000000000000000000000000001");
    assert.notEqual(req.data, "0x");
    assert.match(req.data, /^0x[0-9a-f]+$/);
  });

  it("yielding targets hubCustodian with the real HubCustodian operationHash selector (FROST-only: no delegate-authorization calldata exists anymore)", () => {
    const state = { kind: "yielding", amount: usdcMicros(1_000_000n) } as const;
    const req = buildConsumerSpendRequest(state, { ownerAddress, contracts });
    assert.notEqual(req.to, "0x0000000000000000000000000000000000000001");
    assert.notEqual(req.data, "0x");
    assert.ok(req.data.startsWith(HUB_CUSTODIAN_OPERATION_HASH_SELECTOR));
  });

  it("unshielding targets the adjudicator with real non-0x ABI-encoded calldata", () => {
    const state = { kind: "unshielding", amount: usdcMicros(500_000n) } as const;
    const req = buildConsumerSpendRequest(state, { ownerAddress, contracts });
    assert.notEqual(req.to, "0x0000000000000000000000000000000000000001");
    assert.notEqual(req.data, "0x");
    assert.match(req.data, /^0x[0-9a-f]+$/);
  });

  it("the three flows target three distinct real contract addresses", () => {
    const shield = buildConsumerSpendRequest({ kind: "shielding", amount: usdcMicros(1n) } as const, { ownerAddress, contracts });
    const yield_ = buildConsumerSpendRequest({ kind: "yielding", amount: usdcMicros(1n) } as const, { ownerAddress, contracts });
    const unshield = buildConsumerSpendRequest({ kind: "unshielding", amount: usdcMicros(1n) } as const, { ownerAddress, contracts });
    assert.notEqual(shield.to, yield_.to);
    assert.notEqual(yield_.to, unshield.to);
    assert.notEqual(shield.to, unshield.to);
  });

  it("throws for a workflow state that needs no signature, rather than returning a dummy request", () => {
    assert.throws(() => buildConsumerSpendRequest(INITIAL_WORKFLOW_STATE, { ownerAddress, contracts }));
  });

  it("fails closed (throws) when ctx.contracts is omitted, rather than falling back to a hardcoded default (pebble arc-ef7)", () => {
    const state = { kind: "shielding", amount: usdcMicros(1_000_000n) } as const;
    assert.throws(() => buildConsumerSpendRequest(state, { ownerAddress } as never));
  });
});
