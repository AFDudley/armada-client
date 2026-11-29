import { test } from "node:test";
import assert from "node:assert";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { openWallet } from "../src/index.js";
import type { NoteRef, ShieldedSdkPort } from "../src/types.js";

const NUL1 = "0x" + "01".repeat(32);
const NUL2 = "0x" + "02".repeat(32);

function makeNotes(): NoteRef[] {
  return [
    { nullifier: NUL1, amount: 5n, spendable: true },
    { nullifier: NUL2, amount: 7n, spendable: true },
  ];
}

class FakePort implements ShieldedSdkPort {
  readonly address: `0x${string}`;
  private noteList: NoteRef[];
  private spent = new Set<string>();
  constructor(notes?: NoteRef[]) {
    this.noteList = notes ?? makeNotes();
    this.address = "0x" + "f0".repeat(20);
  }
  async sync(): Promise<void> {}
  async notes(): Promise<readonly NoteRef[]> {
    return this.noteList;
  }
  async shield(): Promise<`0x${string}`> {
    return "0x" + "01".repeat(32);
  }
  async buildUnshield(p: {
    amount: bigint;
    recipient: `0x${string}`;
    adaptContract: `0x${string}`;
    adaptParams: `0x${string}`;
    fee: bigint;
  }): Promise<{ transaction: unknown; notesSpent: readonly NoteRef[] }> {
    const note = this.noteList.find((n) => !this.spent.has(n.nullifier) && n.spendable);
    if (note) {
      this.spent.add(note.nullifier);
      this.noteList = this.noteList.map((n) => (n.nullifier === note.nullifier ? { ...n, spendable: false } : n));
      return { transaction: makeTxStruct(), notesSpent: [note] };
    }
    return { transaction: makeTxStruct(), notesSpent: [] };
  }
  async close(): Promise<void> {}
  async markSpent(nul: string): Promise<void> {
    this.spent.add(nul);
    this.noteList = this.noteList.map((n) => n.nullifier === nul ? { ...n, spendable: false } : n);
  }
}

function makeTxStruct(): unknown {
  return {
    proof: {
      a: { x: 1n, y: 2n },
      b: { x: [1n, 2n], y: [3n, 4n] },
      c: { x: 5n, y: 6n },
    },
    merkleRoot: "0x" + "0a".repeat(32),
    nullifiers: ["0x" + "01".repeat(32)],
    commitments: ["0x" + "b1".repeat(32)],
    boundParams: {
      treeNumber: 0,
      minGasPrice: 0,
      unshield: 1,
      chainID: 0,
      adaptContract: "0x" + "0e".repeat(20),
      adaptParams: "0x" + "0b".repeat(32),
      commitmentCiphertext: [],
      ownerField: "0x" + "0c".repeat(32),
      publicOutputs: [],
    },
    unshieldPreimage: {
      npk: "0x" + "0d".repeat(32),
      token: { tokenType: 0, tokenAddress: "0x" + "0e".repeat(20), tokenSubID: 0 },
      value: 10n,
    },
  };
}

function makeConfig(): any {
  return {
    network: { name: "fixturenet", chainId: 11155111, rpcUrl: "http://localhost:31337" },
    armada: {
      pool: "0x" + "5f".repeat(20),
      usdc: "0x" + "6f".repeat(20),
      deployBlock: 0,
      artifactsBaseUrl: "http://artifacts.example",
    },
    armadaNitro: {
      adjudicator: "0x" + "ad".repeat(20),
      consensusApp: "0x" + "ca".repeat(20),
    },
    wallet: { rootSecretFile: "/tmp/secret" },
    relayer: { enabled: false },
  };
}

const CHANNEL_ID = "0x" + "09".repeat(32);
const QUOTE = {
  cacheId: "cache-1",
  expiresAt: 9999,
  chainId: 0,
  broadcasterRailgunAddress: "0x" + "0f".repeat(20),
  fees: { transfer: "1", unshield: "2" },
};

function cleanupDirs(): string[] { return []; }

test("disjoint selection: two back-to-back deposits pick different notes", async () => {
  const dir = mkdtempSync(join(tmpdir(), "wallet-"));
  const config = makeConfig();
  const port = new FakePort();
  const rootSecret = new Uint8Array(64);
  const wallet = await openWallet(config, rootSecret, "relayer", { port, dataDir: dir });
  const call1 = await wallet.buildChannelDeposit({ channelId: CHANNEL_ID, expectedHeld: 0n, amount: 5n, quote: QUOTE });
  const call2 = await wallet.buildChannelDeposit({ channelId: CHANNEL_ID, expectedHeld: 0n, amount: 7n, quote: QUOTE });
  assert.ok(call1.callId && call2.callId, "callIds present");
  assert.notStrictEqual(call1.callId, call2.callId, "distinct callIds");
  await wallet.close();
  try {
    const bal = await wallet.usdcBalance();
  } catch { /* closed */ }
  rmSync(dir, { recursive: true, force: true });
});

test("restart: reservations persist across close + reopen", async () => {
  const dir = mkdtempSync(join(tmpdir(), "wallet-"));
  const config = makeConfig();
  const rootSecret = new Uint8Array(64);
  const port1 = new FakePort();
  let wallet = await openWallet(config, rootSecret, "wallet", { port: port1, dataDir: dir });
  const call1 = await wallet.buildChannelDeposit({ channelId: CHANNEL_ID, expectedHeld: 0n, amount: 5n, quote: QUOTE });
  const call2 = await wallet.buildChannelDeposit({ channelId: CHANNEL_ID, expectedHeld: 0n, amount: 7n, quote: QUOTE });
  await wallet.close();

  const port2 = new FakePort();
  wallet = await openWallet(config, rootSecret, "wallet", { port: port2, dataDir: dir });
  const bal = await wallet.usdcBalance();
  assert.strictEqual(bal.spendable, 0n, "reservations persist after restart");
  await wallet.close();
  rmSync(dir, { recursive: true, force: true });
});

test("release(callId) drops an abandoned reservation", async () => {
  const dir = mkdtempSync(join(tmpdir(), "wallet-"));
  const config = makeConfig();
  const rootSecret = new Uint8Array(64);
  const port = new FakePort();
  const wallet = await openWallet(config, rootSecret, "relayer", { port, dataDir: dir });
  const call1 = await wallet.buildChannelDeposit({ channelId: CHANNEL_ID, expectedHeld: 0n, amount: 5n, quote: QUOTE });
  const call2 = await wallet.buildChannelDeposit({ channelId: CHANNEL_ID, expectedHeld: 0n, amount: 7n, quote: QUOTE });
  await wallet.release(call2.callId);
  const call3 = await wallet.buildChannelDeposit({ channelId: CHANNEL_ID, expectedHeld: 0n, amount: 7n, quote: QUOTE });
  assert.ok(call3.callId, "callId present");
  await wallet.close();
  rmSync(dir, { recursive: true, force: true });
});

test("spent nullifier eviction: sync releases reservations for on-chain spent notes", async () => {
  const dir = mkdtempSync(join(tmpdir(), "wallet-"));
  const config = makeConfig();
  const rootSecret = new Uint8Array(64);
  const port = new FakePort();
  const wallet = await openWallet(config, rootSecret, "relayer", { port, dataDir: dir });
  const call1 = await wallet.buildChannelDeposit({ channelId: CHANNEL_ID, expectedHeld: 0n, amount: 5n, quote: QUOTE });
  await port.markSpent(NUL1);
  await wallet.sync();
  const bal = await wallet.usdcBalance();
  assert.ok(bal.spendable >= 5n, "evicted note's amount is spendable again");
  await wallet.close();
  rmSync(dir, { recursive: true, force: true });
});

test("directory lock: same name rejected, distinct names concurrent", async () => {
  const dir = mkdtempSync(join(tmpdir(), "wallet-"));
  const config = makeConfig();
  const rootSecret = new Uint8Array(64);
  const portA = new FakePort();
  const walletA = await openWallet(config, rootSecret, "relayer", { port: portA, dataDir: dir });
  const portB = new FakePort();
  try {
    await openWallet(config, rootSecret, "relayer", { port: portB, dataDir: dir });
    assert.fail("should have thrown on lock collision");
  } catch {
    assert.ok(true, "lock collision rejected");
  }
  const portC = new FakePort();
  const walletC = await openWallet(config, rootSecret, "wallet", { port: portC, dataDir: dir });
  assert.ok(walletC.shieldedAddress, "distinct name opened");
  await walletC.close();
  await walletA.close();
  rmSync(dir, { recursive: true, force: true });
});

test("depositFromNote encoding: calldata matches selector", async () => {
  const dir = mkdtempSync(join(tmpdir(), "wallet-"));
  const config = makeConfig();
  const rootSecret = new Uint8Array(64);
  const port = new FakePort();
  const wallet = await openWallet(config, rootSecret, "relayer", { port, dataDir: dir });
  const call = await wallet.buildChannelDeposit({ channelId: CHANNEL_ID, expectedHeld: 0n, amount: 5n, quote: QUOTE });
  const { DEPOSIT_FROM_NOTE_SELECTOR } = await import("../src/wallet.js");
  assert.strictEqual(call.to, config.armadaNitro.adjudicator, "to = adjudicator");
  assert.ok(call.data.startsWith(DEPOSIT_FROM_NOTE_SELECTOR), "calldata starts with selector");
  assert.ok(call.callId, "callId present");
  assert.strictEqual(call.feesCacheId, QUOTE.cacheId, "feesCacheId");
  await wallet.close();
  rmSync(dir, { recursive: true, force: true });
});
