import test from "node:test";
import nodeAssert from "node:assert/strict";

/**
 * Custom assertion helper. Two call shapes:
 *  - `assert(condition)` delegates to node:assert/strict (plain assertion).
 *  - `assert(fn).toFail(predicate)` runs `fn`, and `toFail` asserts it threw
 *    and the error matches `predicate`.
 */
interface AssertResult {
  toFail: (
    predicate: (e: unknown) => boolean | Promise<boolean>,
  ) => Promise<void>;
}
function assertFn(v: unknown, message?: string): AssertResult | undefined {
  if (typeof v === "function") {
    const fn = v as () => Promise<unknown>;
    const result: AssertResult = {
      toFail: (predicate) =>
        (async () => {
          let err: unknown;
          let threw = false;
          try {
            await fn();
          } catch (e) {
            threw = true;
            err = e;
          }
          if (!threw)
            throw new Error("expected function to throw, but it resolved");
          const ok = predicate(err);
          const matched = ok instanceof Promise ? await ok : ok;
          if (!matched)
            throw new Error(
              "function threw, but the error did not match the predicate",
            );
        })(),
    };
    return result;
  }
  nodeAssert(v, message);
  return undefined;
}
// Custom `assert`: supports `assert(condition)` and `assert(fn).toFail(predicate)`,
// and forwards node:assert/strict's methods (.equal, .ok, ...) to `nodeAssert`.
const assert = Object.assign(assertFn, nodeAssert);
import {
  Relay,
  RelaySubmitter,
  RelayError,
  StaticFeeSchedule,
  DedupCache,
  verifyFee,
  RelayRequest,
} from "../dist/index.js";
import { encodeDepositFromNote } from "../../contracts/dist/index.js";

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const USDC: `0x${string}` = "0x" + "5f".repeat(20);
const POOL: `0x${string}` = "0x" + "0e".repeat(20);
const ADJUDICATOR: `0x${string}` = "0x" + "0a".repeat(20);
const RELAYER_ID = "0x" + "0d".repeat(32);

const cfg = {
  chainId: 31337,
  pool: POOL,
  adjudicator: ADJUDICATOR,
  usdc: USDC,
  relayerIdentity: RELAYER_ID,
  feeTtlSeconds: 60,
  feeBufferBps: 200,
  transferFee: "5000",
  unshieldFee: "7000",
};

// A minimal Transaction struct for real ABI-encoded depositFromNote calldata.
function makeTxStruct(feeValue: bigint, npk: string): unknown {
  return {
    proof: {
      a: { x: 1n, y: 2n },
      b: { x: [1n, 2n], y: [3n, 4n] },
      c: { x: 5n, y: 6n },
    },
    merkleRoot: ("0x" + "0a".repeat(32)) as `0x${string}`,
    nullifiers: ["0x" + "01".repeat(32)],
    commitments: ["0x" + "b1".repeat(32)],
    boundParams: {
      treeNumber: 0,
      minGasPrice: 0,
      unshield: 1,
      chainID: 0,
      adaptContract: "0x" + "0e".repeat(20),
      adaptParams: "0x" + "00".repeat(32),
      commitmentCiphertext: [],
      ownerField: ("0x" + "0c".repeat(32)) as `0x${string}`,
      publicOutputs: [
        {
          npk,
          token: { tokenType: 0, tokenAddress: USDC, tokenSubID: 0n },
          value: feeValue,
        },
      ],
    },
    unshieldPreimage: {
      npk,
      token: {
        tokenType: 0,
        tokenAddress: ("0x" + "0e".repeat(20)) as `0x${string}`,
        tokenSubID: 0n,
      },
      value: 10n,
    },
  };
}

/** Build a real depositFromNote calldata with the fee encoded in the Transaction. */
function buildDepositCalldata(feeValue: bigint, npk: string): `0x${string}` {
  const channelId = "0x" + "09".repeat(32);
  return encodeDepositFromNote(
    channelId,
    1n,
    1n,
    0n,
    makeTxStruct(feeValue, npk),
    [],
  );
}

// A controllable fake submitter for the pipeline tests.
class FakeSubmitter implements RelaySubmitter {
  estGas: bigint;
  txHash: `0x${string}`;
  lockCalls = 0;
  submittedGasLimit: bigint | null = null;
  busy = false;
  submitOk = true;

  constructor(
    estGas: bigint = 21000n,
    txHash: `0x${string}` = "0x" + "ab".repeat(32),
  ) {
    this.estGas = estGas;
    this.txHash = txHash;
  }

  async lock(_chainId: number): Promise<boolean> {
    this.lockCalls += 1;
    if (this.busy) return false;
    return true;
  }

  async unlock(_chainId: number): Promise<void> {}

  async estimateGas(
    _chainId: number,
    _to: `0x${string}`,
    _data: `0x${string}`,
  ): Promise<bigint> {
    return this.estGas;
  }

  async submit(
    chainId: number,
    to: `0x${string}`,
    data: `0x${string}`,
    gasLimit: bigint,
  ): Promise<`0x${string}`> {
    this.submittedGasLimit = gasLimit;
    if (!this.submitOk) throw new Error("submit failed");
    return this.txHash;
  }
}

function makeRelay(sub: RelaySubmitter): {
  relay: Relay;
  req: (to: `0x${string}`, data: `0x${string}`) => RelayRequest;
} {
  const sched = new StaticFeeSchedule({
    chainId: cfg.chainId,
    broadcasterRailgunAddress: RELAYER_ID,
    transferFee: cfg.transferFee,
    unshieldFee: cfg.unshieldFee,
    feeTtlSeconds: cfg.feeTtlSeconds,
    feeBufferBps: cfg.feeBufferBps,
  });
  const issued = sched.issue();
  const relay = new Relay(cfg, sub, sched, new DedupCache());
  const req = (to: `0x${string}`, data: `0x${string}`): RelayRequest => ({
    chainId: cfg.chainId,
    to,
    data,
    feesCacheId: issued.cacheId,
  });
  return { relay, req };
}

// ---------------------------------------------------------------------------
// 1. Strict step order
// ---------------------------------------------------------------------------

test("step order: unlisted target rejected before any fee check (INVALID_TARGET)", async () => {
  const sub = new FakeSubmitter();
  const { relay, req } = makeRelay(sub);
  const r = req(
    "0x" + "11".repeat(20),
    buildDepositCalldata(5000n, RELAYER_ID),
  );
  await assert(async () => {
    await relay.relay(r);
  }).toFail(
    async (e: unknown) =>
      e instanceof RelayError && (e as RelayError).code === "INVALID_TARGET",
  );
  assert.equal(
    sub.lockCalls,
    0,
    "no lock should be acquired for an unlisted target",
  );
});

test("step order: unknown selector -> INVALID_DATA", async () => {
  const sub = new FakeSubmitter();
  const { relay, req } = makeRelay(sub);
  // A caldata whose selector is neither transact nor depositFromNote.
  const badData = ("0x" + "12345678" + "00".repeat(8)) as `0x${string}`;
  const r = req(ADJUDICATOR, badData);
  await assert(async () => {
    await relay.relay(r);
  }).toFail(
    async (e: unknown) =>
      e instanceof RelayError &&
      (e as RelayError) &&
      (e as RelayError).code === "INVALID_DATA",
  );
});

test("step order: unknown feesCacheId -> FEE_EXPIRED", async () => {
  const sub = new FakeSubmitter();
  const { relay, req } = makeRelay(sub);
  const r = req(ADJUDICATOR, buildDepositCalldata(5000n, RELAYER_ID));
  // Override to an unknown cacheId.
  const badReq = { ...r, feesCacheId: "fee-31337-999-0" };
  await assert(async () => {
    await relay.relay(badReq);
  }).toFail(
    async (e: unknown) =>
      e instanceof RelayError && (e as RelayError).code === "FEE_EXPIRED",
  );
});

// ---------------------------------------------------------------------------
// 2. Grace-window expiry and one-deep retention
// ---------------------------------------------------------------------------

test("grace window: resolve returns true within grace, FEE_EXPIRED after", () => {
  const sched = new StaticFeeSchedule({
    chainId: cfg.chainId,
    broadcasterRailgunAddress: RELAYER_ID,
    transferFee: cfg.transferFee,
    unshieldFee: cfg.unshieldFee,
    feeTtlSeconds: cfg.feeTtlSeconds,
    feeBufferBps: cfg.feeBufferBps,
  });
  const now = 1_000_000;
  const s = sched.issue(now);
  const graceMs = (cfg.feeTtlSeconds * cfg.feeBufferBps) / 10000;

  // Within the grace window (now + grace)
  assert.equal(sched.resolve(cfg.chainId, s.cacheId, now + graceMs), true);
  // Just past the grace window -> FEE_EXPIRED
  try {
    sched.resolve(cfg.chainId, s.cacheId, now + 5_000_000);
    assert.fail("expected FEE_EXPIRED");
  } catch (e) {
    assert(e instanceof RelayError && (e as RelayError).code === "FEE_EXPIRED");
  }
});

test("one-deep retention: previous schedule still resolvable, older evicted", () => {
  const sched = new StaticFeeSchedule({
    chainId: cfg.chainId,
    broadcasterRailgunAddress: RELAYER_ID,
    transferFee: cfg.transferFee,
    unshieldFee: cfg.unshieldFee,
    feeTtlSeconds: cfg.feeTtlSeconds,
    feeBufferBps: cfg.feeBufferBps,
  });
  const base = 1_000_000;
  const s1 = sched.issue(base);
  const s2 = sched.issue(base + 1000);
  const _s3 = sched.issue(base + 2000); // held for its own eviction side effect, never read
  // s1 is now evicted (two issues ago -> only current + previous kept)
  try {
    sched.resolve(cfg.chainId, s1.cacheId, base + 2000);
    assert.fail("expected s1 to be evicted");
  } catch (e) {
    assert(e instanceof RelayError && (e as RelayError).code === "FEE_EXPIRED");
  }
  // s2 is the previous, still resolvable within the grace window
  const _graceMs = (cfg.feeTtlSeconds * cfg.feeBufferBps) / 10000;
  assert.equal(sched.resolve(cfg.chainId, s2.cacheId, base + 2000), true);
});

// ---------------------------------------------------------------------------
// 3. Real ABI-encoded depositFromNote fee checks (AC-003/AC-004)
// ---------------------------------------------------------------------------

const ctx = { usdc: USDC, relayerIdentity: RELAYER_ID };

test("fee check: advertised 5000 passes (real depositFromNote calldata)", () => {
  const data = buildDepositCalldata(5000n, RELAYER_ID);
  // Should not throw: fee value (5000) == advertised (5000)
  verifyFee(ctx, ADJUDICATOR, data, 5000n);
});

test("fee check: advertised 5001 -> FEE_INSUFFICIENT", () => {
  const data = buildDepositCalldata(5000n, RELAYER_ID);
  try {
    verifyFee(ctx, ADJUDICATOR, data, 5001n);
    assert.fail("expected FEE_INSUFFICIENT");
  } catch (e) {
    assert(
      e instanceof RelayError && (e as RelayError).code === "FEE_INSUFFICIENT",
    );
  }
});

test("fee check: wrong relayer identity -> FEE_INSUFFICIENT", () => {
  // The caldata's npk is RELAYER_ID, but ctx.relayerIdentity is a different identity.
  const data = buildDepositCalldata(5000n, RELAYER_ID);
  const wrongCtx = { usdc: USDC, relayerIdentity: "0x" + "0e".repeat(32) };
  try {
    verifyFee(wrongCtx, ADJUDICATOR, data, 5000n);
    assert.fail("expected FEE_INSUFFICIENT");
  } catch (e) {
    assert(
      e instanceof RelayError && (e as RelayError).code === "FEE_INSUFFICIENT",
    );
  }
});

test("fee check: malformed caldata fails closed (FEE_INSUFFICIENT)", () => {
  // A caldata that is not valid transact caldata -> decode error -> FEE_INSUFFICIENT.
  const data = ("0x" + "ff".repeat(64)) as `0x${string}`;
  try {
    verifyFee(ctx, ADJUDICATOR, data, 5000n);
    assert.fail("expected FEE_INSUFFICIENT");
  } catch (e) {
    assert(
      e instanceof RelayError && (e as RelayError).code === "FEE_INSUFFICIENT",
    );
  }
});

// ---------------------------------------------------------------------------
// 4. Gas 1.2x buffer
// ---------------------------------------------------------------------------

test("pipeline: submit uses gasLimit = gasEstimate * 1.2", async () => {
  const sub = new FakeSubmitter(21000n);
  const { relay, req } = makeRelay(sub);
  const data = buildDepositCalldata(5000n, RELAYER_ID);
  const r = req(ADJUDICATOR, data);
  const result = await relay.relay(r);
  assert.equal(result.gasLimit, (21000n * 120n) / 100n);
  assert.equal(result.txHash, sub.txHash);
});

// ---------------------------------------------------------------------------
// 5. RELAYER_BUSY
// ---------------------------------------------------------------------------

test("pipeline: second concurrent relay on same chain -> RELAYER_BUSY", async () => {
  const sub = new FakeSubmitter(21000n);
  sub.busy = true;
  const { relay, req } = makeRelay(sub);
  const data = buildDepositCalldata(5000n, RELAYER_ID);
  await assert(async () => {
    await relay.relay(req(ADJUDICATOR, data));
  }).toFail(
    async (e: unknown) =>
      e instanceof RelayError && (e as RelayError).code === "RELAYER_BUSY",
  );
});

// ---------------------------------------------------------------------------
// 6. DUPLICATE_TX embedding prior txHash
// ---------------------------------------------------------------------------

test("pipeline: duplicate call -> DUPLICATE_TX embedding prior txHash", async () => {
  const sub = new FakeSubmitter(21000n, "0x" + "ab".repeat(32));
  const { relay, req } = makeRelay(sub);
  const data = buildDepositCalldata(5000n, RELAYER_ID);
  const r = req(ADJUDICATOR, data);
  const first = await relay.relay(r);
  await assert(async () => {
    await relay.relay(r);
  }).toFail(async (e: unknown) => {
    const re = e as RelayError;
    return (
      e instanceof RelayError &&
      re.code === "DUPLICATE_TX" &&
      re.priorTxHash === first.txHash
    );
  });
});
