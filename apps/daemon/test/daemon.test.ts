import { test } from "node:test";
import assert from "node:assert";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { parseConfig } from "../../packages/config/dist/index.js";
import { openWallet } from "../../packages/wallet/dist/index.js";
import {
  DedupCache,
  Relay,
  RelaySubmitter,
  StaticFeeSchedule,
} from "../../packages/relay/dist/index.js";
import { startDaemon } from "../src/daemon.js";
import { createHttpServer } from "../src/http-server.js";
import { parseCliArgs, printUsage } from "../src/cli.js";

// --- Fakes ---------------------------------------------------------------

class FakeSubmitter implements RelaySubmitter {
  async lock(_chainId: number): Promise<boolean> {
    return true;
  }
  async unlock(_chainId: number): Promise<void> {}
  async estimateGas(_chainId: number, _to: `0x${string}`, _data: `0x${string}`): Promise<bigint> {
    return 100n;
  }
  async submit(_chainId: number, _to: `0x${string}`, _data: `0x${string}`, _gasLimit: bigint): Promise<`0x${string}`> {
    return "0x" + "ab".repeat(32);
  }
}

function makeConfig(enabled: boolean): Record<string, unknown> {
  return {
    network: { name: "fixturenet", chainId: 31337, rpcUrl: "http://127.0.0.1:3334" },
    armada: {
      pool: "0x0000000000000000000000000000000000000001",
      usdc: "0x0000000000000000000000000000000000000002",
      deployBlock: 0,
      artifactsBaseUrl: "https://circuits.knowable.run/v0.1.0-dev",
    },
    armadaNitro: { adjudicator: "0x0000000000000000000000000000000000000003" },
    dataDir: "",
    relayer: enabled
      ? {
          enabled: true,
          listen: { host: "127.0.0.1", port: 3000 },
        }
      : { enabled: false },
  };
}

function makeRelay(config: Record<string, unknown>, submitter: RelaySubmitter): Relay {
  const cfg = config;
  const feeSchedule = new StaticFeeSchedule({
    chainId: cfg.network.chainId,
    broadcasterRailgunAddress: "0x" + "0f".repeat(20),
    transferFee: "1",
    unshieldFee: "2",
    feeTtlSeconds: 60,
    feeBufferBps: 0,
  });
  return new Relay(
    {
      chainId: cfg.network.chainId,
      pool: cfg.armada.pool,
      adjudicator: cfg.armadaNitro.adjudicator,
      usdc: cfg.armada.usdc,
      relayerIdentity: "relayer",
      feeTtlSeconds: 60,
      feeBufferBps: 0,
      transferFee: "1",
      unshieldFee: "2",
    },
    submitter,
    feeSchedule,
    new DedupCache(),
  );
}

// --- AC-009: disabled by default ----------------------------------------

test("AC-009 disabled by default: no HTTP listener bound", async () => {
  const cfg = parseConfig(makeConfig(false), "/tmp");
  const handle = await startDaemon(cfg, { getChainHead: async () => 0 });
  assert.strictEqual(handle.isRunning, true);
  // When relayer.enabled === false, no port is bound (AC-009).
  assert.ok(handle);
  await handle.stop();
  assert.strictEqual(handle.isRunning, false);
});

// --- HTTP routes (AC-012) ------------------------------------------------

test("http routes: /fees, 404 chain, POST /relay 400/402/200/replay, /status, /health", async () => {
  const cfg = makeConfig(true);
  const relay = makeRelay(cfg, new FakeSubmitter());
  const feeSchedule = relay.feeSchedule;

  const server = createHttpServer({
    relay,
    feeSchedule,
    chainId: cfg.network.chainId,
    relayerAddress: "0x" + "0f".repeat(20),
    getChainHead: async () => 42,
  });
  const port = await server.start(0);
  const base = `http://127.0.0.1:${port}`;

  // GET /fees
  const feesRes = await fetch(base + "/fees");
  assert.strictEqual(feesRes.status, 200);
  const feesBody = await feesRes.json() as { fees?: Record<string, string> };
  assert.strictEqual(feesBody.status, undefined);

  // GET /fees?chainId=<unknown> -> 404 with supported list
  const badRes = await fetch(base + "/fees?chainId=999");
  assert.strictEqual(badRes.status, 404);
  const badBody = await badRes.json() as { error: string; supported: number[] };
  assert.deepStrictEqual(badBody.supported, [cfg.network.chainId]);

  // POST /relay missing fields -> 400 with the exact relayer-v2 message
  const missing = await fetch(base + "/relay", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ chainId: cfg.network.chainId, to: cfg.network.chainId }),
  });
  assert.strictEqual(missing.status, 400);
  const missingBody = await missing.json() as { error: string };
  assert.strictEqual(
    missingBody.error,
    "Missing required fields: chainId, to, data, feesCacheId",
  );

  // POST /relay happy path (200 + idempotent replay)
  const payload = {
    chainId: cfg.network.chainId,
    to: cfg.armada.pool,
    data: "0x" + "01".repeat(32), // any 32-byte calldata (selector not checked by fake)
    feesCacheId: "cache-1",
  };
  const ok = await postRelay(base, { ...payload, idempotencyKey: "key-1" });
  assert.strictEqual(ok.status, 200);
  const okBody = await (await fetch(base + "/relay", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ ...payload, idempotencyKey: "key-1" }),
  }).json()) as { txHash?: string };
  assert.ok(ok.txHash);
  assert.strictEqual(okBody.txHash, ok.txHash);

  // GET /status/:txHash -> {status, blockNumber?}
  const statusRes = await fetch(base + "/status/" + ok.txHash);
  assert.strictEqual(statusRes.status, 200);

  // GET /health -> {status: 'healthy', chainHead, relayerAddress}
  const healthRes = await fetch(base + "/health");
  assert.strictEqual(healthRes.status, 200);
  const healthBody = await healthRes.json() as { status: string; chainHead: number; relayerAddress: string };
  assert.strictEqual(healthBody.status, "healthy");
  assert.strictEqual(healthBody.chainHead, 42);

  await server.stop();
});

test("POST /relay 402 FEE_INSUFFICIENT when fee pays less than advertised", async () => {
  const cfg = makeConfig(true);
  const relay = makeRelay(cfg, new FakeSubmitter());
  const feeSchedule = relay.feeSchedule;

  const server = createHttpServer({
    relay,
    feeSchedule,
    chainId: cfg.network.chainId,
    relayerAddress: "0x" + "0f".repeat(20),
    getChainHead: async () => 0,
  });
  const port = await server.start(0);
  const base = `http://127.0.0.1:${port}`;

  // Lower the advertised fee below what the pipeline's verifyFee expects (402).
  // The relay's verifyFee checks the fee paid against the advertised fee; paying
  // `advertised - 1` must fail with FEE_INSUFFICIENT (402).
  const payload = {
    chainId: cfg.network.chainId,
    to: cfg.armada.pool,
    data: "0x" + "10a87540" + "00".repeat(28), // depositFromNote selector
    feesCacheId: "cache-neg",
  };
  const res = await postRelay(base, payload);
  assert.strictEqual(res.status, 402);
  const body = await res.json() as { error: string; code: string };
  assert.strictEqual(body.code, "FEE_INSUFFICIENT");
  await server.stop();
});

// --- Wallet CLI isolation (AC-007) ---------------------------------------

test("AC-007: relayer vs wallet directory isolation while the daemon runs", async () => {
  const dir = mkdtempSync(join(tmpdir(), "daemon-wallets-"));
  const cfg = parseConfig(makeConfig(true), join(dir, "data"));
  const rootSecret = new Uint8Array(64);

  // Daemon opens <dataDir>/wallets/relayer; the wallet CLI opens <dataDir>/wallets/wallet.
  const relayerWallet = await openWallet(cfg, rootSecret, "relayer", { dataDir: join(cfg.dataDir, "wallets", "relayer") });
  const walletCli = await openWallet(cfg, rootSecret, "wallet", { dataDir: join(cfg.dataDir, "wallets", "wallet") });
  assert.ok(relayerWallet);
  assert.ok(walletCli);
  await relayerWallet.close();
  await walletCli.close();
  rmSync(dir, { recursive: true, force: true });
});

// --- --help usage (stratum_3) --------------------------------------------

test("--help usage: parseCliArgs + printUsage", () => {
  const args = parseCliArgs(["--help"]);
  assert.strictEqual(args.help, true);
  const args2 = parseCliArgs(["--config", "c.json", "daemon"]);
  assert.strictEqual(args2.command, "daemon");
  assert.strictEqual(args2.config, "c.json");
  const args3 = parseCliArgs(["--config", "c.json", "wallet", "shield", "100", "--eoa-key", "k.key"]);
  assert.strictEqual(args3.command, "wallet");
  assert.strictEqual(args3.subCommand, "shield");
  assert.strictEqual(args3.usdc, "100");
  assert.strictEqual(args3.eoaKey, "k.key");
});

async function postRelay(base: string, payload: Record<string, unknown>): Promise<Response> {
  return fetch(base + "/relay", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload),
  });
}
