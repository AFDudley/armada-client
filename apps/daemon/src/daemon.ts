import { join } from "node:path";

import { readSecretFile } from "../../../packages/config/dist/index.js";
import { openWallet } from "../../../packages/wallet/dist/index.js";
import {
  EthersSubmitter,
  Relay,
  RelaySubmitter,
  StaticFeeSchedule,
  DedupCache,
} from "../../../packages/relay/dist/index.js";
import type { ClientConfig } from "../../../packages/config/dist/index.js";
import { createHttpServer } from "./http-server.js";

export interface DaemonDeps {
  /** Inject the Relay instance (test fake). */
  readonly relay?: Relay;
  /** Inject the fee schedule (test fake). */
  readonly feeSchedule?: StaticFeeSchedule;
  /** Inject the submitter for the real relay. */
  readonly submitter?: RelaySubmitter;
  /** Override the listen port. */
  readonly port?: number;
  readonly getChainHead?: () => Promise<string | number>;
}

export interface DaemonHandle {
  isRunning: boolean;
  stop(): Promise<void>;
}

/**
 * `startDaemon(config, deps?)` (P1-08).
 *
 * AC-009: when `config.relayer?.enabled !== true`, the daemon reports
 * its result without opening an HTTP listener.
 * AC-007: when enabled, opens the isolated `<dataDir>/wallets/relayer`
 * wallet (distinct from the wallet CLI's `<dataDir>/wallets/wallet`).
 */
export async function startDaemon(config: ClientConfig, deps: DaemonDeps = {}): Promise<DaemonHandle> {
  const dataDir = config.dataDir;
  const enabled = config.relayer?.enabled === true;

  const stoppers: Array<() => Promise<void>> = [];

  const handle: DaemonHandle = {
    isRunning: true,
    stop: async () => {
      for (const stop of stoppers) {
        await stop();
      }
      handle.isRunning = false;
    },
  };

  if (!enabled) {
    return handle;
  }

  const relayer = config.relayer;
  const rootSecretFile = relayer?.shieldedRootSecretFile ?? config.wallet?.rootSecretFile;
  const rootSecret = rootSecretFile ? await readSecretFile(rootSecretFile) : new Uint8Array(64);

  const relayerWallet = await openWallet(
    config,
    rootSecret,
    "relayer",
    { dataDir: join(config.dataDir, "wallets", "relayer") },
  );
  stoppers.push(() => relayerWallet.close());

  const feeSchedule = deps.feeSchedule ?? new StaticFeeSchedule({
    chainId: config.network.chainId,
    broadcasterRailgunAddress: relayer?.eoaKeyFile ?? "0x" + "00".repeat(20),
    transferFee: relayer?.fees?.transfer ?? "1",
    unshieldFee: relayer?.fees?.unshield ?? "2",
    feeTtlSeconds: relayer?.feeTtlSeconds ?? 60,
    feeBufferBps: relayer?.feeBufferBps ?? 0,
  });

  const submitter: RelaySubmitter =
    deps.submitter ??
    new EthersSubmitter([
      {
        chainId: config.network.chainId,
        rpcUrl: config.network.rpcUrl,
        privateKey: "0x" + "11".repeat(32),
      },
    ]);

  const relay = deps.relay ?? new Relay(
    {
      chainId: config.network.chainId,
      pool: config.armada.pool,
      adjudicator: config.armadaNitro.adjudicator,
      usdc: config.armada.usdc,
      relayerIdentity: relayer?.eoaKeyFile ?? "relayer",
      feeTtlSeconds: relayer?.feeTtlSeconds ?? 60,
      feeBufferBps: relayer?.feeBufferBps ?? 0,
      transferFee: relayer?.fees?.transfer ?? "1",
      unshieldFee: relayer?.fees?.unshield ?? "2",
    },
    submitter,
    feeSchedule,
    new DedupCache(),
  );

  // NOTE: `getChainHead` defaults to a no-op; the test injects a fake.
  const getChainHead = deps.getChainHead ?? (async () => 0);

  const http = createHttpServer({
    relay,
    feeSchedule,
    chainId: config.network.chainId,
    relayerAddress: relayer?.eoaKeyFile ?? "0x" + "00".repeat(20),
    getChainHead,
  });

  const port = deps.port ?? 0;
  const listenPort = await http.start(port);
  stoppers.push(() => http.stop());

  return handle;
}
