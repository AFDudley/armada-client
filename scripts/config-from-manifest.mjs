// P1-05: generate a ClientConfig from an armada-nitro deployment manifest.
// Usage:
//   node scripts/config-from-manifest.mjs <manifest> <out-file>
//     [--host] [--wallet-secret <file>] [--relayer-eoa-key <file>]
//     [--relayer-secret <file>] [--relayer-port <n>]
//     [--fees transfer=<raw>,unshield=<raw>] [--enable-relayer]
import { readFileSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";

/**
 * Project a manifest into a ClientConfig. Only `network`, `armada` and
 * `armadaNitro` are carried over; manifest-only `assets` and `testAccounts`
 * are dropped so parseConfig's strict unknown-key check passes.
 */
export function projectManifest(
  manifest,
  {
    host = false,
    walletSecretFile,
    relayerEoaKeyFile,
    relayerSecretFile,
    relayerPort,
    fees,
    enableRelayer = false,
  } = {},
) {
  const net = manifest.network;
  const rpcUrl = host ? net.hostRpcUrl : net.rpcUrl;

  const config = {
    network: {
      name: net.name,
      chainId: net.chainId,
      rpcUrl,
    },
    armada: {
      pool: manifest.armada.pool,
      usdc: manifest.armada.usdc,
      deployBlock: manifest.armada.deployBlock,
      artifactsBaseUrl: manifest.armada.artifactsBaseUrl,
    },
    dataDir: "data",
  };
  config.armadaNitro = {
    adjudicator: manifest.armadaNitro.adjudicator,
    consensusApp: manifest.armadaNitro.consensusApp,
  };
  // `hubCustodian` is optional in the config; only carry it when present.
  if (manifest.armadaNitro.hubCustodian) {
    config.armadaNitro.hubCustodian = manifest.armadaNitro.hubCustodian;
  }

  if (walletSecretFile) {
    config.wallet = { rootSecretFile: walletSecretFile };
  }

  const relayer = { enabled: !!enableRelayer };
  if (relayer.enabled) {
    relayer.listen = { host: "127.0.1", port: relayerPort };
    relayer.eoaKeyFile = relayerEoaKeyFile;
    relayer.shieldedRootSecretFile = relayerSecretFile;
    relayer.feeTtlSeconds = 86400;
    relayer.feeBufferBps = 50;
    relayer.fees = { transfer: fees.transfer, unshield: fees.unshield };
  }
  config.relayer = relayer;
  return config;
}

export function parseArgs() {
  const args = {
    manifest: undefined,
    outFile: undefined,
    host: false,
    walletSecretFile: undefined,
    relayerEoaKeyFile: undefined,
    relayerSecretFile: undefined,
    relayerPort: 8600,
    fees: { transfer: "5000", unshield: "5000" },
    enableRelayer: false,
  };
  const positions = [];
  const a = process.argv;
  for (let i = 2; i < a.length; i++) {
    const arg = a[i];
    switch (arg) {
      case "--host":
        args.host = true;
        break;
      case "--enable-relayer":
        args.enableRelayer = true;        break;
      case "--wallet-secret":
        args.walletSecretFile = a[++i];
        break;
      case "--relayer-eoa-key":
        args.relayerEoaKeyFile = a[++i];
        break;
      case "--relayer-secret":
        args.relayerSecretFile = a[++i];
        break;
      case "--relayer-port":
        args.relayerPort = parseInt(a[++i], 10);
        break;
      case "--fees": {
        const v = a[++i];
        if (v) {
          for (const pair of v.split(",")) {
            const [k, val] = pair.split("=");
            if (k === "transfer") args.fees.transfer = val;
            if (k === "unshield") args.fees.unshield = val;
          }
        }
        break;
      }
      default:
        positions.push(arg);
    }
  }
  args.manifest = positions[0];
  args.outFile = positions[1];
  return args;
}

export async function main() {
  const args = parseArgs();
  if (!args.manifest || !args.outFile) {
    process.stderr.write("usage: node scripts/config-from-manifest.mjs <manifest> <out-file> [--host] [--wallet-secret <file>] [--relayer-eoa-key <file>] [--relayer-secret <file>] [--relayer-port <n>] [--fees transfer=<raw>,unshield=<raw>] [--enable-relayer]\n");
    process.exit(1);
  }
  const manifestPath = resolve(args.manifest);
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  const config = projectManifest(manifest, {
    host: args.host,
    walletSecretFile: args.walletSecretFile,
    relayerEoaKeyFile: args.relayerEoaKeyFile,
    relayerSecretFile: args.relayerSecretFile,
    relayerPort: args.relayerPort,
    fees: args.fees,
    enableRelayer: args.enableRelayer,
  });

  // Ensure the config package is built before importing it.
  ensureBuilt();
  const { parseConfig } = await import("../packages/config/dist/index.js");
  const baseDir = dirname(resolve(args.outFile));
  parseConfig(config, baseDir); // validate before writing
  writeFileSync(args.outFile, JSON.stringify(config, null, 2) + "\n");
  process.stdout.write(`wrote ${args.outFile}\n`);
}

function ensureBuilt() {
  // Prefer the locally-installed TypeScript compiler so no network fetch.
  const tsc = resolve(process.cwd(), "node_modules/.bin/tsc");
  const r = spawnSync(tsc, ["-b", "packages/config"], { stdio: "ignore" });
  return r.status === 0;
}

// Run main when invoked directly (not when imported by test.mjs).
const url = import.meta.url;
const argv1 = process.argv[1] ?? "";
const isMain = argv1 !== "" && (url === "file://" + argv1 || url.endsWith(argv1));
if (isMain) {
  main().catch((e) => {
    process.stderr.write(`config-from-manifest: ${e.message}\n`);
    process.exit(1);
  });
}
