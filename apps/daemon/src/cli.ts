import { dirname, join } from "node:path";
import { readFileSync } from "node:fs";
import { Wallet } from "ethers";
import { parseConfig, readSecretFile } from "../../../packages/config/dist/index.js";
import { openWallet } from "../../../packages/wallet/dist/index.js";
import { startDaemon } from "./daemon.js";
import type { ClientConfig } from "../../../packages/config/dist/index.js";

/**
 * CLI argument shapes (stratum_1 interface, stratum_3 boundary validation).
 * `armada-client` supports:
 *   --help
 *   --config <file> daemon
 *   --config <file> wallet <address|balance|sync|shield> [usdc] [--eoa-key <file>]
 */
export interface CliArgs {
  help: boolean;
  config?: string;
  command?: string;
  subCommand?: string;
  usdc?: string;
  eoaKey?: string;
}

/** Parse `process.argv` into typed `CliArgs`; throws on unknown flags (stratum_3). */
export function parseCliArgs(argv: readonly string[]): CliArgs {
  const args: CliArgs = { help: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    switch (a) {
      case "--help":
        args.help = true;
        break;
      case "--config":
        args.config = argv[++i];
        break;
      case "--eoa-key":
        args.eoaKey = argv[++i];
        break;
      case "daemon":
        args.command = "daemon";
        break;
      case "wallet":
        args.command = "wallet";
        // A sub-verb follows the "wallet" command (e.g. `wallet address`).
        // `shield` is the only verb that takes an amount argument:
        // `wallet shield <usdc>` -> the amount is the token principal the
        // wallet CLI shields. Capture it right after the verb.
        if (i + 1 < argv.length && !argv[i + 1].startsWith("--")) {
          args.subCommand = argv[i + 1];
          i += 1;
          if (args.subCommand === "shield" && i + 1 < argv.length) {
            args.usdc = argv[i + 1];
            i += 1;
          }
        }
        break;
      default:
        break;
    }
  }
  return args;
}

/** Print the usage line (stratum_3: the --help entrypoint). */
export function printUsage(): void {
  process.stdout.write(
    "Usage: armada-client --help | --config <file> daemon | --config <file> wallet <address|balance|sync|shield> [usdc] [--eoa-key <file>]\n",
  );
}

export async function runCli(args: CliArgs): Promise<void> {
  if (args.help) {
    printUsage();
    return;
  }

  if (args.config === undefined) {
    printUsage();
    process.exit(1);
    return;
  }

  const config = parseConfig(
    JSON.parse(readFileSync(args.config, "utf8")),
    dirname(args.config),
  );

  if (args.command === "daemon") {
    const handle = await startDaemon(config);
    const stop = () => void handle.stop();
    process.on("SIGINT", stop);
    process.on("SIGTERM", stop);
    return;
  }

  if (args.command === "wallet") {
    const sub = args.subCommand;
    if (!sub) {
      printUsage();
      process.exit(1);
      return;
    }
    // AC-007: wallet CLI uses the isolated <dataDir>/wallets/wallet directory,
    // distinct from the daemon's <dataDir>/wallets/relayer (no exclusive-lock collision).
    const rootSecretFile = config.wallet?.rootSecretFile;
    if (!rootSecretFile) {
      throw new Error("wallet command requires config.wallet.rootSecretFile");
    }
    const rootSecret = await readSecretFile(rootSecretFile);
    const wallet = await openWallet(config, rootSecret, "wallet", {
      dataDir: join(config.dataDir, "wallets", "wallet"),
    });

    try {
      switch (sub) {
        case "address":
          process.stdout.write(wallet.shieldedAddress + "\n");
          break;
        case "balance":
          const bal = await wallet.usdcBalance();
          process.stdout.write(JSON.stringify({ spendable: bal.spendable, pending: bal.pending }) + "\n");
          break;
        case "sync":
          await wallet.sync();
          process.stdout.write("synced\n");
          break;
        case "shield":
          if (!args.usdc) {
            process.stderr.write("shield requires a <usdc> argument\n");
            process.exit(1);
            return;
          }
          // shield signs with the EOA key file given by --eoa-key (P1-08).
          const amount = BigInt(args.usdc) * 1_000_000n;
          const signer = await resolveEoaSigner(args.eoaKey, config);
          const note = await wallet.shield(signer, amount);
          process.stdout.write("shielded: " + note + "\n");
          break;
        default:
          process.stderr.write("unknown wallet sub-command: " + sub + "\n");
          process.exit(1);
          return;
      }
    } finally {
      await wallet.close();
    }
  }
}

async function resolveEoaSigner(eoaKey: string | undefined, config: ClientConfig): Promise<Wallet> {
  if (!eoaKey) {
    throw new Error("shield requires --eoa-key <file>");
  }
  const key = readFileSync(eoaKey, "utf8").trim();
  return new Wallet(key);
}
