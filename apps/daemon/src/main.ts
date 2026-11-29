import { parseCliArgs, runCli } from "./cli.js";

/**
 * `armada-client` bin entrypoint (`dist/main.js`).
 * Parses CLI args and dispatches to the daemon or wallet command.
 */
export async function main(argv: readonly string[]): Promise<void> {
  const args = parseCliArgs(argv);
  await runCli(args);
}

const argv = process.argv.slice(2);
await main(argv);
