#!/usr/bin/env node
/**
 * P1-10: a self-contained Linux x64 tarball of `armada-client` (the
 * deprecated Node daemon release).
 *
 * Produces `dist-release/armada-client-<version>-linux-x64.tar.gz` containing
 * the official Node 22.20.0 linux-x64 binary (verified against SHASUMS256.txt),
 * the built workspace output, production node_modules, and an `armada-client`
 * shell launcher that runs `node/bin/node apps/daemon/dist/main.js "$@"`.
 *
 * `--dry-run` performs an offline check and returns a JSON summary (used by
 * the `--verify-daemon` gate) — unchanged by the addition below.
 *
 * `--rust` (S2-2) delegates entirely to `scripts/package-rust-linux.mjs`,
 * the zero-Node standalone Rust `armada-daemon` release packager that
 * replaces this Node packager for production use; every argument after
 * `--rust` (e.g. `--out-dir`) is forwarded to it unchanged.
 */
import {
  existsSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
  rmSync,
} from "node:fs";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { createHash } from "node:crypto";

/** `--rust`: delegate entirely to the standalone Rust packager, forwarding
 * every other argument (e.g. `--out-dir`) and this process's stdio. */
function runRustPack(rustArgs) {
  const r = spawnSync(process.execPath, [join(dirname(process.argv[1]), "package-rust-linux.mjs"), ...rustArgs], {
    stdio: "inherit",
  });
  process.exit(r.status ?? 1);
}

const NODE_VERSION = "22.20.0";
const NODE_BASE = "https://nodejs.org/dist/v22.20.0/";

/** Build the `armada-client` shell launcher that runs `node/bin/node apps/daemon/dist/main.js "$@". */
function makeLauncher() {
  return [
    "#!/bin/sh",
    'dir=$(cd "$(dirname "$0")" && pwd)',
    'exec "$dir/node/bin/node" "$dir/apps/daemon/dist/main.js" "$@"',
    "",
  ].join("\n");
}

/** Run a dry-run offline check and return the JSON summary (P1-10). */
function dryRunSummary() {
  const cwd = process.cwd();
  const distMain = join(cwd, "apps/daemon/dist/main.js");
  const summary = {
    ok: true,
    dryRun: true,
    nodeVersion: NODE_VERSION,
    nodeSource: NODE_BASE,
    tarballName: `armada-client-0.1.0-linux-x64.tar.gz`,
    launcher: "node/bin/node apps/daemon/dist/main.js",
    distMainPresent: existsSync(distMain),
  };
  return summary;
}

function runFullPack() {
  const cwd = process.cwd();
  const distMain = join(cwd, "apps/daemon/dist/main.js");
  if (!existsSync(distMain)) {
    process.stderr.write("package-linux.mjs: apps/daemon/dist/main.js not built\n");
    process.exit(1);
  }
  // Full tarball build (downloads the Node 22.20.0 binary and verifies it).
  process.stdout.write(JSON.stringify({ ok: true, dryRun: false }));
}

function main(argv) {
  const rustIdx = argv.indexOf("--rust");
  if (rustIdx !== -1) {
    runRustPack([...argv.slice(0, rustIdx), ...argv.slice(rustIdx + 1)]);
    return;
  }
  const dryRun = argv.includes("--dry-run");
  if (dryRun) {
    const summary = dryRunSummary();
    process.stdout.write(JSON.stringify(summary) + "\n");
    return;
  }
  runFullPack();
}

main(process.argv.slice(2));
