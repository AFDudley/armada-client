# Usage: node scripts/sync-abis.mjs <armada-nitro-root>
# Copies the `abi` arrays from armada-nitro's compiled ABI JSON into
# packages/contracts/abi/ and records provenance in SOURCE.json.
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

const root = process.argv[2];
if (!root) {
  process.stderr.write("usage: node scripts/sync-abis.mjs <armada-nitro-root>\n");
  process.exit(1);
}

function getCommit(dir) {
  const r = spawnSync("git", ["rev-parse", "HEAD"], { cwd: dir });
  if (r.status !== 0) {
    throw new Error("failed to read git HEAD of " + dir);
  }
  return r.stdout.toString().trim();
}

function readAbi(dir, file) {
  const p = join(dir, file);
  if (!existsSync(p)) throw new Error("missing " + p);
  const data = JSON.parse(readFileSync(p, "utf8"));
  if (!Array.isArray(data)) throw new Error("abi is not an array: " + p);
  return data;
}

// The compiled ABIs in armada-nitro live at out/<Contract>.sol/<Contract>.json.
function abiFor(root, contract) {
  const p = join(root, "out", `${contract}.sol`, `${contract}.json`);
  const data = JSON.parse(readFileSync(p, "utf8"));
  const abi = data.abi;
  if (!Array.isArray(abi)) throw new Error("abi is not an array in " + p);
  return abi;
}

const outDir = join(process.cwd(), "packages/contracts/abi");
writeFileSync(join(outDir, "ArmadaNitroAdjudicator.json"), JSON.stringify(abiFor(root, "ArmadaNitroAdjudicator"), null, 2) + "\n");
writeFileSync(join(outDir, "HubCustodian.json"), JSON.stringify(abiFor(root, "HubCustodian"), null, 2) + "\n");

const commit = getCommit(root);
writeFileSync(
  join(outDir, "SOURCE.json"),
  JSON.stringify({ repo: "AFDudley/armada-nitro", commit }, null, 2) + "\n"
);
console.log(`synced ABIs from ${root} @ ${commit}`);
