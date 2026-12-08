// Usage: node scripts/sync-abis.mjs <armada-nitro-root>
// Copies the `abi` array from armada-nitro's compiled ArmadaNitroAdjudicator ABI JSON into
// packages/contracts/abi/ and records provenance in SOURCE.json.
//
// Does NOT cover HubCustodian: that artifact is the real Charter-emitted HubCustodianSol from
// AFDudley/armada-laconic-mono, linked against AFDudley/armada-nitro's FROSTExternal.sol — a
// two-repo, link-aware build this single-repo ABI-array copier cannot express. See
// packages/contracts/abi/CLAUDE.md and HubCustodian.artifact.json's own `"source"` field.
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

const root = process.argv[2];
if (!root) {
  process.stderr.write(
    "usage: node scripts/sync-abis.mjs <armada-nitro-root>\n",
  );
  process.exit(1);
}

function getCommit(dir) {
  const r = spawnSync("git", ["rev-parse", "HEAD"], { cwd: dir });
  if (r.status !== 0) {
    throw new Error("failed to read git HEAD of " + dir);
  }
  return r.stdout.toString().trim();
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
writeFileSync(
  join(outDir, "ArmadaNitroAdjudicator.json"),
  JSON.stringify(abiFor(root, "ArmadaNitroAdjudicator"), null, 2) + "\n",
);

const commit = getCommit(root);
writeFileSync(
  join(outDir, "SOURCE.json"),
  JSON.stringify({ repo: "AFDudley/armada-nitro", commit }, null, 2) + "\n",
);
console.log(`synced ABIs from ${root} @ ${commit}`);
