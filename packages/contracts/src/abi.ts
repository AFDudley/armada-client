import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join, dirname } from "node:path";

function abiPath(name: string): string {
  const base = dirname(fileURLToPath(import.meta.url));
  // dist/index.js and src/index.ts both sit one level below the package root,
  // so `../abi/<name>.json` resolves to packages/contracts/abi in either case.
  return join(base, "..", "abi", `${name}.json`);
}

function loadAbi(name: string): readonly object[] {
  return JSON.parse(readFileSync(abiPath(name), "utf8")) as readonly object[];
}

/** Exported ABI for ArmadaNitroAdjudicator (from armada-nitro, see abi/SOURCE.json). */
export const adjudicatorAbi = loadAbi("ArmadaNitroAdjudicator");
/** Exported ABI for HubCustodian (from armada-nitro). */
export const custodianAbi = loadAbi("HubCustodian");
