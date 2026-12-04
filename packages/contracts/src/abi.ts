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

interface ForgeArtifact {
  readonly bytecode: { readonly object: string };
}

function loadForgeArtifactBytecode(name: string): `0x${string}` {
  const artifact = JSON.parse(readFileSync(abiPath(name), "utf8")) as ForgeArtifact;
  return artifact.bytecode.object as `0x${string}`;
}

/** HubCustodian creation bytecode (from abi/HubCustodian.artifact.json's `bytecode.object`, a real `forge build` artifact). */
export const hubCustodianBytecode: `0x${string}` = loadForgeArtifactBytecode("HubCustodian.artifact");
