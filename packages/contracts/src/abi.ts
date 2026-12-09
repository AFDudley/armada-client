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
/** Exported ABI for HubCustodian (the real Charter-emitted HubCustodianSol, from armada-laconic-mono — see abi/CLAUDE.md). */
export const custodianAbi = loadAbi("HubCustodianSol");

interface LinkReferenceSpot {
  readonly start: number;
  readonly length: number;
}

interface ForgeArtifactWithLinks {
  readonly bytecode: {
    readonly object: string;
    readonly linkReferences: Readonly<
      Record<string, Readonly<Record<string, readonly LinkReferenceSpot[]>>>
    >;
  };
}

function loadForgeArtifactBytecode(name: string): `0x${string}` {
  const artifact = JSON.parse(
    readFileSync(abiPath(name), "utf8"),
  ) as ForgeArtifactWithLinks;
  return artifact.bytecode.object as `0x${string}`;
}

function loadForgeArtifactLinkReferences(
  name: string,
): ForgeArtifactWithLinks["bytecode"]["linkReferences"] {
  const artifact = JSON.parse(
    readFileSync(abiPath(name), "utf8"),
  ) as ForgeArtifactWithLinks;
  return artifact.bytecode.linkReferences;
}

/**
 * HubCustodian creation bytecode (from abi/HubCustodian.artifact.json's `bytecode.object`, the
 * real Charter-emitted, Blanc-verified `HubCustodianSol`). UNLINKED: `execute`'s FROST check is
 * an externally-linked `library FROST` (public visibility -> DELEGATECALL, not inlined), so this
 * carries solc's unresolved `__$<hash>$__` placeholder(s) -- NOT valid hex, never deployable
 * as-is. Always deploy through `linkHubCustodianBytecode` below, never this constant directly.
 */
export const hubCustodianBytecode: `0x${string}` = loadForgeArtifactBytecode(
  "HubCustodian.artifact",
);
const HUB_CUSTODIAN_LINK_REFERENCES = loadForgeArtifactLinkReferences(
  "HubCustodian.artifact",
);

/**
 * `FROSTExternal`'s deployable library creation bytecode (from
 * abi/FROSTExternal.artifact.json's `bytecode.object`) -- the externally-linked `FROST` verifier
 * `linkHubCustodianBytecode` below links into `hubCustodianBytecode`. No constructor args (a
 * plain library deployment).
 */
export const frostExternalBytecode: `0x${string}` = loadForgeArtifactBytecode(
  "FROSTExternal.artifact",
);

/**
 * Splices `frostExternalAddress`'s 20 bytes into every `library FROST` placeholder in
 * `hubCustodianBytecode`, returning bytecode ready to deploy. Mirrors
 * `armada_crypto::hub_custodian::link_library` (Rust) byte-for-byte: a pure string splice, no
 * I/O. Deploy `frostExternalBytecode` first (its returned `contractAddress` is
 * `frostExternalAddress` here), exactly like
 * `HubCustodianRpcClient::deploy_hub_custodian` (`crates/daemon/src/hub_custodian_rpc.rs`) does.
 */
export function linkHubCustodianBytecode(
  frostExternalAddress: `0x${string}`,
): `0x${string}` {
  const addrHex = frostExternalAddress.toLowerCase().replace(/^0x/, "");
  if (addrHex.length !== 40) {
    throw new Error(
      `linkHubCustodianBytecode: expected a 20-byte address, got ${frostExternalAddress}`,
    );
  }
  const chars = hubCustodianBytecode.slice(2).split("");
  for (const libs of Object.values(HUB_CUSTODIAN_LINK_REFERENCES)) {
    for (const spots of Object.values(libs)) {
      for (const spot of spots) {
        const startChar = spot.start * 2;
        const lengthChar = spot.length * 2;
        chars.splice(startChar, lengthChar, ...addrHex.split(""));
      }
    }
  }
  return `0x${chars.join("")}` as `0x${string}`;
}
