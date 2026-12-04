// P1-05: generate a ClientConfig from an armada-nitro deployment manifest.
// Epic 6.3: --check-onboarding verifies invariants provenance, 6-hook agy plugin,
// and invariant-amendment-guard wiring.
// Usage:
//   node scripts/config-from-manifest.mjs <manifest> <out-file>
//     [--host] [--wallet-secret <file>] [--relayer-eoa-key <file>]
//     [--relayer-secret <file>] [--relayer-port <n>]
//     [--fees transfer=<raw>,unshield=<raw>] [--enable-relayer]
//   node scripts/config-from-manifest.mjs --check-onboarding [--repo <dir>]
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import {
  existsSync,
  readdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";

const EXPECTED_SOURCE_TARGET = "npm:@armada-client/core";
const REQUIRED_GUARD_EVENTS = [
  "SessionStart",
  "PreInvocation",
  "PreToolUse",
  "PostToolUse",
  "PostInvocation",
  "Stop",
];
const AMENDMENT_GUARD_ID = "invariant-amendment-guard";
const AMENDMENT_GUARD_SCRIPT = "scripts/gates/check_invariant_amendment.py";

// M1 (AC-036..AC-038 foundation): optional MetaLeX contract addresses. Only
// `cyberAgreementRegistry` has a known cross-network default — the same
// CREATE2 address on Ethereum mainnet and Sepolia; `roundManager`/
// `dealManager` have no such default (not yet deployed on every network) and
// are carried through only when the deployment manifest states them.
const ETHEREUM_MAINNET_CHAIN_ID = 1;
const ETHEREUM_SEPOLIA_CHAIN_ID = 11155111;
const METALEX_CYBER_AGREEMENT_REGISTRY_DEFAULT =
  "0xa9E808B8eCBB60Bb19abF026B5b863215BC4c134";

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

  const metalex = projectMetaLeX(manifest, net.chainId);
  if (metalex) config.metalex = metalex;

  return config;
}

/**
 * Project the manifest's optional `metalex` section (or, absent that, the
 * known Ethereum mainnet/Sepolia `cyberAgreementRegistry` default) into a
 * `MetaLeX` config section. Returns `null` when neither the manifest nor a
 * recognized network names any MetaLeX address — `config.metalex` itself
 * stays absent rather than carrying an empty object (mirrors `hubCustodian`:
 * "only carry it when present").
 */
function projectMetaLeX(manifest, chainId) {
  const manifestMetalex = manifest.metalex;
  if (manifestMetalex && manifestMetalex.cyberAgreementRegistry) {
    const metalex = { cyberAgreementRegistry: manifestMetalex.cyberAgreementRegistry };
    if (manifestMetalex.roundManager) metalex.roundManager = manifestMetalex.roundManager;
    if (manifestMetalex.dealManager) metalex.dealManager = manifestMetalex.dealManager;
    return metalex;
  }
  if (chainId === ETHEREUM_MAINNET_CHAIN_ID || chainId === ETHEREUM_SEPOLIA_CHAIN_ID) {
    return { cyberAgreementRegistry: METALEX_CYBER_AGREEMENT_REGISTRY_DEFAULT };
  }
  return null;
}

function readOptionalUtf8(filePath) {
  if (!existsSync(filePath) || !statSync(filePath).isFile()) {
    return null;
  }
  return readFileSync(filePath, "utf8");
}

function parseOptionalJsonObject(raw) {
  if (typeof raw !== "string" || raw.trim().length === 0) {
    return null;
  }
  try {
    const parsed = JSON.parse(raw);
    if (
      typeof parsed !== "object" ||
      parsed === null ||
      Array.isArray(parsed)
    ) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function verifyInvariantsProvenance(repoRoot) {
  const irRaw = readOptionalUtf8(
    join(repoRoot, ".exophial/invariants.ir.json"),
  );
  const genRaw = readOptionalUtf8(
    join(repoRoot, "packages/invariants/src/invariants_gen.ts"),
  );
  if (irRaw === null || genRaw === null) {
    return false;
  }
  const ir = parseOptionalJsonObject(irRaw);
  if (!ir || !Array.isArray(ir.records) || ir.records.length === 0) {
    return false;
  }
  const expectedSha = createHash("sha256").update(irRaw, "utf8").digest("hex");
  const header = genRaw.split(/\r?\n/).slice(0, 20).join("\n");
  const targetMatch = header.match(
    /source_target\s*[:=]\s*([A-Za-z0-9_.:/@-]+)/,
  );
  const shaMatch = header.match(
    /(?:provenance_sha256|ir_sha256)\s*[:=]\s*([0-9a-fA-F]{64})/,
  );
  if (!targetMatch || !shaMatch) {
    return false;
  }
  return (
    targetMatch[1] === EXPECTED_SOURCE_TARGET &&
    shaMatch[1].toLowerCase() === expectedSha
  );
}

function eventEntriesHaveCommands(entries) {
  if (!Array.isArray(entries) || entries.length === 0) {
    return false;
  }
  for (const entry of entries) {
    if (typeof entry !== "object" || entry === null) {
      return false;
    }
    const items = Array.isArray(entry.hooks) ? entry.hooks : [entry];
    if (items.length === 0) {
      return false;
    }
    for (const item of items) {
      if (
        typeof item !== "object" ||
        item === null ||
        typeof item.command !== "string" ||
        item.command.trim().length === 0
      ) {
        return false;
      }
    }
  }
  return true;
}

function preToolUseCoversWriteAndEdit(preToolEntries) {
  if (!Array.isArray(preToolEntries)) {
    return false;
  }
  for (const entry of preToolEntries) {
    if (typeof entry !== "object" || entry === null) {
      continue;
    }
    if (typeof entry.matcher !== "string" || entry.matcher.length === 0) {
      continue;
    }
    try {
      const re = new RegExp(`^(?:${entry.matcher})$`);
      if (re.test("write_file") && re.test("edit_file")) {
        return true;
      }
    } catch {
      continue;
    }
  }
  return false;
}

export function verifyAgyPlugin(repoRoot) {
  const pluginDir = join(repoRoot, ".agents/plugins/exophial");
  const hooksDoc = parseOptionalJsonObject(
    readOptionalUtf8(join(pluginDir, "hooks.json")),
  );
  if (!hooksDoc) {
    return false;
  }
  const guards = hooksDoc["exophial-guards"];
  if (typeof guards !== "object" || guards === null || Array.isArray(guards)) {
    return false;
  }
  for (const eventName of REQUIRED_GUARD_EVENTS) {
    if (!eventEntriesHaveCommands(guards[eventName])) {
      return false;
    }
  }
  if (!preToolUseCoversWriteAndEdit(guards.PreToolUse)) {
    return false;
  }

  const mcpDoc = parseOptionalJsonObject(
    readOptionalUtf8(join(pluginDir, "mcp_config.json")),
  );
  if (!mcpDoc || Object.keys(mcpDoc).length === 0) {
    return false;
  }

  const rulesText = readOptionalUtf8(join(pluginDir, "rules/AGENTS.md"));
  if (rulesText === null || rulesText.trim().length === 0) {
    return false;
  }

  const skillsDir = join(pluginDir, "skills");
  if (!existsSync(skillsDir) || !statSync(skillsDir).isDirectory()) {
    return false;
  }
  const skillEntries = readdirSync(skillsDir).filter((name) => {
    const p = join(skillsDir, name);
    return statSync(p).isDirectory() || name.endsWith(".md");
  });
  return skillEntries.length > 0;
}

function stripYamlComment(line) {
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (ch === quote && line[i - 1] !== "\\") {
        quote = null;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
    } else if (ch === "#" && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i);
    }
  }
  return line;
}

function unquoteYamlScalar(raw) {
  const trimmed = raw.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function precommitWiresAmendmentGuard(yamlText) {
  if (typeof yamlText !== "string" || yamlText.trim().length === 0) {
    return false;
  }
  let currentHook = null;
  let hookIndent = -1;
  const hooks = [];

  for (const rawLine of yamlText.split(/\r?\n/)) {
    const cleaned = stripYamlComment(rawLine);
    if (cleaned.trim().length === 0) {
      continue;
    }
    const indent = cleaned.search(/\S/);
    const dashMatch = cleaned.match(/^(\s*)-\s+(.*)$/);
    if (dashMatch) {
      if (currentHook) {
        hooks.push(currentHook);
        currentHook = null;
      }
      const rest = dashMatch[2];
      const kvMatch = rest.match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
      if (kvMatch && kvMatch[1] !== "repo") {
        hookIndent = dashMatch[1].length;
        currentHook = { id: "", entry: "" };
        if (kvMatch[1] === "id") {
          currentHook.id = unquoteYamlScalar(kvMatch[2]);
        } else if (kvMatch[1] === "entry") {
          currentHook.entry = unquoteYamlScalar(kvMatch[2]);
        }
      }
      continue;
    }
    if (currentHook) {
      if (indent <= hookIndent) {
        hooks.push(currentHook);
        currentHook = null;
      } else {
        const kvMatch = cleaned.trim().match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
        if (kvMatch) {
          if (kvMatch[1] === "id") {
            currentHook.id = unquoteYamlScalar(kvMatch[2]);
          } else if (kvMatch[1] === "entry") {
            currentHook.entry = unquoteYamlScalar(kvMatch[2]);
          }
        }
      }
    }
  }
  if (currentHook) {
    hooks.push(currentHook);
  }
  return hooks.some(
    (hook) =>
      hook.id === AMENDMENT_GUARD_ID &&
      hook.entry.includes(AMENDMENT_GUARD_SCRIPT),
  );
}

export function verifyAmendmentGuard(repoRoot) {
  const scriptText = readOptionalUtf8(join(repoRoot, AMENDMENT_GUARD_SCRIPT));
  if (scriptText === null || scriptText.trim().length === 0) {
    return false;
  }
  const precommitText = readOptionalUtf8(
    join(repoRoot, ".pre-commit-config.yaml"),
  );
  if (!precommitWiresAmendmentGuard(precommitText)) {
    return false;
  }
  const gatesDoc = readOptionalUtf8(join(repoRoot, "docs/the-gates.md"));
  if (gatesDoc === null || !gatesDoc.includes(AMENDMENT_GUARD_ID)) {
    return false;
  }
  return true;
}

export function checkOnboarding(repoRoot = process.cwd()) {
  const root = resolve(repoRoot);
  const invariants_provenance_ok = verifyInvariantsProvenance(root);
  const agy_plugin_present = verifyAgyPlugin(root);
  const amendment_guard_wired = verifyAmendmentGuard(root);
  const ok =
    invariants_provenance_ok && agy_plugin_present && amendment_guard_wired;
  return {
    ok,
    invariants_provenance_ok,
    agy_plugin_present,
    amendment_guard_wired,
  };
}

export function parseArgs(argv = process.argv) {
  const args = {
    checkOnboarding: false,
    repo: undefined,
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
  for (let i = 2; i < argv.length; i++) {
    const arg = argv[i];
    switch (arg) {
      case "--check-onboarding":
        args.checkOnboarding = true;
        break;
      case "--repo":
        args.repo = argv[++i];
        break;
      case "--host":
        args.host = true;
        break;
      case "--enable-relayer":
        args.enableRelayer = true;
        break;
      case "--wallet-secret":
        args.walletSecretFile = argv[++i];
        break;
      case "--relayer-eoa-key":
        args.relayerEoaKeyFile = argv[++i];
        break;
      case "--relayer-secret":
        args.relayerSecretFile = argv[++i];
        break;
      case "--relayer-port":
        args.relayerPort = parseInt(argv[++i], 10);
        break;
      case "--fees": {
        const v = argv[++i];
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
  if (args.checkOnboarding) {
    const result = checkOnboarding(args.repo ?? process.cwd());
    process.stdout.write(`${JSON.stringify(result)}\n`);
    process.exit(result.ok ? 0 : 1);
  }
  if (!args.manifest || !args.outFile) {
    process.stderr.write(
      "usage: node scripts/config-from-manifest.mjs <manifest> <out-file> [--host] [--wallet-secret <file>] [--relayer-eoa-key <file>] [--relayer-secret <file>] [--relayer-port <n>] [--fees transfer=<raw>,unshield=<raw>] [--enable-relayer] | --check-onboarding [--repo <dir>]\n",
    );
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
const isMain =
  argv1 !== "" && (url === "file://" + argv1 || url.endsWith(argv1));
if (isMain) {
  main().catch((e) => {
    process.stderr.write(`config-from-manifest: ${e.message}\n`);
    process.exit(1);
  });
}
