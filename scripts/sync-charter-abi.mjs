#!/usr/bin/env node
// Deterministic Charter-ABI binding + topic0/selector generator (Ruling 2,
// `labbook/2026-12-09-charter-full-dsl-and-nitro-scope.md`): "Downstream
// Rust/TS AdjudicatorSol ABI bindings and event topic0s must be
// derived/checked directly from Charter's emitted ABI artifact (zero
// hand-transcribed selectors or layouts)." Reads the real compiled ABI JSON
// already vendored in `packages/contracts/abi/`, reconstructs every event's
// canonical Solidity signature (recursing through `components` for a
// `tuple`/`tuple[]`/`tuple[N]` type exactly like `crates/daemon/src/
// watcher.rs::abi_canonical_type` already does for its own PoolSol/
// AdjudicatorSol derivation) and function signature, and emits real
// `keccak256` topic0/selector constants into one generated Rust module and
// one generated TS module per contract — never a hand-pasted hex table.
//
// Usage:
//   node scripts/sync-charter-abi.mjs           # writes the generated files
//   node scripts/sync-charter-abi.mjs --check   # fails (exit 1) if the
//                                                # committed generated files
//                                                # would differ from a fresh
//                                                # regeneration — the CI/gate
//                                                # mode.
//
// Contracts covered: `PoolSol` and `HubCustodian` (the real Charter-emitted
// contracts this workspace drives today) plus `ArmadaNitroAdjudicator` — the
// SAME generator seam, so Wave 3's full-Nitro-parity `AdjudicatorSol` ABI
// swap regenerates automatically with zero hand-transcription the moment its
// `packages/contracts/abi/ArmadaNitroAdjudicator.json` is replaced; nothing
// about this script is specific to the current flat-event shape.
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { format as prettierFormat } from "prettier";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { keccak256, toUtf8Bytes } from "ethers";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const ABI_DIR = join(ROOT, "packages/contracts/abi");

// `{ abiFile, contractName }` — every generated identifier (Rust module
// name, TS export prefix) is derived from `contractName`, never hand
// re-typed, so a future contract addition is a one-line config change.
const CONTRACTS = [
  { abiFile: "PoolSol.json", contractName: "PoolSol" },
  { abiFile: "HubCustodianSol.json", contractName: "HubCustodian" },
  {
    abiFile: "ArmadaNitroAdjudicator.json",
    contractName: "ArmadaNitroAdjudicator",
  },
  { abiFile: "ConsensusAppSol.json", contractName: "ConsensusAppSol" },
];

const RUST_OUT = join(
  ROOT,
  "crates/armada-crypto/src/generated/charter_abi.rs",
);
const TS_OUT = join(ROOT, "packages/contracts/src/generated/charter-abi.ts");

/** Solidity ABI type -> canonical event/function-signature type text — the
 * SAME recursive `tuple`/`tuple[]`/`tuple[N]` expansion
 * `crates/daemon/src/watcher.rs::abi_canonical_type` implements in Rust,
 * reimplemented here (not shared across languages) so this generator has no
 * runtime dependency on the Rust crate it feeds. */
function canonicalType(input) {
  const { type, components } = input;
  if (type === "tuple" || type.startsWith("tuple[")) {
    const suffix = type.slice("tuple".length);
    const inner = (components ?? []).map(canonicalType).join(",");
    return `(${inner})${suffix}`;
  }
  return type;
}

function canonicalSignature(item) {
  const args = (item.inputs ?? []).map(canonicalType).join(",");
  return `${item.name}(${args})`;
}

function topic0(signature) {
  return keccak256(toUtf8Bytes(signature));
}

function selector(signature) {
  return topic0(signature).slice(0, 10);
}

/** Every event topic0 / function selector this ABI defines, each kept
 * alongside the canonical signature it was derived from (a doc comment in
 * both emitted languages, so a reviewer never has to trust the hex alone). */
function deriveBindings(abi) {
  const events = [];
  const functions = [];
  for (const item of abi) {
    if (item.type === "event") {
      const signature = canonicalSignature(item);
      events.push({ name: item.name, signature, topic0: topic0(signature) });
    } else if (item.type === "function") {
      const signature = canonicalSignature(item);
      functions.push({
        name: item.name,
        signature,
        selector: selector(signature),
      });
    }
  }
  events.sort((a, b) => a.name.localeCompare(b.name));
  functions.sort((a, b) => a.name.localeCompare(b.name));
  return { events, functions };
}

function screamingSnake(name) {
  return name
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .toUpperCase();
}

function rustBytesLiteral(hex) {
  const bytes = hex.slice(2).match(/.{2}/g) ?? [];
  return `[${bytes.map((b) => `0x${b}`).join(", ")}]`;
}

function renderRust(allBindings) {
  const lines = [];
  lines.push(
    "// AUTO-GENERATED by scripts/sync-charter-abi.mjs — DO NOT EDIT BY HAND.",
  );
  lines.push(
    "// Regenerate with `node scripts/sync-charter-abi.mjs`; a hand edit here is drift",
  );
  lines.push(
    "// `node scripts/sync-charter-abi.mjs --check` (the CI/gate invocation) will catch",
  );
  lines.push(
    "// on the next run. Every constant below is a real `keccak256` of the canonical",
  );
  lines.push(
    "// Solidity signature reconstructed from the compiled ABI JSON this workspace",
  );
  lines.push(
    "// vendors in `packages/contracts/abi/` (Ruling 2: zero hand-transcribed",
  );
  lines.push(
    "// selectors or layouts) — see each module's own doc comment for its source file.",
  );
  lines.push("#![allow(clippy::unreadable_literal)]");
  lines.push("");
  for (const { contractName, abiFile, events, functions } of allBindings) {
    const mod = screamingSnake(contractName).toLowerCase();
    lines.push(`/// Generated from \`packages/contracts/abi/${abiFile}\`.`);
    lines.push(`pub mod ${mod} {`);
    for (const e of events) {
      lines.push(`    /// \`${e.signature}\``);
      lines.push(
        `    pub const ${screamingSnake(e.name)}_TOPIC0: [u8; 32] = ${rustBytesLiteral(e.topic0)};`,
      );
    }
    for (const f of functions) {
      lines.push(`    /// \`${f.signature}\``);
      lines.push(
        `    pub const ${screamingSnake(f.name)}_SELECTOR: [u8; 4] = ${rustBytesLiteral(f.selector)};`,
      );
    }
    lines.push("}");
    lines.push("");
  }
  return lines.join("\n");
}

function renderTs(allBindings) {
  const lines = [];
  lines.push(
    "// AUTO-GENERATED by scripts/sync-charter-abi.mjs — DO NOT EDIT BY HAND.",
  );
  lines.push(
    "// Regenerate with `node scripts/sync-charter-abi.mjs`; a hand edit here is drift",
  );
  lines.push(
    "// `node scripts/sync-charter-abi.mjs --check` (the CI/gate invocation) will catch",
  );
  lines.push(
    "// on the next run. Every constant below is a real `keccak256` of the canonical",
  );
  lines.push(
    "// Solidity signature reconstructed from the compiled ABI JSON this workspace",
  );
  lines.push(
    "// vendors in `packages/contracts/abi/` (Ruling 2: zero hand-transcribed",
  );
  lines.push(
    "// selectors or layouts). Plain string-literal exports, no `node:fs` import —",
  );
  lines.push(
    "// Hermes/Metro-bundle-safe, unlike `./abi.ts`'s runtime JSON load.",
  );
  lines.push("");
  for (const { contractName, abiFile, events, functions } of allBindings) {
    lines.push(`// Generated from \`packages/contracts/abi/${abiFile}\`.`);
    for (const e of events) {
      lines.push(`/** \`${e.signature}\` */`);
      lines.push(
        `export const ${contractName}_${screamingSnake(e.name)}_TOPIC0: \`0x$\{string}\` = "${e.topic0}";`,
      );
    }
    for (const f of functions) {
      lines.push(`/** \`${f.signature}\` */`);
      lines.push(
        `export const ${contractName}_${screamingSnake(f.name)}_SELECTOR: \`0x$\{string}\` = "${f.selector}";`,
      );
    }
    lines.push("");
  }
  return lines.join("\n");
}

async function main() {
  const check = process.argv.includes("--check");

  const allBindings = CONTRACTS.map(({ abiFile, contractName }) => {
    const abi = JSON.parse(readFileSync(join(ABI_DIR, abiFile), "utf8"));
    const { events, functions } = deriveBindings(abi);
    return { contractName, abiFile, events, functions };
  });

  const rust = renderRust(allBindings);
  // `prettier`-formatted so this generator's own output is byte-identical
  // to what the repo's `prettier` pre-commit hook would otherwise rewrite
  // it to — `--check` must compare against the SAME bytes the hook leaves
  // committed, not the generator's raw (unformatted) template output.
  const ts = await prettierFormat(renderTs(allBindings), {
    parser: "typescript",
  });

  if (check) {
    let ok = true;
    for (const [path, expected] of [
      [RUST_OUT, rust],
      [TS_OUT, ts],
    ]) {
      let actual;
      try {
        actual = readFileSync(path, "utf8");
      } catch {
        actual = null;
      }
      if (actual !== expected) {
        ok = false;
        console.error(
          `sync-charter-abi --check: ${path} is stale or missing (run \`node scripts/sync-charter-abi.mjs\` to regenerate)`,
        );
      }
    }
    if (!ok) {
      process.exit(1);
    }
    console.log(
      "sync-charter-abi --check: ok (generated Rust/TS bindings match the compiled ABI)",
    );
    return;
  }

  for (const [path, content] of [
    [RUST_OUT, rust],
    [TS_OUT, ts],
  ]) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, content);
    console.log(`wrote ${path}`);
  }
}

await main();
