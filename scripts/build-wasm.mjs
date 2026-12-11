#!/usr/bin/env node
/**
 * W7: builds the real `armada-wasm` `cdylib` for `wasm32-unknown-unknown`
 * (`crates/armada-wasm` — the raw C-ABI compile of `armada-core-model`'s
 * `step` and `armada-crypto`'s backup/deposit-binding/hub-custodian
 * primitives, zero `wasm-bindgen`/`wasm-pack`), then stages the resulting
 * `.wasm` binary into `packages/wasm-core/dist/armada_wasm.wasm` alongside
 * a `.sha256` sidecar — the one real build step
 * `packages/wasm-core/test/wasm-core.test.ts` depends on before it can
 * `WebAssembly.instantiate` the real compiled module.
 *
 * `cargo build --target wasm32-unknown-unknown --release` is the only
 * subprocess this script runs — no `wasm-pack`, no `wasm-bindgen-cli`
 * (neither is installed on this host, and neither is needed: see
 * `crates/armada-wasm/Cargo.toml`'s comment for why).
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const CRATE_MANIFEST = join(REPO_ROOT, "crates/armada-wasm/Cargo.toml");
const WASM_TARGET = "wasm32-unknown-unknown";
const BUILT_WASM = join(
  REPO_ROOT,
  `target/${WASM_TARGET}/release/armada_wasm.wasm`,
);
const DIST_DIR = join(REPO_ROOT, "packages/wasm-core/dist");
const DIST_WASM = join(DIST_DIR, "armada_wasm.wasm");

function cargoBuild() {
  const result = spawnSync(
    "cargo",
    [
      "build",
      "--manifest-path",
      CRATE_MANIFEST,
      "--target",
      WASM_TARGET,
      "--release",
      "--offline",
    ],
    { cwd: REPO_ROOT, stdio: "inherit" },
  );
  if (result.status !== 0) {
    throw new Error(
      `cargo build --target ${WASM_TARGET} failed (exit ${result.status})`,
    );
  }
}

function stage() {
  if (!existsSync(BUILT_WASM)) {
    throw new Error(`expected build output missing: ${BUILT_WASM}`);
  }
  mkdirSync(DIST_DIR, { recursive: true });
  copyFileSync(BUILT_WASM, DIST_WASM);
  const bytes = readFileSync(DIST_WASM);
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  writeFileSync(`${DIST_WASM}.sha256`, `${sha256}  armada_wasm.wasm\n`);
  return { bytes: bytes.length, sha256 };
}

function main() {
  cargoBuild();
  const { bytes, sha256 } = stage();
  console.log(`wasm-core: staged ${DIST_WASM}`);
  console.log(`  size:   ${bytes} bytes`);
  console.log(`  sha256: ${sha256}`);
}

main();
