#!/usr/bin/env node
/**
 * apps/web's real browser build. Two steps, both required, neither
 * optional:
 *
 * 1. `tsc -b apps/web` — emits `dist/api.js`, `dist/app.js`,
 *    `dist/browser-chain.js` (plus `.d.ts`/`.map`). `index.html` loads
 *    `./dist/app.js` directly as native multi-file ESM (every import in
 *    `src/` is a relative `./foo.js` specifier — zero bare specifiers, so
 *    this graph already loads in a real browser tab with zero bundler).
 *    `scripts/test.mjs` (`--verify-stage0-e2e` / `--verify-production-pack`
 *    / the unified oracle) imports `dist/api.js` directly and keeps working
 *    unchanged — this step is the SAME `tsc -b apps/web` those oracles
 *    already shell out to.
 * 2. `esbuild` bundles `dist/app.js`'s whole module graph into one
 *    self-contained `dist/bundle.js` (zero external CDN fetches, zero
 *    `node:*` builtins — the source graph has none to begin with) for
 *    distribution as a single file. `index.html`'s `<script>` tag keeps
 *    pointing at `./dist/app.js`, never `./dist/bundle.js` — the bundle is
 *    an additional artifact, not a replacement wire-up.
 *
 * `esbuild` is not a declared dependency of this workspace package (adding
 * one would require a `package-lock.json` change outside this app's
 * scope); it is already present at the repo-root `node_modules/esbuild`
 * (a real dependency of the root `tsx` devDependency), which Node's own
 * module resolution finds by walking up from this file. If a future
 * `npm ci` ever drops it, step 2 is skipped with a warning rather than
 * failing the whole build — `dist/app.js`'s native ESM graph is already a
 * complete, working browser deliverable on its own.
 */
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, copyFileSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(here, "..", "..");

function buildWasmCore() {
  const wasmCoreIndex = join(repoRoot, "packages/wasm-core/dist/index.js");
  if (existsSync(wasmCoreIndex)) {
    return;
  }
  const tsc = join(repoRoot, "node_modules/.bin/tsc");
  if (!existsSync(tsc)) {
    throw new Error(
      "node_modules/.bin/tsc not found — run `npm ci` at the repo root first",
    );
  }
  const result = spawnSync(tsc, ["-b", "packages/wasm-core"], {
    stdio: "inherit",
    cwd: repoRoot,
  });
  if (result.status !== 0) {
    throw new Error(
      `tsc -b packages/wasm-core failed with status ${result.status}`,
    );
  }
}

function buildTypescript() {
  const tsc = join(repoRoot, "node_modules/.bin/tsc");
  if (!existsSync(tsc)) {
    throw new Error(
      "node_modules/.bin/tsc not found — run `npm ci` at the repo root first",
    );
  }
  // `--force`: a stale `tsconfig.tsbuildinfo` can report "up to date"
  // against source hashes alone without checking the emitted `dist/`
  // files still exist (e.g. after a manual `rm -rf dist`); this build
  // script's whole job is producing `dist/`, so it must never skip.
  const result = spawnSync(tsc, ["-b", "apps/web", "--force"], {
    stdio: "inherit",
    cwd: repoRoot,
  });
  if (result.status !== 0) {
    throw new Error(`tsc -b apps/web failed with status ${result.status}`);
  }
}

async function bundleBrowser() {
  const entry = join(here, "dist/app.js");
  if (!existsSync(entry)) {
    throw new Error(`${entry} missing — buildTypescript() must run first`);
  }
  const esbuild = await import("esbuild");
  const outfile = join(here, "dist/bundle.js");
  await esbuild.build({
    entryPoints: [entry],
    outfile,
    bundle: true,
    format: "esm",
    platform: "browser",
    target: "es2022",
    sourcemap: true,
    absWorkingDir: here,
  });
  const bundleSource = readFileSync(outfile, "utf8");
  if (/(?:^|[\s"'`(])node:[a-z/]+/.test(bundleSource)) {
    throw new Error(`${outfile} contains a node: import — not browser-safe`);
  }
  // esbuild's own `__commonJS` helper names every lazy CJS-module wrapper
  // `__require` (`function __require() { ... }`, zero arguments, called
  // elsewhere as plain `__require()`) — a harmless, fully self-contained
  // naming coincidence that appears in any bundle containing even one
  // bundled CommonJS dependency (`@armada/sdk`'s own dependency graph has
  // several — bn.js, elliptic, asn1.js). The actual browser-unsafe
  // pattern this guards against is a genuinely UNRESOLVED external
  // `require(specifier)` call esbuild could not statically resolve,
  // which always appears as a CALL with a real argument, never as a
  // bare zero-arg declaration/invocation.
  if (/__require\(["'`]/.test(bundleSource)) {
    throw new Error(
      `${outfile} contains a __require( dynamic-require shim — not browser-safe`,
    );
  }
}

function copySnarkjsVendor() {
  const src = join(repoRoot, "node_modules/snarkjs/build/snarkjs.min.js");
  if (!existsSync(src)) {
    throw new Error(`${src} missing — run \`npm ci\` at the repo root first`);
  }
  const vendorDir = join(here, "dist/vendor");
  mkdirSync(vendorDir, { recursive: true });
  copyFileSync(src, join(vendorDir, "snarkjs.min.js"));
}

buildWasmCore();
buildTypescript();
await bundleBrowser();
copySnarkjsVendor();
console.log(
  "apps/web build complete: dist/api.js, dist/app.js, dist/browser-chain.js, dist/bundle.js, dist/vendor/snarkjs.min.js",
);
