// Stage 2 (S2-1) standalone mobile verification oracle (pebble arc-12a).
//
// Builds `packages/ui`, `packages/custody` (MpcQuorumCustody), `apps/consumer`,
// and `apps/institutional` via `tsc -b`; runs every package's `node:test`
// suite; validates each mobile app's `app.json` manifest
// (`android.allowBackup === false`, zero `nodejs-mobile` reference); scans
// every new package/app's runtime `src/` for a banned `node:*` import; and
// validates the Maestro e2e flow specs' structure and required flow content.
//
// Prints one flat JSON object to stdout and exits 0 only when every check
// passed — this script never fails open: a step it could not run (a missing
// `tsc`, an unreadable file) counts as that step's check failing, never as
// `true` by default.

import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

const ROOT = process.cwd();

// --- Small helpers -----------------------------------------------------------

function tscPath() {
  return join(ROOT, "node_modules/.bin/tsc");
}

function tsxPath() {
  return join(ROOT, "node_modules/.bin/tsx");
}

/**
 * Runs `tsc -b <projectPath>`; `false` (never throws) on a missing
 * toolchain or a non-zero exit. Output is captured and surfaced on stderr
 * only — this script's stdout carries exactly one line, the final JSON
 * report, never interleaved build/test noise.
 */
function buildProject(projectPath) {
  const tsc = tscPath();
  if (!existsSync(tsc)) return false;
  const r = spawnSync(tsc, ["-b", projectPath], { cwd: ROOT, stdio: ["ignore", "pipe", "pipe"], encoding: "utf8" });
  if (r.status !== 0) {
    process.stderr.write(`[verify-mobile] tsc -b ${projectPath} failed:\n${r.stdout}${r.stderr}\n`);
  }
  return r.status === 0;
}

/**
 * Runs every `.test.ts` file directly under `testDir` via the `node:test`
 * runner; `false` if any file fails, is missing, or the toolchain is
 * absent. Output is captured and surfaced on stderr only (see `buildProject`).
 *
 * Excludes `verify-mobile-oracle-forward.test.ts`: that file exists only to
 * be picked up by `scripts/test.mjs`'s OWN default test sweep (the
 * `scripts/test.mjs verify-mobile` acceptance command — see its header
 * comment), where it spawns this very script as a child process. Running
 * it here too — inside this script's own `packages/custody/test` sweep —
 * would spawn `verify-mobile.mjs` from inside `verify-mobile.mjs`,
 * recursively, without end.
 */
function runTests(testDir) {
  const tsx = tsxPath();
  if (!existsSync(tsx)) return false;
  const dir = join(ROOT, testDir);
  if (!existsSync(dir)) return false;
  const files = readdirSync(dir)
    .filter((f) => f.endsWith(".test.ts") && f !== "verify-mobile-oracle-forward.test.ts")
    .map((f) => join(dir, f));
  if (files.length === 0) return false;
  const r = spawnSync(tsx, ["--test", ...files], { cwd: ROOT, stdio: ["ignore", "pipe", "pipe"], encoding: "utf8" });
  if (r.status !== 0) {
    process.stderr.write(`[verify-mobile] tests in ${testDir} failed:\n${r.stdout}${r.stderr}\n`);
  }
  return r.status === 0;
}

/** Recursively lists every `.ts` file under `dir` (relative to repo root); `[]` if `dir` does not exist. */
function listTsFiles(dir) {
  const abs = join(ROOT, dir);
  if (!existsSync(abs)) return [];
  const out = [];
  const stack = [abs];
  while (stack.length > 0) {
    const current = stack.pop();
    for (const entry of readdirSync(current)) {
      const full = join(current, entry);
      const st = statSync(full);
      if (st.isDirectory()) stack.push(full);
      else if (entry.endsWith(".ts")) out.push(full);
    }
  }
  return out;
}

const NODE_IMPORT_PATTERN = /(?:from\s+|require\()\s*["']node:[a-z0-9/_-]+["']/i;

/** `true` iff zero files under `srcDir` import a `node:*` builtin (a missing `srcDir` is a check failure, not a pass). */
function zeroNodeImports(srcDir) {
  const files = listTsFiles(srcDir);
  if (files.length === 0) return false;
  return files.every((f) => !NODE_IMPORT_PATTERN.test(readFileSync(f, "utf8")));
}

/** Parses `path` as JSON; `undefined` (never throws) on a missing file or invalid JSON. */
function readJson(path) {
  const abs = join(ROOT, path);
  if (!existsSync(abs)) return undefined;
  try {
    return JSON.parse(readFileSync(abs, "utf8"));
  } catch {
    return undefined;
  }
}

/** `true` iff `appJsonPath` sets `expo.android.allowBackup === false` and neither it nor `packageJsonPath` mentions `nodejs-mobile`. */
function validateMobileManifest(appJsonPath, packageJsonPath) {
  const appJson = readJson(appJsonPath);
  if (!appJson || appJson.expo?.android?.allowBackup !== false) return false;
  const appJsonText = readFileSync(join(ROOT, appJsonPath), "utf8");
  if (/nodejs-mobile/i.test(appJsonText)) return false;
  const packageJson = readJson(packageJsonPath);
  if (!packageJson) return false;
  const packageJsonText = readFileSync(join(ROOT, packageJsonPath), "utf8");
  if (/nodejs-mobile/i.test(packageJsonText)) return false;
  return true;
}

// --- Maestro YAML structural validation (no external YAML dependency) -------
//
// Maestro flow files are a two-document YAML stream: a header mapping
// (`appId: ...`) followed by `---` and a top-level sequence of step mappings
// (`- stepName: ...` / `- stepName:\n    key: value`). This checks that
// shape plus the specific flow content this pebble names, without parsing
// full YAML (no new npm dependency is introduced for one hand-rolled,
// narrowly-scoped structural check).

function validateMaestroFlow(path, requiredSubstrings) {
  const abs = join(ROOT, path);
  if (!existsSync(abs)) return false;
  const text = readFileSync(abs, "utf8");
  const lines = text.split("\n");

  const appIdLine = lines.find((l) => /^appId:\s*\S+/.test(l));
  if (!appIdLine) return false;

  const separatorIndex = lines.findIndex((l) => l.trim() === "---");
  if (separatorIndex < 0) return false;

  const stepLines = lines.slice(separatorIndex + 1).filter((l) => l.trim().length > 0 && !l.trim().startsWith("#"));
  if (stepLines.length === 0) return false;
  // Every step (pre-comment) line in the top-level sequence starts a list item.
  const topLevelSteps = stepLines.filter((l) => /^- /.test(l));
  if (topLevelSteps.length === 0) return false;

  return requiredSubstrings.every((needle) => text.includes(needle));
}

// --- Per-area checks ----------------------------------------------------------

function checkUiShared() {
  const built = buildProject("packages/ui");
  const tested = runTests("packages/ui/test");
  const noNodeImports = zeroNodeImports("packages/ui/src");
  return built && tested && noNodeImports;
}

function checkMpcQuorumCustody() {
  const built = buildProject("packages/custody");
  const testedMpc = runTests("packages/custody/test");
  return built && testedMpc && existsSync(join(ROOT, "packages/custody/src/mpc-quorum.ts"));
}

function checkConsumerApp() {
  const built = buildProject("apps/consumer");
  const tested = runTests("apps/consumer/test");
  const noNodeImports = zeroNodeImports("apps/consumer/src");
  const manifestOk = validateMobileManifest("apps/consumer/app.json", "apps/consumer/package.json");
  return built && tested && noNodeImports && manifestOk;
}

function checkInstitutionalApp() {
  const built = buildProject("apps/institutional");
  const tested = runTests("apps/institutional/test");
  const noNodeImports = zeroNodeImports("apps/institutional/src");
  const manifestOk = validateMobileManifest("apps/institutional/app.json", "apps/institutional/package.json");
  return built && tested && noNodeImports && manifestOk;
}

function checkMaestroFlows() {
  const consumerOk = validateMaestroFlow("e2e/maestro/consumer-shield-yield-unshield.yaml", [
    "appId: com.armadaclient.consumer",
    "Back up your wallet",
    "Shield",
    "HubCustodian",
    "Yield",
    "Unshield",
  ]);
  const institutionalOk = validateMaestroFlow("e2e/maestro/institutional-mpc-quorum.yaml", [
    "appId: com.armadaclient.institutional",
    "Titan M2 attestation",
    "DKG",
    "Approval queue",
    "Share epoch incremented",
  ]);
  return consumerOk && institutionalOk;
}

// --- Report --------------------------------------------------------------------

const ui_shared_ok = checkUiShared();
const mpc_quorum_custody_ok = checkMpcQuorumCustody();
const consumer_app_ok = checkConsumerApp();
const institutional_app_ok = checkInstitutionalApp();
const maestro_flows_ok = checkMaestroFlows();

const ok = ui_shared_ok && mpc_quorum_custody_ok && consumer_app_ok && institutional_app_ok && maestro_flows_ok;

process.stdout.write(
  `${JSON.stringify({
    ok,
    ui_shared_ok,
    mpc_quorum_custody_ok,
    consumer_app_ok,
    institutional_app_ok,
    maestro_flows_ok,
  })}\n`,
);
process.exit(ok ? 0 : 1);
