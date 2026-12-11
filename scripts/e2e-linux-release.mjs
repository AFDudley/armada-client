#!/usr/bin/env node
/**
 * S2-2/W7: the standalone, zero-Node Linux release acceptance gate.
 *
 * Packs a fresh release via `scripts/package-rust-linux.mjs`, extracts the
 * resulting `.tar.gz`, verifies every `SHA256SUMS` entry, and asserts there
 * is ZERO `node` binary, ZERO `node_modules`, and ZERO `apps/daemon` file
 * anywhere in the extracted tree — the same zero-Node invariant
 * `scripts/test.mjs --verify-production-pack` checks, run here standalone
 * so a release engineer can gate a build with one command and no test
 * harness.
 *
 * Spawns the extracted `./armada-daemon` launcher under a CLEAN
 * `PATH=/usr/bin:/bin` — explicitly stripped of any `nvm`/Node shim this
 * host's ambient shell carries — then drives the real compiled binary
 * through a full HTTP/1.1 API round trip: `/health`, `/state`, the full
 * `/action` lifecycle (Shield -> OpenYieldChannel -> AccrueYield ->
 * ChallengeRegistered -> SettleShield (x2) -> Unshield), `/backup/export`
 * + `/backup/restore` (cross-checked against an independent Node
 * `crypto` AES-256-GCM decrypt), `/contracts/deposit-binding` (the same 3
 * `cast`-derived ground-truth vectors `packages/contracts/test
 * /contracts.test.ts` pins), and serving `GET /` (`index.html`) + `GET
 * /dist/app.js` as static assets.
 *
 * Finally invokes `scripts/e2e-browser-chrome.mjs --bin <extracted>/bin
 * /armada-daemon` — the real headless-Chrome CDP browser flow — against
 * this SAME extracted release binary, so a green run here proves the
 * packaged artifact works both headless-HTTP and real-browser end to end.
 */
import { createDecipheriv, createHash, pbkdf2Sync } from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { extractTarGz } from "./tar-mini.mjs";

function findReleaseRoot(extractDir) {
  const entries = readdirSync(extractDir, { withFileTypes: true }).filter((e) =>
    e.isDirectory(),
  );
  return entries.length === 1 ? join(extractDir, entries[0].name) : null;
}

function verifyManifestSha256(releaseRoot) {
  const manifestPath = join(releaseRoot, "SHA256SUMS");
  if (!existsSync(manifestPath)) return false;
  const lines = readFileSync(manifestPath, "utf8")
    .trim()
    .split("\n")
    .filter(Boolean);
  if (lines.length === 0) return false;
  return lines.every((line) => {
    const m = line.match(/^([0-9a-f]{64}) {2}(.+)$/);
    if (!m) return false;
    const [, expectedHash, relPath] = m;
    const filePath = join(releaseRoot, relPath);
    if (!existsSync(filePath)) return false;
    return (
      createHash("sha256").update(readFileSync(filePath)).digest("hex") ===
      expectedHash
    );
  });
}

/** Zero `node` binary, zero `node_modules` directory, zero `apps/daemon`
 * path component anywhere in the extracted tree — the deprecated Node
 * daemon's entire source tree must never ride along in a release this
 * packager never even reads from. */
function findZeroNodeViolations(dir) {
  const violations = [];
  (function walk(d, relParts) {
    for (const entry of readdirSync(d, { withFileTypes: true })) {
      const full = join(d, entry.name);
      const rel = [...relParts, entry.name];
      if (entry.isDirectory()) {
        if (entry.name === "node_modules") violations.push(full);
        else if (rel.join("/").includes("apps/daemon")) violations.push(full);
        else walk(full, rel);
      } else if (
        entry.name === "node" ||
        rel.join("/").includes("apps/daemon")
      ) {
        violations.push(full);
      }
    }
  })(dir, []);
  return violations;
}

async function postJson(baseUrl, path, body) {
  const res = await fetch(`${baseUrl}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
  let json = null;
  try {
    json = await res.json();
  } catch {
    json = null;
  }
  return { status: res.status, json };
}

/** An independent Node `crypto` AES-256-GCM decrypt of the daemon's
 * exported backup envelope — the oracle lives outside the Rust
 * implementation under test, exactly `scripts/test.mjs`'s
 * `nodeDecryptBackupEnvelope` (kept as its own copy here so this gate runs
 * standalone, matching the convention `scripts/package-rust-linux.mjs`'s
 * own `cargoRuntimeEnv` doc comment sets for this repo's standalone
 * release-engineering scripts). */
function nodeDecryptBackupEnvelope(envelope, passphrase) {
  const header = Buffer.alloc(1 + 4 + 16);
  header.writeUInt8(envelope.suite, 0);
  header.writeUInt32BE(envelope.iterations, 1);
  Buffer.from(envelope.salt_hex, "hex").copy(header, 5);

  const key = pbkdf2Sync(
    passphrase,
    Buffer.from(envelope.salt_hex, "hex"),
    envelope.iterations,
    32,
    "sha256",
  );
  const decipher = createDecipheriv(
    "aes-256-gcm",
    key,
    Buffer.from(envelope.nonce_hex, "hex"),
  );
  decipher.setAuthTag(Buffer.from(envelope.tag_hex, "hex"));
  decipher.setAAD(header);
  const plaintext = Buffer.concat([
    decipher.update(Buffer.from(envelope.ciphertext_hex, "hex")),
    decipher.final(),
  ]);
  return {
    rootSecretHex: plaintext.subarray(0, 32).toString("hex"),
    creationBlock: plaintext.readBigUInt64BE(32),
  };
}

async function checkAesGcmBackup(baseUrl) {
  const rootSecretHex = "ab".repeat(32);
  const creationBlock = 4242;
  const passphrase = "correct horse battery staple";

  const exported = await postJson(baseUrl, "/backup/export", {
    root_secret_hex: rootSecretHex,
    creation_block: creationBlock,
    passphrase,
  });
  if (exported.status !== 200 || exported.json === null) return false;
  const envelope = exported.json;

  let interopOk = false;
  try {
    const decrypted = nodeDecryptBackupEnvelope(envelope, passphrase);
    interopOk =
      decrypted.rootSecretHex === rootSecretHex &&
      decrypted.creationBlock === BigInt(creationBlock);
  } catch {
    interopOk = false;
  }

  const restored = await postJson(baseUrl, "/backup/restore", {
    ...envelope,
    passphrase,
  });
  const restoreOk =
    restored.status === 200 &&
    restored.json?.root_secret_hex === rootSecretHex &&
    restored.json?.creation_block === creationBlock;

  const tamperedTag =
    (envelope.tag_hex[0] === "0" ? "1" : "0") + envelope.tag_hex.slice(1);
  const tampered = await postJson(baseUrl, "/backup/restore", {
    ...envelope,
    tag_hex: tamperedTag,
    passphrase,
  });
  const tamperRejectedOk = tampered.status === 422;

  const wrongPass = await postJson(baseUrl, "/backup/restore", {
    ...envelope,
    passphrase: "wrong passphrase",
  });
  const wrongPassRejectedOk = wrongPass.status === 422;

  return interopOk && restoreOk && tamperRejectedOk && wrongPassRejectedOk;
}

/** The same 3 `cast`-derived ground-truth `depositBinding` vectors
 * `packages/contracts/test/contracts.test.ts` pins (an independent oracle:
 * computed off-chain by `cast`, never by this repo's own implementation). */
const DEPOSIT_BINDING_VECTORS = [
  [
    "0000000000000000000000000000000000000000000000000000000000000001",
    "0",
    "0xada5013122d395ba3c54772283fb069b10426056ef8ca54750cb9bb552a59e7d",
  ],
  [
    "1111111111111111111111111111111111111111111111111111111111111111",
    "1000000",
    "0x9b768da0910cd9d678f93c1eb418dc9aa34d36b764aa640d1c73a8ffafd2a73d",
  ],
  [
    "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
    "12345678901234567890",
    "0x762297eb23a3887d86100effe24c0f75971609caabcf761c4338be7606ee8e0a",
  ],
];

async function checkDepositBindingVectors(baseUrl) {
  for (const [
    channelIdHex,
    expectedHeld,
    expectedHash,
  ] of DEPOSIT_BINDING_VECTORS) {
    const response = await postJson(baseUrl, "/contracts/deposit-binding", {
      channel_id_hex: channelIdHex,
      expected_held: expectedHeld,
    });
    if (
      response.status !== 200 ||
      response.json?.deposit_binding_hex !== expectedHash
    )
      return false;
  }
  return true;
}

/** Shield -> OpenYieldChannel -> AccrueYield -> stale `ChallengeRegistered`
 * (auto-checkpoint) -> SettleShield (x2) -> Unshield — the SAME
 * `core_model::step` fixture `scripts/test.mjs`'s `checkExtractedDaemonE2e`
 * drives over the Nix-built `target/release` binary, now against the
 * standalone-packed-and-extracted artifact. */
async function checkActionLifecycle(baseUrl) {
  const shield = await postJson(baseUrl, "/action", {
    type: "Shield",
    amount: 100_000_000,
  });
  if (
    shield.status !== 200 ||
    !shield.json?.accepted ||
    shield.json.mode?.type !== "Shielded" ||
    shield.json.mode?.balance !== 100_000_000
  )
    return false;

  const open = await postJson(baseUrl, "/action", {
    type: "OpenYieldChannel",
    channel_id: 1,
    amount: 100_000_000,
  });
  if (
    open.status !== 200 ||
    !open.json?.accepted ||
    open.json.mode?.type !== "ChannelOpen" ||
    open.json.mode?.channel_id !== 1 ||
    open.json.mode?.principal !== 100_000_000 ||
    open.json.effect?.type !== "SubmitDepositFromNote"
  )
    return false;

  const accrue = await postJson(baseUrl, "/action", {
    type: "AccrueYield",
    delta: 5_000_000,
  });
  if (
    accrue.status !== 200 ||
    !accrue.json?.accepted ||
    accrue.json.mode?.type !== "ChannelOpen" ||
    accrue.json.mode?.turn_num !== 2 ||
    accrue.json.mode?.accrued_yield !== 5_000_000
  )
    return false;

  const challenge = await postJson(baseUrl, "/action", {
    type: "ChallengeRegistered",
    challenge_turn: 1,
  });
  if (
    challenge.status !== 200 ||
    !challenge.json?.accepted ||
    challenge.json.mode?.type !== "Challenged" ||
    challenge.json.effect?.type !== "SubmitCheckpoint" ||
    challenge.json.effect?.held_turn !== 2
  )
    return false;

  const settle1 = await postJson(baseUrl, "/action", { type: "SettleShield" });
  if (
    settle1.status !== 200 ||
    !settle1.json?.accepted ||
    settle1.json.mode?.type !== "Settling" ||
    settle1.json.mode?.total !== 105_000_000
  )
    return false;

  const settle2 = await postJson(baseUrl, "/action", { type: "SettleShield" });
  if (
    settle2.status !== 200 ||
    !settle2.json?.accepted ||
    settle2.json.mode?.type !== "Shielded" ||
    settle2.json.mode?.balance !== 105_000_000
  )
    return false;

  if (!(await checkAesGcmBackup(baseUrl))) return false;

  const unshield = await postJson(baseUrl, "/action", {
    type: "Unshield",
    amount: 105_000_000,
  });
  if (
    unshield.status !== 200 ||
    !unshield.json?.accepted ||
    unshield.json.mode?.type !== "Unshielded" ||
    unshield.json.effect?.type !== "SubmitUnshield" ||
    unshield.json.effect?.amount !== 105_000_000
  )
    return false;

  return true;
}

async function checkStaticServing(baseUrl) {
  const indexRes = await fetch(`${baseUrl}/`);
  const indexBody = await indexRes.text();
  const indexOk =
    indexRes.status === 200 && indexBody.includes("<!doctype html>");

  const appJsRes = await fetch(`${baseUrl}/dist/app.js`);
  const appJsBody = await appJsRes.text();
  const appJsOk = appJsRes.status === 200 && appJsBody.length > 0;

  return indexOk && appJsOk;
}

/** Spawn the extracted `./armada-daemon` launcher under a CLEAN
 * `PATH=/usr/bin:/bin` — explicitly stripped of this host's ambient
 * `nvm`/Node shims — resolving once it announces its OS-assigned port. */
function spawnExtractedLauncher(launcherPath, daemonArgs) {
  return new Promise((resolve, reject) => {
    const child = spawn(launcherPath, daemonArgs, {
      stdio: ["ignore", "pipe", "pipe"],
      env: { PATH: "/usr/bin:/bin" },
    });
    let settled = false;
    let stdoutBuf = "";
    let stderrBuf = "";
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      child.kill("SIGKILL");
      reject(
        new Error(
          `extracted armada-daemon did not print BOUND_ADDR within 5s (stderr: ${stderrBuf})`,
        ),
      );
    }, 5000);
    child.stdout.on("data", (chunk) => {
      if (settled) return;
      stdoutBuf += chunk.toString("utf8");
      const m = stdoutBuf.match(/BOUND_ADDR=(http:\/\/\S+)/);
      if (m) {
        settled = true;
        clearTimeout(timer);
        resolve({ child, baseUrl: m[1] });
      }
    });
    child.stderr.on("data", (chunk) => {
      stderrBuf += chunk.toString("utf8");
    });
    child.once("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });
    child.once("exit", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(
        new Error(
          `extracted armada-daemon exited before binding (code ${code}): ${stderrBuf}`,
        ),
      );
    });
  });
}

function stopProcess(child) {
  return new Promise((resolve) => {
    if (child.exitCode !== null || child.signalCode !== null) {
      resolve();
      return;
    }
    const timer = setTimeout(() => child.kill("SIGKILL"), 2000);
    child.once("exit", () => {
      clearTimeout(timer);
      resolve();
    });
    child.kill("SIGTERM");
  });
}

async function main() {
  const cwd = process.cwd();

  let tarball_created_ok = false;
  let manifest_sha256_ok = false;
  let zero_node_in_release = false;
  let node_free_violations = [];
  let http_health_ok = false;
  let http_state_ok = false;
  let http_action_lifecycle_ok = false;
  let http_deposit_binding_ok = false;
  let http_static_serving_ok = false;
  let browser_chrome_ok = false;
  let browser_chrome_detail = null;
  let error = null;

  const packDir = mkdtempSync(join(tmpdir(), "e2e-linux-release-pack-"));
  const extractDir = mkdtempSync(join(tmpdir(), "e2e-linux-release-extract-"));
  let daemon = null;
  try {
    const packResult = spawnSync(
      process.execPath,
      [join(cwd, "scripts/package-rust-linux.mjs"), "--out-dir", packDir],
      {
        cwd,
        encoding: "utf8",
      },
    );
    let tarballPath = null;
    if (packResult.status === 0) {
      try {
        const summary = JSON.parse(packResult.stdout);
        tarballPath = summary.ok === true ? summary.tarballPath : null;
      } catch {
        tarballPath = null;
      }
    }
    tarball_created_ok =
      tarballPath !== null &&
      existsSync(tarballPath) &&
      tarballPath.endsWith(".tar.gz");
    if (!tarball_created_ok) {
      error = `package-rust-linux.mjs failed: ${packResult.stderr ?? ""}`;
    } else {
      extractTarGz(tarballPath, extractDir);
      const releaseRoot = findReleaseRoot(extractDir);
      if (releaseRoot === null) {
        error =
          "packed release tarball did not extract to a single top-level directory";
      } else {
        manifest_sha256_ok = verifyManifestSha256(releaseRoot);
        node_free_violations = findZeroNodeViolations(releaseRoot);
        zero_node_in_release = node_free_violations.length === 0;

        if (manifest_sha256_ok && zero_node_in_release) {
          const launcherPath = join(releaseRoot, "armada-daemon");
          const webDir = join(releaseRoot, "web");
          const workDir = mkdtempSync(
            join(tmpdir(), "e2e-linux-release-work-"),
          );
          try {
            daemon = await spawnExtractedLauncher(launcherPath, [
              "--listen",
              "127.0.0.1:0",
              "--db",
              join(workDir, "release.sqlite3"),
              "--static-dir",
              webDir,
            ]);

            const health = await fetch(daemon.baseUrl + "/health");
            http_health_ok =
              health.status === 200 &&
              typeof (await health.json()).core_model === "string";

            const state = await fetch(daemon.baseUrl + "/state");
            http_state_ok =
              state.status === 200 &&
              (await state.json()).mode?.type === "Idle";

            http_action_lifecycle_ok = await checkActionLifecycle(
              daemon.baseUrl,
            );
            http_deposit_binding_ok = await checkDepositBindingVectors(
              daemon.baseUrl,
            );
            http_static_serving_ok = await checkStaticServing(daemon.baseUrl);
          } finally {
            if (daemon) await stopProcess(daemon.child);
            rmSync(workDir, { recursive: true, force: true });
          }

          const binPath = join(releaseRoot, "bin/armada-daemon");
          const browserResult = spawnSync(
            process.execPath,
            [join(cwd, "scripts/e2e-browser-chrome.mjs"), "--bin", binPath],
            {
              cwd,
              encoding: "utf8",
            },
          );
          try {
            browser_chrome_detail = JSON.parse(browserResult.stdout);
          } catch {
            browser_chrome_detail = {
              parseError: browserResult.stdout,
              stderr: browserResult.stderr,
            };
          }
          browser_chrome_ok =
            browserResult.status === 0 && browser_chrome_detail?.ok === true;
        }
      }
    }
  } catch (e) {
    error = e.stack ?? String(e);
  } finally {
    rmSync(packDir, { recursive: true, force: true });
    rmSync(extractDir, { recursive: true, force: true });
  }

  const ok =
    tarball_created_ok &&
    manifest_sha256_ok &&
    zero_node_in_release &&
    http_health_ok &&
    http_state_ok &&
    http_action_lifecycle_ok &&
    http_deposit_binding_ok &&
    http_static_serving_ok &&
    browser_chrome_ok;

  process.stdout.write(
    `${JSON.stringify({
      ok,
      tarball_created_ok,
      manifest_sha256_ok,
      zero_node_in_release,
      node_free_violations,
      http_health_ok,
      http_state_ok,
      http_action_lifecycle_ok,
      http_deposit_binding_ok,
      http_static_serving_ok,
      browser_chrome_ok,
      browser_chrome_detail,
      error,
    })}\n`,
  );
  process.exit(ok ? 0 : 1);
}

main();
