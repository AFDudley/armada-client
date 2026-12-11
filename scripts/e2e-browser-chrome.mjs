#!/usr/bin/env node
/**
 * S2-2/W7: real headless Chrome, real CDP, zero fake DOM — the browser
 * acceptance gate for `apps/web` driven against a real compiled
 * `armada-daemon`.
 *
 * Spawns the compiled daemon binary (from `--bin <path>`, which must point
 * at a standard release's `bin/armada-daemon` — this script derives its
 * sibling `web/` from the release layout `scripts/package-rust-linux.mjs`
 * stages; absent `--bin`, this script packs a fresh release itself via that
 * same packager) serving `apps/web`'s static assets over real HTTP on an
 * ephemeral `127.0.0.1:0` port, then launches the real
 * `/usr/bin/google-chrome --headless=new` installed on this host and
 * drives it over its real `ws://127.0.0.1:<port>/devtools/page/...`
 * WebSocket using only Node 22's builtin `WebSocket` — zero Playwright,
 * zero Puppeteer, zero jsdom.
 *
 * The run fails loudly on ANY uncaught JS exception
 * (`Runtime.exceptionThrown`), ANY `console.error` (`Runtime
 * .consoleAPICalled` / the deprecated `Console.messageAdded`), ANY failed
 * network load (`Network.loadingFailed`), or ANY HTTP `>= 400` asset
 * response — never a silently swallowed page error. It then clicks
 * through the real `apps/web` UI's full flow (Connect -> Shield -> Open
 * HubCustodian Yield Channel -> Accrue Interest -> Watchtower Dispute
 * Protection -> Settle via SHIELD (twice: Settling -> Shielded) ->
 * Unshield), reading `#mode-display`'s rendered JSON after each click and
 * asserting it matches the exact `core_model::step` transitions
 * `scripts/test.mjs`'s `checkExtractedDaemonE2e`/`runVerifyStage0E2e`
 * assert over raw HTTP — now proven through the real browser DOM instead.
 *
 * `--manifest <path> --rpc <url>` (optional, live PoS fixturenet mode):
 * wires the daemon to a real `--evm-rpc-url`/`--hub-custodian` pointed at
 * the manifest's `armadaNitro.hubCustodian`, then additionally asserts
 * `GET /hub-custodian/status`'s live on-chain `group_key_x_hex`/
 * `group_key_y_hex` match the manifest (when the manifest carries
 * `armadaNitro.groupKeyXHex`/`groupKeyYHex`) and `GET /health`'s hub chain
 * entry reports a real `chainHead > 0` with `lastError: null` — i.e. the
 * daemon is actually talking to a live chain, not just answering from an
 * empty default config.
 *
 * Tears down Chrome and the daemon in `finally` — zero orphaned processes,
 * zero leaked temp directories, on every exit path including a failed
 * assertion.
 */
import { spawn, spawnSync } from "node:child_process";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join } from "node:path";
import { extractTarGz } from "./tar-mini.mjs";

const CHROME_BIN = "/usr/bin/google-chrome";

function parseArgs(argv) {
  let bin = null;
  let webDir = null;
  let manifest = null;
  let rpc = null;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--bin" && argv[i + 1] !== undefined) {
      bin = argv[++i];
    } else if (argv[i] === "--web-dir" && argv[i + 1] !== undefined) {
      webDir = argv[++i];
    } else if (argv[i] === "--manifest" && argv[i + 1] !== undefined) {
      manifest = argv[++i];
    } else if (argv[i] === "--rpc" && argv[i + 1] !== undefined) {
      rpc = argv[++i];
    }
  }
  return { bin, webDir, manifest, rpc };
}

function findReleaseRoot(extractDir) {
  const entries = readdirSync(extractDir, { withFileTypes: true }).filter((e) =>
    e.isDirectory(),
  );
  return entries.length === 1 ? join(extractDir, entries[0].name) : null;
}

/** Pack a fresh release via `scripts/package-rust-linux.mjs` and extract it,
 * for the common case where the caller has no pre-built release handy. */
function packFreshRelease(cwd) {
  const outDir = mkdtempSync(join(tmpdir(), "e2e-browser-chrome-pack-"));
  const r = spawnSync(
    process.execPath,
    [join(cwd, "scripts/package-rust-linux.mjs"), "--out-dir", outDir],
    {
      cwd,
      encoding: "utf8",
    },
  );
  if (r.status !== 0) {
    rmSync(outDir, { recursive: true, force: true });
    throw new Error(`package-rust-linux.mjs failed: ${r.stderr}`);
  }
  let summary;
  try {
    summary = JSON.parse(r.stdout);
  } catch {
    rmSync(outDir, { recursive: true, force: true });
    throw new Error(`package-rust-linux.mjs: unparseable stdout: ${r.stdout}`);
  }
  if (summary.ok !== true) {
    rmSync(outDir, { recursive: true, force: true });
    throw new Error("package-rust-linux.mjs: ok !== true");
  }

  const extractDir = mkdtempSync(join(tmpdir(), "e2e-browser-chrome-extract-"));
  extractTarGz(summary.tarballPath, extractDir);
  rmSync(outDir, { recursive: true, force: true });
  const root = findReleaseRoot(extractDir);
  if (root === null) {
    rmSync(extractDir, { recursive: true, force: true });
    throw new Error(
      "packed release tarball did not extract to a single top-level directory",
    );
  }
  return {
    binPath: join(root, "bin/armada-daemon"),
    webDir: join(root, "web"),
    cleanup: () => rmSync(extractDir, { recursive: true, force: true }),
  };
}

/** `--bin <path>` must be a standard release's `bin/armada-daemon` —
 * its sibling `web/` (`<root>/web/index.html`) is the static tree it
 * serves, unless `--web-dir <path>` names one explicitly. */
function resolveDaemon(cwd, args) {
  if (args.bin === null) return packFreshRelease(cwd);

  const binPath = isAbsolute(args.bin) ? args.bin : join(cwd, args.bin);
  if (!existsSync(binPath)) throw new Error(`--bin ${args.bin}: not found`);
  const webDir =
    args.webDir === null
      ? join(dirname(dirname(binPath)), "web")
      : isAbsolute(args.webDir)
        ? args.webDir
        : join(cwd, args.webDir);
  if (!existsSync(join(webDir, "index.html"))) {
    throw new Error(
      `--bin ${args.bin}: expected a standard release layout (sibling 'web/index.html' next to 'bin/armada-daemon'), found none at ${webDir}`,
    );
  }
  return { binPath, webDir, cleanup: null };
}

/** Spawn the real `armada-daemon` binary, resolving once it announces its
 * OS-assigned port on stdout (`BOUND_ADDR=http://<ip>:<port>`). */
function spawnDaemon(binPath, daemonArgs) {
  return new Promise((resolve, reject) => {
    const child = spawn(binPath, daemonArgs, {
      stdio: ["ignore", "pipe", "pipe"],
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
          `armada-daemon did not print BOUND_ADDR within 5s (stderr: ${stderrBuf})`,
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
          `armada-daemon exited before binding (code ${code}): ${stderrBuf}`,
        ),
      );
    });
  });
}

/** Spawn real headless Chrome, resolving once it prints its browser-level
 * DevTools WebSocket URL on stderr. `TMPDIR=/tmp` pins Chrome's process-
 * singleton socket under a short path: Chromium derives that socket's
 * path from `$TMPDIR` regardless of `--user-data-dir`, and a long
 * sandbox-inherited `$TMPDIR` overflows AF_UNIX's ~108-byte path limit
 * ("Socket path too long"), which this host's ambient `$TMPDIR` does. */
function spawnChrome(userDataDir) {
  return new Promise((resolve, reject) => {
    const child = spawn(
      CHROME_BIN,
      [
        "--headless=new",
        "--no-sandbox",
        "--disable-gpu",
        "--remote-debugging-port=0",
        `--user-data-dir=${userDataDir}`,
      ],
      {
        stdio: ["ignore", "ignore", "pipe"],
        env: { ...process.env, TMPDIR: "/tmp" },
      },
    );
    let settled = false;
    let buf = "";
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      child.kill("SIGKILL");
      reject(
        new Error(
          `google-chrome did not print its DevTools URL within 10s (stderr: ${buf})`,
        ),
      );
    }, 10000);
    child.stderr.on("data", (chunk) => {
      if (settled) return;
      buf += chunk.toString("utf8");
      const m = buf.match(/DevTools listening on (ws:\/\/\S+)/);
      if (m) {
        settled = true;
        clearTimeout(timer);
        resolve({ child, browserWsUrl: m[1] });
      }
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
          `google-chrome exited before announcing DevTools (code ${code}): ${buf}`,
        ),
      );
    });
  });
}

/** SIGTERM, escalating to SIGKILL after 2s — the same shutdown discipline
 * `scripts/test.mjs`'s `stopStage0Daemon` uses for every spawned process
 * this repo's oracles tear down. */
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

/** Create a fresh page target via Chrome's HTTP debugging endpoint
 * (`PUT /json/new` — Chrome rejects the historical `GET` form as an
 * "unsafe HTTP verb" CSRF guard) and return its devtools WebSocket URL. */
async function newPage(httpPort) {
  const res = await fetch(`http://127.0.0.1:${httpPort}/json/new?about:blank`, {
    method: "PUT",
  });
  if (!res.ok) throw new Error(`chrome /json/new failed: HTTP ${res.status}`);
  const target = await res.json();
  return target.webSocketDebuggerUrl;
}

/** A minimal CDP client over Node's builtin `WebSocket` — request/response
 * matched by `id`, events dispatched by `method` to registered listeners.
 * No CDP npm package, no Playwright/Puppeteer: this IS the protocol. */
class Cdp {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Map();
    this.ready = new Promise((resolve, reject) => {
      this.ws.addEventListener("open", () => resolve());
      this.ws.addEventListener("error", (e) =>
        reject(new Error(`CDP websocket error: ${e.message ?? e}`)),
      );
    });
    this.ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id !== undefined && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error)
          reject(
            new Error(`CDP ${msg.error.message ?? JSON.stringify(msg.error)}`),
          );
        else resolve(msg.result);
      } else if (msg.method !== undefined) {
        for (const handler of this.listeners.get(msg.method) ?? [])
          handler(msg.params);
      }
    });
  }
  on(method, handler) {
    if (!this.listeners.has(method)) this.listeners.set(method, []);
    this.listeners.get(method).push(handler);
  }
  once(method, timeoutMs) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(
        () => reject(new Error(`timed out waiting for CDP event ${method}`)),
        timeoutMs,
      );
      this.on(method, (params) => {
        clearTimeout(timer);
        resolve(params);
      });
    });
  }
  async send(method, params = {}) {
    await this.ready;
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  close() {
    this.ws.close();
  }
}

/** Every independent "the page misbehaved" signal this harness fails
 * loudly on — wired before navigation so nothing fires unobserved. */
function wireErrorCollectors(cdp, errors) {
  cdp.on("Runtime.exceptionThrown", (p) => {
    errors.push(
      `uncaught exception: ${p.exceptionDetails.exception?.description ?? JSON.stringify(p.exceptionDetails)}`,
    );
  });
  cdp.on("Runtime.consoleAPICalled", (p) => {
    if (p.type !== "error") return;
    const parts = (p.args ?? []).map(
      (a) => a.value ?? a.description ?? JSON.stringify(a),
    );
    errors.push(`console.error: ${parts.join(" ")}`);
  });
  cdp.on("Console.messageAdded", (p) => {
    if (p.message?.level !== "error") return;
    errors.push(`console (Console domain) error: ${p.message.text}`);
  });
  cdp.on("Network.responseReceived", (p) => {
    if (p.response.status >= 400)
      errors.push(`HTTP ${p.response.status} loading ${p.response.url}`);
  });
  cdp.on("Network.loadingFailed", (p) => {
    if (p.canceled) return;
    errors.push(`network load failed: ${p.errorText} (${p.type})`);
  });
}

async function evalJson(cdp, expression) {
  const r = await cdp.send("Runtime.evaluate", {
    expression,
    returnByValue: true,
    awaitPromise: true,
  });
  if (r.exceptionDetails) {
    throw new Error(
      `page eval failed: ${r.exceptionDetails.exception?.description ?? JSON.stringify(r.exceptionDetails)}`,
    );
  }
  return r.result.value;
}

function clickButton(cdp, id) {
  return evalJson(
    cdp,
    `document.getElementById(${JSON.stringify(id)}).click()`,
  );
}

/** Poll `#mode-display`'s rendered JSON until `predicate` matches — every
 * click drives an async fetch to the real daemon, so the DOM update lags
 * the click by however long that real HTTP round trip takes. */
async function waitForMode(cdp, predicate, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  let lastText = "";
  while (Date.now() < deadline) {
    lastText = await evalJson(
      cdp,
      "document.getElementById('mode-display').textContent",
    );
    try {
      const mode = JSON.parse(lastText);
      if (predicate(mode)) return mode;
    } catch {
      // Not yet valid JSON (e.g. still "(not connected)") — keep polling.
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(
    `timed out waiting for #mode-display to match; last value: ${lastText}`,
  );
}

/** Poll `#wasm-status`'s `data-state` attribute until it leaves the
 * initial "(not checked)" state — mirrors `waitForMode`'s polling
 * discipline (`#wasm-status`'s text is set asynchronously, after the
 * real `fetch('/wasm/armada_wasm.wasm')` + `WebAssembly.instantiate`
 * round trip `app.ts::checkWasmCore` drives). */
async function waitForWasmStatus(cdp, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  let state = null;
  let text = "";
  while (Date.now() < deadline) {
    state = await evalJson(
      cdp,
      "document.getElementById('wasm-status').dataset.state ?? null",
    );
    if (state !== null && state !== undefined) {
      text = await evalJson(
        cdp,
        "document.getElementById('wasm-status').textContent",
      );
      return { state, text };
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(
    `timed out waiting for #wasm-status to resolve; last text: ${text}`,
  );
}

/**
 * Drives the exact flow `apps/web/src/app.ts` exposes, asserting
 * `#mode-display` after each click matches the SAME `core_model::step`
 * transitions `scripts/test.mjs`'s `checkExtractedDaemonE2e` asserts over
 * raw HTTP — the default input values in `apps/web/index.html` (100M
 * shield, channel 1 @ 100M, +5M yield, stale challenge turn 1, 105M
 * unshield) are exactly that oracle's fixture, unchanged here.
 */
async function runFlow(cdp, baseUrl) {
  await evalJson(
    cdp,
    `document.getElementById('base-url').value = ${JSON.stringify(baseUrl)}`,
  );

  await clickButton(cdp, "btn-wasm-check");
  const wasmStatus = await waitForWasmStatus(cdp);
  if (
    wasmStatus.state !== "ready" ||
    !wasmStatus.text.includes("armada-wasm/core-model")
  ) {
    throw new Error(
      `#wasm-status did not report a real loaded armada_wasm.wasm: ${JSON.stringify(wasmStatus)}`,
    );
  }

  await clickButton(cdp, "btn-connect");
  await waitForMode(cdp, (m) => m.type === "Idle");

  await clickButton(cdp, "btn-shield");
  await waitForMode(
    cdp,
    (m) => m.type === "Shielded" && m.balance === 100_000_000,
  );

  await clickButton(cdp, "btn-open-channel");
  await waitForMode(
    cdp,
    (m) =>
      m.type === "ChannelOpen" &&
      m.channel_id === 1 &&
      m.principal === 100_000_000 &&
      m.accrued_yield === 0,
  );

  await clickButton(cdp, "btn-accrue");
  await waitForMode(
    cdp,
    (m) =>
      m.type === "ChannelOpen" &&
      m.accrued_yield === 5_000_000 &&
      m.turn_num === 2,
  );

  await clickButton(cdp, "btn-challenge");
  await waitForMode(
    cdp,
    (m) => m.type === "Challenged" && m.challenge_turn === 1,
  );

  // SettleShield #1: Challenged -> Settling (auto-checkpoint held turn 2).
  await clickButton(cdp, "btn-settle");
  await waitForMode(
    cdp,
    (m) => m.type === "Settling" && m.total === 105_000_000,
  );

  // SettleShield #2: Settling -> Shielded.
  await clickButton(cdp, "btn-settle");
  await waitForMode(
    cdp,
    (m) => m.type === "Shielded" && m.balance === 105_000_000,
  );

  await clickButton(cdp, "btn-unshield");
  await waitForMode(cdp, (m) => m.type === "Unshielded");
}

/** Live PoS fixturenet mode: the daemon was given `--evm-rpc-url`/
 * `--hub-custodian` pointed at the manifest's deployed
 * `charterHubCustodian.hubCustodianSol` (the Charter manifest shape —
 * see `crates/daemon/tests/fixturenet_e2e.rs`'s own doc comment on the
 * Wave 3 cutover away from the legacy `armadaNitro` manifest key);
 * assert its HTTP API is actually answering off the real chain. */
async function checkLivePos(baseUrl, manifest) {
  const statusRes = await fetch(`${baseUrl}/hub-custodian/status`);
  const status = statusRes.ok ? await statusRes.json() : null;
  const custodian = manifest.charterHubCustodian.hubCustodianSol.toLowerCase();
  let hubCustodianOk =
    status !== null &&
    status.enabled === true &&
    status.custodian.toLowerCase() === custodian;
  if (hubCustodianOk && manifest.charterHubCustodian.groupKeyX) {
    hubCustodianOk =
      status.group_key_x_hex.toLowerCase() ===
      manifest.charterHubCustodian.groupKeyX.toLowerCase();
  }
  if (hubCustodianOk && manifest.charterHubCustodian.groupKeyY) {
    hubCustodianOk =
      hubCustodianOk &&
      status.group_key_y_hex.toLowerCase() ===
        manifest.charterHubCustodian.groupKeyY.toLowerCase();
  }

  const health = await (await fetch(`${baseUrl}/health`)).json();
  const hubChain = (health.chains ?? []).find((c) => c.chainName === "local");
  const healthOk =
    hubChain !== undefined &&
    hubChain.chainHead > 0 &&
    hubChain.lastError === null;

  return { hubCustodianOk, healthOk, status, health };
}

async function main(argv) {
  const cwd = process.cwd();
  const args = parseArgs(argv);
  if (args.manifest !== null && args.rpc === null) {
    process.stderr.write(
      "e2e-browser-chrome.mjs: --manifest requires --rpc <url>\n",
    );
    process.exit(1);
  }

  let manifest = null;
  if (args.manifest !== null) {
    const manifestPath = isAbsolute(args.manifest)
      ? args.manifest
      : join(cwd, args.manifest);
    manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    if (!manifest.charterHubCustodian?.hubCustodianSol) {
      process.stderr.write(
        "e2e-browser-chrome.mjs: --manifest has no charterHubCustodian.hubCustodianSol\n",
      );
      process.exit(1);
    }
  }

  const cleanups = [];
  let daemon = null;
  let chrome = null;
  let exitCode = 1;
  try {
    const resolved = resolveDaemon(cwd, args);
    if (resolved.cleanup) cleanups.push(resolved.cleanup);

    const workDir = mkdtempSync(join(tmpdir(), "e2e-browser-chrome-work-"));
    cleanups.push(() => rmSync(workDir, { recursive: true, force: true }));

    const daemonArgs = [
      "--listen",
      "127.0.0.1:0",
      "--db",
      join(workDir, "daemon.sqlite3"),
      "--static-dir",
      resolved.webDir,
    ];
    if (manifest !== null) {
      const relayerSender = manifest.testAccounts?.[0]?.address;
      if (!relayerSender) {
        throw new Error(
          "--manifest has no testAccounts[0].address (needed for --relayer-sender against a real PoS node with no unlocked eth_accounts())",
        );
      }
      daemonArgs.push(
        "--evm-rpc-url",
        args.rpc,
        "--hub-custodian",
        manifest.charterHubCustodian.hubCustodianSol,
        "--relayer-sender",
        relayerSender,
      );
    }
    daemon = await spawnDaemon(resolved.binPath, daemonArgs);

    const userDataDir = mkdtempSync(
      join(tmpdir(), "e2e-browser-chrome-profile-"),
    );
    cleanups.push(() => rmSync(userDataDir, { recursive: true, force: true }));
    chrome = await spawnChrome(userDataDir);
    const httpPort = new URL(chrome.browserWsUrl).port;

    const pageWsUrl = await newPage(httpPort);
    const cdp = new Cdp(pageWsUrl);
    const pageErrors = [];
    wireErrorCollectors(cdp, pageErrors);

    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Network.enable");
    await cdp.send("Log.enable");
    await cdp.send("Console.enable");

    const loaded = cdp.once("Page.loadEventFired", 10_000);
    await cdp.send("Page.navigate", { url: `${daemon.baseUrl}/` });
    await loaded;

    let flowOk = false;
    let flowError = null;
    try {
      await runFlow(cdp, daemon.baseUrl);
      flowOk = true;
    } catch (e) {
      flowError = e.message ?? String(e);
    }
    cdp.close();

    let livePos = null;
    if (manifest !== null) {
      livePos = await checkLivePos(daemon.baseUrl, manifest);
    }

    const zeroPageErrorsOk = pageErrors.length === 0;
    const ok =
      flowOk &&
      zeroPageErrorsOk &&
      (livePos === null || (livePos.hubCustodianOk && livePos.healthOk));

    process.stdout.write(
      `${JSON.stringify({
        ok,
        flowOk,
        flowError,
        zeroPageErrorsOk,
        pageErrors,
        liveHubCustodianOk: livePos?.hubCustodianOk ?? null,
        liveHealthOk: livePos?.healthOk ?? null,
      })}\n`,
    );
    exitCode = ok ? 0 : 1;
  } catch (e) {
    process.stderr.write(`e2e-browser-chrome.mjs: ${e.stack ?? e}\n`);
    exitCode = 1;
  } finally {
    if (chrome) await stopProcess(chrome.child);
    if (daemon) await stopProcess(daemon.child);
    for (const cleanup of cleanups.reverse()) cleanup();
  }
  process.exit(exitCode);
}

main(process.argv.slice(2));
