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
import { randomBytes } from "node:crypto";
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
  let circuitsDir = null;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--bin" && argv[i + 1] !== undefined) {
      bin = argv[++i];
    } else if (argv[i] === "--web-dir" && argv[i + 1] !== undefined) {
      webDir = argv[++i];
    } else if (argv[i] === "--manifest" && argv[i + 1] !== undefined) {
      manifest = argv[++i];
    } else if (argv[i] === "--rpc" && argv[i + 1] !== undefined) {
      rpc = argv[++i];
    } else if (argv[i] === "--circuits-dir" && argv[i + 1] !== undefined) {
      circuitsDir = argv[++i];
    }
  }
  return { bin, webDir, manifest, rpc, circuitsDir };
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
  const logText = await evalJson(
    cdp,
    "document.getElementById('log')?.textContent ?? ''",
  ).catch(() => "");
  throw new Error(
    `timed out waiting for #mode-display to match; last value: ${lastText}; #log: ${logText}`,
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
 * `charterHubCustodian.hubCustodianSol`; assert its HTTP API is actually
 * answering off the real chain. */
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

function readAccountKey(manifestDir, account) {
  const raw = readFileSync(
    join(manifestDir, account.privateKeyFile),
    "utf8",
  ).trim();
  return raw.startsWith("0x") ? raw : `0x${raw}`;
}

async function rpcJson(rpcUrl, method, params = []) {
  const res = await fetch(rpcUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  if (!res.ok) throw new Error(`RPC ${method} HTTP ${res.status}`);
  const body = await res.json();
  if (body.error) {
    throw new Error(`RPC ${method} error: ${JSON.stringify(body.error)}`);
  }
  return body.result;
}

async function readErc20Balance(rpcUrl, token, account) {
  const data =
    "0x70a08231" + account.toLowerCase().replace(/^0x/, "").padStart(64, "0");
  return BigInt(
    await rpcJson(rpcUrl, "eth_call", [{ to: token, data }, "latest"]),
  );
}

async function readPoolNextLeafIndex(rpcUrl, pool) {
  return BigInt(
    await rpcJson(rpcUrl, "eth_call", [
      { to: pool, data: "0x0be4f422" },
      "latest",
    ]),
  );
}

/** Full live PoS click-to-confirm 2-daemon ADR-0017 Option 2 E2E
 * (`[aliceEOA, hubCustodianSol]`, dual-asset `[USDC, waUSDC]`):
 * Connect (Alice EOA daemon + Hub Custodian 2-of-3 FROST peer daemon,
 * `contracts.wa_usdc`/`capabilities.hub_vault` verified live) -> real Aave
 * v3 `waUSDC` wrap (`POST /hub/vault/wrap`) -> real `waUSDC` shield +
 * `AdjudicatorSol.depositFromNote` funding the channel's `waUSDC` side ->
 * Shield USDC (real approve + `PoolSol.shield`) -> Open Yield Channel
 * `[aliceEOA, hubCustodianSol]` (real `1x1` Rust prove +
 * `AdjudicatorSol.depositFromNote` + 2-daemon HTTP Turn 0 co-sign of the
 * canonical `[USDC, waUSDC]` outcome + `POST /hub/swap/fund`) -> atomic
 * `USDC -> waUSDC` swap (live off-chain quote, Alice-signs-first Turn 2,
 * Hub's Lean-proved `core_model::hub_swap_step` signing gate, AC-041
 * negative check against the Hub's plain `/channels/propose-turn`) ->
 * live Aave v3 borrower raising real utilization -> adversary stale Turn 0
 * `challenge()` + autonomous rust-watcher Turn 2 `checkpoint()` (both
 * verified live by `HubCustodianSol.isValidSignature` ->
 * `FROSTExternal.verifySignature`; `ChallengeCleared`) -> real live Aave
 * v3 `waUSDC` yield accrual -> Settle via SHIELD (automatic 2-daemon HTTP
 * FROST co-sign of final Turn 3 + `conclude()` + independent per-asset
 * `transfer(assetIndex=1)` minting Alice's real shielded `waUSDC` note) ->
 * Unshield `waUSDC` to EOA + real Aave v3 `waUSDC.redeem()` -> Hub
 * `POST /hub/vault/redeem` -> SQLite restart durability. */
async function runLivePosFlow(
  cdp,
  baseUrl,
  hubPeerUrl,
  rpcUrl,
  manifest,
  manifestDir,
  cwd,
) {
  const ethers = await import("ethers");
  const walletFlow = await import(join(cwd, "apps/web/dist/wallet-flow.js"));
  const browserChain = await import(
    join(cwd, "apps/web/dist/browser-chain.js")
  );
  const api = await import(join(cwd, "apps/web/dist/api.js"));
  const aaveLiveBorrower = await import(
    join(cwd, "scripts/lib/aave-live-borrower.mjs")
  );

  const provider = new ethers.JsonRpcProvider(rpcUrl);
  const aliceKey = readAccountKey(manifestDir, manifest.testAccounts[0]);
  const custodianRelayerKey = readAccountKey(
    manifestDir,
    manifest.testAccounts[1],
  );
  const adversaryKey = readAccountKey(manifestDir, manifest.testAccounts[2]);

  const aliceWallet = new ethers.Wallet(aliceKey, provider);
  const custodianRelayerWallet = new ethers.Wallet(
    custodianRelayerKey,
    provider,
  );
  const adversaryWallet = new ethers.Wallet(adversaryKey, provider);

  const usdcAddr = manifest.armada.usdc;
  const poolAddr = manifest.armadaSol.pool;
  const adjudicatorAddr = manifest.charterAdjudicatorSol.adjudicatorSol;
  const hubCustodianAddr = manifest.charterHubCustodian.hubCustodianSol;
  const consensusAppAddr = manifest.charterConsensusApp.consensusAppSol;
  const waUsdcAddr = manifest.assets.waUSDC;
  const aavePoolAddr = manifest.aave.pool;

  const adjudicatorAbi = JSON.parse(
    readFileSync(
      join(cwd, "packages/contracts/abi/ArmadaNitroAdjudicator.json"),
      "utf8",
    ),
  );
  const adjudicatorIface = new ethers.Interface(adjudicatorAbi);
  const adjudicator = new ethers.Contract(
    adjudicatorAddr,
    adjudicatorAbi,
    adversaryWallet,
  );
  const erc20Iface = new ethers.Interface([
    "function transfer(address to, uint256 amount) returns (bool)",
  ]);
  const waUsdcIface = new ethers.Interface([
    "function redeem(uint256 shares, address receiver, address owner) returns (uint256)",
  ]);

  const abiCoder = ethers.AbiCoder.defaultAbiCoder();
  const SINGLE_ASSET_EXIT_ARRAY_TYPE =
    "tuple(address asset, tuple(uint8 assetType, bytes metadata) assetMetadata, tuple(bytes32 destination, uint256 amount, uint8 allocationType, bytes metadata)[] allocations)[]";

  function wireOutcomeToTuple(wireOutcome) {
    return wireOutcome.map((exit) => ({
      asset: exit.asset,
      assetMetadata: {
        assetType: exit.asset_metadata.asset_type,
        metadata: exit.asset_metadata.metadata_hex,
      },
      allocations: exit.allocations.map((a) => ({
        destination: a.destination,
        amount: BigInt(a.amount),
        allocationType: a.allocation_type,
        metadata: a.metadata_hex,
      })),
    }));
  }

  function stateHashOf(channelId, vp) {
    return ethers.keccak256(
      abiCoder.encode(
        ["bytes32", "bytes", SINGLE_ASSET_EXIT_ARRAY_TYPE, "uint48", "bool"],
        [channelId, vp.appData, vp.outcome, vp.turnNum, vp.isFinal],
      ),
    );
  }

  const rootSecretHex = `0x${randomBytes(32).toString("hex")}`;
  const channelNonce = Math.floor(Date.now() / 1000) % 1_000_000_000;
  // Choose shieldGross/hubShieldGross so Hub's net shielded waUSDC matches
  // live waUSDC.previewDeposit(shieldNet) exactly (zero leftover hubWaUsdc
  // after Alice's full swap -> single-output 1x1_owned per-asset transfer).
  const waUsdcRead = new ethers.Contract(
    waUsdcAddr,
    ["function previewDeposit(uint256 assets) view returns (uint256)"],
    provider,
  );
  function exactGrossForNet(targetNet) {
    const base = (targetNet * 200n) / 199n;
    for (let d = 0n; d <= 5n; d++) {
      const g = base + d;
      if (g - (g * 50n) / 10_000n === targetNet) return g;
    }
    return null;
  }
  let shieldGross = 20_000_000n;
  let shieldNet = shieldGross - (shieldGross * 50n) / 10_000n;
  let hubShieldGross = null;
  for (let i = 0n; i < 20n; i++) {
    const candGross = 20_000_000n + i * 200n;
    const candNet = candGross - (candGross * 50n) / 10_000n;
    const expectedShares = await waUsdcRead.previewDeposit(candNet);
    const matchingHubGross = exactGrossForNet(expectedShares);
    if (matchingHubGross !== null) {
      shieldGross = candGross;
      shieldNet = candNet;
      hubShieldGross = matchingHubGross;
      break;
    }
  }
  if (hubShieldGross === null) {
    throw new Error(
      "failed to match hubShieldGross to live waUSDC.previewDeposit",
    );
  }
  const hubWrapAssets = 50_000_000n;
  const collateralAmount = 400_000_000n; // 400 USDC (safe on fresh + repeat runs)
  const borrowAmount = 280_000_000n; // 280 USDC, safely under 75% LTV

  await evalJson(
    cdp,
    `(() => {
      document.getElementById('base-url').value = ${JSON.stringify(baseUrl)};
      document.getElementById('hub-peer-url').value = ${JSON.stringify(hubPeerUrl)};
      document.getElementById('rpc-url').value = ${JSON.stringify(rpcUrl)};
      document.getElementById('wallet-root-secret').value = ${JSON.stringify(rootSecretHex)};
    })()`,
  );

  // 0. Check WASM core + Connect (verifies Alice EOA daemon + Hub Custodian FROST daemon)
  await clickButton(cdp, "btn-wasm-check");
  const wasmStatus = await waitForWasmStatus(cdp, 15_000);
  if (
    wasmStatus.state !== "ready" ||
    !wasmStatus.text.includes("armada-wasm/core-model")
  ) {
    throw new Error(`#wasm-status not ready: ${JSON.stringify(wasmStatus)}`);
  }

  await clickButton(cdp, "btn-connect");
  await waitForMode(cdp, (m) => m.type === "Idle", 15_000);

  const config = await (await fetch(`${baseUrl}/config`)).json();
  if (
    !config.capabilities?.live_executor ||
    !config.capabilities?.prover ||
    !config.capabilities?.pool_wallet ||
    !config.capabilities?.nitro_peer ||
    config.peer_kind !== "eoa" ||
    config.peer_address?.toLowerCase() !== aliceWallet.address.toLowerCase() ||
    config.contracts?.wa_usdc?.toLowerCase() !== waUsdcAddr.toLowerCase()
  ) {
    throw new Error(`Alice daemon config invalid: ${JSON.stringify(config)}`);
  }
  const hubConfig = await (await fetch(`${hubPeerUrl}/config`)).json();
  if (
    !hubConfig.capabilities?.nitro_peer ||
    !hubConfig.capabilities?.hub_vault ||
    hubConfig.peer_kind !== "hub_custodian_frost" ||
    hubConfig.peer_address?.toLowerCase() !== hubCustodianAddr.toLowerCase()
  ) {
    throw new Error(
      `Hub Custodian FROST daemon config invalid: ${JSON.stringify(hubConfig)}`,
    );
  }

  const usdcBefore = await readErc20Balance(
    rpcUrl,
    usdcAddr,
    aliceWallet.address,
  );

  // 1. testAccounts[1] -> HubCustodianSol: fund it with real USDC, then wrap
  //    it into real Aave v3 waUSDC via the Hub's own vault route.
  const fundTx = await custodianRelayerWallet.sendTransaction({
    to: usdcAddr,
    data: erc20Iface.encodeFunctionData("transfer", [
      hubCustodianAddr,
      hubWrapAssets,
    ]),
  });
  const fundReceipt = await fundTx.wait();
  if (!fundReceipt || fundReceipt.status !== 1) {
    throw new Error(`testAccounts[1] -> HubCustodianSol USDC funding failed`);
  }
  const wrapResult = await api.postHubVaultWrap(hubPeerUrl, {
    assets: hubWrapAssets.toString(10),
  });
  const hubWaUsdcAfterWrap = await readErc20Balance(
    rpcUrl,
    waUsdcAddr,
    hubCustodianAddr,
  );
  if (hubWaUsdcAfterWrap <= 0n || BigInt(wrapResult.shares_minted) <= 0n) {
    throw new Error(
      `HubCustodianSol did not mint real waUSDC on wrap: ${JSON.stringify(wrapResult)}`,
    );
  }

  // 2. Record the live Aave v3 waUSDC exchange rate before any borrowing.
  const initialWaUsdcRate = await aaveLiveBorrower.readWaUsdcExchangeRate(
    provider,
    waUsdcAddr,
  );

  // 3. Shield waUSDC from HubCustodianSol into PoolSol (real FROST execute())
  //    and deposit that note into [aliceEOA, HubCustodianSol] via a real
  //    1x1 depositFromNote proof, built here with a throwaway hub wallet.
  const hubWallet = await walletFlow.initBrowserWallet(
    `0x${randomBytes(32).toString("hex")}`,
  );
  const hubShieldPlan = await walletFlow.buildLiveShieldTx(
    hubWallet,
    waUsdcAddr,
    poolAddr,
    hubShieldGross,
  );
  await api.postHubVaultShieldWaUsdc(hubPeerUrl, {
    shares: hubShieldGross.toString(10),
    shield_calldata: hubShieldPlan.shieldCalldata,
  });

  const toBlockBeforeHubDeposit = await browserChain.ethBlockNumber(rpcUrl);
  await api.postPoolSync(baseUrl, {
    from_block: 0,
    to_block: toBlockBeforeHubDeposit,
  });
  const hubNoteProof = await api.postPoolMerkleProof(
    baseUrl,
    hubShieldPlan.commitmentHex,
  );

  const fixedPart = {
    participants: [aliceWallet.address, hubCustodianAddr],
    channelNonce: BigInt(channelNonce),
    appDefinition: consensusAppAddr,
    challengeDuration: 1000n,
  };
  const channelIdHex = walletFlow.computeChannelId(fixedPart);

  const wasmStatusNode = await browserChain.tryLoadArmadaWasm(
    `${baseUrl}/wasm/armada_wasm.wasm`,
  );
  if (wasmStatusNode.state !== "ready") {
    throw new Error(
      `Node-side armada_wasm.wasm load failed: ${JSON.stringify(wasmStatusNode)}`,
    );
  }
  const hubProver = walletFlow.createLiveDaemonProver(
    walletFlow.createDaemonRustProver(baseUrl),
  );
  const hubDepositPlan = await walletFlow.buildLiveDepositFromNoteTx(
    hubWallet,
    wasmStatusNode.core,
    hubProver,
    {
      note: {
        random: hubShieldPlan.randomHex,
        value: hubShieldPlan.netAmount,
        position: hubNoteProof.leaf_index,
      },
      merkleRoot: BigInt(hubNoteProof.merkle_root),
      merkleProofElements: hubNoteProof.path_elements.map((e) => BigInt(e)),
      treeNumber: hubNoteProof.tree_number,
      usdcAddress: waUsdcAddr,
      poolAddress: poolAddr,
      adjudicatorAddress: adjudicatorAddr,
      channelId: channelIdHex,
      expectedHeld: 0n,
      chainId: config.chain_id,
    },
  );
  const hubDepositTx = await custodianRelayerWallet.sendTransaction({
    to: adjudicatorAddr,
    data: hubDepositPlan.calldata,
  });
  const hubDepositReceipt = await hubDepositTx.wait();
  if (!hubDepositReceipt || hubDepositReceipt.status !== 1) {
    throw new Error(
      `Hub's real AdjudicatorSol.depositFromNote(waUSDC) reverted: ${hubDepositTx.hash}`,
    );
  }

  // Feed Chrome the Hub's real on-chain waUSDC held note + funding amount —
  // `depositRandom` is public calldata of `depositFromNote`, so Alice always
  // knows this value from the on-chain tx (never a wallet-decryption seam).
  await evalJson(
    cdp,
    `(() => {
      document.getElementById('hub-wausdc-held-note-random').value = ${JSON.stringify(hubDepositPlan.depositRandomHex)};
      document.getElementById('hub-wausdc-held-note-value').value = ${JSON.stringify(hubShieldPlan.netAmount.toString())};
      document.getElementById('hub-wausdc-amount').value = ${JSON.stringify(hubShieldPlan.netAmount.toString())};
    })()`,
  );

  // 4. Shield USDC (real approve + PoolSol.shield)
  const leavesBefore = await readPoolNextLeafIndex(rpcUrl, poolAddr);
  await evalJson(
    cdp,
    `document.getElementById('shield-amount').value = ${JSON.stringify(shieldGross.toString())}`,
  );
  await clickButton(cdp, "btn-shield");
  await waitForMode(
    cdp,
    (m) => m.type === "Shielded" && m.balance === Number(shieldNet),
    180_000,
  );

  const usdcAfterShield = await readErc20Balance(
    rpcUrl,
    usdcAddr,
    aliceWallet.address,
  );
  const leavesAfterShield = await readPoolNextLeafIndex(rpcUrl, poolAddr);
  if (usdcBefore - usdcAfterShield !== shieldGross) {
    throw new Error(
      `live shield USDC debit mismatch: before=${usdcBefore} after=${usdcAfterShield} expectedDelta=${shieldGross}`,
    );
  }
  if (leavesAfterShield - leavesBefore !== 2n) {
    throw new Error(
      `live shield leaf count mismatch: before=${leavesBefore} after=${leavesAfterShield} (expected +2 for note + Ruling-15 fee)`,
    );
  }

  // 5. Open Yield Channel [aliceEOA, hubCustodianSol] — real 1x1 Rust prove +
  //    AdjudicatorSol.depositFromNote(USDC) + 2-daemon HTTP Turn 0 co-sign of
  //    the canonical dual-asset [USDC, waUSDC] outcome + POST /hub/swap/fund.
  await evalJson(
    cdp,
    `(() => {
      document.getElementById('channel-id').value = ${JSON.stringify(String(channelNonce))};
      document.getElementById('channel-amount').value = ${JSON.stringify(shieldNet.toString())};
    })()`,
  );
  await clickButton(cdp, "btn-open-channel");
  await waitForMode(
    cdp,
    (m) =>
      m.type === "ChannelOpen" &&
      m.channel_id === channelNonce &&
      m.principal === Number(shieldNet) &&
      m.turn_num === 1,
    240_000,
  );

  const ctxAfterOpen = await evalJson(
    cdp,
    `(() => {
      const c = window.__armadaApp.getLiveContext();
      return {
        channelId: c.liveHeldNote?.channelId ?? null,
        fixedPart: c.liveFixedPart ? {
          participants: c.liveFixedPart.participants,
          channelNonce: c.liveFixedPart.channelNonce.toString(),
          appDefinition: c.liveFixedPart.appDefinition,
          challengeDuration: c.liveFixedPart.challengeDuration.toString(),
        } : null,
      };
    })()`,
  );
  if (
    ctxAfterOpen.channelId?.toLowerCase() !== channelIdHex.toLowerCase() ||
    !ctxAfterOpen.fixedPart
  ) {
    throw new Error(
      `missing/mismatched live channelId/fixedPart after open: ${JSON.stringify(ctxAfterOpen)} (expected ${channelIdHex})`,
    );
  }
  if (
    ctxAfterOpen.fixedPart.participants.length !== 2 ||
    ctxAfterOpen.fixedPart.participants[0].toLowerCase() !==
      aliceWallet.address.toLowerCase() ||
    ctxAfterOpen.fixedPart.participants[1].toLowerCase() !==
      hubCustodianAddr.toLowerCase()
  ) {
    throw new Error(
      `expected [aliceEOA, hubCustodianSol] participants, got ${JSON.stringify(ctxAfterOpen.fixedPart.participants)}`,
    );
  }

  const hubFundingRecord = await api.getChannel(baseUrl, channelIdHex);
  if (hubFundingRecord.latest_turn === null) {
    throw new Error(`no latest_turn recorded for Turn 0 on ${channelIdHex}`);
  }

  // 6. Atomic USDC -> waUSDC swap (I2/I3/I4/AC-041): clicking #btn-accrue
  //    drives the whole live off-chain quote + Alice-signs-first Turn 2 +
  //    Hub's Lean-proved signing gate + watchtower-arming flow.
  await clickButton(cdp, "btn-accrue");
  await waitForMode(
    cdp,
    (m) => m.type === "ChannelOpen" && m.turn_num === 2,
    60_000,
  );

  const ctxAfterSwap = await evalJson(
    cdp,
    `(() => {
      const b = window.__armadaApp.getLiveContext().liveOption2Balances;
      return b ? {
        userUsdc: b.userUsdc.toString(),
        hubUsdc: b.hubUsdc.toString(),
        userWaUsdc: b.userWaUsdc.toString(),
        hubWaUsdc: b.hubWaUsdc.toString(),
      } : null;
    })()`,
  );
  if (ctxAfterSwap === null || BigInt(ctxAfterSwap.userWaUsdc) <= 0n) {
    throw new Error(
      `missing/empty liveOption2Balances after the Option 2 swap: ${JSON.stringify(ctxAfterSwap)}`,
    );
  }
  const userWaUsdcSettled = BigInt(ctxAfterSwap.userWaUsdc);
  const hubUsdcSettled = BigInt(ctxAfterSwap.hubUsdc);

  // 7. AC-041 negative check, live: the Hub's plain /channels/propose-turn
  //    must refuse to blind-sign a turn on this Option 2 swap channel.
  const negativeResp = await fetch(`${hubPeerUrl}/channels/propose-turn`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      channel_id: channelIdHex,
      variable_part: {
        outcome: [],
        app_data_hex: "0x",
        turn_num: 99,
        is_final: false,
      },
    }),
  });
  if (negativeResp.status !== 400) {
    throw new Error(
      `AC-041: expected 400 from Hub's plain /channels/propose-turn on an Option 2 swap channel, got ${negativeResp.status}`,
    );
  }

  // 8. Live Aave v3 Borrower: raise real pool utilization (testAccounts[2]).
  await aaveLiveBorrower.openAaveUsdcBorrow({
    wallet: adversaryWallet,
    poolAddress: aavePoolAddr,
    usdcAddress: usdcAddr,
    collateralAmount,
    borrowAmount,
  });

  // 9. Live Multi-Asset Watchtower Dispute: adversary (testAccounts[2])
  //    submits stale Turn 0 AdjudicatorSol.challenge() -> Alice's
  //    rust-watcher autonomously confirms Turn 2 AdjudicatorSol.checkpoint()
  //    (ChallengeCleared, newTurnNumRecord == 2).
  const turn0Vp = {
    outcome: wireOutcomeToTuple(
      hubFundingRecord.latest_turn.variable_part.outcome,
    ),
    appData: hubFundingRecord.latest_turn.variable_part.app_data_hex,
    turnNum: BigInt(hubFundingRecord.latest_turn.variable_part.turn_num),
    isFinal: hubFundingRecord.latest_turn.variable_part.is_final,
  };
  const sigByParticipant = new Map(
    hubFundingRecord.latest_turn.sigs.map((s) => [
      s.participant.toLowerCase(),
      s.sig,
    ]),
  );
  const turn0Sigs = fixedPart.participants.map((p) => {
    const sig = sigByParticipant.get(p.toLowerCase());
    if (!sig) {
      throw new Error(`missing Turn 0 signature for participant ${p}`);
    }
    return { v: sig.v, r: sig.r, s: sig.s, raw: sig.raw_hex };
  });
  const turn0Signed = { variablePart: turn0Vp, sigs: turn0Sigs };

  const blockBeforeChallenge = await provider.getBlockNumber();
  const turn0StateHash = stateHashOf(channelIdHex, turn0Vp);
  const challengeDigest = ethers.keccak256(
    abiCoder.encode(["bytes32", "string"], [turn0StateHash, "forceMove"]),
  );
  const chalSigRaw = aliceWallet.signingKey.sign(challengeDigest);
  const challengeTx = await adjudicator.challenge(fixedPart, [], turn0Signed, {
    v: chalSigRaw.v,
    r: chalSigRaw.r,
    s: chalSigRaw.s,
    raw: "0x",
  });
  const challengeReceipt = await challengeTx.wait();
  if (!challengeReceipt || challengeReceipt.status !== 1) {
    throw new Error(`adversary challenge() failed: ${challengeTx.hash}`);
  }

  // Poll until rust-watcher autonomously confirms turn-2 FROST checkpoint() -> ChallengeCleared
  const watchDeadline = Date.now() + 120_000;
  let watchtowerTxHash = null;
  while (Date.now() < watchDeadline) {
    const wtRes = await (await fetch(`${baseUrl}/watchtower/responses`)).json();
    const responses = wtRes.responses ?? [];
    if (responses.length > 0 && responses[responses.length - 1].tx_hash) {
      watchtowerTxHash = responses[responses.length - 1].tx_hash;
      break;
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
  if (!watchtowerTxHash) {
    throw new Error(
      "timed out waiting for rust-watcher to broadcast live FROST checkpoint()",
    );
  }
  const wtReceipt = await provider.waitForTransaction(
    watchtowerTxHash,
    1,
    60_000,
  );
  if (!wtReceipt || wtReceipt.status !== 1) {
    throw new Error(
      `rust-watcher checkpoint() tx reverted or missing on-chain: ${watchtowerTxHash}`,
    );
  }

  // Independently verify ChallengeCleared on-chain (proves live HubCustodianSol.isValidSignature accepted FROST sig!)
  const clearedTopic = adjudicatorIface.getEvent("ChallengeCleared").topicHash;
  const clearedLogs = await provider.getLogs({
    address: adjudicatorAddr,
    fromBlock: blockBeforeChallenge,
    toBlock: "latest",
    topics: [clearedTopic, channelIdHex],
  });
  if (clearedLogs.length === 0) {
    throw new Error(`no on-chain ChallengeCleared log for ${channelIdHex}`);
  }
  const decodedCleared = adjudicatorIface.parseLog(
    clearedLogs[clearedLogs.length - 1],
  );
  if (BigInt(decodedCleared.args.newTurnNumRecord) !== 2n) {
    throw new Error(
      `ChallengeCleared newTurnNumRecord=${decodedCleared.args.newTurnNumRecord}, expected 2`,
    );
  }

  // Refresh UI watchtower panel & state
  await clickButton(cdp, "btn-watchtower-refresh");
  await clickButton(cdp, "btn-connect");
  await waitForMode(cdp, (m) => m.type === "Challenged", 15_000);
  const watchtowerDomText = await evalJson(
    cdp,
    "document.getElementById('watchtower-output').textContent",
  );
  if (
    !watchtowerDomText.toLowerCase().includes(watchtowerTxHash.toLowerCase())
  ) {
    throw new Error(
      `#watchtower-output missing confirmed checkpoint tx ${watchtowerTxHash}: ${watchtowerDomText}`,
    );
  }

  // 10. Verify real live Aave v3 yield accrual before settling.
  const yieldResult = await aaveLiveBorrower.waitForRealWaUsdcYield({
    provider,
    waUsdcAddress: waUsdcAddr,
    initialRate: initialWaUsdcRate,
  });
  if (yieldResult.finalRate <= initialWaUsdcRate) {
    throw new Error(
      `expected strictly increasing live waUSDC rate: initial=${initialWaUsdcRate} final=${yieldResult.finalRate}`,
    );
  }

  // 11. Settle via SHIELD: clicking #btn-settle automatically co-signs final
  //     Turn 3 (SettleDirectWaUsdc) across Alice's daemon + Hub's Lean-proved
  //     signing gate over HTTP, then broadcasts live conclude() (EIP-1271
  //     FROST verified!) + independent per-asset transfer(assetIndex=1).
  // Settle #1: Challenged -> Settling
  await clickButton(cdp, "btn-settle");
  await waitForMode(
    cdp,
    (m) => m.type === "Settling" && m.total === Number(hubUsdcSettled),
    240_000,
  );

  // Settle #2: Settling -> Shielded (core_model tracks scalar principal = hubUsdcSettled)
  await clickButton(cdp, "btn-settle");
  await waitForMode(
    cdp,
    (m) => m.type === "Shielded" && m.balance === Number(hubUsdcSettled),
    15_000,
  );

  // 12. Unshield waUSDC to EOA (real 1x1 Rust prove + PoolSol.transact) +
  //     real Aave v3 waUSDC.redeem() recovering real USDC.
  const waUsdcBeforeUnshield = await readErc20Balance(
    rpcUrl,
    waUsdcAddr,
    aliceWallet.address,
  );
  await evalJson(
    cdp,
    `document.getElementById('unshield-amount').value = ${JSON.stringify(hubUsdcSettled.toString())}`,
  );
  await clickButton(cdp, "btn-unshield");
  await waitForMode(cdp, (m) => m.type === "Unshielded", 240_000);

  const waUsdcAfterUnshield = await readErc20Balance(
    rpcUrl,
    waUsdcAddr,
    aliceWallet.address,
  );
  const waUsdcCredit = waUsdcAfterUnshield - waUsdcBeforeUnshield;
  if (waUsdcCredit <= 0n || waUsdcCredit > userWaUsdcSettled) {
    throw new Error(
      `live Option 2 unshield did not credit expected waUSDC on-chain: credit=${waUsdcCredit} max=${userWaUsdcSettled} before=${waUsdcBeforeUnshield} after=${waUsdcAfterUnshield}`,
    );
  }
  const aliceWaUsdc = new ethers.Contract(waUsdcAddr, waUsdcIface, aliceWallet);
  const redeemTx = await aliceWaUsdc.redeem(
    waUsdcCredit,
    aliceWallet.address,
    aliceWallet.address,
  );
  const redeemReceipt = await redeemTx.wait();
  if (!redeemReceipt || redeemReceipt.status !== 1) {
    throw new Error(`Alice's real waUSDC.redeem() reverted: ${redeemTx.hash}`);
  }
  const usdcAfterRedeem = await readErc20Balance(
    rpcUrl,
    usdcAddr,
    aliceWallet.address,
  );
  if (usdcAfterRedeem <= usdcAfterShield) {
    throw new Error(
      `expected a real USDC credit from waUSDC.redeem(): afterShield=${usdcAfterShield} afterRedeem=${usdcAfterRedeem}`,
    );
  }

  // 13. Hub redeems its remaining real waUSDC shares (I7 slippage-checked).
  const hubWaUsdcBeforeRedeem = await readErc20Balance(
    rpcUrl,
    waUsdcAddr,
    hubCustodianAddr,
  );
  const hubRedeemResult = await api.postHubVaultRedeem(hubPeerUrl, {
    shares: hubWaUsdcBeforeRedeem.toString(10),
  });

  const receiptsRes = await (await fetch(`${baseUrl}/action/receipts`)).json();
  const receipts = receiptsRes.receipts ?? [];
  const kinds = receipts.map((r) => r.effect_kind);
  for (const required of [
    "SubmitShield",
    "SubmitDepositFromNote",
    "SubmitConcludeShield",
    "SubmitTransferShield",
    "SubmitUnshield",
  ]) {
    if (!kinds.includes(required)) {
      throw new Error(
        `missing confirmed receipt kind '${required}'; got: ${JSON.stringify(kinds)}`,
      );
    }
  }
  for (const r of receipts) {
    if (r.status !== true || !(r.block_number > 0) || !(r.gas_used > 0)) {
      throw new Error(`invalid receipt row: ${JSON.stringify(r)}`);
    }
  }

  return {
    channelId: channelIdHex,
    channelNonce,
    participants: fixedPart.participants,
    hubCustodianFrostPeerKind: hubConfig.peer_kind,
    hubWrapResult: wrapResult,
    hubDepositTxHash: hubDepositTx.hash,
    challengeTxHash: challengeTx.hash,
    watchtowerCheckpointTxHash: watchtowerTxHash,
    redeemTxHash: redeemTx.hash,
    hubRedeemResult,
    usdcBefore: usdcBefore.toString(),
    usdcAfterShield: usdcAfterShield.toString(),
    usdcAfterRedeem: usdcAfterRedeem.toString(),
    waUsdcAfterUnshield: waUsdcAfterUnshield.toString(),
    initialWaUsdcRate: initialWaUsdcRate.toString(),
    finalWaUsdcRate: yieldResult.finalRate.toString(),
    receipts,
  };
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
  if (args.circuitsDir !== null && args.manifest === null) {
    process.stderr.write(
      "e2e-browser-chrome.mjs: --circuits-dir requires --manifest <path> --rpc <url>\n",
    );
    process.exit(1);
  }

  let manifest = null;
  let manifestDir = null;
  if (args.manifest !== null) {
    const manifestPath = isAbsolute(args.manifest)
      ? args.manifest
      : join(cwd, args.manifest);
    manifestDir = dirname(manifestPath);
    manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    if (!manifest.charterHubCustodian?.hubCustodianSol) {
      process.stderr.write(
        "e2e-browser-chrome.mjs: --manifest has no charterHubCustodian.hubCustodianSol\n",
      );
      process.exit(1);
    }
    if (
      args.circuitsDir !== null &&
      (!manifest.assets?.waUSDC || !manifest.aave?.pool)
    ) {
      process.stderr.write(
        "e2e-browser-chrome.mjs: --manifest has no assets.waUSDC/aave.pool (required for ADR-0017 Option 2 liveFullMode)\n",
      );
      process.exit(1);
    }
  }

  const liveFullMode = manifest !== null && args.circuitsDir !== null;
  const circuitsDir =
    args.circuitsDir === null
      ? null
      : isAbsolute(args.circuitsDir)
        ? args.circuitsDir
        : join(cwd, args.circuitsDir);

  const cleanups = [];
  let daemon = null;
  let hubDaemon = null;
  let chrome = null;
  let exitCode = 1;
  try {
    const resolved = resolveDaemon(cwd, args);
    if (resolved.cleanup) cleanups.push(resolved.cleanup);

    const workDir = mkdtempSync(join(tmpdir(), "e2e-browser-chrome-work-"));
    cleanups.push(() => rmSync(workDir, { recursive: true, force: true }));
    const dbPath = join(workDir, "daemon.sqlite3");

    const daemonArgs = [
      "--listen",
      "127.0.0.1:0",
      "--db",
      dbPath,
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
      if (liveFullMode) {
        const chainIdHex = await rpcJson(args.rpc, "eth_chainId", []);
        const chainId = Number.parseInt(chainIdHex, 16);
        const headHex = await rpcJson(args.rpc, "eth_blockNumber", []);
        const deployBlock = Math.max(0, Number.parseInt(headHex, 16) - 5);
        const walletSignerKey = readAccountKey(
          manifestDir,
          manifest.testAccounts[0],
        );
        const checkpointSignerKey = readAccountKey(
          manifestDir,
          manifest.testAccounts[3],
        );
        daemonArgs.push(
          "--chain-id",
          String(chainId),
          "--usdc-address",
          manifest.armada.usdc,
          "--wa-usdc",
          manifest.assets.waUSDC,
          "--pool",
          manifest.armadaSol.pool,
          "--adjudicator",
          manifest.charterAdjudicatorSol.adjudicatorSol,
          "--consensus-app",
          manifest.charterConsensusApp.consensusAppSol,
          "--wallet-signer",
          walletSignerKey,
          "--checkpoint-signer",
          checkpointSignerKey,
          "--circuits-dir",
          circuitsDir,
          "--deploy-block",
          String(deployBlock),
        );
      }
    }
    daemon = await spawnDaemon(resolved.binPath, daemonArgs);

    if (liveFullMode) {
      const share1 = join(manifestDir, "share-1");
      const share2 = join(manifestDir, "share-2");
      if (!existsSync(share1) || !existsSync(share2)) {
        throw new Error(
          `liveFullMode requires FROST share files next to manifest (${share1}, ${share2})`,
        );
      }
      const hubChainIdHex = await rpcJson(args.rpc, "eth_chainId", []);
      const hubChainId = Number.parseInt(hubChainIdHex, 16);
      const hubWalletSignerKey = readAccountKey(
        manifestDir,
        manifest.testAccounts[1],
      );
      const hubDbPath = join(workDir, "hub-custodian.sqlite3");
      const hubDaemonArgs = [
        "--listen",
        "127.0.0.1:0",
        "--db",
        hubDbPath,
        "--evm-rpc-url",
        args.rpc,
        "--hub-custodian",
        manifest.charterHubCustodian.hubCustodianSol,
        "--wa-usdc",
        manifest.assets.waUSDC,
        "--usdc-address",
        manifest.armada.usdc,
        "--pool",
        manifest.armadaSol.pool,
        "--adjudicator",
        manifest.charterAdjudicatorSol.adjudicatorSol,
        "--chain-id",
        String(hubChainId),
        "--wallet-signer",
        hubWalletSignerKey,
        "--relayer-sender",
        manifest.testAccounts[1].address,
        "--frost-shares",
        `${share1},${share2}`,
        "--poll-interval-ms",
        "0",
      ];
      hubDaemon = await spawnDaemon(resolved.binPath, hubDaemonArgs);
    }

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

    const loaded = cdp.once("Page.loadEventFired", 15_000);
    await cdp.send("Page.navigate", { url: `${daemon.baseUrl}/` });
    await loaded;

    let flowOk = false;
    let flowError = null;
    let liveDetails = null;
    try {
      if (liveFullMode) {
        liveDetails = await runLivePosFlow(
          cdp,
          daemon.baseUrl,
          hubDaemon.baseUrl,
          args.rpc,
          manifest,
          manifestDir,
          cwd,
        );
      } else {
        await runFlow(cdp, daemon.baseUrl);
      }
      flowOk = true;
    } catch (e) {
      flowError = e.stack ?? e.message ?? String(e);
    }
    cdp.close();

    let livePos = null;
    if (manifest !== null) {
      livePos = await checkLivePos(daemon.baseUrl, manifest);
    }

    // In liveFullMode, kill & restart the daemon against the SAME SQLite db
    // to prove mined receipts and Unshielded mode persist across restart.
    let restartPersistenceOk = null;
    if (liveFullMode && flowOk) {
      await stopProcess(daemon.child);
      daemon = await spawnDaemon(resolved.binPath, daemonArgs);

      if (liveFullMode) {
        const share1 = join(manifestDir, "share-1");
        const share2 = join(manifestDir, "share-2");
        if (!existsSync(share1) || !existsSync(share2)) {
          throw new Error(
            `liveFullMode requires FROST share files next to manifest (${share1}, ${share2})`,
          );
        }
        const hubChainIdHexRestart = await rpcJson(args.rpc, "eth_chainId", []);
        const hubChainIdRestart = Number.parseInt(hubChainIdHexRestart, 16);
        const hubWalletSignerKeyRestart = readAccountKey(
          manifestDir,
          manifest.testAccounts[1],
        );
        const hubDbPath = join(workDir, "hub-custodian.sqlite3");
        const hubDaemonArgs = [
          "--listen",
          "127.0.0.1:0",
          "--db",
          hubDbPath,
          "--evm-rpc-url",
          args.rpc,
          "--hub-custodian",
          manifest.charterHubCustodian.hubCustodianSol,
          "--wa-usdc",
          manifest.assets.waUSDC,
          "--usdc-address",
          manifest.armada.usdc,
          "--pool",
          manifest.armadaSol.pool,
          "--adjudicator",
          manifest.charterAdjudicatorSol.adjudicatorSol,
          "--chain-id",
          String(hubChainIdRestart),
          "--wallet-signer",
          hubWalletSignerKeyRestart,
          "--relayer-sender",
          manifest.testAccounts[1].address,
          "--frost-shares",
          `${share1},${share2}`,
          "--poll-interval-ms",
          "0",
        ];
        hubDaemon = await spawnDaemon(resolved.binPath, hubDaemonArgs);
      }
      const stateAfter = await (await fetch(`${daemon.baseUrl}/state`)).json();
      const receiptsAfter = await (
        await fetch(`${daemon.baseUrl}/action/receipts`)
      ).json();
      restartPersistenceOk =
        stateAfter.mode?.type === "Unshielded" &&
        Array.isArray(receiptsAfter.receipts) &&
        receiptsAfter.receipts.length === liveDetails.receipts.length &&
        receiptsAfter.receipts.every(
          (r, i) => r.tx_hash === liveDetails.receipts[i].tx_hash,
        );
    }

    const zeroPageErrorsOk = pageErrors.length === 0;
    const ok =
      flowOk &&
      zeroPageErrorsOk &&
      (livePos === null || (livePos.hubCustodianOk && livePos.healthOk)) &&
      (restartPersistenceOk === null || restartPersistenceOk === true);

    process.stdout.write(
      `${JSON.stringify({
        ok,
        liveFullMode,
        flowOk,
        flowError,
        zeroPageErrorsOk,
        pageErrors,
        liveHubCustodianOk: livePos?.hubCustodianOk ?? null,
        liveHealthOk: livePos?.healthOk ?? null,
        restartPersistenceOk,
        liveDetails,
      })}\n`,
    );
    exitCode = ok ? 0 : 1;
  } catch (e) {
    process.stderr.write(`e2e-browser-chrome.mjs: ${e.stack ?? e}\n`);
    exitCode = 1;
  } finally {
    if (chrome) await stopProcess(chrome.child);
    if (hubDaemon) await stopProcess(hubDaemon.child);
    if (daemon) await stopProcess(daemon.child);
    for (const cleanup of cleanups.reverse()) cleanup();
  }
  process.exit(exitCode);
}

main(process.argv.slice(2));
