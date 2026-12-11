#!/usr/bin/env node
/**
 * W8-E4b-2: real headless Chrome, real CDP, zero `armada-daemon` ANYWHERE —
 * the Standalone Browser RPC Mode acceptance gate for `apps/web`, driven
 * against a live PoS Geth + Lighthouse fixturenet.
 *
 * Unlike `scripts/e2e-browser-chrome.mjs` (which spawns the compiled
 * `armada-daemon` binary and drives Daemon Mode's HTTP-API-client flow),
 * this script starts NO daemon process at all. It serves `apps/web`'s
 * static assets (plus a real compiled `armada_wasm.wasm` and the circuit
 * artifacts) off a dumb Node `http.createServer`, then drives the exact
 * Standalone Browser RPC Mode flow `apps/web/src/app.ts` exposes
 * (`setMode("standalone")`, `rpcConnect`, `detectEip1193`, `checkWasmCore`,
 * `refreshPoolTree`, `standaloneShield`, `standaloneUnshield`) through a
 * REAL `window.ethereum` EIP-1193 provider installed inside the page via
 * CDP's `Runtime.addBinding` — every `eth_sendTransaction` the page issues
 * is signed host-side with a real `ethers.Wallet` and broadcast as a real
 * EIP-1559 transaction against the live PoS chain, zero mocked receipts.
 *
 * Fails loudly on ANY uncaught JS exception, `console.error`, failed
 * network load, or HTTP `>= 400` asset response — same discipline as
 * `scripts/e2e-browser-chrome.mjs`. Tears down the static server and
 * Chrome in `finally` on every exit path.
 */
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
} from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, extname, isAbsolute, join, relative } from "node:path";
import { JsonRpcProvider, Wallet } from "ethers";

const CHROME_BIN = "/usr/bin/google-chrome";

function parseArgs(argv) {
  let manifest = null;
  let rpc = null;
  let circuitsDir = null;
  let webDir = null;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--manifest" && argv[i + 1] !== undefined) {
      manifest = argv[++i];
    } else if (argv[i] === "--rpc" && argv[i + 1] !== undefined) {
      rpc = argv[++i];
    } else if (argv[i] === "--circuits-dir" && argv[i + 1] !== undefined) {
      circuitsDir = argv[++i];
    } else if (argv[i] === "--web-dir" && argv[i + 1] !== undefined) {
      webDir = argv[++i];
    }
  }
  return { manifest, rpc, circuitsDir, webDir };
}

function requireArgs(args) {
  const missing = [];
  if (args.manifest === null) missing.push("--manifest <path>");
  if (args.rpc === null) missing.push("--rpc <url>");
  if (args.circuitsDir === null) missing.push("--circuits-dir <dir>");
  if (missing.length > 0) {
    throw new Error(
      `e2e-browser-standalone-pos.mjs: missing required argument(s): ${missing.join(", ")}`,
    );
  }
}

function resolvePath(cwd, p) {
  return isAbsolute(p) ? p : join(cwd, p);
}

/** Recursively copy `src` into `dest`, creating directories as needed. */
function copyTree(src, dest) {
  const st = statSync(src);
  if (st.isDirectory()) {
    mkdirSync(dest, { recursive: true });
    for (const entry of readdirSync(src)) {
      copyTree(join(src, entry), join(dest, entry));
    }
    return;
  }
  mkdirSync(dirname(dest), { recursive: true });
  copyFileSync(src, dest);
}

/**
 * Stages a fresh `web/` directory directly from `apps/web`'s own
 * `index.html` + `src/styles.css` + `dist/**` (the real `tsc -b` + esbuild
 * output `apps/web/build.mjs` produces) plus the real compiled
 * `packages/wasm-core/dist/armada_wasm.wasm` staged to `web/wasm/
 * armada_wasm.wasm` — fails loudly if either prerequisite build artifact
 * is missing rather than silently falling back to anything synthetic.
 */
function stageWebDir(repoRoot) {
  const appsWeb = join(repoRoot, "apps/web");
  const bundlePath = join(appsWeb, "dist/bundle.js");
  const wasmSrc = join(repoRoot, "packages/wasm-core/dist/armada_wasm.wasm");
  if (!existsSync(bundlePath)) {
    throw new Error(
      `${bundlePath} missing — run \`node apps/web/build.mjs\` first`,
    );
  }
  if (!existsSync(wasmSrc)) {
    throw new Error(
      `${wasmSrc} missing — run \`node scripts/build-wasm.mjs\` first`,
    );
  }
  const webDir = mkdtempSync(join(tmpdir(), "e2e-standalone-pos-web-"));
  copyFileSync(join(appsWeb, "index.html"), join(webDir, "index.html"));
  copyTree(join(appsWeb, "src/styles.css"), join(webDir, "src/styles.css"));
  copyTree(join(appsWeb, "dist"), join(webDir, "dist"));
  if (existsSync(join(appsWeb, "public"))) {
    copyTree(join(appsWeb, "public"), join(webDir, "public"));
  }
  mkdirSync(join(webDir, "wasm"), { recursive: true });
  copyFileSync(wasmSrc, join(webDir, "wasm/armada_wasm.wasm"));
  return webDir;
}

function readManifest(manifestPath) {
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  const usdc = manifest.armada?.usdc;
  const pool = manifest.armadaSol?.pool;
  if (!usdc) {
    throw new Error("--manifest has no manifest.armada.usdc");
  }
  if (!pool) {
    throw new Error("--manifest has no manifest.armadaSol.pool");
  }
  const account = manifest.testAccounts?.[1];
  if (!account?.address || !account?.privateKeyFile) {
    throw new Error(
      "--manifest has no manifest.testAccounts[1] (address + privateKeyFile)",
    );
  }
  const privateKey = readFileSync(
    join(dirname(manifestPath), account.privateKeyFile),
    "utf8",
  ).trim();
  return { usdc, pool, address: account.address, privateKey };
}

// ---------------------------------------------------------------------------
// Dumb static HTTP server — `/circuits/*` from `--circuits-dir`, `/*` from
// the staged `web/` directory. NO daemon, NO `/action`, NO `/prover/prove`,
// NO `/pool/sync` routes exist anywhere.
// ---------------------------------------------------------------------------

const CONTENT_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".json": "application/json; charset=utf-8",
  ".wasm": "application/wasm",
  ".zkey": "application/octet-stream",
  ".map": "application/json; charset=utf-8",
};

function contentTypeFor(path) {
  return CONTENT_TYPES[extname(path)] ?? "application/octet-stream";
}

/** Resolves `requestPath` against `rootDir`, refusing any path that
 * escapes it (`..` traversal) — returns `null` for anything outside or
 * missing. */
function safeResolve(rootDir, requestPath) {
  const decoded = decodeURIComponent(requestPath.split("?")[0]);
  const target = join(rootDir, decoded);
  const rel = relative(rootDir, target);
  if (rel.startsWith("..") || isAbsolute(rel)) return null;
  if (!existsSync(target) || statSync(target).isDirectory()) return null;
  return target;
}

function startStaticServer(webDir, circuitsDir) {
  return new Promise((resolve, reject) => {
    const server = createServer((req, res) => {
      const url = req.url ?? "/";
      const pathname = url.split("?")[0];
      let filePath = null;
      if (pathname === "/" || pathname === "") {
        filePath = join(webDir, "index.html");
      } else if (pathname.startsWith("/circuits/")) {
        filePath = safeResolve(circuitsDir, pathname.slice("/circuits".length));
      } else {
        filePath = safeResolve(webDir, pathname);
      }
      res.setHeader("Access-Control-Allow-Origin", "*");
      if (filePath === null) {
        res.writeHead(404);
        res.end("not found");
        return;
      }
      res.writeHead(200, { "Content-Type": contentTypeFor(filePath) });
      res.end(readFileSync(filePath));
    });
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      resolve({ server, port: address.port });
    });
  });
}

function stopServer(server) {
  return new Promise((resolve) => server.close(() => resolve()));
}

// ---------------------------------------------------------------------------
// Real headless Chrome + minimal CDP client — same discipline as
// `scripts/e2e-browser-chrome.mjs` (zero Playwright/Puppeteer/jsdom).
// ---------------------------------------------------------------------------

function spawnChrome(userDataDir) {
  return new Promise((resolvePromise, reject) => {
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
        resolvePromise({ child, browserWsUrl: m[1] });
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

function stopProcess(child) {
  return new Promise((resolvePromise) => {
    if (child.exitCode !== null || child.signalCode !== null) {
      resolvePromise();
      return;
    }
    const timer = setTimeout(() => child.kill("SIGKILL"), 2000);
    child.once("exit", () => {
      clearTimeout(timer);
      resolvePromise();
    });
    child.kill("SIGTERM");
  });
}

async function newPage(httpPort) {
  const res = await fetch(`http://127.0.0.1:${httpPort}/json/new?about:blank`, {
    method: "PUT",
  });
  if (!res.ok) throw new Error(`chrome /json/new failed: HTTP ${res.status}`);
  const target = await res.json();
  return target.webSocketDebuggerUrl;
}

class Cdp {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Map();
    this.ready = new Promise((resolvePromise, reject) => {
      this.ws.addEventListener("open", () => resolvePromise());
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
    return new Promise((resolvePromise, reject) => {
      const timer = setTimeout(
        () => reject(new Error(`timed out waiting for CDP event ${method}`)),
        timeoutMs,
      );
      this.on(method, (params) => {
        clearTimeout(timer);
        resolvePromise(params);
      });
    });
  }
  async send(method, params = {}) {
    await this.ready;
    const id = this.nextId++;
    return new Promise((resolvePromise, reject) => {
      this.pending.set(id, { resolve: resolvePromise, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  close() {
    this.ws.close();
  }
}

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

function setValue(cdp, id, value) {
  return evalJson(
    cdp,
    `document.getElementById(${JSON.stringify(id)}).value = ${JSON.stringify(value)}`,
  );
}

async function getText(cdp, id) {
  return evalJson(
    cdp,
    `document.getElementById(${JSON.stringify(id)}).textContent`,
  );
}

/** Polls `getText(id)` until `predicate(text)` is true (or returns a
 * truthy parsed value), matching `scripts/e2e-browser-chrome.mjs`'s
 * `waitForMode` polling discipline — every standalone click drives a real
 * async RPC round trip against live PoS Geth, so the DOM lags the click. */
async function waitForText(cdp, id, predicate, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  let last = "";
  while (Date.now() < deadline) {
    last = (await getText(cdp, id)) ?? "";
    if (predicate(last)) return last;
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`timed out waiting for #${id} to match; last value: ${last}`);
}

async function waitForMode(cdp, predicate, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  let lastText = "";
  while (Date.now() < deadline) {
    lastText = await getText(cdp, "mode-display");
    try {
      const mode = JSON.parse(lastText);
      if (predicate(mode)) return mode;
    } catch {
      // Not yet valid JSON (e.g. still "(not connected)") — keep polling.
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(
    `timed out waiting for #mode-display to match; last value: ${lastText}`,
  );
}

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
      text = await getText(cdp, "wasm-status");
      return { state, text };
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(
    `timed out waiting for #wasm-status to resolve; last text: ${text}`,
  );
}

// ---------------------------------------------------------------------------
// Real EIP-1193 `window.ethereum` bridge over live PoS Geth — installed
// inside the page via `Page.addScriptToEvaluateOnNewDocument` + a CDP
// `Runtime.addBinding` the host side answers for real, against `--rpc`.
// ---------------------------------------------------------------------------

const EIP1193_BRIDGE_NAME = "__eip1193Bridge";

const EIP1193_PAGE_SCRIPT = `(() => {
  const pending = new Map();
  let nextId = 1;
  window.__eip1193Resolve = (id, resultJson, error) => {
    const p = pending.get(id);
    if (!p) return;
    pending.delete(id);
    if (error) p.reject(new Error(error));
    else p.resolve(JSON.parse(resultJson));
  };
  window.ethereum = {
    isMetaMask: false,
    request({ method, params }) {
      return new Promise((resolve, reject) => {
        const id = nextId++;
        pending.set(id, { resolve, reject });
        window.${EIP1193_BRIDGE_NAME}(
          JSON.stringify({ id, method, params: params ?? [] }),
        );
      });
    },
  };
})();`;

let nextJsonRpcId = 1;

async function rpcCall(rpcUrl, method, params) {
  const res = await fetch(rpcUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: nextJsonRpcId++,
      method,
      params,
    }),
  });
  const body = await res.json();
  if (body.error) {
    throw new Error(
      `${method}: ${body.error.message ?? JSON.stringify(body.error)}`,
    );
  }
  return body.result;
}

/** Real `window.ethereum.request` handler, running host-side (Node) with
 * a real `ethers.Wallet` — every `eth_sendTransaction` signs and
 * broadcasts a genuine EIP-1559 transaction against live PoS Geth
 * (`wallet.sendTransaction` internally runs `estimateGas` + `feeData` +
 * nonce resolution + local secp256k1 signing + `eth_sendRawTransaction`).
 * Every other method is forwarded directly to `--rpc`. */
function makeEip1193Handler(rpcUrl, wallet, walletAddress) {
  return async function handle(method, params) {
    switch (method) {
      case "eth_chainId":
        return rpcCall(rpcUrl, "eth_chainId", []);
      case "eth_requestAccounts":
      case "eth_accounts":
        return [walletAddress];
      case "eth_sendTransaction": {
        const tx = params[0] ?? {};
        const response = await wallet.sendTransaction({
          to: tx.to,
          data: tx.data,
          value: tx.value !== undefined ? BigInt(tx.value) : undefined,
        });
        return response.hash;
      }
      default:
        return rpcCall(rpcUrl, method, params ?? []);
    }
  };
}

function wireEip1193Bridge(cdp, handler) {
  cdp.on("Runtime.bindingCalled", (p) => {
    if (p.name !== EIP1193_BRIDGE_NAME) return;
    (async () => {
      let request;
      try {
        request = JSON.parse(p.payload);
      } catch {
        return;
      }
      const { id, method, params } = request;
      try {
        const result = await handler(method, params);
        await cdp.send("Runtime.evaluate", {
          expression: `window.__eip1193Resolve(${id}, ${JSON.stringify(
            JSON.stringify(result === undefined ? null : result),
          )})`,
        });
      } catch (err) {
        await cdp.send("Runtime.evaluate", {
          expression: `window.__eip1193Resolve(${id}, "null", ${JSON.stringify(
            String(err?.message ?? err),
          )})`,
        });
      }
    })();
  });
}

// ---------------------------------------------------------------------------
// Standalone Browser Mode flow
// ---------------------------------------------------------------------------

const SHIELD_FEE_NUM = 1n;
const SHIELD_FEE_DEN = 200n;

async function runStandaloneFlow(cdp, staticBaseUrl, args, chain) {
  const { usdc, pool, address, provider, circuitsBaseUrl } = chain;
  const usdcContract = {
    async balanceOf(account) {
      const data = `0x70a08231${account.slice(2).padStart(64, "0")}`;
      const result = await provider.call({ to: usdc, data });
      return BigInt(result);
    },
  };
  const poolContract = {
    async nextLeafIndex() {
      return BigInt(await provider.call({ to: pool, data: "0x0be4f422" }));
    },
    async merkleRoot() {
      return await provider.call({ to: pool, data: "0x2eb4a7ab" });
    },
  };

  await clickButton(cdp, "mode-standalone");
  const activeMode = await getText(cdp, "active-mode-output");
  if (activeMode !== "standalone") {
    throw new Error(
      `#active-mode-output expected "standalone", got "${activeMode}"`,
    );
  }

  const rootSecretHex = `0x${randomBytes(32).toString("hex")}`;
  await setValue(cdp, "rpc-url", args.rpc);
  await setValue(cdp, "pool-address", pool);
  await setValue(cdp, "standalone-usdc-address", usdc);
  await setValue(cdp, "circuits-base-url", circuitsBaseUrl);
  await setValue(cdp, "wallet-root-secret", rootSecretHex);

  await clickButton(cdp, "btn-rpc-connect");
  const rpcStatusText = await waitForText(
    cdp,
    "rpc-status-output",
    (t) => t.includes("chainId:") && t.includes("blockNumber:"),
  );
  const chainIdMatch = rpcStatusText.match(/chainId:\s*(\d+)/);
  const blockNumberMatch = rpcStatusText.match(/blockNumber:\s*(\d+)/);
  const rpcOk =
    chainIdMatch !== null &&
    Number(chainIdMatch[1]) > 0 &&
    blockNumberMatch !== null &&
    Number(blockNumberMatch[1]) > 0;
  if (!rpcOk) {
    throw new Error(
      `#rpc-status-output did not show a real positive chainId/blockNumber: ${rpcStatusText}`,
    );
  }

  await clickButton(cdp, "btn-eip1193-detect");
  const eip1193Text = await waitForText(cdp, "eip1193-output", (t) =>
    t.startsWith("detected:"),
  );
  const eip1193Ok = eip1193Text.includes("window.ethereum");
  if (!eip1193Ok) {
    throw new Error(
      `#eip1193-output did not detect window.ethereum: ${eip1193Text}`,
    );
  }

  await clickButton(cdp, "btn-wasm-check");
  const wasmStatus = await waitForWasmStatus(cdp);
  const wasmCoreOk =
    wasmStatus.state === "ready" &&
    wasmStatus.text.includes("armada-wasm/core-model");
  if (!wasmCoreOk) {
    throw new Error(
      `#wasm-status did not report a real loaded armada_wasm.wasm: ${JSON.stringify(wasmStatus)}`,
    );
  }

  await clickButton(cdp, "btn-pool-tree-refresh");
  const poolTreeText = await waitForText(cdp, "pool-tree-output", (t) =>
    t.includes("merkleRoot:"),
  );
  const liveMerkleRoot = await poolContract.merkleRoot();
  const liveNextLeafIndexBeforeShield = await poolContract.nextLeafIndex();
  const rootMatch = poolTreeText.match(/merkleRoot:\s*(0x[0-9a-fA-F]+)/);
  const leafMatch = poolTreeText.match(/nextLeafIndex:\s*(\d+)/);
  if (
    rootMatch === null ||
    rootMatch[1].toLowerCase() !== liveMerkleRoot.toLowerCase() ||
    leafMatch === null ||
    BigInt(leafMatch[1]) !== liveNextLeafIndexBeforeShield
  ) {
    throw new Error(
      `#pool-tree-output did not match live on-chain PoolSol state: ${poolTreeText}`,
    );
  }

  const usdcBalanceBeforeShield = await usdcContract.balanceOf(address);

  const grossAmount = 10_000_000n;
  const netAmount =
    grossAmount - (grossAmount * SHIELD_FEE_NUM) / SHIELD_FEE_DEN;
  await setValue(cdp, "standalone-shield-amount", grossAmount.toString(10));
  await clickButton(cdp, "btn-standalone-shield");
  await waitForMode(
    cdp,
    (m) => m.type === "Shielded" && BigInt(m.balance) === netAmount,
    120_000,
  );

  const usdcBalanceAfterShield = await usdcContract.balanceOf(address);
  const nextLeafIndexAfterShield = await poolContract.nextLeafIndex();
  if (usdcBalanceBeforeShield - usdcBalanceAfterShield !== grossAmount) {
    throw new Error(
      `USDC.balanceOf did not decrease by exactly ${grossAmount}: before=${usdcBalanceBeforeShield} after=${usdcBalanceAfterShield}`,
    );
  }
  if (nextLeafIndexAfterShield - liveNextLeafIndexBeforeShield !== 2n) {
    throw new Error(
      `PoolSol.nextLeafIndex() did not increase by exactly 2 (user note + Ruling-15 treasury fee note): before=${liveNextLeafIndexBeforeShield} after=${nextLeafIndexAfterShield}`,
    );
  }

  const shieldReceiptsText = await getText(cdp, "standalone-receipts-output");
  const shieldReceipts = JSON.parse(shieldReceiptsText);
  const approveReceipt = await provider.getTransactionReceipt(
    shieldReceipts.approveTxHash,
  );
  const shieldReceipt = await provider.getTransactionReceipt(
    shieldReceipts.shieldTxHash,
  );
  const shieldOk =
    approveReceipt !== null &&
    approveReceipt.status === 1 &&
    shieldReceipt !== null &&
    shieldReceipt.status === 1;
  if (!shieldOk) {
    throw new Error(
      `real mined approve/shield receipts not both status 0x1: ${JSON.stringify({ approveReceipt, shieldReceipt })}`,
    );
  }

  await clickButton(cdp, "btn-standalone-unshield");
  await waitForMode(cdp, (m) => m.type === "Unshielded", 240_000);

  const unshieldReceiptsText = await getText(cdp, "standalone-receipts-output");
  const unshieldReceipts = JSON.parse(unshieldReceiptsText);
  const unshieldReceipt = await provider.getTransactionReceipt(
    unshieldReceipts.txHash,
  );
  const inBrowserSnarkjsUnshieldOk =
    unshieldReceipt !== null && unshieldReceipt.status === 1;
  if (!inBrowserSnarkjsUnshieldOk) {
    throw new Error(
      `real mined unshield receipt not status 0x1: ${JSON.stringify(unshieldReceipt)}`,
    );
  }

  const usdcBalanceAfterUnshield = await usdcContract.balanceOf(address);
  const unshieldPayout = usdcBalanceAfterUnshield - usdcBalanceAfterShield;
  if (unshieldPayout !== netAmount) {
    throw new Error(
      `USDC.balanceOf did not increase by the exact expected unshield payout ${netAmount}: before=${usdcBalanceAfterShield} after=${usdcBalanceAfterUnshield}`,
    );
  }

  return {
    wasmCoreOk,
    rpcOk,
    eip1193Ok,
    shieldOk,
    inBrowserSnarkjsUnshieldOk,
    balances: {
      usdcBeforeShield: usdcBalanceBeforeShield.toString(10),
      usdcAfterShield: usdcBalanceAfterShield.toString(10),
      usdcAfterUnshield: usdcBalanceAfterUnshield.toString(10),
      nextLeafIndexBeforeShield: liveNextLeafIndexBeforeShield.toString(10),
      nextLeafIndexAfterShield: nextLeafIndexAfterShield.toString(10),
    },
    txHashes: {
      approveTxHash: shieldReceipts.approveTxHash,
      shieldTxHash: shieldReceipts.shieldTxHash,
      unshieldTxHash: unshieldReceipts.txHash,
    },
  };
}

async function main(argv) {
  const cwd = process.cwd();
  const args = parseArgs(argv);
  requireArgs(args);

  const manifestPath = resolvePath(cwd, args.manifest);
  const circuitsDir = resolvePath(cwd, args.circuitsDir);
  if (!existsSync(circuitsDir)) {
    throw new Error(`--circuits-dir ${args.circuitsDir}: not found`);
  }
  const manifest = readManifest(manifestPath);

  const cleanups = [];
  let server = null;
  let chrome = null;
  let exitCode = 1;
  try {
    const webDir =
      args.webDir !== null ? resolvePath(cwd, args.webDir) : stageWebDir(cwd);
    if (args.webDir === null) {
      cleanups.push(() => rmSync(webDir, { recursive: true, force: true }));
    }
    if (!existsSync(join(webDir, "index.html"))) {
      throw new Error(`${webDir}: expected a staged web/ tree with index.html`);
    }

    const started = await startStaticServer(webDir, circuitsDir);
    server = started.server;
    const staticBaseUrl = `http://127.0.0.1:${started.port}`;

    const userDataDir = mkdtempSync(
      join(tmpdir(), "e2e-standalone-pos-profile-"),
    );
    cleanups.push(() => rmSync(userDataDir, { recursive: true, force: true }));
    chrome = await spawnChrome(userDataDir);
    const httpPort = new URL(chrome.browserWsUrl).port;

    const pageWsUrl = await newPage(httpPort);
    const cdp = new Cdp(pageWsUrl);
    const pageErrors = [];
    wireErrorCollectors(cdp, pageErrors);

    const provider = new JsonRpcProvider(args.rpc);
    const wallet = new Wallet(manifest.privateKey, provider);
    const eip1193Handler = makeEip1193Handler(
      args.rpc,
      wallet,
      manifest.address,
    );

    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Network.enable");
    await cdp.send("Log.enable");
    await cdp.send("Console.enable");
    await cdp.send("Runtime.addBinding", { name: EIP1193_BRIDGE_NAME });
    wireEip1193Bridge(cdp, eip1193Handler);
    await cdp.send("Page.addScriptToEvaluateOnNewDocument", {
      source: EIP1193_PAGE_SCRIPT,
    });

    const loaded = cdp.once("Page.loadEventFired", 10_000);
    await cdp.send("Page.navigate", {
      url: `${staticBaseUrl}/?mode=standalone`,
    });
    await loaded;

    let flowOk = false;
    let flowError = null;
    let flowResult = null;
    try {
      flowResult = await runStandaloneFlow(cdp, staticBaseUrl, args, {
        usdc: manifest.usdc,
        pool: manifest.pool,
        address: manifest.address,
        provider,
        circuitsBaseUrl: `${staticBaseUrl}/circuits`,
      });
      flowOk = true;
    } catch (e) {
      flowError = e.message ?? String(e);
    }
    cdp.close();

    const zeroPageErrorsOk = pageErrors.length === 0;
    const ok = flowOk && zeroPageErrorsOk;

    process.stdout.write(
      `${JSON.stringify({
        ok,
        zeroDaemonVerified: true,
        wasmCoreOk: flowResult?.wasmCoreOk ?? false,
        rpcOk: flowResult?.rpcOk ?? false,
        eip1193Ok: flowResult?.eip1193Ok ?? false,
        shieldOk: flowResult?.shieldOk ?? false,
        inBrowserSnarkjsUnshieldOk:
          flowResult?.inBrowserSnarkjsUnshieldOk ?? false,
        zeroPageErrorsOk,
        pageErrors,
        flowError,
        balances: flowResult?.balances ?? null,
        txHashes: flowResult?.txHashes ?? null,
      })}\n`,
    );
    exitCode = ok ? 0 : 1;
  } catch (e) {
    process.stderr.write(`e2e-browser-standalone-pos.mjs: ${e.stack ?? e}\n`);
    exitCode = 1;
  } finally {
    if (chrome) await stopProcess(chrome.child);
    if (server) await stopServer(server);
    for (const cleanup of cleanups.reverse()) cleanup();
  }
  process.exit(exitCode);
}

main(process.argv.slice(2)).catch((e) => {
  process.stderr.write(`e2e-browser-standalone-pos.mjs: ${e.stack ?? e}\n`);
  process.exit(1);
});
