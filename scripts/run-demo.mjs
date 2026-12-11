#!/usr/bin/env node
/**
 * W10-B: one-command interactive live PoS Option 2 demo launcher.
 *
 * Boots (or attaches to) a real armada-nitro PoS fixturenet, builds the
 * real `armada-daemon` + `apps/web` static assets, funds `HubCustodianSol`
 * with initial real USDC liquidity, spawns a real Hub Custodian 2-of-3
 * FROST daemon + Alice's real EOA daemon (`--hub-peer-url`-wired, so the
 * browser auto-configures itself — see `apps/web/src/app.ts::connect`),
 * opens a real Aave v3 USDC borrow so `waUSDC` yield accrues continuously
 * in real wall-clock time, and prints a banner with the clickable
 * `http://127.0.0.1:8080` demo URL — zero fake DOM injection, zero
 * harness shortcuts: every subsequent action is a human clicking through
 * the real browser UI (`apps/web/index.html`).
 *
 * Two modes:
 *
 *   node scripts/run-demo.mjs
 *     Default: boots a fresh `opt2-demo` armada-nitro fixturenet via the
 *     real `laconic-so` stack-orchestrator (armada-nitro's own
 *     `docs/ENVIRONMENT.md` §8 worker protocol), from
 *     `$ARMADA_NITRO_DIR` (default
 *     `../armada-nitro/.worktrees/w3-nitro-charter-cutover-linear`,
 *     resolved relative to this repo's root), then extracts the
 *     reconciled `manifest.json` plus the environment's `env/`/
 *     `circuits/` directories (including the `1x2_owned` Groth16
 *     artifacts) from the deployment's `armada_env` state directory.
 *
 *   node scripts/run-demo.mjs --manifest <path> --rpc <url> \
 *       --circuits-dir <dir>
 *     Attaches to an already-running fixturenet instead — the SAME
 *     manifest shape `scripts/e2e-browser-chrome.mjs --manifest` reads
 *     (`docs/tasks/P1-05-armada-nitro-environment.md`'s manifest
 *     contract).
 *
 * `--bin <path> --web-dir <dir>` skips the build step and runs the
 * extracted/packed release at `<path>` instead of a fresh
 * `cargo build --release` + `npm run build --workspace=apps/web`.
 *
 * SIGINT/SIGTERM cleanly stop both daemons and (if this run booted one
 * itself) tear down the fixturenet deployment.
 */
import { spawn, spawnSync } from "node:child_process";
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
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join } from "node:path";

function parseArgs(argv) {
  let manifest = null;
  let rpc = null;
  let circuitsDir = null;
  let bin = null;
  let webDir = null;
  let port = 8080;
  let help = false;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--manifest" && argv[i + 1] !== undefined) {
      manifest = argv[++i];
    } else if (argv[i] === "--rpc" && argv[i + 1] !== undefined) {
      rpc = argv[++i];
    } else if (argv[i] === "--circuits-dir" && argv[i + 1] !== undefined) {
      circuitsDir = argv[++i];
    } else if (argv[i] === "--bin" && argv[i + 1] !== undefined) {
      bin = argv[++i];
    } else if (argv[i] === "--web-dir" && argv[i + 1] !== undefined) {
      webDir = argv[++i];
    } else if (argv[i] === "--port" && argv[i + 1] !== undefined) {
      port = Number.parseInt(argv[++i], 10);
    } else if (argv[i] === "--help" || argv[i] === "-h") {
      help = true;
    }
  }
  return { manifest, rpc, circuitsDir, bin, webDir, port, help };
}

const HELP_TEXT = `Usage:
  node scripts/run-demo.mjs
      Boot a fresh armada-nitro "opt2-demo" PoS fixturenet (default
      $ARMADA_NITRO_DIR, or ../armada-nitro/.worktrees/w3-nitro-charter-cutover-linear).

  node scripts/run-demo.mjs --manifest <path> --rpc <url> --circuits-dir <dir>
      Attach to an already-running fixturenet instead of booting one.

  Optional: --bin <path> --web-dir <dir>  (skip the build step; use an
  already-built/extracted armada-daemon release).
`;

function run(cmd, args, opts = {}) {
  const result = spawnSync(cmd, args, {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    ...opts,
  });
  if (result.error) {
    throw new Error(
      `${cmd} ${args.join(" ")} failed to start: ${result.error.message}`,
    );
  }
  if (result.status !== 0) {
    throw new Error(
      `${cmd} ${args.join(" ")} exited ${result.status}\n--- stdout ---\n${result.stdout}\n--- stderr ---\n${result.stderr}`,
    );
  }
  return result;
}

function readAccountKey(manifestDir, account) {
  const raw = readFileSync(
    join(manifestDir, account.privateKeyFile),
    "utf8",
  ).trim();
  return raw.startsWith("0x") ? raw : `0x${raw}`;
}

/** Finds the one `manifest.json` under `dir` (the fixturenet reconciler's
 * own `armada_env` state directory layout — `docs/ENVIRONMENT.md` §4/§5 in
 * armada-nitro) — fails loud on zero or more than one match, never a
 * best-effort guess. */
function findManifestJson(dir) {
  const matches = [];
  const walk = (d) => {
    for (const entry of readdirSync(d, { withFileTypes: true })) {
      const full = join(d, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile() && entry.name === "manifest.json") {
        matches.push(full);
      }
    }
  };
  walk(dir);
  if (matches.length === 0) {
    throw new Error(`run-demo.mjs: no manifest.json found under ${dir}`);
  }
  if (matches.length > 1) {
    throw new Error(
      `run-demo.mjs: more than one manifest.json found under ${dir}: ${matches.join(", ")}`,
    );
  }
  return matches[0];
}

/** Locates the environment's `circuits/` directory alongside the
 * reconciled manifest (armada-nitro's fixturenet env image bakes real
 * Groth16 artifacts for every shape, including `1x2_owned` — E9 in
 * `docs/ENVIRONMENT.md`). Fails loud, never falls back to a remote
 * `artifactsBaseUrl` download silently — a live demo needs the SAME
 * zkey/wasm files the daemon's real Rust prover reads from disk. */
function findCircuitsDir(deploymentDir, manifestDir) {
  const candidates = [
    join(manifestDir, "circuits"),
    join(deploymentDir, "circuits"),
    join(deploymentDir, "armada_env", "circuits"),
  ];
  for (const candidate of candidates) {
    if (existsSync(join(candidate, "1x2_owned"))) {
      return candidate;
    }
  }
  throw new Error(
    `run-demo.mjs: no circuits/1x2_owned directory found near ${manifestDir} (checked: ${candidates.join(", ")})`,
  );
}

/**
 * Boots a fresh "opt2-demo" armada-nitro fixturenet via the real
 * `laconic-so` stack-orchestrator — armada-nitro's own documented worker
 * protocol (`docs/ENVIRONMENT.md` §8): build the stack's containers,
 * create + start a deployment, then run the `armada-env-reconcile` job to
 * reach the target state and write `manifest.json` (+ `keys/*.key`,
 * + FROST `share-1`/`share-2`) into the deployment's own `armada_env`
 * state directory.
 */
function bootFixturenet() {
  const armadaNitroDir =
    process.env.ARMADA_NITRO_DIR ??
    join(
      process.cwd(),
      "..",
      "armada-nitro",
      ".worktrees",
      "w3-nitro-charter-cutover-linear",
    );
  if (!existsSync(armadaNitroDir)) {
    throw new Error(
      `run-demo.mjs: armada-nitro checkout not found at ${armadaNitroDir} — set $ARMADA_NITRO_DIR to override`,
    );
  }
  const laconicSo = process.env.LACONIC_SO ?? "laconic-so";
  const stackDir = join(
    armadaNitroDir,
    "stack",
    "stacks",
    "armada-nitro-fixturenet",
  );
  if (!existsSync(stackDir)) {
    throw new Error(`run-demo.mjs: no stack definition at ${stackDir}`);
  }

  const workDir = mkdtempSync(join(tmpdir(), "run-demo-opt2-"));
  const specFile = join(workDir, "opt2-demo-spec.yml");
  const deploymentDir = join(workDir, "opt2-demo-deployment");

  process.stderr.write(
    `run-demo.mjs: booting opt2-demo fixturenet in ${deploymentDir}\n`,
  );
  run(laconicSo, ["--stack", stackDir, "build-containers"], {
    cwd: armadaNitroDir,
  });
  run(
    laconicSo,
    ["--stack", stackDir, "deploy", "init", "--output", specFile],
    { cwd: armadaNitroDir },
  );
  run(
    laconicSo,
    [
      "--stack",
      stackDir,
      "deploy",
      "create",
      "--spec-file",
      specFile,
      "--deployment-dir",
      deploymentDir,
    ],
    {
      cwd: armadaNitroDir,
    },
  );
  run(laconicSo, ["deployment", "--dir", deploymentDir, "start"], {
    cwd: armadaNitroDir,
  });
  run(
    laconicSo,
    ["deployment", "--dir", deploymentDir, "run-job", "armada-env-reconcile"],
    { cwd: armadaNitroDir },
  );
  run(
    laconicSo,
    ["deployment", "--dir", deploymentDir, "run-job", "armada-frost-keygen"],
    { cwd: armadaNitroDir },
  );

  const manifestPath = findManifestJson(deploymentDir);
  const manifestDir = dirname(manifestPath);
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  const circuitsDir = findCircuitsDir(deploymentDir, manifestDir);
  const rpcUrl = manifest.network?.hostRpcUrl ?? manifest.network?.rpcUrl;
  if (!rpcUrl) {
    throw new Error(
      `run-demo.mjs: manifest at ${manifestPath} has no network.hostRpcUrl/rpcUrl`,
    );
  }

  return {
    manifestPath,
    manifestDir,
    manifest,
    rpcUrl,
    circuitsDir,
    teardown: () => {
      process.stderr.write("run-demo.mjs: tearing down opt2-demo fixturenet\n");
      spawnSync(laconicSo, ["deployment", "--dir", deploymentDir, "stop"], {
        cwd: armadaNitroDir,
        stdio: "ignore",
      });
      rmSync(workDir, { recursive: true, force: true });
    },
  };
}

function attachFixturenet(args) {
  const manifestPath = isAbsolute(args.manifest)
    ? args.manifest
    : join(process.cwd(), args.manifest);
  const manifestDir = dirname(manifestPath);
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  const circuitsDir = isAbsolute(args.circuitsDir)
    ? args.circuitsDir
    : join(process.cwd(), args.circuitsDir);
  if (!existsSync(circuitsDir)) {
    throw new Error(
      `run-demo.mjs: --circuits-dir ${args.circuitsDir} does not exist`,
    );
  }
  return {
    manifestPath,
    manifestDir,
    manifest,
    rpcUrl: args.rpc,
    circuitsDir,
    teardown: () => {},
  };
}

/** Builds a fresh `armada-daemon` release binary + `apps/web`'s static
 * assets, unless `--bin`/`--web-dir` named an already-built one. */
function resolveDaemon(cwd, args) {
  if (args.bin !== null) {
    const binPath = isAbsolute(args.bin) ? args.bin : join(cwd, args.bin);
    if (!existsSync(binPath)) {
      throw new Error(`run-demo.mjs: --bin ${args.bin} not found`);
    }
    const webDir =
      args.webDir === null
        ? join(cwd, "apps/web")
        : isAbsolute(args.webDir)
          ? args.webDir
          : join(cwd, args.webDir);
    if (!existsSync(join(webDir, "index.html"))) {
      throw new Error(`run-demo.mjs: --web-dir ${webDir} has no index.html`);
    }
    return { binPath, webDir };
  }
  process.stderr.write(
    "run-demo.mjs: cargo build --release -p armada-daemon\n",
  );
  run("cargo", ["build", "--release", "-p", "armada-daemon"], { cwd });
  process.stderr.write("run-demo.mjs: npm run build --workspace=apps/web\n");
  run("npm", ["run", "build", "--workspace=apps/web"], { cwd });
  return {
    binPath: join(cwd, "target/release/armada-daemon"),
    webDir: join(cwd, "apps/web"),
  };
}

/** Spawn a real `armada-daemon`, resolving once it announces its bound
 * address on stdout (`BOUND_ADDR=http://<ip>:<port>`) — mirrors
 * `scripts/e2e-browser-chrome.mjs::spawnDaemon`. */
function spawnDaemon(binPath, daemonArgs, label) {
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
          `${label} did not print BOUND_ADDR within 10s (stderr: ${stderrBuf})`,
        ),
      );
    }, 10_000);
    child.stdout.on("data", (chunk) => {
      process.stdout.write(`[${label}] ${chunk}`);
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
      process.stderr.write(`[${label}] ${chunk}`);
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
          `${label} exited before binding (code ${code}): ${stderrBuf}`,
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

async function main(argv) {
  const cwd = process.cwd();
  const args = parseArgs(argv);
  if (args.help) {
    process.stdout.write(HELP_TEXT);
    return;
  }
  if (
    (args.manifest !== null) !== (args.rpc !== null) ||
    (args.manifest !== null) !== (args.circuitsDir !== null)
  ) {
    process.stderr.write(
      "run-demo.mjs: --manifest/--rpc/--circuits-dir must all be given together\n",
    );
    process.exitCode = 1;
    return;
  }

  let daemon = null;
  let hubDaemon = null;
  let teardownFixturenet = () => {};
  let shuttingDown = false;

  const shutdown = async (signal) => {
    if (shuttingDown) return;
    shuttingDown = true;
    process.stderr.write(
      `\nrun-demo.mjs: received ${signal}, shutting down...\n`,
    );
    if (daemon) await stopProcess(daemon.child);
    if (hubDaemon) await stopProcess(hubDaemon.child);
    teardownFixturenet();
    process.exit(0);
  };
  process.once("SIGINT", () => void shutdown("SIGINT"));
  process.once("SIGTERM", () => void shutdown("SIGTERM"));

  const env =
    args.manifest !== null ? attachFixturenet(args) : bootFixturenet();
  teardownFixturenet = env.teardown;
  const { manifest, manifestDir, rpcUrl, circuitsDir } = env;

  if (!manifest.charterHubCustodian?.hubCustodianSol) {
    throw new Error(
      "run-demo.mjs: manifest has no charterHubCustodian.hubCustodianSol",
    );
  }
  if (!manifest.assets?.waUSDC || !manifest.aave?.pool) {
    throw new Error(
      "run-demo.mjs: manifest has no assets.waUSDC/aave.pool (required for Option 2)",
    );
  }
  const share1 = join(manifestDir, "share-1");
  const share2 = join(manifestDir, "share-2");
  if (!existsSync(share1) || !existsSync(share2)) {
    throw new Error(
      `run-demo.mjs: no FROST share files next to manifest (${share1}, ${share2})`,
    );
  }

  const resolved = resolveDaemon(cwd, args);

  const ethers = await import("ethers");
  const provider = new ethers.JsonRpcProvider(rpcUrl);
  const chainId = Number((await provider.getNetwork()).chainId);
  const operatorKey = readAccountKey(manifestDir, manifest.testAccounts[1]);
  const operatorWallet = new ethers.Wallet(operatorKey, provider);

  const usdcAddr = manifest.armada.usdc;
  const poolAddr = manifest.armadaSol.pool;
  const adjudicatorAddr = manifest.charterAdjudicatorSol.adjudicatorSol;
  const hubCustodianAddr = manifest.charterHubCustodian.hubCustodianSol;
  const consensusAppAddr = manifest.charterConsensusApp.consensusAppSol;
  const waUsdcAddr = manifest.assets.waUSDC;
  const aavePoolAddr = manifest.aave.pool;

  // Initial operator USDC liquidity for HubCustodianSol (100 USDC) — every
  // deeper real on-chain step (matching `waUSDC` liquidity, wrapping more
  // if short, shielding it, the Hub's own `depositFromNote(waUSDC)`
  // broadcast) happens live, in-browser, the moment a human clicks "Open
  // HubCustodian Yield Channel" (`apps/web/src/app.ts::hubSelfFundWaUsdc`).
  process.stderr.write("run-demo.mjs: funding HubCustodianSol with 100 USDC\n");
  const erc20Iface = new ethers.Interface([
    "function transfer(address to, uint256 amount) returns (bool)",
  ]);
  const fundTx = await operatorWallet.sendTransaction({
    to: usdcAddr,
    data: erc20Iface.encodeFunctionData("transfer", [
      hubCustodianAddr,
      100_000_000n,
    ]),
  });
  const fundReceipt = await fundTx.wait();
  if (!fundReceipt || fundReceipt.status !== 1) {
    throw new Error(
      "run-demo.mjs: operator -> HubCustodianSol USDC funding failed",
    );
  }

  const headHex = await provider.send("eth_blockNumber", []);
  const deployBlock = Math.max(0, Number.parseInt(headHex, 16) - 5);
  const aliceWalletSignerKey = readAccountKey(
    manifestDir,
    manifest.testAccounts[0],
  );
  const checkpointSignerKey = readAccountKey(
    manifestDir,
    manifest.testAccounts[3],
  );
  const hubWalletSignerKey = readAccountKey(
    manifestDir,
    manifest.testAccounts[1],
  );

  const workDir = mkdtempSync(join(tmpdir(), "run-demo-daemons-"));
  let staticWebDir = resolved.webDir;
  if (args.webDir === null) {
    const stagedWeb = join(workDir, "web");
    mkdirSync(stagedWeb, { recursive: true });
    const copyTree = (src, dest) => {
      if (statSync(src).isDirectory()) {
        mkdirSync(dest, { recursive: true });
        for (const e of readdirSync(src)) copyTree(join(src, e), join(dest, e));
      } else {
        mkdirSync(dirname(dest), { recursive: true });
        copyFileSync(src, dest);
      }
    };
    copyFileSync(
      join(resolved.webDir, "index.html"),
      join(stagedWeb, "index.html"),
    );
    copyTree(
      join(resolved.webDir, "src/styles.css"),
      join(stagedWeb, "src/styles.css"),
    );
    copyTree(join(resolved.webDir, "dist"), join(stagedWeb, "dist"));
    if (existsSync(join(resolved.webDir, "public"))) {
      copyTree(join(resolved.webDir, "public"), join(stagedWeb, "public"));
    }
    const wasmSrc = join(cwd, "packages/wasm-core/dist/armada_wasm.wasm");
    if (existsSync(wasmSrc)) {
      mkdirSync(join(stagedWeb, "wasm"), { recursive: true });
      copyFileSync(wasmSrc, join(stagedWeb, "wasm/armada_wasm.wasm"));
    }
    staticWebDir = stagedWeb;
  }

  process.stderr.write("run-demo.mjs: spawning Hub Custodian FROST daemon\n");
  hubDaemon = await spawnDaemon(
    resolved.binPath,
    [
      "--listen",
      "127.0.0.1:0",
      "--db",
      join(workDir, "hub-custodian.sqlite3"),
      "--evm-rpc-url",
      rpcUrl,
      "--hub-custodian",
      hubCustodianAddr,
      "--wa-usdc",
      waUsdcAddr,
      "--usdc-address",
      usdcAddr,
      "--pool",
      poolAddr,
      "--adjudicator",
      adjudicatorAddr,
      "--chain-id",
      String(chainId),
      "--wallet-signer",
      hubWalletSignerKey,
      "--relayer-sender",
      manifest.testAccounts[1].address,
      "--frost-shares",
      `${share1},${share2}`,
      "--poll-interval-ms",
      "0",
    ],
    "hub",
  );

  process.stderr.write(
    "run-demo.mjs: spawning Alice's EOA daemon (human-usable demo UI)\n",
  );
  daemon = await spawnDaemon(
    resolved.binPath,
    [
      "--listen",
      `127.0.0.1:${args.port}`,
      "--db",
      join(workDir, "alice.sqlite3"),
      "--static-dir",
      staticWebDir,
      "--evm-rpc-url",
      rpcUrl,
      "--hub-custodian",
      hubCustodianAddr,
      "--hub-peer-url",
      hubDaemon.baseUrl,
      "--relayer-sender",
      manifest.testAccounts[0].address,
      "--chain-id",
      String(chainId),
      "--usdc-address",
      usdcAddr,
      "--wa-usdc",
      waUsdcAddr,
      "--pool",
      poolAddr,
      "--adjudicator",
      adjudicatorAddr,
      "--consensus-app",
      consensusAppAddr,
      "--wallet-signer",
      aliceWalletSignerKey,
      "--checkpoint-signer",
      checkpointSignerKey,
      "--circuits-dir",
      circuitsDir,
      "--deploy-block",
      String(deployBlock),
    ],
    "alice",
  );

  // Ensure a real Aave v3 USDC borrow (testAccounts[2]) is active so `waUSDC`
  // yield accrues continuously in real wall-clock time (idempotent on re-attach).
  const aavePoolRead = new ethers.Contract(
    aavePoolAddr,
    [
      "function getUserAccountData(address user) view returns (uint256 totalCollateralBase, uint256 totalDebtBase, uint256 availableBorrowsBase, uint256 currentLiquidationThreshold, uint256 ltv, uint256 healthFactor)",
    ],
    provider,
  );
  const borrowerKey = readAccountKey(manifestDir, manifest.testAccounts[2]);
  const borrowerWallet = new ethers.Wallet(borrowerKey, provider);
  const acctData = await aavePoolRead.getUserAccountData(
    borrowerWallet.address,
  );
  if (acctData.totalDebtBase === 0n) {
    process.stderr.write(
      "run-demo.mjs: opening a real Aave v3 USDC borrow (testAccounts[2])\n",
    );
    const aaveLiveBorrower = await import(
      join(cwd, "scripts/lib/aave-live-borrower.mjs")
    );
    await aaveLiveBorrower.openAaveUsdcBorrow({
      wallet: borrowerWallet,
      poolAddress: aavePoolAddr,
      usdcAddress: usdcAddr,
      collateralAmount: 400_000_000n,
      borrowAmount: 280_000_000n,
    });
  } else {
    process.stderr.write(
      `run-demo.mjs: Aave v3 USDC borrow already active (totalDebtBase=${acctData.totalDebtBase})\n`,
    );
  }

  process.stdout.write(
    [
      "",
      "================================================================",
      "  Armada Shielded Yield — Option 2 live local demo is ready!",
      "  (Local simulation: runs both user client & Hub Custodian here;",
      "   in production these run on separate hosts / mobile + fleet.)",
      "================================================================",
      "",
      `  Open User Client UI:     ${daemon.baseUrl}/`,
      `  Simulated Local Hub:     ${hubDaemon.baseUrl}`,
      `  Chain RPC:               ${rpcUrl}`,
      `  USDC:                    ${usdcAddr}`,
      `  waUSDC:                  ${waUsdcAddr}`,
      `  PoolSol:                 ${poolAddr}`,
      `  AdjudicatorSol:          ${adjudicatorAddr}`,
      `  HubCustodianSol:         ${hubCustodianAddr}`,
      "",
      "  Ctrl-C to stop both daemons" +
        (args.manifest === null ? " and tear down the fixturenet." : "."),
      "================================================================",
      "",
    ].join("\n"),
  );
}

main(process.argv.slice(2)).catch((err) => {
  process.stderr.write(`run-demo.mjs: ${err.stack ?? err}\n`);
  process.exitCode = 1;
});
