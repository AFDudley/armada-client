#!/usr/bin/env node
/**
 * One-command interactive live Proof-of-Stake shielded-yield demo launcher.
 *
 * Boots (or attaches to) a real armada-nitro Proof-of-Stake fixturenet, builds
 * the real `armada-daemon` + `apps/web` static assets, funds `HubCustodianSol`
 * with initial real USDC liquidity, spawns a real Hub Custodian 2-of-3 FROST
 * daemon + Alice's real client daemon, opens a real Aave v3 USDC borrow so
 * `waUSDC` yield accrues continuously in real wall-clock time, and prints the
 * local `http://127.0.0.1:8080/` URL.
 *
 * Two modes:
 *
 *   node scripts/run-demo.mjs
 *     Default: boots a fresh `opt2-demo` armada-nitro fixturenet via
 *     `stack/scripts/fixturenet-new` from `$ARMADA_NITRO_DIR` (or sibling
 *     `../armada-nitro`), extracts the reconciled `manifest.json`, FROST
 *     shares, and canonical Groth16 circuits (including `1x2_owned`), and
 *     starts both daemons.
 *
 *   node scripts/run-demo.mjs --manifest <path> --rpc <url> \
 *       --circuits-dir <dir>
 *     Attaches to an already-running fixturenet instead.
 *
 * `--bin <path> --web-dir <dir>` skips the build step and runs the
 * extracted/packed release at `<path>` instead of a fresh
 * `cargo build --release` + `npm run build --workspace=apps/web`.
 *
 * SIGINT/SIGTERM cleanly stop both daemons and (if this run booted one
 * itself) tear down the fixturenet deployment.
 */
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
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
      Boot a fresh "opt2-demo" Proof-of-Stake fixturenet via armada-nitro's
      stack/scripts/fixturenet-new (checks $ARMADA_NITRO_DIR, then sibling
      ../armada-nitro), extract its manifest and circuit artifacts, start
      both daemons + live Aave v3 borrower, and print http://127.0.0.1:8080/.

  node scripts/run-demo.mjs --manifest <path> --rpc <url> --circuits-dir <dir>
      Attach to an already-running fixturenet instead of booting one.

  Optional:
      --port <num>              Local UI daemon port (default: 8080)
      --bin <path> --web-dir <dir>  Skip building; use an extracted release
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

/**
 * Resolves the `armada-nitro` checkout used for default fixturenet boot:
 * honors `$ARMADA_NITRO_DIR` explicitly, then checks standard sibling
 * checkouts (`../armada-nitro`) and worktree layouts, preferring a checkout
 * whose `armada_sol.py` includes `(1, 2)` (`1x2_owned`).
 */
function resolveArmadaNitroDir(cwd) {
  if (process.env.ARMADA_NITRO_DIR) {
    const explicit = process.env.ARMADA_NITRO_DIR;
    if (!existsSync(join(explicit, "stack/scripts/fixturenet-new"))) {
      throw new Error(
        `run-demo.mjs: $ARMADA_NITRO_DIR (${explicit}) has no stack/scripts/fixturenet-new`,
      );
    }
    return explicit;
  }
  const candidates = [
    join(cwd, "..", "armada-nitro"),
    join(cwd, "..", "..", "..", "armada-nitro"),
    join(
      cwd,
      "..",
      "..",
      "..",
      "armada-nitro",
      ".worktrees",
      "w3-nitro-charter-cutover-linear",
    ),
    join(
      cwd,
      "..",
      "armada-nitro",
      ".worktrees",
      "w3-nitro-charter-cutover-linear",
    ),
  ];
  const valid = candidates.filter((d) =>
    existsSync(join(d, "stack/scripts/fixturenet-new")),
  );
  if (valid.length === 0) {
    throw new Error(
      `run-demo.mjs: no armada-nitro checkout found (checked: ${candidates.join(", ")}) — clone https://github.com/AFDudley/armada-nitro next to armada-client or set $ARMADA_NITRO_DIR`,
    );
  }
  const with1x2 = valid.find((d) => {
    const p = join(d, "env/reconciler/modules/armada_sol.py");
    return existsSync(p) && readFileSync(p, "utf8").includes("(1, 2)");
  });
  return with1x2 ?? valid[0];
}

/**
 * Boots a fresh "opt2-demo" Proof-of-Stake fixturenet via `armada-nitro`'s
 * real `stack/scripts/fixturenet-new`, discovers the live host Geth RPC port,
 * extracts `/env` (`manifest.json`, `share-1..3`, `keys/*`) from the
 * deployment's `armada_env` Docker volume, and extracts + normalizes the 6
 * Groth16 circuit shapes (`1x1`, `1x2`, `2x1`, `1x1_owned`, `1x2_owned`,
 * `2x1_owned`) from the `cerc/armada-nitro-env:<HEAD>` image.
 */
function bootFixturenet() {
  const armadaNitroDir = resolveArmadaNitroDir(process.cwd());
  const deployName = "opt2-demo";
  const pathEnv = `${join(homedir(), "bin")}:${process.env.PATH ?? ""}`;
  const env = { ...process.env, PATH: pathEnv };

  process.stderr.write(
    `run-demo.mjs: booting ${deployName} PoS fixturenet from ${armadaNitroDir}\n`,
  );
  run("bash", ["stack/scripts/fixturenet-new", deployName], {
    cwd: armadaNitroDir,
    env,
    stdio: ["ignore", "inherit", "inherit"],
  });

  const gethContainer = run("docker", ["ps", "--format", "{{.Names}}"], { env })
    .stdout.split(/\r?\n/)
    .map((s) => s.trim())
    .find((name) => /geth-1$/.test(name));
  if (!gethContainer) {
    throw new Error("run-demo.mjs: no running fixturenet geth container found");
  }
  const portLine = run("docker", ["port", gethContainer, "8545/tcp"], { env })
    .stdout.trim()
    .split(/\r?\n/)[0];
  const hostPort = portLine.split(":").pop();
  if (!hostPort || !/^\d+$/.test(hostPort)) {
    throw new Error(
      `run-demo.mjs: failed to resolve host Geth RPC port from '${portLine}'`,
    );
  }
  const rpcUrl = `http://127.0.0.1:${hostPort}`;

  const envVol = run("docker", ["volume", "ls", "--format", "{{.Name}}"], {
    env,
  })
    .stdout.split(/\r?\n/)
    .map((s) => s.trim())
    .find((v) => v.endsWith("_armada_env"));
  if (!envVol) {
    throw new Error("run-demo.mjs: no *_armada_env Docker volume found");
  }

  const headSha = run("git", ["-C", armadaNitroDir, "rev-parse", "HEAD"], {
    env,
  }).stdout.trim();
  const envImage = `cerc/armada-nitro-env:${headSha}`;

  const workDir = mkdtempSync(join(tmpdir(), "run-demo-opt2-"));
  const envDir = join(workDir, "env");
  const rawCircuitsDir = join(workDir, "circuits-raw");
  const circuitsDir = join(workDir, "circuits");
  mkdirSync(envDir, { recursive: true });
  mkdirSync(rawCircuitsDir, { recursive: true });
  mkdirSync(circuitsDir, { recursive: true });

  const uid = process.getuid ? process.getuid() : 0;
  const gid = process.getgid ? process.getgid() : 0;

  process.stderr.write(
    `run-demo.mjs: extracting /env from ${envVol} and circuits from ${envImage}\n`,
  );
  run(
    "docker",
    [
      "run",
      "--rm",
      "-v",
      `${envVol}:/src_env:ro`,
      "-v",
      `${envDir}:/dst_env`,
      "alpine",
      "sh",
      "-c",
      `cp -a /src_env/. /dst_env/ && chmod -R a+rX /dst_env && chown -R ${uid}:${gid} /dst_env`,
    ],
    { env },
  );

  const shapes = ["1x1", "1x2", "2x1", "1x1_owned", "1x2_owned", "2x1_owned"];
  run(
    "docker",
    [
      "run",
      "--rm",
      "--entrypoint",
      "sh",
      "-v",
      `${rawCircuitsDir}:/dst_circuits`,
      envImage,
      "-c",
      `for s in ${shapes.join(" ")}; do if [ -d "/src/armada-circuits/build/$s" ]; then cp -a "/src/armada-circuits/build/$s" "/dst_circuits/$s"; elif [ -d "/src/armada-circuits/$s" ]; then cp -a "/src/armada-circuits/$s" "/dst_circuits/$s"; else echo "missing $s" >&2; exit 1; fi; done && chmod -R a+rX /dst_circuits && chown -R ${uid}:${gid} /dst_circuits`,
    ],
    { env },
  );

  const sha256File = (p) =>
    createHash("sha256").update(readFileSync(p)).digest("hex");
  const circuitManifest = {};
  for (const s of shapes) {
    const sdir = join(rawCircuitsDir, s);
    const odir = join(circuitsDir, s);
    mkdirSync(odir, { recursive: true });
    const wasmSrc = [
      join(sdir, `main_${s}.wasm`),
      join(sdir, `main_${s}_js`, `main_${s}.wasm`),
    ].find((p) => existsSync(p));
    const zkeySrc = join(sdir, "final.zkey");
    const vkeySrc = join(sdir, "vkey.json");
    if (!wasmSrc || !existsSync(zkeySrc) || !existsSync(vkeySrc)) {
      throw new Error(
        `run-demo.mjs: missing circuit artifacts for ${s} in ${sdir}`,
      );
    }
    const wasmDst = join(odir, `main_${s}.wasm`);
    const zkeyDst = join(odir, "final.zkey");
    const vkeyDst = join(odir, "vkey.json");
    copyFileSync(wasmSrc, wasmDst);
    copyFileSync(zkeySrc, zkeyDst);
    copyFileSync(vkeySrc, vkeyDst);
    circuitManifest[s] = {
      wasm: sha256File(wasmDst),
      zkey: sha256File(zkeyDst),
      vkey: sha256File(vkeyDst),
    };
  }
  writeFileSync(
    join(circuitsDir, "manifest.json"),
    JSON.stringify(circuitManifest, null, 2),
  );

  const manifestPath = join(envDir, "manifest.json");
  if (!existsSync(manifestPath)) {
    throw new Error(`run-demo.mjs: ${manifestPath} missing after extraction`);
  }
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));

  return {
    manifestPath,
    manifestDir: envDir,
    manifest,
    rpcUrl,
    circuitsDir,
    teardown: () => {
      process.stderr.write(
        `run-demo.mjs: tearing down ${deployName} fixturenet\n`,
      );
      spawnSync(
        "bash",
        ["stack/scripts/fixturenet-teardown", "--reap", deployName],
        {
          cwd: armadaNitroDir,
          env,
          stdio: "ignore",
        },
      );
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
  let daemonWorkDir = null;
  let teardownFixturenet = () => {};
  let shuttingDown = false;

  const cleanup = async () => {
    if (daemon) await stopProcess(daemon.child);
    if (hubDaemon) await stopProcess(hubDaemon.child);
    teardownFixturenet();
    if (daemonWorkDir) {
      rmSync(daemonWorkDir, { recursive: true, force: true });
    }
  };

  const shutdown = async (signal) => {
    if (shuttingDown) return;
    shuttingDown = true;
    process.stderr.write(
      `\nrun-demo.mjs: received ${signal}, shutting down...\n`,
    );
    await cleanup();
    process.exit(0);
  };
  process.once("SIGINT", () => void shutdown("SIGINT"));
  process.once("SIGTERM", () => void shutdown("SIGTERM"));

  try {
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
        "run-demo.mjs: manifest has no assets.waUSDC/aave.pool (required for shielded yield demo)",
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
    process.stderr.write(
      "run-demo.mjs: funding HubCustodianSol with 100 USDC\n",
    );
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
    daemonWorkDir = workDir;
    let staticWebDir = resolved.webDir;
    if (args.webDir === null) {
      const stagedWeb = join(workDir, "web");
      mkdirSync(stagedWeb, { recursive: true });
      const copyTree = (src, dest) => {
        if (statSync(src).isDirectory()) {
          mkdirSync(dest, { recursive: true });
          for (const e of readdirSync(src))
            copyTree(join(src, e), join(dest, e));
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
        "  Armada Shielded Yield — live local demo is ready!",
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
  } catch (err) {
    await cleanup();
    throw err;
  }
}

main(process.argv.slice(2)).catch((err) => {
  process.stderr.write(`run-demo.mjs: ${err.stack ?? err}\n`);
  process.exitCode = 1;
});
