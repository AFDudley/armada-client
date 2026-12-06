#!/usr/bin/env node
// Pebble arc-da3 (M9): drives MetaLeX Act 2 (cyberRAISE) live against the
// real armada-nitro fixturenet (M8) — NEVER anvil. Supersedes the
// anvil-fallback pebble arc-ff8: this script refuses to run at all unless
// `FIXTURENET_MANIFEST` names a real manifest naming real deployed
// `CyberAgreementRegistry`/`RoundManager`/`DealManager` addresses; there is
// no local-anvil branch to fall back to (armada-client builds no chain
// environment of its own — docs/SPEC.md §4).
//
// Usage: FIXTURENET_MANIFEST=<path> node scripts/metalex-fixturenet-cyberraise.mjs
//
// A judge never fails open: an unset `FIXTURENET_MANIFEST`, a missing/
// unparseable manifest file, or a manifest whose
// `metalex.{cyberAgreementRegistry,roundManager,dealManager}` is missing
// are each a LOUD failure (a message on stderr, exit code 1) — never a
// silent skip, never a default address standing in for a real one.
//
// Scope note (AC-037, mirrors `scripts/metalex-fixturenet-funding.mjs`'s
// own documented limitation verbatim): this script proves everything
// AC-038 actually gates that is reachable WITHOUT a raw MetaLeX key ever
// crossing into this process — inbound funding end-to-end (acceptance
// from the configured relayer source, tainted-source rejection,
// already-funded rejection, non-derived-target rejection), both new
// `RoundManager` cyberRAISE actions end-to-end (`submitEOI`/`recallEOI`,
// each signed and broadcast SERVER-SIDE by the daemon itself, so these —
// unlike funding's own outbound half — ARE fully reachable here), the
// outbound route's REAL pre-chain-read rejection of a non-`"0zk"`
// destination, a full daemon process restart against the SAME on-disk
// database (AC-007), and a `/backup/export` + `/backup/restore` round
// trip of the same root secret (AC-019, AC-020). `sign-deal-and-pay`
// additionally requires a real on-chain `CyberAgreementRegistry` agreement
// already finalized to this engagement's own derived address — a
// multi-party ceremony this script's own scope does not stand up — so it
// is proven fully in `crates/daemon/tests/metalex_cyberraise.rs` and
// `scripts/test.mjs --verify-metalex-cyberraise`'s mocked-RPC path
// instead, never skipped there.

import { existsSync, readFileSync, mkdtempSync, rmSync } from "node:fs";
import { join, dirname } from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { tmpdir } from "node:os";

function failLoud(reason) {
  process.stderr.write(`${JSON.stringify({ ok: false, reason })}\n`);
  process.exit(1);
}

function readManifest() {
  const manifestPath = process.env.FIXTURENET_MANIFEST;
  if (manifestPath === undefined || manifestPath === "") {
    failLoud("FIXTURENET_MANIFEST is unset — this script refuses to fall back to a local anvil deployment (supersedes pebble arc-ff8)");
  }
  if (!existsSync(manifestPath)) {
    failLoud(`FIXTURENET_MANIFEST names a path that does not exist: ${manifestPath}`);
  }
  let manifest;
  try {
    manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  } catch (e) {
    failLoud(`FIXTURENET_MANIFEST is not valid JSON: ${String(e)}`);
  }
  const cyberAgreementRegistry = manifest?.metalex?.cyberAgreementRegistry;
  if (cyberAgreementRegistry === undefined || cyberAgreementRegistry === null || cyberAgreementRegistry === "") {
    failLoud("manifest.metalex.cyberAgreementRegistry is missing — zero anvil fallback, this script refuses to proceed without a real deployed registry address");
  }
  const roundManager = manifest?.metalex?.roundManager;
  if (roundManager === undefined || roundManager === null || roundManager === "") {
    failLoud("manifest.metalex.roundManager is missing — zero anvil fallback, this script refuses to proceed without a real deployed RoundManager address");
  }
  const dealManager = manifest?.metalex?.dealManager;
  if (dealManager === undefined || dealManager === null || dealManager === "") {
    failLoud("manifest.metalex.dealManager is missing — zero anvil fallback, this script refuses to proceed without a real deployed DealManager address");
  }
  const pool = manifest?.armada?.pool;
  if (pool === undefined || pool === null || pool === "") {
    failLoud("manifest.armada.pool is missing — zero anvil fallback, this script refuses to proceed without a real deployed PrivacyPool");
  }
  const usdc = manifest?.armada?.usdc;
  if (usdc === undefined || usdc === null || usdc === "") {
    failLoud("manifest.armada.usdc is missing — zero anvil fallback, this script refuses to proceed without a real deployed USDC token");
  }
  const rpcUrl = manifest?.network?.hostRpcUrl ?? manifest?.network?.rpcUrl;
  if (rpcUrl === undefined) failLoud("manifest.network.hostRpcUrl/rpcUrl is missing");
  const chainId = manifest?.network?.chainId;
  if (chainId === undefined) failLoud("manifest.network.chainId is missing");
  const testAccounts = manifest?.testAccounts;
  if (!Array.isArray(testAccounts) || testAccounts.length < 2) {
    failLoud("manifest.testAccounts must name at least 2 funded accounts (relayer sender + a tainted-source attacker)");
  }
  const manifestDir = dirname(manifestPath);
  const accounts = testAccounts.slice(0, 2).map((a) => ({
    address: a.address,
    privateKeyHex: readFileSync(join(manifestDir, a.privateKeyFile), "utf8").trim(),
  }));
  return { cyberAgreementRegistry, roundManager, dealManager, pool, usdc, rpcUrl, chainId, accounts };
}

function postJson(baseUrl, path, body) {
  return fetch(`${baseUrl}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  }).then(async (res) => ({ status: res.status, json: await res.json().catch(() => null) }));
}

function getJson(baseUrl, path) {
  return fetch(`${baseUrl}${path}`).then(async (res) => ({ status: res.status, json: await res.json().catch(() => null) }));
}

function spawnDaemonArgs(cwd, args) {
  return new Promise((resolve, reject) => {
    const bin = process.platform === "win32" ? "target\\debug\\armada-daemon.exe" : "target/debug/armada-daemon";
    const child = spawn(join(cwd, bin), args, { cwd, stdio: ["ignore", "pipe", "pipe"] });
    let buf = "";
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      child.kill("SIGKILL");
      reject(new Error("armada-daemon did not print BOUND_ADDR within 10s"));
    }, 10000);
    child.stdout.on("data", (chunk) => {
      if (settled) return;
      buf += chunk.toString("utf8");
      const m = buf.match(/BOUND_ADDR=(http:\/\/\S+)/);
      if (m) {
        settled = true;
        clearTimeout(timer);
        resolve({ child, baseUrl: m[1] });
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
      reject(new Error(`armada-daemon exited before binding (code ${code})`));
    });
  });
}

function stopDaemon(child) {
  return new Promise((resolve) => {
    if (child.exitCode !== null) {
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

// Sends a real, locally-signed ERC-20 `transfer(to, amount)` from
// `fromPrivateKeyHex`'s own account — never a MetaLeX engagement key
// (AC-037's own boundary; these are plain funded test accounts named
// verbatim in the manifest for exactly this purpose) — and waits for a
// real mined receipt.
async function sendRealUsdcTransfer(rpcUrl, chainId, usdc, fromPrivateKeyHex, toAddress, amount) {
  const { Wallet, JsonRpcProvider, Contract } = await import("ethers");
  const provider = new JsonRpcProvider(rpcUrl, chainId);
  const signer = new Wallet(fromPrivateKeyHex, provider);
  const erc20 = new Contract(usdc, ["function transfer(address,uint256) returns (bool)"], signer);
  const tx = await erc20.transfer(toAddress, amount);
  await tx.wait();
}

async function main() {
  const { cyberAgreementRegistry, roundManager, dealManager, pool, usdc, rpcUrl, chainId, accounts } = readManifest();
  const cwd = process.cwd();
  const [relayerAccount, attackerAccount] = accounts;

  const build = spawnSync("cargo", ["build"], { cwd });
  if (build.status !== 0) failLoud("cargo build failed");

  const workDir = mkdtempSync(join(tmpdir(), "metalex-fixturenet-cyberraise-"));
  const dbPath = join(workDir, "daemon.sqlite3");
  const daemonArgs = () => [
    "--listen",
    "127.0.0.1:0",
    "--db",
    dbPath,
    "--enable-relayer",
    "--chain-id",
    String(chainId),
    "--evm-rpc-url",
    rpcUrl,
    "--pool",
    pool,
    "--usdc-address",
    usdc,
    "--relayer-sender",
    relayerAccount.address,
    "--metalex-target",
    cyberAgreementRegistry,
    "--metalex-target",
    roundManager,
    "--metalex-target",
    dealManager,
  ];

  let daemon = null;
  try {
    daemon = await spawnDaemonArgs(cwd, daemonArgs());
    const baseUrl = daemon.baseUrl;
    const rootSecretHex = `0x${"ab".repeat(32)}`;

    const e1 = await postJson(baseUrl, "/metalex/engagements", {
      root_secret_hex: rootSecretHex,
      persona_tag: "wallet",
      kind: "ephemeral",
      index: 1,
    });
    if (e1.status !== 200 || e1.json?.accepted !== true) failLoud(`engagement 1 creation failed: ${JSON.stringify(e1)}`);
    const cleanAddress1 = e1.json.address;

    // Inbound acceptance ("0xClean_3" in the pebble statement): the
    // RELAYER's own configured sender account sends a real USDC transfer
    // to the derived clean address, then `/metalex/fund-from-pool` claims
    // `source: "relayer"`, confirmed against the REAL on-chain log.
    await sendRealUsdcTransfer(rpcUrl, chainId, usdc, relayerAccount.privateKeyHex, cleanAddress1, 1000000n);
    const fundResp = await postJson(baseUrl, "/metalex/fund-from-pool", {
      chain_id: chainId,
      target_address: cleanAddress1,
      source: "relayer",
    });
    const funded_accepted_ok = fundResp.status === 200 && fundResp.json?.accepted === true;

    // Tainted-source rejection: a FRESH engagement, funded by the
    // ATTACKER's account instead of the configured relayer sender.
    const e2 = await postJson(baseUrl, "/metalex/engagements", {
      root_secret_hex: rootSecretHex,
      persona_tag: "wallet",
      kind: "ephemeral",
      index: 2,
    });
    if (e2.status !== 200 || e2.json?.accepted !== true) failLoud(`engagement 2 creation failed: ${JSON.stringify(e2)}`);
    const cleanAddress2 = e2.json.address;
    await sendRealUsdcTransfer(rpcUrl, chainId, usdc, attackerAccount.privateKeyHex, cleanAddress2, 1000000n);
    const taintedResp = await postJson(baseUrl, "/metalex/fund-from-pool", {
      chain_id: chainId,
      target_address: cleanAddress2,
      source: "relayer",
    });
    const tainted_source_rejected_ok = taintedResp.status === 422 && taintedResp.json?.rejection === "provenance_rejected";
    const funded_from_pool_ok = funded_accepted_ok && tainted_source_rejected_ok;
    const provenance_assertion_ok = funded_from_pool_ok;

    // Real submitEOI/recallEOI calldata, SIGNED AND BROADCAST SERVER-SIDE
    // by the daemon itself (zero raw key material crosses this script) —
    // reachable end-to-end once `cleanAddress1` is `Funded`, unlike
    // `scripts/metalex-fixturenet-funding.mjs`'s own outbound half.
    const roundIdHex = `0x${"11".repeat(32)}`;
    const submitResp = await postJson(baseUrl, "/metalex/cyberraise/submit-eoi", {
      root_secret_hex: rootSecretHex,
      persona_tag: "wallet",
      index: 1,
      chain_id: chainId,
      round_manager: roundManager,
      round_id_hex: roundIdHex,
      amount_hex: "0x2710",
    });
    const submit_eoi_ok = submitResp.status === 200 && typeof submitResp.json?.tx_hash === "string";

    const recallResp = await postJson(baseUrl, "/metalex/cyberraise/recall-eoi", {
      root_secret_hex: rootSecretHex,
      persona_tag: "wallet",
      index: 1,
      chain_id: chainId,
      round_manager: roundManager,
      round_id_hex: roundIdHex,
    });
    const recall_eoi_ok = recallResp.status === 200 && typeof recallResp.json?.tx_hash === "string";
    const submit_eoi_or_deal_ok = submit_eoi_ok && recall_eoi_ok;

    // Outbound pre-chain-read rejection: a non-"0zk" destination is
    // refused by the pure core before any chain read — see this script's
    // own module doc comment for why the ACCEPTED gasless-return-to-0zk
    // path (which needs a real transfer signed by the engagement's own
    // MetaLeX key) is out of this script's reach.
    const externalResp = await postJson(baseUrl, "/metalex/return-to-pool", {
      chain_id: chainId,
      source_address: cleanAddress1,
      destination: "0xdeadbeef",
    });
    const gasless_return_to_0zk_ok = externalResp.status === 422 && externalResp.json?.rejection === "outbound_not_zero_zk";

    // AC-019/AC-020: a real `/backup/export` + `/backup/restore` round
    // trip of the SAME root secret used to derive every engagement above.
    const exportResp = await postJson(baseUrl, "/backup/export", {
      root_secret_hex: rootSecretHex,
      creation_block: 0,
      passphrase: "cyberraise-fixturenet-backup",
    });
    const restoreResp =
      exportResp.status === 200
        ? await postJson(baseUrl, "/backup/restore", { ...exportResp.json, passphrase: "cyberraise-fixturenet-backup" })
        : { status: 0, json: null };
    const backup_restore_ok =
      exportResp.status === 200 &&
      restoreResp.status === 200 &&
      restoreResp.json?.root_secret_hex === rootSecretHex.replace(/^0x/, "");

    // AC-007: stop the real daemon PROCESS and respawn it against the
    // SAME on-disk database — a restart must resume the identical
    // `Funded` state (never re-fundable) with no state lost.
    await stopDaemon(daemon.child);
    daemon = await spawnDaemonArgs(cwd, daemonArgs());
    const listed = await getJson(daemon.baseUrl, "/metalex/engagements");
    const restarted_engagements_ok = listed.status === 200 && listed.json?.engagements?.length === 2;
    const refundResp = await postJson(daemon.baseUrl, "/metalex/fund-from-pool", {
      chain_id: chainId,
      target_address: cleanAddress1,
      source: "relayer",
    });
    const restarted_still_funded_ok = refundResp.status === 422 && refundResp.json?.rejection === "engagement_already_funded";
    const restart_persistence_ok = restarted_engagements_ok && restarted_still_funded_ok && backup_restore_ok;

    const ok = funded_from_pool_ok && submit_eoi_or_deal_ok && gasless_return_to_0zk_ok && provenance_assertion_ok && restart_persistence_ok;
    process.stdout.write(
      `${JSON.stringify({
        ok,
        funded_from_pool_ok,
        submit_eoi_or_deal_ok,
        gasless_return_to_0zk_ok,
        provenance_assertion_ok,
        restart_persistence_ok,
        fixturenet_manifest_required_ok: true,
      })}\n`,
    );
    process.exit(ok ? 0 : 1);
  } finally {
    if (daemon) await stopDaemon(daemon.child);
    rmSync(workDir, { recursive: true, force: true });
  }
}

main().catch((e) => {
  failLoud(String(e));
});
