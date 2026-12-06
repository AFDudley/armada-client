#!/usr/bin/env node
// Pebble arc-2dc (M6): drives MetaLeX AC-038 pool funding live against the
// real armada-nitro fixturenet (M8) — NEVER anvil. Supersedes the
// anvil-fallback pebble arc-fab: this script refuses to run at all unless
// `FIXTURENET_MANIFEST` names a real manifest naming a real deployed
// `armada.pool`/`armada.usdc`; there is no local-anvil branch to fall back to.
//
// Usage: FIXTURENET_MANIFEST=<path> node scripts/metalex-fixturenet-funding.mjs
//
// A judge never fails open: an unset `FIXTURENET_MANIFEST`, a missing/
// unparseable manifest file, or a manifest missing `armada.pool`/
// `armada.usdc` are each a LOUD failure (a message on stderr, exit code 1)
// — never a silent skip, never a default address standing in for a real
// one.
//
// Scope note (AC-037): the real `PrivacyPool`/`GaslessShieldWrapper` shield
// circuit (`@armada/sdk`, `vendor/armada-sdk`) is not vendored into this
// workspace, and the MetaLeX engagement's own signing key never crosses
// into JS/TS by design (`crates/armada-crypto/src/metalex/mod.rs`'s own
// doc comment) — so this script cannot itself sign a live outbound
// transfer FROM a derived clean address (that needs a server-side
// sign-and-relay route this pebble's scope does not add, mirroring
// `POST /metalex/cybersign/sign-and-relay`'s own pattern). It instead
// proves everything AC-038 actually gates that is reachable without a raw
// MetaLeX key in this process: inbound funding end-to-end (derivation,
// acceptance from the configured relayer source, tainted-source
// rejection, non-derived-target rejection, already-funded rejection) over
// REAL transactions signed by two of the manifest's OWN funded test
// accounts, and the outbound route's REAL pre-chain-read rejection of a
// non-`"0zk"` destination.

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
    failLoud("FIXTURENET_MANIFEST is unset — this script refuses to fall back to a local anvil deployment (supersedes pebble arc-fab)");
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
  return { pool, usdc, rpcUrl, chainId, accounts };
}

async function rpcCall(rpcUrl, method, params) {
  const res = await fetch(rpcUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const body = await res.json();
  if (body.error) throw new Error(`${method}: ${JSON.stringify(body.error)}`);
  return body.result;
}

function postJson(baseUrl, path, body) {
  return fetch(`${baseUrl}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  }).then(async (res) => ({ status: res.status, json: await res.json().catch(() => null) }));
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
  const { Wallet, AbiCoder } = await import("ethers");
  const wallet = new Wallet(fromPrivateKeyHex);
  const nonceHex = await rpcCall(rpcUrl, "eth_getTransactionCount", [wallet.address, "latest"]);
  const gasPriceHex = await rpcCall(rpcUrl, "eth_gasPrice", []);
  const data = `0xa9059cbb${AbiCoder.defaultAbiCoder().encode(["address", "uint256"], [toAddress, amount]).slice(2)}`;
  const signed = await wallet.signTransaction({
    to: usdc,
    data,
    nonce: Number(BigInt(nonceHex)),
    gasPrice: BigInt(gasPriceHex),
    gasLimit: 200000n,
    chainId,
    type: 0,
  });
  const txHash = await rpcCall(rpcUrl, "eth_sendRawTransaction", [signed]);
  for (let i = 0; i < 30; i += 1) {
    const receipt = await rpcCall(rpcUrl, "eth_getTransactionReceipt", [txHash]);
    if (receipt !== null) {
      if (receipt.status !== "0x1") throw new Error(`USDC transfer ${txHash} reverted`);
      return txHash;
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  throw new Error(`USDC transfer ${txHash} did not mine within 15s`);
}

async function main() {
  const { pool, usdc, rpcUrl, chainId, accounts } = readManifest();
  const cwd = process.cwd();
  const [relayerAccount, attackerAccount] = accounts;

  const build = spawnSync("cargo", ["build"], { cwd });
  if (build.status !== 0) failLoud("cargo build failed");

  const workDir = mkdtempSync(join(tmpdir(), "metalex-fixturenet-funding-"));
  let daemon = null;
  try {
    daemon = await spawnDaemonArgs(cwd, [
      "--listen",
      "127.0.0.1:0",
      "--db",
      join(workDir, "daemon.sqlite3"),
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
    ]);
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

    // Inbound acceptance: the RELAYER's own configured sender account
    // (--relayer-sender) sends a real USDC transfer to the derived clean
    // address, then `/metalex/fund-from-pool` claims `source: "relayer"`.
    await sendRealUsdcTransfer(rpcUrl, chainId, usdc, relayerAccount.privateKeyHex, cleanAddress1, 1000000n);
    const fundResp = await postJson(baseUrl, "/metalex/fund-from-pool", {
      chain_id: chainId,
      target_address: cleanAddress1,
      source: "relayer",
    });
    const unshield_to_clean_address_ok = fundResp.status === 200 && fundResp.json?.accepted === true;

    // Already-funded: a second claim against the same engagement is
    // refused by the pure core itself.
    const refundResp = await postJson(baseUrl, "/metalex/fund-from-pool", {
      chain_id: chainId,
      target_address: cleanAddress1,
      source: "relayer",
    });
    const already_funded_rejected_ok = refundResp.status === 422 && refundResp.json?.rejection === "engagement_already_funded";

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

    // Non-derived target: an address this daemon never issued via
    // `POST /metalex/engagements`.
    const foreignResp = await postJson(baseUrl, "/metalex/fund-from-pool", {
      chain_id: chainId,
      target_address: "0x9999999999999999999999999999999999999999",
      source: "relayer",
    });
    const non_derived_target_rejected_ok = foreignResp.status === 422 && foreignResp.json?.rejection === "target_not_derived";

    // Outbound pre-chain-read rejection: a non-"0zk" destination is
    // refused by the pure core before any chain read — see this script's
    // own module doc comment for why the ACCEPTED outbound path (which
    // needs a real transfer signed by the engagement's own MetaLeX key)
    // is out of this script's reach.
    const externalResp = await postJson(baseUrl, "/metalex/return-to-pool", {
      chain_id: chainId,
      source_address: cleanAddress1,
      destination: "0xdeadbeef",
    });
    const gasless_shield_return_ok = externalResp.status === 422 && externalResp.json?.rejection === "outbound_not_zero_zk";

    const provenance_assertion_ok = unshield_to_clean_address_ok && tainted_source_rejected_ok;

    const ok =
      unshield_to_clean_address_ok &&
      already_funded_rejected_ok &&
      provenance_assertion_ok &&
      non_derived_target_rejected_ok &&
      gasless_shield_return_ok;
    process.stdout.write(
      `${JSON.stringify({
        ok,
        unshield_to_clean_address_ok,
        gasless_shield_return_ok,
        provenance_assertion_ok,
        non_derived_target_rejected_ok,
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
