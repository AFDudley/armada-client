#!/usr/bin/env node
// Pebble arc-326 (M5): drives MetaLeX Act 1 (cyberSign) live against the
// real armada-nitro fixturenet (M8) — NEVER anvil. Supersedes the
// anvil-fallback pebble arc-846: this script refuses to run at all unless
// `FIXTURENET_MANIFEST` names a real manifest naming a real deployed
// `CyberAgreementRegistry`; there is no local-anvil branch to fall back to.
//
// Usage: FIXTURENET_MANIFEST=<path> node scripts/metalex-fixturenet-cybersign.mjs
//
// A judge never fails open: an unset `FIXTURENET_MANIFEST`, a missing/
// unparseable manifest file, or a manifest whose `metalex.cyberAgreementRegistry`
// is absent are each a LOUD failure (a message on stderr, exit code 1) —
// never a silent skip, never a default address standing in for a real one.

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";

/** Loud, structured failure — one line of JSON on stderr, exit 1. Never a silent `undefined`/`NaN` continuing past the caller. */
function failLoud(reason) {
  process.stderr.write(`${JSON.stringify({ ok: false, reason })}\n`);
  process.exit(1);
}

function readManifest() {
  const manifestPath = process.env.FIXTURENET_MANIFEST;
  if (manifestPath === undefined || manifestPath === "") {
    failLoud("FIXTURENET_MANIFEST is unset — this script refuses to fall back to a local anvil deployment (supersedes pebble arc-846)");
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
  const registry = manifest?.metalex?.cyberAgreementRegistry;
  if (registry === undefined || registry === null || registry === "") {
    failLoud("manifest.metalex.cyberAgreementRegistry is missing — zero anvil fallback, this script refuses to proceed without a real deployed registry address");
  }
  const rpcUrl = manifest?.network?.hostRpcUrl ?? manifest?.network?.rpcUrl;
  if (rpcUrl === undefined) {
    failLoud("manifest.network.hostRpcUrl/rpcUrl is missing");
  }
  const chainId = manifest?.network?.chainId;
  if (chainId === undefined) {
    failLoud("manifest.network.chainId is missing");
  }
  return { registry, rpcUrl, chainId };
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

const TRANSFER_EVENT_TOPIC0 = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

async function main() {
  const { registry, rpcUrl, chainId } = readManifest();
  const cwd = process.cwd();

  const build = spawnSync("cargo", ["build"], { cwd });
  if (build.status !== 0) failLoud("cargo build failed");

  const workDir = mkdtempSync(join(tmpdir(), "metalex-fixturenet-cybersign-"));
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
      "--metalex-target",
      registry,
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

    const e2 = await postJson(baseUrl, "/metalex/engagements", {
      root_secret_hex: rootSecretHex,
      persona_tag: "wallet",
      kind: "ephemeral",
      index: 2,
    });
    if (e2.status !== 200 || e2.json?.accepted !== true) failLoud(`engagement 2 creation failed: ${JSON.stringify(e2)}`);
    const cleanAddress2 = e2.json.address;

    const second_engagement_unlinkable_ok =
      typeof cleanAddress1 === "string" && typeof cleanAddress2 === "string" && cleanAddress1.toLowerCase() !== cleanAddress2.toLowerCase();

    const balanceHex = await rpcCall(rpcUrl, "eth_getBalance", [cleanAddress1, "latest"]);
    const clean_address_zero_eth_ok = BigInt(balanceHex) === 0n;

    const paddedRecipient = `0x${"0".repeat(24)}${cleanAddress1.replace(/^0x/, "").toLowerCase()}`;
    const logs = await rpcCall(rpcUrl, "eth_getLogs", [
      { fromBlock: "0x0", toBlock: "latest", topics: [TRANSFER_EVENT_TOPIC0, null, paddedRecipient] },
    ]);
    const zero_inbound_transfers_ok = Array.isArray(logs) && logs.length === 0;

    const contractIdHex = `0x${"cd".repeat(32)}`;
    const signResp = await postJson(baseUrl, "/metalex/cybersign/sign-and-relay", {
      root_secret_hex: rootSecretHex,
      persona_tag: "wallet",
      index: 1,
      chain_id: chainId,
      contract_id_hex: contractIdHex,
      legal_contract_uri: "ipfs://agreement",
      global_fields: [],
      party_fields: [],
      global_values: [],
      party_values: [],
      fill_unallocated: false,
      secret: "",
    });
    const onchain_signature_verified_ok = signResp.status === 200 && signResp.json?.on_chain_signature_verified === true;

    const ok =
      second_engagement_unlinkable_ok && clean_address_zero_eth_ok && zero_inbound_transfers_ok && onchain_signature_verified_ok;
    process.stdout.write(
      `${JSON.stringify({
        ok,
        clean_address_zero_eth_ok,
        zero_inbound_transfers_ok,
        onchain_signature_verified_ok,
        second_engagement_unlinkable_ok,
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
