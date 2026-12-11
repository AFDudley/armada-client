import { test } from "node:test";
import assert from "node:assert";
import { createHash } from "node:crypto";
import { Interface, ZeroAddress, toBeHex } from "ethers";

import {
  DaemonApiError,
  getHubCustodianStatus,
  postRegisterCheckpoint,
  getActionReceipts,
  listChannels,
  openChannel,
  proposeTurn,
  signTurn,
  getConfig,
  postPoolMerkleProof,
  getHubInventory,
  postHubVaultWrap,
  postHubVaultRedeem,
  postHubVaultShieldWaUsdc,
  postHubVaultDepositWaUsdc,
  getHubSwapChannel,
  postWalletRedeemWaUsdc,
  postHubSwapFund,
  postHubSwapFundHubUsdc,
  postHubSwapQuote,
  postHubSwapCountersign,
} from "../dist/api.js";
import {
  JsonRpcError,
  ethChainId,
  ethBlockNumber,
  ethCall,
  ethGetLogs,
  ethSendRawTransaction,
  ethGetTransactionReceipt,
  detectEip1193Provider,
  Eip1193RpcAdapter,
  ArtifactIntegrityError,
  CircuitManifestError,
  verifyArtifactSha256,
  fetchVerifiedCircuitArtifacts,
  SnarkjsUnavailableError,
  proveWithSnarkjs,
  tryLoadArmadaWasm,
  getPoolTreeStatus,
  getLeafPosition,
  getOwnedNullifier,
  getErc20Balance,
  type SnarkjsGlobal,
  type ReleaseManifest,
} from "../dist/browser-chain.js";
import {
  adaptProverTransport,
  initBrowserWallet,
  buildLiveShieldTx,
  scanPoolMerkleTree,
  type ProverTransport,
} from "../dist/wallet-flow.js";
import {
  TransactNote,
  getTokenDataHash,
  getTokenDataERC20,
} from "@armada/sdk/core";
import { POOL_V2_EVENT_ABI } from "@armada/sdk/internal";
import poolAbi from "../../../packages/contracts/abi/PoolSol.json" with { type: "json" };

// ---------------------------------------------------------------------------
// test helpers — a tiny fake `fetch` recording every call and replaying a
// caller-supplied queue of responses, restored in `finally` every time so a
// failing assertion never leaks a stubbed global into the next test.
// ---------------------------------------------------------------------------

interface FakeResponse {
  readonly ok: boolean;
  readonly status: number;
  json(): Promise<unknown>;
  arrayBuffer(): Promise<ArrayBuffer>;
}

function jsonResponse(status: number, body: unknown): FakeResponse {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
    arrayBuffer: async () => {
      throw new Error("jsonResponse has no arrayBuffer body");
    },
  };
}

function bytesResponse(status: number, bytes: Uint8Array): FakeResponse {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => {
      throw new Error("bytesResponse has no json body");
    },
    arrayBuffer: async () => {
      // Same `ArrayBuffer`-only requirement `browser-chain.ts`'s own
      // `verifyArtifactSha256` fix documents: copy into a fresh buffer
      // rather than risk a `SharedArrayBuffer`-backed slice.
      const copy = new Uint8Array(bytes.byteLength);
      copy.set(bytes);
      return copy.buffer;
    },
  };
}

interface FetchCall {
  readonly url: string;
  readonly init: RequestInit | undefined;
}

async function withFakeFetch<T>(
  responses: readonly FakeResponse[],
  body: (calls: FetchCall[]) => Promise<T>,
): Promise<T> {
  const calls: FetchCall[] = [];
  let next = 0;
  const original = globalThis.fetch;
  globalThis.fetch = (async (
    url: string | URL | Request,
    init?: RequestInit,
  ) => {
    calls.push({ url: String(url), init });
    const response = responses[next];
    next += 1;
    if (response === undefined) {
      throw new Error(`withFakeFetch: no stubbed response for call #${next}`);
    }
    return response as unknown as Response;
  }) as typeof fetch;
  try {
    return await body(calls);
  } finally {
    globalThis.fetch = original;
  }
}

function rpcBody(call: FetchCall): { method: string; params: unknown[] } {
  return JSON.parse(String(call.init?.body)) as {
    method: string;
    params: unknown[];
  };
}

function ethCallData(call: FetchCall): string {
  const body = rpcBody(call);
  // `eth_call`'s single positional call-object param always carries `data`
  // for every selector-based call this suite stubs — asserted once here,
  // by name, rather than cast-and-read inline at each call site.
  const callParam = body.params[0] as { readonly data: string };
  return callParam.data;
}

// ---------------------------------------------------------------------------
// JSON-RPC 2.0 client
// ---------------------------------------------------------------------------

test("ethChainId posts a JSON-RPC 2.0 eth_chainId request and decodes the hex result", async () => {
  await withFakeFetch(
    [jsonResponse(200, { jsonrpc: "2.0", id: 1, result: "0x7a69" })],
    async (calls) => {
      const chainId = await ethChainId("http://rpc.local");
      assert.strictEqual(chainId, 31337);
      assert.strictEqual(calls.length, 1);
      assert.strictEqual(calls[0].url, "http://rpc.local");
      const body = rpcBody(calls[0]);
      assert.strictEqual(body.method, "eth_chainId");
      assert.deepStrictEqual(body.params, []);
    },
  );
});

test("ethBlockNumber decodes its hex result into a plain number", async () => {
  await withFakeFetch(
    [jsonResponse(200, { jsonrpc: "2.0", id: 1, result: "0x2a" })],
    async () => {
      const blockNumber = await ethBlockNumber("http://rpc.local");
      assert.strictEqual(blockNumber, 42);
    },
  );
});

test("ethCall places the call object and block tag as positional params", async () => {
  await withFakeFetch(
    [jsonResponse(200, { jsonrpc: "2.0", id: 1, result: "0xdeadbeef" })],
    async (calls) => {
      const result = await ethCall(
        "http://rpc.local",
        { to: "0xabc", data: "0x01" },
        "latest",
      );
      assert.strictEqual(result, "0xdeadbeef");
      const body = rpcBody(calls[0]);
      assert.strictEqual(body.method, "eth_call");
      assert.deepStrictEqual(body.params, [
        { to: "0xabc", data: "0x01" },
        "latest",
      ]);
    },
  );
});

test("ethGetLogs forwards the filter as a single positional param", async () => {
  const log = {
    address: "0xabc",
    topics: ["0x1"],
    data: "0x",
    blockNumber: "0x1",
    transactionHash: "0x2",
    logIndex: "0x0",
  };
  await withFakeFetch(
    [jsonResponse(200, { jsonrpc: "2.0", id: 1, result: [log] })],
    async (calls) => {
      const logs = await ethGetLogs("http://rpc.local", { fromBlock: "0x0" });
      assert.deepStrictEqual(logs, [log]);
      assert.deepStrictEqual(rpcBody(calls[0]).params, [{ fromBlock: "0x0" }]);
    },
  );
});

test("ethSendRawTransaction returns the tx hash the node echoes back", async () => {
  await withFakeFetch(
    [jsonResponse(200, { jsonrpc: "2.0", id: 1, result: "0xtxhash" })],
    async (calls) => {
      const hash = await ethSendRawTransaction(
        "http://rpc.local",
        "0xsignedtx",
      );
      assert.strictEqual(hash, "0xtxhash");
      assert.deepStrictEqual(rpcBody(calls[0]).params, ["0xsignedtx"]);
    },
  );
});

test("ethGetTransactionReceipt returns null for a not-yet-mined tx", async () => {
  await withFakeFetch(
    [jsonResponse(200, { jsonrpc: "2.0", id: 1, result: null })],
    async () => {
      const receipt = await ethGetTransactionReceipt(
        "http://rpc.local",
        "0xtxhash",
      );
      assert.strictEqual(receipt, null);
    },
  );
});

test("a well-formed JSON-RPC error response throws JsonRpcError carrying the real code/message", async () => {
  await withFakeFetch(
    [
      jsonResponse(200, {
        jsonrpc: "2.0",
        id: 1,
        error: { code: -32000, message: "execution reverted" },
      }),
    ],
    async () => {
      await assert.rejects(
        () => ethChainId("http://rpc.local"),
        (err: unknown) => {
          assert.ok(err instanceof JsonRpcError);
          assert.strictEqual(err.code, -32000);
          assert.strictEqual(err.message.includes("execution reverted"), true);
          return true;
        },
      );
    },
  );
});

test("a non-2xx HTTP transport failure throws a plain Error, never a JsonRpcError", async () => {
  await withFakeFetch([jsonResponse(502, {})], async () => {
    await assert.rejects(
      () => ethChainId("http://rpc.local"),
      (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.ok(!(err instanceof JsonRpcError));
        return true;
      },
    );
  });
});

// ---------------------------------------------------------------------------
// EIP-1193 (`window.ethereum`) adapter
// ---------------------------------------------------------------------------

test("detectEip1193Provider returns null when no window.ethereum is present", () => {
  assert.strictEqual(detectEip1193Provider({}), null);
});

test("detectEip1193Provider returns the real injected provider object", () => {
  const provider = { request: async () => "0x1" };
  assert.strictEqual(detectEip1193Provider({ ethereum: provider }), provider);
});

test("Eip1193RpcAdapter.chainId decodes the provider's hex response", async () => {
  const calls: unknown[] = [];
  const adapter = new Eip1193RpcAdapter({
    request: async (args) => {
      calls.push(args);
      return "0x539";
    },
  });
  assert.strictEqual(await adapter.chainId(), 1337);
  assert.deepStrictEqual(calls, [{ method: "eth_chainId" }]);
});

test("Eip1193RpcAdapter.sendTransaction forwards the tx object as a single-element params array", async () => {
  const calls: unknown[] = [];
  const tx = { to: "0xabc", value: "0x1" };
  const adapter = new Eip1193RpcAdapter({
    request: async (args) => {
      calls.push(args);
      return "0xtxhash";
    },
  });
  const hash = await adapter.sendTransaction(tx);
  assert.strictEqual(hash, "0xtxhash");
  assert.deepStrictEqual(calls, [
    { method: "eth_sendTransaction", params: [tx] },
  ]);
});

// ---------------------------------------------------------------------------
// WebCrypto SHA-256 circuit-artifact verifier — the expected digest is
// computed independently via `node:crypto` (never by calling the
// implementation under test), so this is a real, arithmetic-grade oracle.
// ---------------------------------------------------------------------------

test("verifyArtifactSha256 returns the bytes unchanged on an exact digest match", async () => {
  const bytes = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
  const expected = createHash("sha256").update(bytes).digest("hex");
  const verified = await verifyArtifactSha256(bytes, `0x${expected}`);
  assert.deepStrictEqual(verified, bytes);
});

test("verifyArtifactSha256 fails closed on a single flipped bit", async () => {
  const bytes = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
  const expected = createHash("sha256").update(bytes).digest("hex");
  const tampered = new Uint8Array(bytes);
  tampered[0] ^= 0x01;
  await assert.rejects(
    () => verifyArtifactSha256(tampered, expected),
    (err: unknown) => {
      assert.ok(err instanceof ArtifactIntegrityError);
      assert.strictEqual(err.expectedSha256, expected);
      assert.notStrictEqual(err.actualSha256, expected);
      return true;
    },
  );
});

test("fetchVerifiedCircuitArtifacts verifies and returns all three real artifacts for a known shape", async () => {
  const wasmBytes = new Uint8Array([10, 20, 30]);
  const zkeyBytes = new Uint8Array([40, 50, 60]);
  const vkeyBytes = new Uint8Array([70, 80, 90]);
  const sha256 = (b: Uint8Array) =>
    createHash("sha256").update(b).digest("hex");
  const manifest: ReleaseManifest = {
    "transact-2x2": {
      wasm: sha256(wasmBytes),
      zkey: sha256(zkeyBytes),
      vkey: sha256(vkeyBytes),
    },
  };
  await withFakeFetch(
    [
      bytesResponse(200, wasmBytes),
      bytesResponse(200, zkeyBytes),
      bytesResponse(200, vkeyBytes),
    ],
    async () => {
      const artifacts = await fetchVerifiedCircuitArtifacts(
        "http://artifacts.local",
        manifest,
        "transact-2x2",
      );
      assert.deepStrictEqual(artifacts.wasm, wasmBytes);
      assert.deepStrictEqual(artifacts.zkey, zkeyBytes);
      assert.deepStrictEqual(artifacts.vkey, vkeyBytes);
    },
  );
});

test("fetchVerifiedCircuitArtifacts fails closed when any one artifact's bytes are tampered", async () => {
  const wasmBytes = new Uint8Array([10, 20, 30]);
  const zkeyBytes = new Uint8Array([40, 50, 60]);
  const vkeyBytes = new Uint8Array([70, 80, 90]);
  const sha256 = (b: Uint8Array) =>
    createHash("sha256").update(b).digest("hex");
  const manifest: ReleaseManifest = {
    shape: {
      wasm: sha256(wasmBytes),
      zkey: sha256(zkeyBytes),
      vkey: sha256(vkeyBytes),
    },
  };
  const tamperedZkey = new Uint8Array([41, 50, 60]);
  await withFakeFetch(
    [
      bytesResponse(200, wasmBytes),
      bytesResponse(200, tamperedZkey),
      bytesResponse(200, vkeyBytes),
    ],
    async () => {
      await assert.rejects(
        () =>
          fetchVerifiedCircuitArtifacts(
            "http://artifacts.local",
            manifest,
            "shape",
          ),
        ArtifactIntegrityError,
      );
    },
  );
});

test("fetchVerifiedCircuitArtifacts rejects a shape absent from the manifest", async () => {
  await assert.rejects(
    () =>
      fetchVerifiedCircuitArtifacts(
        "http://artifacts.local",
        {},
        "no-such-shape",
      ),
    CircuitManifestError,
  );
});

// ---------------------------------------------------------------------------
// BrowserProverBridge — `proveWithSnarkjs`'s EIP-197 G2 coordinate swap. The
// expected swapped order is derived by hand from the known snarkjs output
// convention (`[c0, c1]` -> `[c1, c0]`), independent of the code under test.
// ---------------------------------------------------------------------------

test("proveWithSnarkjs fails closed with SnarkjsUnavailableError when snarkjs is absent", async () => {
  await assert.rejects(
    () =>
      proveWithSnarkjs(
        undefined,
        "shape",
        {},
        new Uint8Array(),
        new Uint8Array(),
      ),
    SnarkjsUnavailableError,
  );
});

test("proveWithSnarkjs applies the EIP-197 G2 [c1,c0] swap to pi_b only", async () => {
  const snarkjsGlobal: SnarkjsGlobal = {
    groth16: {
      fullProve: async () => ({
        proof: {
          pi_a: ["1", "2", "1"],
          pi_b: [
            ["3", "4"],
            ["5", "6"],
            ["1", "0"],
          ],
          pi_c: ["7", "8", "1"],
          protocol: "groth16",
          curve: "bn128",
        },
        publicSignals: ["9"],
      }),
    },
  };
  const result = await proveWithSnarkjs(
    snarkjsGlobal,
    "shape",
    {},
    new Uint8Array(),
    new Uint8Array(),
  );
  assert.deepStrictEqual(result.proof.a, { x: "1", y: "2" });
  assert.deepStrictEqual(result.proof.b, { x: ["4", "3"], y: ["6", "5"] });
  assert.deepStrictEqual(result.proof.c, { x: "7", y: "8" });
  assert.deepStrictEqual(result.publicSignals, ["9"]);
});

test("proveWithSnarkjs wraps a real fullProve failure in a shape-naming Error", async () => {
  const snarkjsGlobal: SnarkjsGlobal = {
    groth16: {
      fullProve: async () => {
        throw new Error("witness generation failed");
      },
    },
  };
  await assert.rejects(
    () =>
      proveWithSnarkjs(
        snarkjsGlobal,
        "transact-2x2",
        {},
        new Uint8Array(),
        new Uint8Array(),
      ),
    (err: unknown) => {
      assert.ok(err instanceof Error);
      assert.ok(err.message.includes("transact-2x2"));
      assert.ok(err.message.includes("witness generation failed"));
      return true;
    },
  );
});

// ---------------------------------------------------------------------------
// WasmCoreBridge
// ---------------------------------------------------------------------------

test("tryLoadArmadaWasm resolves to unavailable (never throws) on a 404", async () => {
  await withFakeFetch([jsonResponse(404, {})], async () => {
    const status = await tryLoadArmadaWasm("/wasm/armada_wasm.wasm");
    assert.strictEqual(status.state, "unavailable");
  });
});

test("tryLoadArmadaWasm instantiates a real fetched WASM module and reports ready with a usable core", async () => {
  // The minimal valid WebAssembly module: magic `\0asm` + version 1, zero sections.
  const emptyModule = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  ]);
  await withFakeFetch([bytesResponse(200, emptyModule)], async () => {
    const status = await tryLoadArmadaWasm("/wasm/armada_wasm.wasm");
    assert.strictEqual(status.state, "ready");
    if (status.state === "ready") {
      assert.ok(status.core);
    }
  });
});

// ---------------------------------------------------------------------------
// Live-RPC Pool/ERC-20 read helpers
// ---------------------------------------------------------------------------

test("getPoolTreeStatus reads merkleRoot/nextLeafIndex/treeNumber via their real 4-byte selectors", async () => {
  await withFakeFetch(
    [
      jsonResponse(200, {
        jsonrpc: "2.0",
        id: 1,
        result: "0x" + "ab".repeat(32),
      }),
      jsonResponse(200, { jsonrpc: "2.0", id: 2, result: "0x05" }),
      jsonResponse(200, { jsonrpc: "2.0", id: 3, result: "0x02" }),
    ],
    async (calls) => {
      const status = await getPoolTreeStatus(
        "http://rpc.local",
        "0x1111111111111111111111111111111111111111",
      );
      assert.strictEqual(status.merkleRoot, "0x" + "ab".repeat(32));
      assert.strictEqual(status.nextLeafIndex, 5n);
      assert.strictEqual(status.treeNumber, 2n);
      const datas = calls.map((c) => ethCallData(c));
      assert.deepStrictEqual(datas, ["0x2eb4a7ab", "0x0be4f422", "0x66503315"]);
    },
  );
});

test("getLeafPosition ABI-encodes the bytes32 commitment after the selector", async () => {
  const commitment = "0x" + "cd".repeat(32);
  await withFakeFetch(
    [jsonResponse(200, { jsonrpc: "2.0", id: 1, result: "0x07" })],
    async (calls) => {
      const position = await getLeafPosition(
        "http://rpc.local",
        "0x" + "11".repeat(20),
        commitment,
      );
      assert.strictEqual(position, 7n);
      const data = ethCallData(calls[0]);
      assert.strictEqual(data, `0x9810f083${"cd".repeat(32)}`);
    },
  );
});

test("getLeafPosition rejects a commitment that is not exactly 32 bytes", async () => {
  await assert.rejects(() =>
    getLeafPosition("http://rpc.local", "0x" + "11".repeat(20), "0xabcd"),
  );
});

test("getOwnedNullifier ABI-encodes the address then the bytes32 nullifier, in that order", async () => {
  const owner = "0x" + "11".repeat(20);
  const nullifier = "0x" + "22".repeat(32);
  await withFakeFetch(
    [
      jsonResponse(200, {
        jsonrpc: "2.0",
        id: 1,
        result: "0x" + "33".repeat(32),
      }),
    ],
    async (calls) => {
      await getOwnedNullifier(
        "http://rpc.local",
        "0x" + "44".repeat(20),
        owner,
        nullifier,
      );
      const data = ethCallData(calls[0]);
      assert.strictEqual(
        data,
        `0x99962f02${"11".repeat(20).padStart(64, "0")}${"22".repeat(32)}`,
      );
    },
  );
});

test("getErc20Balance ABI-encodes the standard balanceOf(address) selector", async () => {
  const account = "0x" + "55".repeat(20);
  await withFakeFetch(
    [jsonResponse(200, { jsonrpc: "2.0", id: 1, result: "0x64" })],
    async (calls) => {
      const balance = await getErc20Balance(
        "http://rpc.local",
        "0x" + "66".repeat(20),
        account,
      );
      assert.strictEqual(balance, 100n);
      const data = ethCallData(calls[0]);
      assert.strictEqual(
        data,
        `0x70a08231${"55".repeat(20).padStart(64, "0")}`,
      );
    },
  );
});

// ---------------------------------------------------------------------------
// api.ts — new live on-chain daemon routes (`getHubCustodianStatus`,
// `postRegisterCheckpoint`, `getActionReceipts`, `listChannels`/
// `openChannel`/`proposeTurn`/`signTurn`). Every pre-existing export
// (`getHealth`, `getState`, `postAction`, backup/logs/watchtower/fees,
// MetaLeX) is untouched by this change and already covered by
// `scripts/test.mjs --verify-stage0-e2e` against a real daemon — these
// tests cover only the additions.
// ---------------------------------------------------------------------------

test("getHubCustodianStatus GETs /hub-custodian/status and decodes the real wire shape", async () => {
  const wire = {
    enabled: true,
    custodian: "0x" + "77".repeat(20),
    nonce_hex: "0x1",
    group_key_x_hex: "0x2",
    group_key_y_hex: "0x3",
  };
  await withFakeFetch([jsonResponse(200, wire)], async (calls) => {
    const status = await getHubCustodianStatus("http://daemon.local");
    assert.deepStrictEqual(status, wire);
    assert.strictEqual(
      calls[0].url,
      "http://daemon.local/hub-custodian/status",
    );
  });
});

test("getHubCustodianStatus's 404 (HubCustodian not configured) throws DaemonApiError", async () => {
  await withFakeFetch([jsonResponse(404, {})], async () => {
    await assert.rejects(
      () => getHubCustodianStatus("http://daemon.local"),
      (err: unknown) => {
        assert.ok(err instanceof DaemonApiError);
        assert.strictEqual(err.status, 404);
        return true;
      },
    );
  });
});

test("postRegisterCheckpoint POSTs the channel_id/held_turn/calldata_hex body and decodes {ok}", async () => {
  await withFakeFetch([jsonResponse(200, { ok: true })], async (calls) => {
    const response = await postRegisterCheckpoint("http://daemon.local", {
      channel_id: 1,
      held_turn: 2,
      calldata_hex: "0xaabbcc",
    });
    assert.deepStrictEqual(response, { ok: true });
    assert.strictEqual(
      calls[0].url,
      "http://daemon.local/watchtower/register-checkpoint",
    );
    assert.deepStrictEqual(JSON.parse(String(calls[0].init?.body)), {
      channel_id: 1,
      held_turn: 2,
      calldata_hex: "0xaabbcc",
    });
  });
});

test("getActionReceipts GETs /action/receipts and decodes real tx_hash/block_number/status fields", async () => {
  const wire = {
    receipts: [
      {
        effect_kind: "SubmitShield",
        target: "0x" + "11".repeat(20),
        tx_hash: "0xaa",
        block_number: 10,
        gas_used: 120_000,
        status: true,
      },
    ],
  };
  await withFakeFetch([jsonResponse(200, wire)], async (calls) => {
    const response = await getActionReceipts("http://daemon.local");
    assert.deepStrictEqual(response, wire);
    assert.strictEqual(calls[0].url, "http://daemon.local/action/receipts");
  });
});

test("listChannels GETs /channels", async () => {
  const wire = {
    channels: [
      {
        channel_id: "0x" + "11".repeat(32),
        fixed_part: {
          participants: [
            "0x000000000000000000000000000000000000000a",
            "0x000000000000000000000000000000000000000b",
          ],
          channel_nonce: 1,
          app_definition: "0x0000000000000000000000000000000000003002",
          challenge_duration: 1000,
        },
        kind: { kind: "Ledger" as const },
        latest_turn: null,
        pending_turn: null,
        held_collateral_commitment: null,
      },
    ],
  };
  await withFakeFetch([jsonResponse(200, wire)], async (calls) => {
    const response = await listChannels("http://daemon.local");
    assert.deepStrictEqual(response, wire);
    assert.strictEqual(calls[0].url, "http://daemon.local/channels");
  });
});

test("openChannel POSTs /channels/open with the real Nitro FixedPart wire DTO", async () => {
  const sig = {
    v: 27,
    r: "0x" + "22".repeat(32),
    s: "0x" + "33".repeat(32),
    raw_hex: "0x",
  };
  const wire = {
    channel_id: "0x" + "11".repeat(32),
    sig,
    outcome: {
      status: "partial" as const,
      signer_count: 1,
      participant_count: 2,
    },
  };
  await withFakeFetch([jsonResponse(200, wire)], async (calls) => {
    const response = await openChannel("http://daemon.local", {
      fixed_part: {
        participants: [
          "0x000000000000000000000000000000000000000a",
          "0x000000000000000000000000000000000000000b",
        ],
        channel_nonce: 1,
        app_definition: "0x0000000000000000000000000000000000003002",
        challenge_duration: 1000,
      },
      initial_outcome: [],
      kind: { kind: "Ledger" },
    });
    assert.deepStrictEqual(response, wire);
    assert.strictEqual(calls[0].url, "http://daemon.local/channels/open");
  });
});

test("proposeTurn POSTs /channels/propose-turn with the real Nitro VariablePart wire DTO", async () => {
  const sig = {
    v: 0,
    r: "0x" + "00".repeat(32),
    s: "0x" + "00".repeat(32),
    raw_hex: "0x" + "aa".repeat(96),
  };
  const wire = {
    sig,
    outcome: {
      status: "unanimous" as const,
      channel_id: "0x" + "11".repeat(32),
      channel_nonce: 1,
      held_turn: 2,
      calldata_hex: "0xdeadbeef",
    },
  };
  await withFakeFetch([jsonResponse(200, wire)], async (calls) => {
    const response = await proposeTurn("http://daemon.local", {
      channel_id: "0x" + "11".repeat(32),
      variable_part: {
        outcome: [],
        app_data_hex: "0x",
        turn_num: 2,
        is_final: false,
      },
    });
    assert.deepStrictEqual(response, wire);
    assert.strictEqual(
      calls[0].url,
      "http://daemon.local/channels/propose-turn",
    );
  });
});

test("signTurn POSTs /channels/sign-turn with the real peer signature DTO", async () => {
  const wire = {
    status: "unanimous" as const,
    channel_id: "0x" + "11".repeat(32),
    channel_nonce: 1,
    held_turn: 2,
    calldata_hex: "0xdeadbeef",
  };
  await withFakeFetch([jsonResponse(200, wire)], async (calls) => {
    const response = await signTurn("http://daemon.local", {
      channel_id: "0x" + "11".repeat(32),
      signer: "0x0000000000000000000000000000000000003003",
      sig: {
        v: 0,
        r: "0x" + "00".repeat(32),
        s: "0x" + "00".repeat(32),
        raw_hex: "0x" + "aa".repeat(96),
      },
    });
    assert.deepStrictEqual(response, wire);
    assert.strictEqual(calls[0].url, "http://daemon.local/channels/sign-turn");
  });
});

// ---------------------------------------------------------------------------
// api.ts — getConfig / postPoolMerkleProof (Chunk E3b).
// ---------------------------------------------------------------------------

test("getConfig GETs /config and decodes contracts/capabilities byte-for-byte", async () => {
  const wire = {
    chain_id: 31337,
    contracts: {
      usdc: "0x" + "aa".repeat(20),
      pool: "0x" + "bb".repeat(20),
      adjudicator: "0x" + "cc".repeat(20),
      hub_custodian: null,
      consensus_app: null,
    },
    wallet_address: "0x" + "dd".repeat(20),
    capabilities: {
      live_executor: true,
      prover: true,
      pool_wallet: true,
      nitro_peer: false,
      relayer: false,
    },
  };
  await withFakeFetch([jsonResponse(200, wire)], async (calls) => {
    const config = await getConfig("http://daemon.local");
    assert.deepStrictEqual(config, wire);
    assert.strictEqual(calls[0].url, "http://daemon.local/config");
  });
});

test("postPoolMerkleProof POSTs the commitment and decodes the real MerkleTree16 proof shape", async () => {
  const wire = {
    commitment: "0x" + "11".repeat(32),
    tree_number: 0,
    leaf_index: 3,
    merkle_root: "0x" + "22".repeat(32),
    path_elements: ["0x1", "0x2"],
  };
  await withFakeFetch([jsonResponse(200, wire)], async (calls) => {
    const response = await postPoolMerkleProof(
      "http://daemon.local",
      "0x" + "11".repeat(32),
    );
    assert.deepStrictEqual(response, wire);
    assert.strictEqual(calls[0].url, "http://daemon.local/pool/merkle-proof");
    assert.deepStrictEqual(JSON.parse(String(calls[0].init?.body)), {
      commitment: "0x" + "11".repeat(32),
    });
  });
});

// ---------------------------------------------------------------------------
// api.ts — ADR-0017 Option 2 Hub Custodian FROST daemon vault/swap routes
// (Wave B2, against Wave B1's shared HTTP contract).
// ---------------------------------------------------------------------------

test("getHubInventory GETs /hub/inventory and decodes the real wire shape", async () => {
  const wire = {
    custodian: "0x" + "11".repeat(20),
    usdc: "0x" + "22".repeat(20),
    wa_usdc: "0x" + "33".repeat(20),
    usdc_balance: "1000000",
    wa_usdc_balance: "2000000",
    max_redeem: "2000000",
    assets_per_1e18_shares: "1000050000000000000",
  };
  await withFakeFetch([jsonResponse(200, wire)], async (calls) => {
    const response = await getHubInventory("http://daemon.local");
    assert.deepStrictEqual(response, wire);
    assert.strictEqual(calls[0].url, "http://daemon.local/hub/inventory");
  });
});

test("postHubVaultWrap POSTs assets/max_slippage_bps and decodes tx_hashes/shares_minted", async () => {
  const wire = {
    tx_hashes: ["0xaa", "0xbb"],
    assets_in: "50000000",
    shares_minted: "49800000",
    preview_shares: "49800000",
  };
  await withFakeFetch([jsonResponse(200, wire)], async (calls) => {
    const response = await postHubVaultWrap("http://daemon.local", {
      assets: "50000000",
      max_slippage_bps: 50,
    });
    assert.deepStrictEqual(response, wire);
    assert.strictEqual(calls[0].url, "http://daemon.local/hub/vault/wrap");
    assert.deepStrictEqual(JSON.parse(String(calls[0].init?.body)), {
      assets: "50000000",
      max_slippage_bps: 50,
    });
  });
});

test("postHubVaultRedeem POSTs shares/max_slippage_bps and decodes assets_received", async () => {
  const wire = {
    tx_hashes: ["0xcc"],
    shares_in: "49800000",
    assets_received: "49900000",
    preview_assets: "49900000",
  };
  await withFakeFetch([jsonResponse(200, wire)], async (calls) => {
    const response = await postHubVaultRedeem("http://daemon.local", {
      shares: "49800000",
    });
    assert.deepStrictEqual(response, wire);
    assert.strictEqual(calls[0].url, "http://daemon.local/hub/vault/redeem");
    assert.deepStrictEqual(JSON.parse(String(calls[0].init?.body)), {
      shares: "49800000",
    });
  });
});

test("postHubVaultShieldWaUsdc POSTs shares/shield_calldata and decodes tx_hashes", async () => {
  const wire = { tx_hashes: ["0xdd"] };
  await withFakeFetch([jsonResponse(200, wire)], async (calls) => {
    const response = await postHubVaultShieldWaUsdc("http://daemon.local", {
      shares: "19900000",
      shield_calldata: "0xdeadbeef",
    });
    assert.deepStrictEqual(response, wire);
    assert.strictEqual(
      calls[0].url,
      "http://daemon.local/hub/vault/shield-wausdc",
    );
    assert.deepStrictEqual(JSON.parse(String(calls[0].init?.body)), {
      shares: "19900000",
      shield_calldata: "0xdeadbeef",
    });
  });
});

test("postHubSwapFund POSTs channel_id/channel_nonce/user_usdc/hub_wa_usdc and decodes the registered state", async () => {
  const wire = {
    channel_id: "0x" + "11".repeat(32),
    state: "Funded",
    user_usdc: "19900000",
    hub_wa_usdc: "19900000",
  };
  await withFakeFetch([jsonResponse(200, wire)], async (calls) => {
    const response = await postHubSwapFund("http://daemon.local", {
      channel_id: "0x" + "11".repeat(32),
      channel_nonce: 1,
      user_usdc: "19900000",
      hub_wa_usdc: "19900000",
    });
    assert.deepStrictEqual(response, wire);
    assert.strictEqual(calls[0].url, "http://daemon.local/hub/swap/fund");
    assert.deepStrictEqual(JSON.parse(String(calls[0].init?.body)), {
      channel_id: "0x" + "11".repeat(32),
      channel_nonce: 1,
      user_usdc: "19900000",
      hub_wa_usdc: "19900000",
    });
  });
});

test("postHubSwapQuote POSTs channel_id/direction/amount_in/ttl_secs and decodes the real off-chain rate", async () => {
  const wire = {
    channel_id: "0x" + "11".repeat(32),
    direction: "usdc_to_wausdc" as const,
    amount_in: "19900000",
    amount_out: "19850000",
    rate_assets_per_1e18_shares: "1000050000000000000",
    expires_at_unix_secs: 1_700_000_060,
  };
  await withFakeFetch([jsonResponse(200, wire)], async (calls) => {
    const response = await postHubSwapQuote("http://daemon.local", {
      channel_id: "0x" + "11".repeat(32),
      direction: "usdc_to_wausdc",
      amount_in: "19900000",
      ttl_secs: 60,
    });
    assert.deepStrictEqual(response, wire);
    assert.strictEqual(calls[0].url, "http://daemon.local/hub/swap/quote");
    assert.deepStrictEqual(JSON.parse(String(calls[0].init?.body)), {
      channel_id: "0x" + "11".repeat(32),
      direction: "usdc_to_wausdc",
      amount_in: "19900000",
      ttl_secs: 60,
    });
  });
});

test("postHubSwapCountersign POSTs the proposer's signed turn and decodes the Hub's FROST sig + hub_swap_state (AC-041)", async () => {
  const sig = {
    v: 0,
    r: "0x" + "00".repeat(32),
    s: "0x" + "00".repeat(32),
    raw_hex: "0x" + "aa".repeat(96),
  };
  const wire = {
    sig,
    outcome: {
      status: "unanimous" as const,
      channel_id: "0x" + "11".repeat(32),
      channel_nonce: 1,
      held_turn: 2,
      calldata_hex: "0xdeadbeef",
    },
    hub_swap_state: "Swapped",
  };
  const requestBody = {
    channel_id: "0x" + "11".repeat(32),
    variable_part: {
      outcome: [],
      app_data_hex: "0x",
      turn_num: 2,
      is_final: false,
    },
    proposer: "0x000000000000000000000000000000000000000a",
    proposer_sig: sig,
  };
  await withFakeFetch([jsonResponse(200, wire)], async (calls) => {
    const response = await postHubSwapCountersign(
      "http://daemon.local",
      requestBody,
    );
    assert.deepStrictEqual(response, wire);
    assert.strictEqual(
      calls[0].url,
      "http://daemon.local/hub/swap/countersign",
    );
    assert.deepStrictEqual(
      JSON.parse(String(calls[0].init?.body)),
      requestBody,
    );
  });
});

test("getConfig decodes an Option 2 daemon's wa_usdc contract + hub_vault capability", async () => {
  const wire = {
    chain_id: 31337,
    contracts: {
      usdc: "0x" + "aa".repeat(20),
      pool: "0x" + "bb".repeat(20),
      adjudicator: "0x" + "cc".repeat(20),
      hub_custodian: "0x" + "ee".repeat(20),
      consensus_app: "0x" + "ff".repeat(20),
      wa_usdc: "0x" + "11".repeat(20),
    },
    wallet_address: "0x" + "dd".repeat(20),
    capabilities: {
      live_executor: true,
      prover: true,
      pool_wallet: true,
      nitro_peer: true,
      relayer: false,
      hub_vault: true,
    },
  };
  await withFakeFetch([jsonResponse(200, wire)], async (calls) => {
    const config = await getConfig("http://daemon.local");
    assert.deepStrictEqual(config, wire);
    assert.strictEqual(calls[0].url, "http://daemon.local/config");
  });
});

test("getConfig decodes hub_peer_url/rpc_url (W10-2, hub self-funding auto-config)", async () => {
  const wire = {
    chain_id: 31337,
    contracts: {
      usdc: null,
      pool: null,
      adjudicator: null,
      hub_custodian: null,
      consensus_app: null,
    },
    wallet_address: null,
    hub_peer_url: "http://127.0.0.1:8081",
    rpc_url: "http://127.0.0.1:8545",
    capabilities: {
      live_executor: false,
      prover: false,
      pool_wallet: false,
      nitro_peer: false,
      relayer: false,
    },
  };
  await withFakeFetch([jsonResponse(200, wire)], async (calls) => {
    const config = await getConfig("http://daemon.local");
    assert.deepStrictEqual(config, wire);
    assert.strictEqual(calls[0].url, "http://daemon.local/config");
  });
});

test("postHubSwapCountersign POSTs hub_settle_random_hex for a 1x2_owned final close", async () => {
  const sig = {
    v: 0,
    r: "0x" + "00".repeat(32),
    s: "0x" + "00".repeat(32),
    raw_hex: "0x" + "aa".repeat(96),
  };
  const wire = {
    sig,
    outcome: {
      status: "unanimous" as const,
      channel_id: "0x" + "11".repeat(32),
      channel_nonce: 1,
      held_turn: 3,
      calldata_hex: "0xdeadbeef",
    },
    hub_swap_state: "Settled",
  };
  const requestBody = {
    channel_id: "0x" + "11".repeat(32),
    variable_part: {
      outcome: [],
      app_data_hex: "0x",
      turn_num: 3,
      is_final: true,
    },
    proposer: "0x000000000000000000000000000000000000000a",
    proposer_sig: sig,
    hub_settle_random_hex: "0x" + "07".repeat(16),
  };
  await withFakeFetch([jsonResponse(200, wire)], async (calls) => {
    const response = await postHubSwapCountersign(
      "http://daemon.local",
      requestBody,
    );
    assert.deepStrictEqual(response, wire);
    assert.deepStrictEqual(
      JSON.parse(String(calls[0].init?.body)),
      requestBody,
    );
  });
});

test("postHubVaultDepositWaUsdc POSTs the Hub's own depositFromNote(waUSDC) calldata and decodes the held-note identity", async () => {
  const wire = {
    tx_hash: "0x" + "11".repeat(32),
    block_number: 42,
    channel_id: "0x" + "22".repeat(32),
    deposit_random_hex: "0x" + "33".repeat(16),
    deposit_commitment_hex: "0x" + "44".repeat(32),
    value: "19900000",
  };
  const requestBody = {
    channel_id: "0x" + "22".repeat(32),
    deposit_calldata: "0xdeadbeef",
    deposit_random_hex: "0x" + "33".repeat(16),
    deposit_commitment_hex: "0x" + "44".repeat(32),
    value: "19900000",
  };
  await withFakeFetch([jsonResponse(200, wire)], async (calls) => {
    const response = await postHubVaultDepositWaUsdc(
      "http://daemon.local",
      requestBody,
    );
    assert.deepStrictEqual(response, wire);
    assert.strictEqual(
      calls[0].url,
      "http://daemon.local/hub/vault/deposit-wausdc",
    );
    assert.deepStrictEqual(
      JSON.parse(String(calls[0].init?.body)),
      requestBody,
    );
  });
});

test("getHubSwapChannel GETs /hub/swap/channel/<id> and decodes the persisted state plus held note", async () => {
  const wire = {
    channel_id: "0x" + "22".repeat(32),
    state: "SwapFunded",
    channel_nonce: 1,
    user_usdc: "1000000",
    hub_usdc: "0",
    user_wa_usdc: "0",
    hub_wa_usdc: "19900000",
    turn_num: 1,
    hub_wa_usdc_held_note: {
      deposit_random_hex: "0x" + "33".repeat(16),
      deposit_commitment_hex: "0x" + "44".repeat(32),
      value: "19900000",
      deposit_tx_hash: "0x" + "11".repeat(32),
    },
  };
  await withFakeFetch([jsonResponse(200, wire)], async (calls) => {
    const response = await getHubSwapChannel(
      "http://daemon.local",
      "0x" + "22".repeat(32),
    );
    assert.deepStrictEqual(response, wire);
    assert.strictEqual(
      calls[0].url,
      `http://daemon.local/hub/swap/channel/0x${"22".repeat(32)}`,
    );
  });
});

test("postWalletRedeemWaUsdc POSTs shares and decodes the real redeem outcome", async () => {
  const wire = {
    tx_hash: "0x" + "55".repeat(32),
    block_number: 7,
    gas_used: 120_000,
    shares: "49800000",
    assets_received: "49900000",
  };
  await withFakeFetch([jsonResponse(200, wire)], async (calls) => {
    const response = await postWalletRedeemWaUsdc("http://daemon.local", {
      shares: "49800000",
    });
    assert.deepStrictEqual(response, wire);
    assert.strictEqual(
      calls[0].url,
      "http://daemon.local/wallet/redeem-wausdc",
    );
    assert.deepStrictEqual(JSON.parse(String(calls[0].init?.body)), {
      shares: "49800000",
    });
  });
});

test("postHubSwapFundHubUsdc POSTs channel_id/extra_usdc and decodes the topped-up hub_usdc", async () => {
  const wire = { channel_id: "0x" + "22".repeat(32), hub_usdc: "5000000" };
  await withFakeFetch([jsonResponse(200, wire)], async (calls) => {
    const response = await postHubSwapFundHubUsdc("http://daemon.local", {
      channel_id: "0x" + "22".repeat(32),
      extra_usdc: "5000000",
    });
    assert.deepStrictEqual(response, wire);
    assert.strictEqual(
      calls[0].url,
      "http://daemon.local/hub/swap/fund-hub-usdc",
    );
    assert.deepStrictEqual(JSON.parse(String(calls[0].init?.body)), {
      channel_id: "0x" + "22".repeat(32),
      extra_usdc: "5000000",
    });
  });
});

// ---------------------------------------------------------------------------
// wallet-flow.ts — adaptProverTransport / buildLiveShieldTx /
// scanPoolMerkleTree (Chunk E3b).
// ---------------------------------------------------------------------------

test("adaptProverTransport inverts ProverTransport's EIP-197 G2 swap exactly once", async () => {
  const stubTransport: ProverTransport = {
    async prove() {
      return {
        proof: {
          a: { x: "10", y: "20" },
          b: { x: ["30", "40"], y: ["50", "60"] },
          c: { x: "70", y: "80" },
        },
        publicSignals: ["1", "2"],
      };
    },
  };
  const adapter = adaptProverTransport(stubTransport);
  const groth16 = await adapter.prove(
    { nullifiers: [1n], commitmentsOut: [2n] },
    { wasm: new Uint8Array(0), zkey: new Uint8Array(0), vkey: {} },
  );
  assert.deepStrictEqual(groth16, {
    a: ["10", "20"],
    b: [
      ["40", "30"],
      ["60", "50"],
    ],
    c: ["70", "80"],
  });
});

test("adaptProverTransport.verify trusts the proof when no real vkey was resolved (daemon pass-through)", async () => {
  const adapter = adaptProverTransport({
    async prove() {
      throw new Error("not exercised by this test");
    },
  });
  const ok = await adapter.verify(
    {
      a: ["0", "0"],
      b: [
        ["0", "0"],
        ["0", "0"],
      ],
      c: ["0", "0"],
    },
    [1n],
    {},
  );
  assert.strictEqual(ok, true);
});

const TEST_ROOT_SECRET_HEX = `0x${"ab".repeat(32)}`;
const TEST_USDC_ADDRESS = `0x${"cc".repeat(20)}`;
const TEST_POOL_ADDRESS = `0x${"dd".repeat(20)}`;

test("buildLiveShieldTx's net amount is exactly amount - amount/200 (Ruling 15 fee formula)", async () => {
  const wallet = await initBrowserWallet(TEST_ROOT_SECRET_HEX);
  const grossAmount = 100_000_000n;
  const plan = await buildLiveShieldTx(
    wallet,
    TEST_USDC_ADDRESS,
    TEST_POOL_ADDRESS,
    grossAmount,
  );
  assert.strictEqual(plan.netAmount, grossAmount - grossAmount / 200n);
});

test("buildLiveShieldTx's approve/shield calldata round-trip-decode to the real requested values", async () => {
  const wallet = await initBrowserWallet(TEST_ROOT_SECRET_HEX);
  const grossAmount = 100_000_000n;
  const plan = await buildLiveShieldTx(
    wallet,
    TEST_USDC_ADDRESS,
    TEST_POOL_ADDRESS,
    grossAmount,
  );
  const approveIface = new Interface([
    "function approve(address spender, uint256 amount) returns (bool)",
  ]);
  const decodedApprove = approveIface.decodeFunctionData(
    "approve",
    plan.approveCalldata,
  );
  assert.strictEqual(
    (decodedApprove[0] as string).toLowerCase(),
    TEST_POOL_ADDRESS.toLowerCase(),
  );
  assert.strictEqual(decodedApprove[1], grossAmount);

  const poolIface = new Interface(poolAbi);
  const decodedShield = poolIface.decodeFunctionData(
    "shield",
    plan.shieldCalldata,
  );
  const requests = decodedShield[0] as {
    preimage: { npk: string; value: bigint };
  }[];
  assert.strictEqual(requests.length, 1);
  // `ShieldRequest.preimage.value` is the GROSS pre-fee amount — `PoolSol`
  // itself deducts the fee and inserts a NET-valued leaf (see
  // `buildLiveShieldTx`'s own doc comment / `scenarios.ts::shieldForAlice`).
  assert.strictEqual(requests[0].preimage.value, grossAmount);
  assert.strictEqual(decodedShield[1], ZeroAddress);

  // Independent oracle: recompute the commitment from the ACTUAL decoded
  // on-chain npk via the same `TransactNote.getHash` formula the daemon's
  // own `PoolScanner`/`MerkleTree16` reconstruct it with — never re-running
  // `buildLiveShieldTx` itself.
  const tokenHash = getTokenDataHash(getTokenDataERC20(TEST_USDC_ADDRESS));
  const expectedCommitment = toBeHex(
    TransactNote.getHash(
      BigInt(requests[0].preimage.npk),
      tokenHash,
      plan.netAmount,
    ),
    32,
  );
  assert.strictEqual(plan.commitmentHex, expectedCommitment);
});

test("scanPoolMerkleTree decodes a real Shield event log into the exact expected Poseidon leaf", async () => {
  const npk = 123n;
  const tokenAddress = `0x${"ee".repeat(20)}`;
  const value = 100n;
  const eventIface = new Interface(
    POOL_V2_EVENT_ABI as unknown as readonly string[],
  );
  const encoded = eventIface.encodeEventLog("Shield", [
    0n,
    0n,
    [[toBeHex(npk, 32), [0, tokenAddress, 0n], value]],
    [
      [
        [
          `0x${"00".repeat(32)}`,
          `0x${"00".repeat(32)}`,
          `0x${"00".repeat(32)}`,
        ],
        `0x${"00".repeat(32)}`,
      ],
    ],
    [0n],
  ]);
  const log = {
    address: TEST_POOL_ADDRESS,
    topics: encoded.topics,
    data: encoded.data,
    blockNumber: "0x1",
    transactionHash: "0x02",
    logIndex: "0x0",
  };
  await withFakeFetch(
    [jsonResponse(200, { jsonrpc: "2.0", id: 1, result: [log] })],
    async () => {
      const tree = await scanPoolMerkleTree(
        "http://rpc.local",
        TEST_POOL_ADDRESS,
        0,
        1,
      );
      assert.strictEqual(tree.nextLeafIndex(), 1);
      const tokenHash = getTokenDataHash(getTokenDataERC20(tokenAddress));
      const expectedLeaf = TransactNote.getHash(npk, tokenHash, value);
      assert.strictEqual(BigInt(`0x${tree.getLeaves()[0]}`), expectedLeaf);
    },
  );
});
