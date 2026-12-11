import { test } from "node:test";
import assert from "node:assert";
import { createHash } from "node:crypto";

import {
  DaemonApiError,
  getHubCustodianStatus,
  postRegisterCheckpoint,
  getActionReceipts,
  listChannels,
  openChannel,
  proposeTurn,
  signTurn,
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
  type FlatCircuitManifest,
} from "../dist/browser-chain.js";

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
  const manifest: FlatCircuitManifest = {
    "transact-2x2": {
      wasm: { path: "transact-2x2/circuit.wasm", sha256: sha256(wasmBytes) },
      zkey: { path: "transact-2x2/circuit.zkey", sha256: sha256(zkeyBytes) },
      vkey: {
        path: "transact-2x2/verification_key.json",
        sha256: sha256(vkeyBytes),
      },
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
  const manifest: FlatCircuitManifest = {
    shape: {
      wasm: { path: "shape/circuit.wasm", sha256: sha256(wasmBytes) },
      zkey: { path: "shape/circuit.zkey", sha256: sha256(zkeyBytes) },
      vkey: { path: "shape/verification_key.json", sha256: sha256(vkeyBytes) },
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

test("tryLoadArmadaWasm instantiates a real fetched WASM module and reports ready", async () => {
  // The minimal valid WebAssembly module: magic `\0asm` + version 1, zero sections.
  const emptyModule = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  ]);
  await withFakeFetch([bytesResponse(200, emptyModule)], async () => {
    const status = await tryLoadArmadaWasm("/wasm/armada_wasm.wasm");
    assert.strictEqual(status.state, "ready");
    if (status.state === "ready") {
      assert.ok(status.instance);
      assert.ok(status.module);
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
        tx_hash: "0xaa",
        block_number: 10,
        status: "success",
        effect: { type: "SubmitShield", amount: 100 },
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
        channel_id: 1,
        participants: ["0xa", "0xb"],
        turn_num: 3,
        status: "open",
      },
    ],
  };
  await withFakeFetch([jsonResponse(200, wire)], async (calls) => {
    const response = await listChannels("http://daemon.local");
    assert.deepStrictEqual(response, wire);
    assert.strictEqual(calls[0].url, "http://daemon.local/channels");
  });
});

test("openChannel POSTs /channels/open with the participants and amount", async () => {
  await withFakeFetch(
    [jsonResponse(200, { channel_id: 1, status: "open" })],
    async (calls) => {
      const response = await openChannel("http://daemon.local", {
        channel_id: 1,
        participants: ["0xa", "0xb"],
        amount: 100,
      });
      assert.deepStrictEqual(response, { channel_id: 1, status: "open" });
      assert.strictEqual(calls[0].url, "http://daemon.local/channels/open");
    },
  );
});

test("proposeTurn POSTs /channels/propose-turn with the proposed state", async () => {
  await withFakeFetch(
    [jsonResponse(200, { channel_id: 1, turn_num: 2, digest_hex: "0xdd" })],
    async (calls) => {
      const response = await proposeTurn("http://daemon.local", {
        channel_id: 1,
        turn_num: 2,
        state_hex: "0xee",
      });
      assert.deepStrictEqual(response, {
        channel_id: 1,
        turn_num: 2,
        digest_hex: "0xdd",
      });
      assert.strictEqual(
        calls[0].url,
        "http://daemon.local/channels/propose-turn",
      );
    },
  );
});

test("signTurn POSTs /channels/sign-turn with the counter-signature", async () => {
  await withFakeFetch(
    [jsonResponse(200, { channel_id: 1, turn_num: 2, accepted: true })],
    async (calls) => {
      const response = await signTurn("http://daemon.local", {
        channel_id: 1,
        turn_num: 2,
        signature_hex: "0xff",
      });
      assert.deepStrictEqual(response, {
        channel_id: 1,
        turn_num: 2,
        accepted: true,
      });
      assert.strictEqual(
        calls[0].url,
        "http://daemon.local/channels/sign-turn",
      );
    },
  );
});
