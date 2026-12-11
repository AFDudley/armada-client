/**
 * Standalone Browser RPC Mode — a pure `fetch`/WebCrypto/`WebAssembly`
 * module that needs zero `crates/daemon` HTTP server to drive a chain: a
 * JSON-RPC 2.0 client, an EIP-1193 (`window.ethereum`) adapter, a
 * WebCrypto SHA-256 circuit-artifact verifier, a `snarkjs`-backed Groth16
 * prover bridge, and a loader for a future compiled `armada_wasm.wasm`
 * core state machine.
 *
 * ZERO `node:*` imports: every primitive here (`fetch`, `globalThis.crypto`,
 * `WebAssembly`) is a real browser global, exercised directly under Node by
 * `apps/web/test/web.test.ts` because Node 22 provides the same globals.
 *
 * `crates/daemon`'s `core_model::step` is daemon mode's single source of
 * truth (see `api.ts`'s own doc comment); in standalone mode there is no
 * daemon; a compiled `armada_wasm.wasm` (once `packages/wasm-core` exists —
 * see `WasmCoreAdapter` below) takes that role instead. This module never
 * re-derives `core_model::step`'s transition logic itself.
 */

// ---------------------------------------------------------------------------
// JSON-RPC 2.0 client
// ---------------------------------------------------------------------------

interface JsonRpcErrorBody {
  readonly code: number;
  readonly message: string;
  readonly data?: unknown;
}

interface JsonRpcSuccess<T> {
  readonly jsonrpc: "2.0";
  readonly id: number;
  readonly result: T;
}

interface JsonRpcFailure {
  readonly jsonrpc: "2.0";
  readonly id: number;
  readonly error: JsonRpcErrorBody;
}

type JsonRpcResponse<T> = JsonRpcSuccess<T> | JsonRpcFailure;

function isJsonRpcFailure(
  body: JsonRpcResponse<unknown>,
): body is JsonRpcFailure {
  return "error" in body;
}

/** Raised on a well-formed JSON-RPC error object — never confused with an HTTP transport failure. */
export class JsonRpcError extends Error {
  readonly code: number;
  readonly data: unknown;

  constructor(body: JsonRpcErrorBody) {
    super(`JSON-RPC error ${body.code}: ${body.message}`);
    this.name = "JsonRpcError";
    this.code = body.code;
    this.data = body.data;
  }
}

let nextRequestId = 1;

async function rpcCall<T>(
  rpcUrl: string,
  method: string,
  params: unknown[],
): Promise<T> {
  const id = nextRequestId++;
  const res = await fetch(rpcUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
  });
  if (!res.ok) {
    throw new Error(
      `JSON-RPC transport error calling ${method}: HTTP ${res.status}`,
    );
  }
  const body = (await res.json()) as JsonRpcResponse<T>;
  if (isJsonRpcFailure(body)) {
    throw new JsonRpcError(body.error);
  }
  return body.result;
}

export interface EthLog {
  readonly address: string;
  readonly topics: readonly string[];
  readonly data: string;
  readonly blockNumber: string;
  readonly transactionHash: string;
  readonly logIndex: string;
  readonly removed?: boolean;
}

export interface EthFilter {
  readonly fromBlock?: string;
  readonly toBlock?: string;
  readonly address?: string | readonly string[];
  readonly topics?: readonly (string | readonly string[] | null)[];
}

export interface EthCallRequest {
  readonly to: string;
  readonly data: string;
  readonly from?: string;
  readonly value?: string;
}

export interface TransactionReceipt {
  readonly transactionHash: string;
  readonly blockNumber: string;
  readonly status: string;
  readonly contractAddress: string | null;
  readonly logs: readonly EthLog[];
}

/** `eth_chainId` decoded from its `0x`-hex result into a plain number. */
export async function ethChainId(rpcUrl: string): Promise<number> {
  const hex = await rpcCall<string>(rpcUrl, "eth_chainId", []);
  return Number.parseInt(hex, 16);
}

/** `eth_blockNumber` decoded from its `0x`-hex result into a plain number. */
export async function ethBlockNumber(rpcUrl: string): Promise<number> {
  const hex = await rpcCall<string>(rpcUrl, "eth_blockNumber", []);
  return Number.parseInt(hex, 16);
}

/** `eth_call` against `blockTag` (`"latest"` unless given) — returns the raw `0x`-hex return data. */
export async function ethCall(
  rpcUrl: string,
  call: EthCallRequest,
  blockTag = "latest",
): Promise<string> {
  return rpcCall<string>(rpcUrl, "eth_call", [call, blockTag]);
}

export async function ethGetLogs(
  rpcUrl: string,
  filter: EthFilter,
): Promise<EthLog[]> {
  return rpcCall<EthLog[]>(rpcUrl, "eth_getLogs", [filter]);
}

/** `eth_sendRawTransaction` with an already-signed `0x`-hex transaction; returns the tx hash. */
export async function ethSendRawTransaction(
  rpcUrl: string,
  signedTxHex: string,
): Promise<string> {
  return rpcCall<string>(rpcUrl, "eth_sendRawTransaction", [signedTxHex]);
}

export async function ethGetTransactionReceipt(
  rpcUrl: string,
  txHash: string,
): Promise<TransactionReceipt | null> {
  return rpcCall<TransactionReceipt | null>(
    rpcUrl,
    "eth_getTransactionReceipt",
    [txHash],
  );
}

// ---------------------------------------------------------------------------
// EIP-1193 (`window.ethereum`) adapter
// ---------------------------------------------------------------------------

export interface Eip1193RequestArgs {
  readonly method: string;
  readonly params?: readonly unknown[];
}

export interface Eip1193Provider {
  request(args: Eip1193RequestArgs): Promise<unknown>;
}

interface Eip1193Window {
  ethereum?: Eip1193Provider;
}

/** `null` when no injected provider is present — never throws, so the caller can show an honest "not detected" status. */
export function detectEip1193Provider(
  target: object = globalThis,
): Eip1193Provider | null {
  const win = target as Eip1193Window;
  return win.ethereum ?? null;
}

/** Thin typed wrapper over a detected `Eip1193Provider` — every call is a real `provider.request`, never re-derived locally. */
export class Eip1193RpcAdapter {
  constructor(private readonly provider: Eip1193Provider) {}

  async chainId(): Promise<number> {
    const hex = (await this.provider.request({
      method: "eth_chainId",
    })) as string;
    return Number.parseInt(hex, 16);
  }

  async requestAccounts(): Promise<readonly string[]> {
    return (await this.provider.request({
      method: "eth_requestAccounts",
    })) as readonly string[];
  }

  async sendTransaction(
    tx: Readonly<Record<string, unknown>>,
  ): Promise<string> {
    return (await this.provider.request({
      method: "eth_sendTransaction",
      params: [tx],
    })) as string;
  }
}

// ---------------------------------------------------------------------------
// WebCrypto SHA-256 circuit-artifact verifier
// ---------------------------------------------------------------------------

function sha256BytesToHex(digest: ArrayBuffer): string {
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/** Thrown instead of ever returning unverified bytes (mirrors `packages/core/src/prover/types.ts`'s `ArtifactIntegrityError`, re-derived here only because that module's `VerifiedArtifactSource` imports `node:crypto` and cannot run in a browser tab). */
export class ArtifactIntegrityError extends Error {
  readonly expectedSha256: string;
  readonly actualSha256: string;

  constructor(expectedSha256: string, actualSha256: string) {
    super(
      `artifact SHA-256 mismatch: expected ${expectedSha256}, got ${actualSha256}`,
    );
    this.name = "ArtifactIntegrityError";
    this.expectedSha256 = expectedSha256;
    this.actualSha256 = actualSha256;
  }
}

/**
 * Verifies `bytes` against `expectedHex` using `globalThis.crypto.subtle` —
 * fails closed (throws `ArtifactIntegrityError`) on any mismatch, including
 * a single flipped bit, and returns `bytes` unchanged only on an exact
 * match (AC-028, browser-native path).
 */
export async function verifyArtifactSha256(
  bytes: Uint8Array,
  expectedHex: string,
): Promise<Uint8Array> {
  // `crypto.subtle.digest` requires a `BufferSource` backed by a real
  // `ArrayBuffer` (never `SharedArrayBuffer`); `bytes` may come from
  // `fetch(...).arrayBuffer()` or a caller-supplied view of either kind,
  // so copy into a fresh `Uint8Array<ArrayBuffer>` rather than assuming.
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", copy);
  const actual = sha256BytesToHex(digest);
  const expected = expectedHex.toLowerCase().replace(/^0x/, "");
  if (actual !== expected) {
    throw new ArtifactIntegrityError(expected, actual);
  }
  return bytes;
}

// ---------------------------------------------------------------------------
// Circuit artifact manifest (armada-circuits's flat `dev-20261209/manifest.json` layout)
// ---------------------------------------------------------------------------

export type ArtifactKind = "wasm" | "zkey" | "vkey";

export interface FlatArtifactEntry {
  readonly path: string;
  readonly sha256: string;
}

export type CircuitArtifacts = Readonly<
  Record<ArtifactKind, FlatArtifactEntry>
>;

/**
 * `armada-circuits`'s `dev-20261209/manifest.json`: `Record<shape, CircuitArtifacts>`
 * directly at the top level — "flat" in contrast to `armada-interface`'s
 * nested `circuits.manifest.json` (`{ circuits: Record<shape, CircuitArtifacts> }`,
 * see `packages/core/src/prover/types.ts::ArtifactManifest`). `shape` names
 * one circuit (e.g. a transact input/output arity), matching a Railgun-style
 * circuit-shape naming convention.
 */
export type FlatCircuitManifest = Readonly<Record<string, CircuitArtifacts>>;

export interface VerifiedCircuitArtifacts {
  readonly wasm: Uint8Array;
  readonly zkey: Uint8Array;
  readonly vkey: Uint8Array;
}

export class CircuitManifestError extends Error {
  readonly shape: string;

  constructor(shape: string) {
    super(`circuit manifest has no entry for shape "${shape}"`);
    this.name = "CircuitManifestError";
    this.shape = shape;
  }
}

async function fetchBytes(url: string): Promise<Uint8Array> {
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(`fetch ${url} failed: HTTP ${res.status}`);
  }
  return new Uint8Array(await res.arrayBuffer());
}

/**
 * Fetches `shape`'s `wasm`/`zkey`/`vkey` artifacts from `baseUrl` and
 * verifies each against `manifest`'s pinned SHA-256 before returning any
 * bytes — fail-closed (AC-028): a missing `shape` entry or any digest
 * mismatch throws instead of returning unverified/partial bytes.
 */
export async function fetchVerifiedCircuitArtifacts(
  baseUrl: string,
  manifest: FlatCircuitManifest,
  shape: string,
): Promise<VerifiedCircuitArtifacts> {
  const entry = manifest[shape];
  if (entry === undefined) {
    throw new CircuitManifestError(shape);
  }
  const base = baseUrl.replace(/\/$/, "");
  const [wasm, zkey, vkey] = await Promise.all([
    fetchBytes(`${base}/${entry.wasm.path}`).then((b) =>
      verifyArtifactSha256(b, entry.wasm.sha256),
    ),
    fetchBytes(`${base}/${entry.zkey.path}`).then((b) =>
      verifyArtifactSha256(b, entry.zkey.sha256),
    ),
    fetchBytes(`${base}/${entry.vkey.path}`).then((b) =>
      verifyArtifactSha256(b, entry.vkey.sha256),
    ),
  ]);
  return { wasm, zkey, vkey };
}

// ---------------------------------------------------------------------------
// BrowserProverBridge — real in-browser `snarkjs.groth16.fullProve`
// ---------------------------------------------------------------------------

export interface SnarkjsRawProof {
  readonly pi_a: readonly [string, string, string];
  readonly pi_b: readonly [
    readonly [string, string],
    readonly [string, string],
    readonly [string, string],
  ];
  readonly pi_c: readonly [string, string, string];
  readonly protocol: string;
  readonly curve: string;
}

export interface SnarkjsFullProveResult {
  readonly proof: SnarkjsRawProof;
  readonly publicSignals: readonly string[];
}

export interface SnarkjsGlobal {
  readonly groth16: {
    fullProve(
      input: Record<string, unknown>,
      wasm: Uint8Array,
      zkey: Uint8Array,
    ): Promise<SnarkjsFullProveResult>;
  };
}

export class SnarkjsUnavailableError extends Error {
  constructor() {
    super(
      "snarkjs is not available on this page — load snarkjs before proving",
    );
    this.name = "SnarkjsUnavailableError";
  }
}

export interface G1PointDecimal {
  readonly x: string;
  readonly y: string;
}

export interface G2PointDecimal {
  readonly x: readonly [string, string];
  readonly y: readonly [string, string];
}

/** Exactly `PoolSol.SnarkProof { a, b, c }`'s ABI shape (`packages/contracts/abi/PoolSol.json`): `a`/`c` are `G1Point{x,y}`, `b` is `G2Point{x:[uint256;2],y:[uint256;2]}`. */
export interface SnarkProofAbi {
  readonly a: G1PointDecimal;
  readonly b: G2PointDecimal;
  readonly c: G1PointDecimal;
}

export interface ProveResult {
  readonly proof: SnarkProofAbi;
  readonly publicSignals: readonly string[];
}

/**
 * Invokes the real `snarkjsGlobal.groth16.fullProve` in-browser and
 * reformats its output into `PoolSol.SnarkProof`'s exact ABI shape,
 * applying the EIP-197 G2 coordinate swap every snarkjs -> Solidity
 * verifier needs: snarkjs emits each G2 coordinate pair as `[c0, c1]`
 * (its own field-element convention), but the EVM's `ecPairing`
 * precompile — and so every verifier `circom`/`snarkjs`'s own
 * `exportSolidityVerifier` generates — expects `[c1, c0]`. Fails closed
 * (`SnarkjsUnavailableError`) when `snarkjsGlobal` is absent, never
 * silently fabricating a proof.
 */
export async function proveWithSnarkjs(
  snarkjsGlobal: SnarkjsGlobal | null | undefined,
  shape: string,
  inputs: Record<string, unknown>,
  wasmBytes: Uint8Array,
  zkeyBytes: Uint8Array,
): Promise<ProveResult> {
  if (snarkjsGlobal === null || snarkjsGlobal === undefined) {
    throw new SnarkjsUnavailableError();
  }
  let raw: SnarkjsFullProveResult;
  try {
    raw = await snarkjsGlobal.groth16.fullProve(inputs, wasmBytes, zkeyBytes);
  } catch (err) {
    throw new Error(
      `snarkjs.groth16.fullProve failed for shape "${shape}": ${String(err)}`,
    );
  }
  const { pi_a, pi_b, pi_c } = raw.proof;
  const proof: SnarkProofAbi = {
    a: { x: pi_a[0], y: pi_a[1] },
    b: {
      x: [pi_b[0][1], pi_b[0][0]],
      y: [pi_b[1][1], pi_b[1][0]],
    },
    c: { x: pi_c[0], y: pi_c[1] },
  };
  return { proof, publicSignals: raw.publicSignals };
}

// ---------------------------------------------------------------------------
// WasmCoreBridge — a future compiled `armada_wasm.wasm` core state machine
// ---------------------------------------------------------------------------

/**
 * The typed surface `apps/web` needs from a compiled `armada_wasm.wasm` (or,
 * eventually, `packages/wasm-core`'s own wrapper around it) — standalone
 * mode's single source of truth for `core_model::step`, mirroring
 * `crates/daemon`'s role in daemon mode. Neither `armada_wasm.wasm` nor
 * `packages/wasm-core` exists in this worktree yet; this interface is the
 * contract a future adapter must satisfy so this module never grows a
 * second, duplicated TypeScript state machine in the meantime.
 */
export interface WasmCoreAdapter {
  step(
    mode: unknown,
    event: unknown,
  ): { readonly mode: unknown; readonly effect: unknown };
}

export type WasmCoreStatus =
  | {
      readonly state: "ready";
      readonly instance: WebAssembly.Instance;
      readonly module: WebAssembly.Module;
    }
  | { readonly state: "unavailable"; readonly reason: string };

/**
 * Builds the one WASM import `crates/armada-wasm`'s compiled module
 * declares — `armada_wasm_host.fill_random`, satisfying `getrandom`'s
 * custom backend (`crates/armada-wasm/Cargo.toml`'s comment) via
 * `globalThis.crypto.getRandomValues`, the exact same contract
 * `packages/wasm-core/src/index.ts`'s own `loadArmadaWasm` wires. This
 * module never calls anything that actually triggers it (every export
 * `tryLoadArmadaWasm`'s own callers use — `wasm_version` — never touches
 * `getrandom`), but the symbol must resolve for `WebAssembly.instantiate`
 * to link at all; a module compiled with zero imports (this file's own
 * unit test fixture) simply never calls it either.
 */
function buildArmadaWasmImports(): {
  importObject: WebAssembly.Imports;
  bind: (instance: WebAssembly.Instance) => void;
} {
  const state: { instance?: WebAssembly.Instance } = {};
  const importObject: WebAssembly.Imports = {
    armada_wasm_host: {
      fill_random: (ptr: number, len: number): void => {
        if (!state.instance) {
          throw new Error(
            "armada-wasm: fill_random called before instantiation completed",
          );
        }
        const exports = state.instance.exports as unknown as {
          memory: WebAssembly.Memory;
        };
        const view = new Uint8Array(exports.memory.buffer, ptr, len);
        globalThis.crypto.getRandomValues(view);
      },
    },
  };
  return {
    importObject,
    bind: (instance) => {
      state.instance = instance;
    },
  };
}

/**
 * Attempts to fetch and instantiate `wasmUrl`. Resolves to `"unavailable"`
 * (never throws) on any fetch or instantiation failure, so the UI can
 * render an honest status badge instead of crashing the page — standalone
 * browser mode with no `armada_wasm.wasm` deployed yet is an expected,
 * not exceptional, state.
 */
export async function tryLoadArmadaWasm(
  wasmUrl: string,
): Promise<WasmCoreStatus> {
  try {
    const res = await fetch(wasmUrl);
    if (!res.ok) {
      return {
        state: "unavailable",
        reason: `HTTP ${res.status} fetching ${wasmUrl}`,
      };
    }
    const bytes = await res.arrayBuffer();
    const { importObject, bind } = buildArmadaWasmImports();
    const { instance, module } = await WebAssembly.instantiate(
      bytes,
      importObject,
    );
    bind(instance);
    return { state: "ready", instance, module };
  } catch (err) {
    return { state: "unavailable", reason: String(err) };
  }
}

/**
 * Reads `wasm_version()` off an already-`tryLoadArmadaWasm`-instantiated
 * `armada_wasm.wasm` module via its `alloc`/`last_result_ptr`/
 * `last_result_len` C-ABI (`crates/armada-wasm/src/lib.rs`) — the real
 * `"armada-wasm/core-model"` identity string, never a hardcoded guess.
 * Throws if `instance` does not export that surface (e.g. the trivial
 * zero-export module `tryLoadArmadaWasm`'s own unit test instantiates).
 */
export function readArmadaWasmVersion(instance: WebAssembly.Instance): string {
  const exports = instance.exports as unknown as {
    memory: WebAssembly.Memory;
    wasm_version(): number;
    last_result_ptr(): number;
    last_result_len(): number;
  };
  const status = exports.wasm_version();
  if (status !== 0) {
    throw new Error(
      `armada-wasm: wasm_version returned non-zero status ${status}`,
    );
  }
  const ptr = exports.last_result_ptr();
  const len = exports.last_result_len();
  const bytes = new Uint8Array(exports.memory.buffer, ptr, len).slice();
  return new TextDecoder().decode(bytes);
}

// ---------------------------------------------------------------------------
// Live-RPC Pool/ERC-20 read helpers (standalone mode's only on-chain source
// of truth — no daemon, no `/hub-custodian/status`-style HTTP route)
// ---------------------------------------------------------------------------

/**
 * `PoolSol` 4-byte selectors (`packages/contracts/src/generated/charter-abi.ts`,
 * auto-generated from the vendored `packages/contracts/abi/PoolSol.json` —
 * copied as plain string literals rather than imported, so this browser
 * module never pulls in `@armada-client/contracts`'s default export, whose
 * `abi.ts` dependency reads ABI JSON via `node:fs`).
 */
const POOL_MERKLE_ROOT_SELECTOR = "0x2eb4a7ab";
const POOL_NEXT_LEAF_INDEX_SELECTOR = "0x0be4f422";
const POOL_TREE_NUMBER_SELECTOR = "0x66503315";
const POOL_LEAF_POSITION_OF_SELECTOR = "0x9810f083";
const POOL_OWNED_NULLIFIER_OF_SELECTOR = "0x99962f02";

/** The standard ERC-20 `balanceOf(address)` selector — `bytes4(keccak256("balanceOf(address)"))`, fixed by the ERC-20 spec itself. */
const ERC20_BALANCE_OF_SELECTOR = "0x70a08231";

function encodeAddressParam(address: string): string {
  const stripped = address.toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]{40}$/.test(stripped)) {
    throw new Error(`not a 20-byte address: ${address}`);
  }
  return stripped.padStart(64, "0");
}

function encodeBytes32Param(hex: string): string {
  const stripped = hex.toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]{64}$/.test(stripped)) {
    throw new Error(`not a 32-byte bytes32: ${hex}`);
  }
  return stripped;
}

export interface PoolTreeStatus {
  readonly merkleRoot: string;
  readonly nextLeafIndex: bigint;
  readonly treeNumber: bigint;
}

/** Reads `PoolSol.merkleRoot()` / `nextLeafIndex()` / `treeNumber()` live off the real deployed `Pool` contract — no daemon, no cache. */
export async function getPoolTreeStatus(
  rpcUrl: string,
  poolAddress: string,
): Promise<PoolTreeStatus> {
  const [merkleRoot, nextLeafIndexHex, treeNumberHex] = await Promise.all([
    ethCall(rpcUrl, { to: poolAddress, data: POOL_MERKLE_ROOT_SELECTOR }),
    ethCall(rpcUrl, { to: poolAddress, data: POOL_NEXT_LEAF_INDEX_SELECTOR }),
    ethCall(rpcUrl, { to: poolAddress, data: POOL_TREE_NUMBER_SELECTOR }),
  ]);
  return {
    merkleRoot,
    nextLeafIndex: BigInt(nextLeafIndexHex),
    treeNumber: BigInt(treeNumberHex),
  };
}

/** Reads `PoolSol.leafPositionOf(bytes32)` live for the given commitment. */
export async function getLeafPosition(
  rpcUrl: string,
  poolAddress: string,
  commitmentHex: string,
): Promise<bigint> {
  const data = `${POOL_LEAF_POSITION_OF_SELECTOR}${encodeBytes32Param(commitmentHex)}`;
  const result = await ethCall(rpcUrl, { to: poolAddress, data });
  return BigInt(result);
}

/** Reads `PoolSol.ownedNullifierOf(address,bytes32)` live for the given owner/nullifier pair. */
export async function getOwnedNullifier(
  rpcUrl: string,
  poolAddress: string,
  owner: string,
  nullifierHex: string,
): Promise<string> {
  const data = `${POOL_OWNED_NULLIFIER_OF_SELECTOR}${encodeAddressParam(owner)}${encodeBytes32Param(nullifierHex)}`;
  return ethCall(rpcUrl, { to: poolAddress, data });
}

/** A "live RPC balance helper": the standard ERC-20 `balanceOf(address)`, read directly off the chain — the standalone-mode equivalent of a daemon `/state` balance field. */
export async function getErc20Balance(
  rpcUrl: string,
  tokenAddress: string,
  account: string,
): Promise<bigint> {
  const data = `${ERC20_BALANCE_OF_SELECTOR}${encodeAddressParam(account)}`;
  const result = await ethCall(rpcUrl, { to: tokenAddress, data });
  return BigInt(result);
}
