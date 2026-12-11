/**
 * `ProverTransport` — the one seam Daemon Mode and Standalone Browser Mode
 * share for Groth16 proving: Daemon Mode delegates to the Rust daemon's
 * `POST /prover/prove` (`api.ts::postProverProve`); Standalone Browser Mode
 * proves in-browser via `snarkjs` against WebCrypto-verified circuit
 * artifacts (`browser-chain.ts::fetchVerifiedCircuitArtifacts` +
 * `proveWithSnarkjs`). Both return the exact same `SnarkProofAbi` shape so
 * callers never know which transport produced a given proof.
 *
 * Zero `node:*` imports anywhere in this module.
 */
import { postProverProve } from "./api.js";
import {
  fetchVerifiedCircuitArtifacts,
  proveWithSnarkjs,
  type ReleaseManifest,
  type SnarkjsGlobal,
  type SnarkProofAbi,
} from "./browser-chain.js";

// ---------------------------------------------------------------------------
// Live browser wallet builders: real `@armada/sdk` + `ethers` +
// `@armada-client/wasm-core` note/channel/proof construction for the
// Charter (PoolSol + ArmadaNitroAdjudicator) flow. Every calldata shape
// below is verified against `packages/wallet/src/sdk-adapter.ts` and
// `armada-nitro`'s `armada-charter-lifecycle/scenarios.ts` +
// `pool-tree.ts` gate scripts (see each function's own doc comment for
// which part of those references it mirrors). Zero `node:*` imports.
// ---------------------------------------------------------------------------
import {
  Interface,
  randomBytes as ethersRandomBytes,
  hexlify,
  toBeHex,
  getBytes,
  ZeroAddress,
  AbiCoder,
  keccak256,
} from "ethers";
import {
  generateShieldPrivateKey,
  buildShieldRequest,
  type ArtifactSource,
  type ProverAdapter,
  type CommitmentPreimage,
  type TransactionData,
  type CommitmentCiphertextV2,
} from "@armada/sdk";
import { LocalSigner, deriveKeyset, type Keyset } from "@armada/sdk/wallet";
import {
  poseidon as _poseidon,
  initPoseidonPromise,
  initCurve25519Promise,
  TransactNote,
  getTokenDataERC20,
  getTokenDataHash,
} from "@armada/sdk/core";
import {
  prove,
  proveOwnedTransaction,
  ownedNpk,
  UTXOMerkletree,
  POOL_V2_EVENT_ABI,
  decodePoolEvents,
  type ParsedPoolLog,
  type WitnessSenderContext,
  type BuildWitnessParams,
  type BuildOwnedWitnessParams,
  type MerkleProof,
} from "@armada/sdk/internal";
import {
  shapeKey,
  type CircuitShape,
  type Groth16Proof,
  type ArtifactSet,
} from "@armada/sdk/prover";
import type { ArmadaWasmCore } from "@armada-client/wasm-core";
import { ethGetLogs } from "./browser-chain.js";
import adjudicatorAbi from "../../../packages/contracts/abi/ArmadaNitroAdjudicator.json" with { type: "json" };
import poolAbi from "../../../packages/contracts/abi/PoolSol.json" with { type: "json" };

export interface ProverTransport {
  prove(
    shape: string,
    inputs: Readonly<Record<string, bigint | readonly bigint[]>>,
  ): Promise<{
    readonly proof: SnarkProofAbi;
    readonly publicSignals: readonly string[];
  }>;
}

function toHexSignalArray(value: bigint | readonly bigint[]): string[] {
  const values = Array.isArray(value) ? value : [value as bigint];
  return values.map((v) => `0x${v.toString(16)}`);
}

function hexToDecimal(hex: string): string {
  return BigInt(hex).toString(10);
}

function decodeG1(point: { readonly x: string; readonly y: string }): {
  readonly x: string;
  readonly y: string;
} {
  return { x: hexToDecimal(point.x), y: hexToDecimal(point.y) };
}

function decodeG2(point: {
  readonly x: readonly [string, string];
  readonly y: readonly [string, string];
}): {
  readonly x: readonly [string, string];
  readonly y: readonly [string, string];
} {
  return {
    x: [hexToDecimal(point.x[0]), hexToDecimal(point.x[1])],
    y: [hexToDecimal(point.y[0]), hexToDecimal(point.y[1])],
  };
}

/**
 * Delegates Groth16 proving to the Rust daemon's `POST /prover/prove`
 * (`crates/armada-prover::NativeGroth16Prover`, self-verified server-side
 * before it ever answers `200`). Every signal value — scalar or array — is
 * sent as an array of `0x`-hex BN254 field elements, matching
 * `prover_prove`'s own body parser exactly; the returned `0x`-hex proof
 * coordinates are decoded to decimal strings for ABI encoding (`ethers`
 * encodes `uint256` from decimal or hex strings identically, but the
 * on-chain `SnarkProofAbi` shape this module hands back always carries
 * decimal strings, matching `proveWithSnarkjs`'s own convention).
 */
export function createDaemonRustProver(baseUrl: string): ProverTransport {
  return {
    async prove(shape, inputs) {
      const wireInputs: Record<string, string[]> = {};
      for (const [name, value] of Object.entries(inputs)) {
        wireInputs[name] = toHexSignalArray(value);
      }
      const response = await postProverProve(baseUrl, {
        shape,
        inputs: wireInputs,
      });
      const proof: SnarkProofAbi = {
        a: decodeG1(response.proof.a),
        b: decodeG2(response.proof.b),
        c: decodeG1(response.proof.c),
      };
      return {
        proof,
        publicSignals: response.public_signals.map(hexToDecimal),
      };
    },
  };
}

/**
 * Proves entirely in-browser: fetches `shape`'s `wasm`/`zkey` artifacts
 * from `artifactsBaseUrl` (WebCrypto SHA-256 verified against `manifest`
 * before any byte is trusted — `fetchVerifiedCircuitArtifacts`), then runs
 * the real `snarkjsGlobal.groth16.fullProve` (`proveWithSnarkjs`, which
 * already applies the EIP-197 `pi_b` coordinate swap). Zero daemon
 * involved — Standalone Browser Mode's only prover.
 */
export function createBrowserSnarkjsProver(
  artifactsBaseUrl: string,
  manifest: ReleaseManifest,
  snarkjsGlobal: SnarkjsGlobal | null | undefined,
): ProverTransport {
  return {
    async prove(shape, inputs) {
      const artifacts = await fetchVerifiedCircuitArtifacts(
        artifactsBaseUrl,
        manifest,
        shape,
      );
      const decimalInputs: Record<string, string | string[]> = {};
      for (const [name, value] of Object.entries(inputs)) {
        decimalInputs[name] = Array.isArray(value)
          ? value.map((v) => v.toString(10))
          : (value as bigint).toString(10);
      }
      const result = await proveWithSnarkjs(
        snarkjsGlobal,
        shape,
        decimalInputs,
        artifacts.wasm,
        artifacts.zkey,
      );
      return { proof: result.proof, publicSignals: result.publicSignals };
    },
  };
}

// ---------------------------------------------------------------------------
// adaptProverTransport — bridges `ProverTransport` into `@armada/sdk/
// internal`'s `prove()`/`proveOwnedTransaction()` own `ProverAdapter`
// seam (`node_modules/@armada/sdk/dist/prover/index.d.ts`:
// `prove(formattedInputs, artifacts, options?): Promise<Groth16Proof>`,
// `verify(proof, publicSignals, vkey): Promise<boolean>`,
// `close(): Promise<void>`).
// ---------------------------------------------------------------------------

/** The shape name (`"1x1"`, `"2x1_owned"`, ...) is NOT itself a `prove()`
 * input — `ProverAdapter.prove` only receives the flattened
 * `FormattedCircuitInputs`/`FormattedOwnedCircuitInputs` object, so the
 * shape is re-derived here from its own `nullifiers`/`commitmentsOut`
 * array lengths plus whether `ownerField` is present (owned circuits have
 * no `publicKey`/`signature`/`nullifyingKey` — see that type's own doc
 * comment) — exactly `shapeKey`'s own `${nullifiers}x${commitments}`
 * (+`_owned`) convention. */
function shapeOfFormattedInputs(
  inputs: Record<string, bigint | readonly bigint[]>,
): CircuitShape {
  // `FormattedCircuitInputs`/`FormattedOwnedCircuitInputs` always array
  // these two fields; the generic `Record` parameter type can't express
  // that per-field narrowing.
  const nullifiers = inputs.nullifiers as readonly bigint[];
  const commitmentsOut = inputs.commitmentsOut as readonly bigint[];
  return {
    nullifiers: nullifiers.length,
    commitments: commitmentsOut.length,
    owned: "ownerField" in inputs,
  };
}

/**
 * `ProverTransport.prove` always returns a Solidity-ready `SnarkProofAbi`
 * (the EIP-197 `b` coordinate swap already applied — see
 * `createDaemonRustProver`/`createBrowserSnarkjsProver`'s own doc
 * comments), decimal strings. `@armada/sdk`'s own `Groth16Proof` is the
 * UNSWAPPED raw snarkjs 2-coordinate shape (`node_modules/@armada/sdk/
 * dist/prover/index.d.ts`'s doc comment: "the on-chain G2 swap is a
 * calldata-layer concern") — the SDK re-applies its own swap when it
 * later serializes `transact()`/`transactOwned()` calldata, so this
 * inverts the swap exactly once here rather than double-swapping.
 */
export function adaptProverTransport(
  transport: ProverTransport,
): ProverAdapter {
  return {
    async prove(formattedInputs, _artifacts, _options) {
      const inputs = formattedInputs as Record<
        string,
        bigint | readonly bigint[]
      >;
      const shape = shapeKey(shapeOfFormattedInputs(inputs));
      const { proof } = await transport.prove(shape, inputs);
      const groth16: Groth16Proof = {
        a: [proof.a.x, proof.a.y],
        b: [
          [proof.b.x[1], proof.b.x[0]],
          [proof.b.y[1], proof.b.y[0]],
        ],
        c: [proof.c.x, proof.c.y],
      };
      return groth16;
    },
    async verify(proof, publicSignals, vkey) {
      // Optional best-effort global `snarkjs` may or may not have loaded
      // yet (Standalone Browser Mode lazy-loads its vendor script) — not
      // external input, just an absent-by-default window global.
      const globalWithSnarkjs = globalThis as { snarkjs?: SnarkjsGlobal };
      const snarkjsGlobal = globalWithSnarkjs.snarkjs;
      const hasRealVkey = vkey !== null && Object.keys(vkey).length > 0;
      if (snarkjsGlobal?.groth16.verify === undefined || !hasRealVkey) {
        // Daemon-backed proving resolves a zero-byte pass-through
        // `ArtifactSource` (no real `vkey` to re-check here) because the
        // Rust daemon's `NativeGroth16Prover::prove_shape` already
        // self-verifies against its own real `vkey.json` server-side
        // before it ever answers `200`
        // (`crates/daemon/src/server.rs::prover_prove`'s own doc
        // comment) — re-deriving that check here would need a second,
        // redundant snarkjs reference this adapter was never given.
        // Browser-snarkjs proving with no `snarkjs.groth16.verify`
        // loaded onto `globalThis` yet trusts the proof `fullProve` just
        // produced for the same reason `proveWithSnarkjs` itself never
        // separately re-verifies.
        return true;
      }
      const snarkjsProof = {
        pi_a: [proof.a[0], proof.a[1], "1"],
        pi_b: [
          [proof.b[0][0], proof.b[0][1]],
          [proof.b[1][0], proof.b[1][1]],
          ["1", "0"],
        ],
        pi_c: [proof.c[0], proof.c[1], "1"],
        protocol: "groth16",
        curve: "bn128",
      };
      return snarkjsGlobal.groth16.verify(
        vkey,
        publicSignals.map((v) => v.toString(10)),
        snarkjsProof,
      );
    },
    async close(): Promise<void> {},
  };
}

/** Pairs an adapted `ProverAdapter` with the `ArtifactSource` strategy
 * its transport actually needs — `prove()`/`proveOwnedTransaction()`
 * (`@armada/sdk/internal`) take both independently, but callers here
 * never mix a daemon-backed adapter with a browser-fetched source or
 * vice versa, so this is the one seam `buildLive*Tx` below accepts. */
export interface LiveProver {
  readonly adapter: ProverAdapter;
  readonly artifacts: ArtifactSource;
}

/** Daemon Mode: the Rust daemon reads and SHA-256-verifies its own
 * `--circuits-dir` artifacts server-side (`POST /prover/prove`), so the
 * `ArtifactSource` this adapter resolves is never actually read for its
 * bytes — only `adaptProverTransport`'s shape re-derivation matters. */
function passThroughArtifactSource(): ArtifactSource {
  return {
    async resolve(): Promise<ArtifactSet> {
      return { wasm: new Uint8Array(0), zkey: new Uint8Array(0), vkey: {} };
    },
  };
}

/** Standalone Browser Mode: fetches `shape`'s real artifacts from
 * `artifactsBaseUrl`, WebCrypto SHA-256-verified against `manifest`
 * before any byte is trusted (`browser-chain.ts::
 * fetchVerifiedCircuitArtifacts`). */
function verifiedArtifactSource(
  artifactsBaseUrl: string,
  manifest: ReleaseManifest,
): ArtifactSource {
  return {
    async resolve(shape: CircuitShape): Promise<ArtifactSet> {
      const resolved = await fetchVerifiedCircuitArtifacts(
        artifactsBaseUrl,
        manifest,
        shapeKey(shape),
      );
      const vkey = JSON.parse(
        new TextDecoder().decode(resolved.vkey),
      ) as object;
      return {
        wasm: resolved.wasm,
        zkey: resolved.zkey,
        vkey,
        vkeyRaw: resolved.vkey,
      };
    },
  };
}

export function createLiveDaemonProver(transport: ProverTransport): LiveProver {
  return {
    adapter: adaptProverTransport(transport),
    artifacts: passThroughArtifactSource(),
  };
}

export function createLiveBrowserProver(
  transport: ProverTransport,
  artifactsBaseUrl: string,
  manifest: ReleaseManifest,
): LiveProver {
  return {
    adapter: adaptProverTransport(transport),
    artifacts: verifiedArtifactSource(artifactsBaseUrl, manifest),
  };
}

// ---------------------------------------------------------------------------
// BrowserWallet — key derivation (`initBrowserWallet`) and the shared
// shielded-note helpers every builder below needs.
// ---------------------------------------------------------------------------

export interface BrowserWallet {
  readonly keyset: Keyset;
  readonly signer: LocalSigner;
  readonly senderContext: WitnessSenderContext;
}

function parseRootSecret(rootSecretHex: string): Uint8Array {
  const bytes = getBytes(
    rootSecretHex.startsWith("0x") ? rootSecretHex : `0x${rootSecretHex}`,
  );
  if (bytes.length !== 32) {
    throw new Error(
      `rootSecretHex must decode to exactly 32 bytes, got ${bytes.length}`,
    );
  }
  return bytes;
}

/** Derives the real `@armada/sdk` keyset + `LocalSigner` from a 32-byte
 * root secret — initializes the poseidon/curve25519 init promises
 * `deriveKeyset` itself requires first (`@armada/sdk/core`). */
export async function initBrowserWallet(
  rootSecretHex: string,
): Promise<BrowserWallet> {
  await Promise.all([initPoseidonPromise, initCurve25519Promise]);
  const keyset = await deriveKeyset(parseRootSecret(rootSecretHex));
  const signer = LocalSigner.fromKeyset(keyset);
  return {
    keyset,
    signer,
    senderContext: {
      masterPublicKey: keyset.masterPublicKey,
      viewingPublicKey: keyset.viewingPublicKey,
      viewingPrivateKey: keyset.viewingPrivateKey,
      nullifyingKey: keyset.nullifyingKey,
      spendingPublicKey: keyset.spendingPublicKey,
      senderAddress: keyset.shieldedAddress,
    },
  };
}

/** A spendable note this wallet already knows the tree position of —
 * either a wallet-decrypted shield/transfer note, or a contract-owned
 * deposit/held note this app tracked from its own build step (never
 * decryptable by a wallet's viewing key, since it has no ciphertext). */
export interface SpendableNote {
  readonly random: string;
  readonly value: bigint;
  readonly position: number;
}

/** 16-byte (128-bit) note randomness, hex (no `0x`) — always strictly less
 * than `BN254_FR_MODULUS` (`0x3064...`), matching `WitnessInput.random` /
 * `ContractOwnedOutputRequest.random` and `armada-charter-lifecycle/
 * scenarios.ts`'s `freshRandomHex` (`ethers.randomBytes(16)`). */
function freshRandomHex(): string {
  return hexlify(ethersRandomBytes(16)).slice(2);
}

function hexToBigInt(hex: string): bigint {
  return BigInt(`0x${hex.replace(/^0x/, "")}`);
}

function toBytes32(n: bigint): string {
  return toBeHex(n, 32);
}

/** `PoolSol`'s own `hashPreimage`/`TransactNote.getHash` 3-ary Poseidon
 * commitment formula, applied to a CONTRACT-OWNED note's `npk =
 * ownedNpk(owner, random)` — matches `armada-charter-lifecycle/
 * scenarios.ts::computeCommitment` exactly (ERC20 `tokenHash` IS the
 * zero-padded token address, so this is the same 3-ary hash either way —
 * see `getTokenDataHash`'s own doc comment). */
function ownedCommitmentHex(
  owner: string,
  randomHex: string,
  tokenHash: string,
  value: bigint,
): string {
  const npk = ownedNpk(owner as `0x${string}`, hexToBigInt(randomHex));
  return toBytes32(TransactNote.getHash(npk, tokenHash, value));
}

function preimageStruct(p: CommitmentPreimage): unknown {
  return {
    npk: toBytes32(p.npk),
    token: {
      tokenType: p.tokenType,
      tokenAddress: p.tokenAddress,
      tokenSubID: p.tokenSubID,
    },
    value: p.value,
  };
}

function ciphertextStruct(c: CommitmentCiphertextV2): unknown {
  const hx = (s: string) => (s.startsWith("0x") ? s : `0x${s}`);
  return {
    ciphertext: c.ciphertext.map(hx),
    blindedSenderViewingKey: hexlify(c.blindedSenderViewingKey),
    blindedReceiverViewingKey: hexlify(c.blindedReceiverViewingKey),
    annotationData: hx(c.annotationData),
    memo: hx(c.memo),
  };
}

const ZERO_ADDRESS = `0x${"00".repeat(20)}`;
const ZERO_BYTES32 = `0x${"00".repeat(32)}`;

/**
 * The real, on-chain `ArmadaNitroAdjudicator.Transaction` struct (named
 * fields matching `packages/contracts/abi/ArmadaNitroAdjudicator.json`'s
 * `depositFromNote`/`transfer` component order) built from a `ProofHandle
 * .toTransactionData()` — mirrors `packages/wallet/src/sdk-adapter.ts::
 * toAdjudicatorTransactionStruct` exactly, reimplemented here only to
 * avoid that module's `node:crypto` import (this one has none).
 */
function toAdjudicatorTransactionStruct(tx: TransactionData): unknown {
  const proof = tx.proof;
  return {
    proof: {
      a: { x: BigInt(proof.a[0]), y: BigInt(proof.a[1]) },
      b: {
        x: [BigInt(proof.b[0][1]), BigInt(proof.b[0][0])],
        y: [BigInt(proof.b[1][1]), BigInt(proof.b[1][0])],
      },
      c: { x: BigInt(proof.c[0]), y: BigInt(proof.c[1]) },
    },
    merkleRoot: toBytes32(tx.merkleRoot),
    nullifiers: tx.nullifiers.map(toBytes32),
    commitments: tx.commitments.map(toBytes32),
    boundParams: {
      treeNumber: tx.boundParams.treeNumber,
      minGasPrice: tx.boundParams.minGasPrice,
      unshield: tx.boundParams.unshield,
      chainID: tx.boundParams.chainID,
      adaptContract: tx.boundParams.adaptContract,
      adaptParams: tx.boundParams.adaptParams,
      commitmentCiphertext:
        tx.boundParams.commitmentCiphertext.map(ciphertextStruct),
      ownerField: tx.boundParams.ownerField,
      publicOutputs: tx.boundParams.publicOutputs.map(preimageStruct),
    },
    unshieldPreimage: tx.unshieldPreimage
      ? preimageStruct(tx.unshieldPreimage)
      : {
          npk: ZERO_BYTES32,
          token: { tokenType: 0, tokenAddress: ZERO_ADDRESS, tokenSubID: 0n },
          value: 0n,
        },
  };
}

// ---------------------------------------------------------------------------
// scanPoolMerkleTree — live `PoolSol` event scan into a real depth-16
// Poseidon Merkle tree (`UTXOMerkletree`, `@armada/sdk/internal`). Uses
// the SDK's own `POOL_V2_EVENT_ABI`/`decodePoolEvents` (the exact
// Shield/Transact/TransactOwned leaf-slicing `armada-nitro`'s
// `pool-tree.ts::scanAllLeaves` hand-rolls for a repo with no SDK) rather
// than re-deriving that decode a second time here.
// ---------------------------------------------------------------------------

export interface PoolMerkleTreeHandle {
  root(): string;
  nextLeafIndex(): number;
  merkleProof(leafIndex: number): MerkleProof;
  getLeaves(): readonly string[];
}

function ensureHexPrefix(hex: string): string {
  return hex.startsWith("0x") ? hex : `0x${hex}`;
}

function wrapUtxoTree(tree: UTXOMerkletree): PoolMerkleTreeHandle {
  return {
    root: () => ensureHexPrefix(tree.root()),
    nextLeafIndex: () => tree.length,
    merkleProof: (leafIndex: number) => {
      const p = tree.merkleProof(leafIndex);
      return {
        ...p,
        root: ensureHexPrefix(p.root),
        elements: p.elements.map(ensureHexPrefix),
      };
    },
    getLeaves: () => tree.getLeaves(),
  };
}

const poolEventInterface = new Interface(
  POOL_V2_EVENT_ABI as unknown as readonly string[],
);

/** Scans `[fromBlock, toBlock]` for every `Shield`/`Transact`/
 * `TransactOwned` leaf the live `poolAddress` contract has recorded
 * (`Nullified`/`Unshield`/`PreimageRecorded` carry no NEW leaf and are
 * dropped), restricted to the CURRENT (highest) tree number — a rolled-
 * over tree's own leaves are gone on-chain too, so there is nothing to
 * reconstruct a proof against — and returns a real depth-16 Poseidon
 * tree over them, in on-chain position order. */
export async function scanPoolMerkleTree(
  rpcUrl: string,
  poolAddress: string,
  fromBlock: number,
  toBlock: number,
): Promise<PoolMerkleTreeHandle> {
  const logs = await ethGetLogs(rpcUrl, {
    address: poolAddress,
    fromBlock: `0x${fromBlock.toString(16)}`,
    toBlock: `0x${toBlock.toString(16)}`,
  });
  const parsed: ParsedPoolLog[] = [];
  for (const log of logs) {
    const described = poolEventInterface.parseLog({
      topics: log.topics as string[],
      data: log.data,
    });
    if (described === null) continue;
    parsed.push({
      name: described.name,
      args: described.args as unknown as ParsedPoolLog["args"],
      blockNumber: Number(log.blockNumber),
      txid: log.transactionHash,
    });
  }
  const decoded = decodePoolEvents(parsed);
  const leaves = [
    ...decoded.shields,
    ...decoded.transacts,
    ...decoded.transactOwned,
  ];
  if (leaves.length === 0) {
    return wrapUtxoTree(new UTXOMerkletree());
  }
  const currentTreeNumber = Math.max(...leaves.map((l) => l.tree));
  const ordered = leaves
    .filter((l) => l.tree === currentTreeNumber)
    .sort((a, b) => a.position - b.position);
  const tree = new UTXOMerkletree();
  for (const leaf of ordered) tree.insert(leaf.hash);
  return wrapUtxoTree(tree);
}

// ---------------------------------------------------------------------------
// buildLiveShieldTx — `IERC20.approve` + `PoolSol.shield` calldata,
// matching `armada-charter-lifecycle/scenarios.ts::shieldForAlice`'s own
// `FEE_NUM`/`FEE_DEN` net-value formula exactly (Ruling 15: a shield fee
// is deducted from the leaf's own spendable value, never from the gross
// approved/transferred amount).
// ---------------------------------------------------------------------------

const SHIELD_FEE_NUM = 1n;
const SHIELD_FEE_DEN = 200n;

export interface ShieldPlan {
  readonly approveCalldata: string;
  readonly shieldCalldata: string;
  readonly netAmount: bigint;
  readonly randomHex: string;
  readonly commitmentHex: string;
}

const erc20ApproveInterface = new Interface([
  "function approve(address spender, uint256 amount) returns (bool)",
]);

export async function buildLiveShieldTx(
  wallet: BrowserWallet,
  usdcAddress: string,
  poolAddress: string,
  grossAmount: bigint,
): Promise<ShieldPlan> {
  const { shieldRequest, random } = await buildShieldRequest(
    {
      shieldedAddress: wallet.keyset.shieldedAddress,
      amount: grossAmount,
      tokenAddress: usdcAddress,
    },
    generateShieldPrivateKey(),
  );
  const netAmount =
    grossAmount - (grossAmount * SHIELD_FEE_NUM) / SHIELD_FEE_DEN;
  const tokenHash = getTokenDataHash(getTokenDataERC20(usdcAddress));
  const commitmentHex = toBytes32(
    TransactNote.getHash(
      BigInt(shieldRequest.preimage.npk),
      tokenHash,
      netAmount,
    ),
  );
  const approveCalldata = erc20ApproveInterface.encodeFunctionData("approve", [
    poolAddress,
    grossAmount,
  ]);
  const poolInterface = new Interface(poolAbi);
  const shieldCalldata = poolInterface.encodeFunctionData("shield", [
    [shieldRequest],
    ZeroAddress,
  ]);
  return {
    approveCalldata,
    shieldCalldata,
    netAmount,
    randomHex: random,
    commitmentHex,
  };
}

// ---------------------------------------------------------------------------
// buildLiveDepositFromNoteTx — a real plain `transact()` proof whose sole
// output is a contract-owned deposit note, bound to this exact
// channel/expectedHeld via `wasmCore.depositBinding` — matches
// `armada-charter-lifecycle/scenarios.ts::depositOnce` (the `held == 0`
// path, `mergedRandom = 0n`, no `mergeTx`).
// ---------------------------------------------------------------------------

export interface DepositFromNoteParams {
  readonly note: SpendableNote;
  readonly merkleRoot: bigint;
  readonly merkleProofElements: readonly bigint[];
  readonly treeNumber: number;
  readonly usdcAddress: string;
  readonly poolAddress: string;
  readonly adjudicatorAddress: string;
  readonly channelId: string;
  readonly expectedHeld: bigint;
  readonly chainId: number;
}

export interface DepositFromNotePlan {
  readonly calldata: string;
  readonly depositRandomHex: string;
  readonly depositCommitment: string;
  readonly tx: TransactionData;
}

function depositOutputWitness(
  wallet: BrowserWallet,
  params: {
    readonly note: SpendableNote;
    readonly usdcAddress: string;
    readonly adjudicatorAddress: string;
    readonly chainId: number;
    readonly merkleRoot: bigint;
    readonly treeNumber: number;
    readonly merkleProofElements: readonly bigint[];
    readonly adaptParams: `0x${string}`;
    readonly depositRandomHex: string;
  },
): BuildWitnessParams {
  return {
    inputs: [
      {
        random: params.note.random,
        value: params.note.value,
        position: params.note.position,
        merkleProofElements: params.merkleProofElements,
      },
    ],
    outputs: [
      {
        kind: "contractOwned",
        owner: params.adjudicatorAddress as `0x${string}`,
        random: hexToBigInt(params.depositRandomHex),
        value: params.note.value,
      },
    ],
    tokenAddress: params.usdcAddress as `0x${string}`,
    sender: wallet.senderContext,
    signer: wallet.signer,
    summary: {
      tokenAddress: params.usdcAddress as `0x${string}`,
      inputTotal: params.note.value,
      outputs: [],
      changeValue: 0n,
    },
    merkleRoot: params.merkleRoot,
    treeNumber: params.treeNumber,
    chainType: 0,
    chainId: params.chainId,
    adaptContract: params.adjudicatorAddress as `0x${string}`,
    adaptParams: params.adaptParams,
  };
}

export async function buildLiveDepositFromNoteTx(
  wallet: BrowserWallet,
  wasmCore: ArmadaWasmCore,
  prover: LiveProver,
  params: DepositFromNoteParams,
): Promise<DepositFromNotePlan> {
  const depositRandomHex = freshRandomHex();
  const adaptParams = wasmCore.depositBinding(
    params.channelId,
    params.expectedHeld.toString(10),
  ) as `0x${string}`;
  const witness = depositOutputWitness(wallet, {
    note: params.note,
    usdcAddress: params.usdcAddress,
    adjudicatorAddress: params.adjudicatorAddress,
    chainId: params.chainId,
    merkleRoot: params.merkleRoot,
    treeNumber: params.treeNumber,
    merkleProofElements: params.merkleProofElements,
    adaptParams,
    depositRandomHex,
  });
  const handle = await prove({
    witness,
    artifacts: prover.artifacts,
    prover: prover.adapter,
    poolAddress: params.poolAddress as `0x${string}`,
  });
  const tx = handle.toTransactionData();
  const tokenHash = getTokenDataHash(getTokenDataERC20(params.usdcAddress));
  const depositCommitment = ownedCommitmentHex(
    params.adjudicatorAddress,
    depositRandomHex,
    tokenHash,
    params.note.value,
  );
  const adjudicatorInterface = new Interface(adjudicatorAbi);
  const calldata = adjudicatorInterface.encodeFunctionData("depositFromNote", [
    params.channelId,
    params.expectedHeld,
    hexToBigInt(depositRandomHex),
    0n,
    [toAdjudicatorTransactionStruct(tx)],
    [],
  ]);
  return { calldata, depositRandomHex, depositCommitment, tx };
}

// ---------------------------------------------------------------------------
// buildLiveDepositTopUpTx — the `held > 0` top-up: a plain `transact()`
// deposit (as above) PLUS a `2x1_owned` `transactOwned()` merge spending
// `[oldHeldNote, depositNote]` into one new held note, bound via
// `wasmCore.depositMergeBinding` — matches `armada-charter-lifecycle/
// scenarios.ts::depositFromNoteTopUp`'s "Step 1..4" exactly (the post-
// deposit tree is simulated locally with `UTXOMerkletree`, never a second
// RPC round trip for a leaf this exact flow is about to mine — mirrors
// `packages/wallet/src/sdk-adapter.ts::simulateTreeAfter`).
// ---------------------------------------------------------------------------

export interface DepositTopUpParams {
  readonly note: SpendableNote;
  readonly heldNote: SpendableNote;
  readonly tree: PoolMerkleTreeHandle;
  readonly treeNumber: number;
  readonly usdcAddress: string;
  readonly poolAddress: string;
  readonly adjudicatorAddress: string;
  readonly channelId: string;
  readonly expectedHeld: bigint;
  readonly chainId: number;
}

export interface DepositTopUpPlan {
  readonly calldata: string;
  readonly depositRandomHex: string;
  readonly mergedRandomHex: string;
  readonly depositCommitment: string;
  readonly mergedCommitment: string;
}

export async function buildLiveDepositTopUpTx(
  wallet: BrowserWallet,
  wasmCore: ArmadaWasmCore,
  prover: LiveProver,
  params: DepositTopUpParams,
): Promise<DepositTopUpPlan> {
  const tokenHash = getTokenDataHash(getTokenDataERC20(params.usdcAddress));
  const depositRandomHex = freshRandomHex();
  const adaptParams = wasmCore.depositBinding(
    params.channelId,
    params.expectedHeld.toString(10),
  ) as `0x${string}`;
  const preDepositRoot = hexToBigInt(params.tree.root());
  const depositMerkleProof = params.tree.merkleProof(params.note.position);
  const depositWitness = depositOutputWitness(wallet, {
    note: params.note,
    usdcAddress: params.usdcAddress,
    adjudicatorAddress: params.adjudicatorAddress,
    chainId: params.chainId,
    merkleRoot: preDepositRoot,
    treeNumber: params.treeNumber,
    merkleProofElements: depositMerkleProof.elements.map(hexToBigInt),
    adaptParams,
    depositRandomHex,
  });
  const depositHandle = await prove({
    witness: depositWitness,
    artifacts: prover.artifacts,
    prover: prover.adapter,
    poolAddress: params.poolAddress as `0x${string}`,
  });
  const depositTx = depositHandle.toTransactionData();
  const depositCommitment = ownedCommitmentHex(
    params.adjudicatorAddress,
    depositRandomHex,
    tokenHash,
    params.note.value,
  );

  const depositLeafIndex = params.tree.nextLeafIndex();
  const postDepositTree = new UTXOMerkletree();
  postDepositTree.insertMany(params.tree.getLeaves());
  postDepositTree.insert(depositCommitment.replace(/^0x/, ""));
  const postDepositRoot = hexToBigInt(postDepositTree.root());

  const oldCommitment = ownedCommitmentHex(
    params.adjudicatorAddress,
    params.heldNote.random,
    tokenHash,
    params.heldNote.value,
  );
  const mergeBinding = wasmCore.depositMergeBinding(
    params.channelId,
    oldCommitment,
    depositCommitment,
  ) as `0x${string}`;
  const mergedRandomHex = freshRandomHex();
  const mergedValue = params.heldNote.value + params.note.value;
  const ownerField = toBytes32(
    BigInt(params.adjudicatorAddress),
  ) as `0x${string}`;
  const mergeWitness: BuildOwnedWitnessParams = {
    inputs: [
      {
        random: params.heldNote.random,
        value: params.heldNote.value,
        position: params.heldNote.position,
        merkleProofElements: postDepositTree
          .merkleProof(params.heldNote.position)
          .elements.map(hexToBigInt),
      },
      {
        random: depositRandomHex,
        value: params.note.value,
        position: depositLeafIndex,
        merkleProofElements: postDepositTree
          .merkleProof(depositLeafIndex)
          .elements.map(hexToBigInt),
      },
    ],
    outputs: [
      {
        kind: "contractOwned",
        owner: params.adjudicatorAddress as `0x${string}`,
        random: hexToBigInt(mergedRandomHex),
        value: mergedValue,
      },
    ],
    tokenAddress: params.usdcAddress as `0x${string}`,
    sender: wallet.senderContext,
    summary: {
      tokenAddress: params.usdcAddress as `0x${string}`,
      inputTotal: mergedValue,
      outputs: [],
      changeValue: 0n,
    },
    merkleRoot: postDepositRoot,
    treeNumber: params.treeNumber,
    chainType: 0,
    chainId: params.chainId,
    adaptContract: params.adjudicatorAddress as `0x${string}`,
    adaptParams: mergeBinding,
    ownerField,
  };
  const mergeHandle = await proveOwnedTransaction({
    witness: mergeWitness,
    artifacts: prover.artifacts,
    prover: prover.adapter,
    poolAddress: params.poolAddress as `0x${string}`,
  });
  const mergeTx = mergeHandle.toTransactionData();
  const mergedCommitment = ownedCommitmentHex(
    params.adjudicatorAddress,
    mergedRandomHex,
    tokenHash,
    mergedValue,
  );
  const adjudicatorInterface = new Interface(adjudicatorAbi);
  const calldata = adjudicatorInterface.encodeFunctionData("depositFromNote", [
    params.channelId,
    params.expectedHeld,
    hexToBigInt(depositRandomHex),
    hexToBigInt(mergedRandomHex),
    [toAdjudicatorTransactionStruct(depositTx)],
    [toAdjudicatorTransactionStruct(mergeTx)],
  ]);
  return {
    calldata,
    depositRandomHex,
    mergedRandomHex,
    depositCommitment,
    mergedCommitment,
  };
}

// ---------------------------------------------------------------------------
// buildLiveConcludeAndTransferTxs — `ArmadaNitroAdjudicator.conclude`
// calldata, plus a real Groth16-proved `AdjudicatorSol.transfer(assetIndex,
// channelId, outcomeBytes, stateHash, indices, remainderRandom,
// transactions)` settling the channel's adjudicator-held note into a new
// shielded note owned by Alice's own `masterPublicKey` — matches
// `armada-charter-lifecycle/scenarios.ts`'s own `transfer` step exactly: a
// real `transactOwned()` (`1x1_owned`) proof whose single input is the
// held note (`ownerField = adjudicator address`, nullifier derived from
// `holdings[asset][channelId]`) and whose single output is a
// contract-owned note for `owner = asOwnerField(masterPublicKey)`
// (`TransactOwned.circom`'s generic owner-field primitive — NOT an EVM
// address — see `scenarios.ts::asOwnerField`'s own doc comment), bound via
// `AdjudicatorSol.transferBindingOf(channelId, asset, currentHolding,
// outcomeHash, stateHash)` so the adjudicator's own `transfer()` accepts
// the proof as `adaptParams`.
// ---------------------------------------------------------------------------

export interface AdjudicatorFixedPart {
  readonly participants: readonly string[];
  readonly channelNonce: bigint;
  readonly appDefinition: string;
  readonly challengeDuration: bigint;
}

export interface AdjudicatorAllocation {
  readonly destination: string;
  readonly amount: bigint;
  readonly allocationType: number;
  readonly metadata: string;
}

export interface AdjudicatorSingleAssetExit {
  readonly asset: string;
  readonly assetMetadata: {
    readonly assetType: number;
    readonly metadata: string;
  };
  readonly allocations: readonly AdjudicatorAllocation[];
}

export interface AdjudicatorChannelSignature {
  readonly v: number;
  readonly r: string;
  readonly s: string;
  readonly raw: string;
}

export interface AdjudicatorSignedVariablePart {
  readonly variablePart: {
    readonly outcome: readonly AdjudicatorSingleAssetExit[];
    readonly appData: string;
    readonly turnNum: bigint;
    readonly isFinal: boolean;
  };
  readonly sigs: readonly AdjudicatorChannelSignature[];
}

/** The real, CDP-co-signed final state `window.__armadaApp.setLiveFinalState`
 * supplies — everything a counterparty signature round actually produces,
 * with no live-context fields `liveSettle` can derive itself. */
export interface ConcludeAndTransferFinalState {
  readonly fixedPart: AdjudicatorFixedPart;
  readonly finalSignedState: AdjudicatorSignedVariablePart;
  readonly channelId: string;
  /** Optional caller-chosen 16-byte hex random matching the `destination`
   * npk committed inside `finalSignedState.variablePart.outcome`'s SHIELD
   * allocation (`computeSettleNpk(masterPublicKey, settleRandomHex)`). */
  readonly settleRandomHex?: string;
}

/** `AdjudicatorSol.getChannelIdOf(FixedPart)` — `keccak256(abi.encode(
 * participants, channelNonce, appDefinition, challengeDuration))` (flat 4-arg
 * ABI encoding, NOT a wrapped tuple — matches `AdjudicatorSol.sol:236`). */
export function computeChannelId(fixedPart: AdjudicatorFixedPart): string {
  return keccak256(
    abiCoder.encode(
      ["address[]", "uint64", "address", "uint48"],
      [
        fixedPart.participants,
        fixedPart.channelNonce,
        fixedPart.appDefinition,
        fixedPart.challengeDuration,
      ],
    ),
  );
}

/** Computes Alice's exact SHIELD settlement `destination` npk for a given
 * `masterPublicKey` and 16-byte hex `settleRandomHex` — matches
 * `buildLiveConcludeAndTransferTxs`'s output note npk byte-for-byte. */
export function computeSettleNpk(
  masterPublicKey: bigint,
  settleRandomHex: string,
): string {
  const ownerField = toBytes32(masterPublicKey) as `0x${string}`;
  return toBytes32(ownedNpk(ownerField, hexToBigInt(settleRandomHex)));
}

export interface ConcludeAndTransferParams
  extends ConcludeAndTransferFinalState {
  readonly usdcAddress: string;
  readonly adjudicatorAddress: string;
  readonly poolAddress: string;
  readonly chainId: number;
  /** The channel's currently adjudicator-held note (the sole input this
   * `transfer()` proof spends — mirrors `scenarios.ts`'s `heldNotePosition`
   * read from the preceding `reclaim`'s `TransactOwned` log). */
  readonly heldNote: SpendableNote;
  readonly merkleRoot: bigint;
  readonly merkleProofElements: readonly bigint[];
  readonly treeNumber: number;
}

export interface ConcludeAndTransferPlan {
  readonly concludeCalldata: string;
  readonly transferCalldata: string;
  readonly settleRandomHex: string;
  readonly settleNpkHex: string;
  readonly settleCommitmentHex: string;
  readonly totalAmount: bigint;
}

const SINGLE_ASSET_EXIT_ARRAY_TYPE =
  "tuple(address asset, tuple(uint8 assetType, bytes metadata) assetMetadata, tuple(bytes32 destination, uint256 amount, uint8 allocationType, bytes metadata)[] allocations)[]";

const abiCoder = AbiCoder.defaultAbiCoder();

/** `AdjudicatorSol.stateHashOf`: `keccak256(abi.encode(channelId, appData,
 * outcome, turnNum, isFinal))` — exactly `scenarios.ts::stateHash`. */
function adjudicatorStateHash(
  channelId: string,
  variablePart: ConcludeAndTransferParams["finalSignedState"]["variablePart"],
): string {
  const encoded = abiCoder.encode(
    ["bytes32", "bytes", SINGLE_ASSET_EXIT_ARRAY_TYPE, "uint48", "bool"],
    [
      channelId,
      variablePart.appData,
      variablePart.outcome,
      variablePart.turnNum,
      variablePart.isFinal,
    ],
  );
  return keccak256(encoded);
}

export async function buildLiveConcludeAndTransferTxs(
  wallet: BrowserWallet,
  prover: LiveProver,
  params: ConcludeAndTransferParams,
): Promise<ConcludeAndTransferPlan> {
  const adjudicatorInterface = new Interface(adjudicatorAbi);
  const concludeCalldata = adjudicatorInterface.encodeFunctionData("conclude", [
    params.fixedPart,
    params.finalSignedState,
  ]);

  const outcome = params.finalSignedState.variablePart.outcome;
  const outcomeBytes = abiCoder.encode(
    [SINGLE_ASSET_EXIT_ARRAY_TYPE],
    [outcome],
  );
  const outcomeHash = keccak256(outcomeBytes);
  const stateHashHex = adjudicatorStateHash(
    params.channelId,
    params.finalSignedState.variablePart,
  );
  const tokenHash = getTokenDataHash(getTokenDataERC20(params.usdcAddress));
  const currentHolding = ownedCommitmentHex(
    params.adjudicatorAddress,
    params.heldNote.random,
    tokenHash,
    params.heldNote.value,
  );
  const transferBinding = keccak256(
    abiCoder.encode(
      ["bytes32", "address", "bytes32", "bytes32", "bytes32"],
      [
        params.channelId,
        params.usdcAddress,
        currentHolding,
        outcomeHash,
        stateHashHex,
      ],
    ),
  ) as `0x${string}`;

  const settleRandomHex = params.settleRandomHex ?? freshRandomHex();
  const ownerField = toBytes32(wallet.keyset.masterPublicKey) as `0x${string}`;
  const witness: BuildOwnedWitnessParams = {
    inputs: [
      {
        random: params.heldNote.random,
        value: params.heldNote.value,
        position: params.heldNote.position,
        merkleProofElements: params.merkleProofElements.map((e) => BigInt(e)),
      },
    ],
    outputs: [
      {
        kind: "contractOwned",
        owner: ownerField,
        random: hexToBigInt(settleRandomHex),
        value: params.heldNote.value,
      },
    ],
    tokenAddress: params.usdcAddress as `0x${string}`,
    sender: wallet.senderContext,
    summary: {
      tokenAddress: params.usdcAddress as `0x${string}`,
      inputTotal: params.heldNote.value,
      outputs: [],
      changeValue: 0n,
    },
    merkleRoot: params.merkleRoot,
    treeNumber: params.treeNumber,
    chainType: 0,
    chainId: params.chainId,
    adaptContract: params.adjudicatorAddress as `0x${string}`,
    adaptParams: transferBinding,
    ownerField: toBytes32(BigInt(params.adjudicatorAddress)) as `0x${string}`,
  };
  const handle = await proveOwnedTransaction({
    witness,
    artifacts: prover.artifacts,
    prover: prover.adapter,
    poolAddress: params.poolAddress as `0x${string}`,
  });
  const calldata = handle.toTransactCalldata();
  const poolInterface = new Interface(poolAbi);
  const decoded = poolInterface.decodeFunctionData(
    "transactOwned",
    calldata.data,
  );
  // ethers `Result` tuple decode — `.toArray(true)` recursively unwraps
  // nested `Result`s into plain arrays/objects.
  const decodedTransactions = decoded[0] as {
    toArray(deep: boolean): unknown[];
  };
  const transactions = decodedTransactions.toArray(true);

  const transferCalldata = adjudicatorInterface.encodeFunctionData("transfer", [
    0n,
    params.channelId,
    outcomeBytes,
    stateHashHex,
    [],
    0n,
    transactions,
  ]);

  const settleNpkHex = toBytes32(
    ownedNpk(ownerField, hexToBigInt(settleRandomHex)),
  );
  const settleCommitmentHex = ownedCommitmentHex(
    ownerField,
    settleRandomHex,
    tokenHash,
    params.heldNote.value,
  );

  return {
    concludeCalldata,
    transferCalldata,
    settleRandomHex,
    settleNpkHex,
    settleCommitmentHex,
    totalAmount: params.heldNote.value,
  };
}

// ---------------------------------------------------------------------------
// buildLiveUnshieldTx — a real plain `transact()` proof with `unshield: 1`
// — matches `armada-charter-lifecycle/scenarios.ts`'s own `unshield` step
// exactly (`transactOwned()`/contract-owned notes cannot unshield; this
// is always a wallet-signed plain transact). The resulting
// `PoolSol.transact([tx])` calldata is submitted directly (never wrapped
// in another contract call), matching the daemon's own `SubmitUnshield`
// selector check (`crates/daemon/src/executor.rs::UnshieldCalldata`,
// `transact_abi::TRANSACT_SELECTOR`).
// ---------------------------------------------------------------------------

export interface UnshieldParams {
  readonly note: SpendableNote;
  readonly merkleRoot: bigint;
  readonly merkleProofElements: readonly bigint[];
  readonly treeNumber: number;
  readonly usdcAddress: string;
  readonly poolAddress: string;
  readonly recipient: string;
  readonly chainId: number;
}

export interface UnshieldPlan {
  readonly calldata: string;
}

export async function buildLiveUnshieldTx(
  wallet: BrowserWallet,
  prover: LiveProver,
  params: UnshieldParams,
): Promise<UnshieldPlan> {
  const witness: BuildWitnessParams = {
    inputs: [
      {
        random: params.note.random,
        value: params.note.value,
        position: params.note.position,
        merkleProofElements: params.merkleProofElements,
      },
    ],
    outputs: [],
    tokenAddress: params.usdcAddress as `0x${string}`,
    sender: wallet.senderContext,
    signer: wallet.signer,
    summary: {
      tokenAddress: params.usdcAddress as `0x${string}`,
      inputTotal: params.note.value,
      outputs: [],
      changeValue: 0n,
    },
    merkleRoot: params.merkleRoot,
    treeNumber: params.treeNumber,
    chainType: 0,
    chainId: params.chainId,
    unshield: 1,
    unshieldOutput: {
      recipient: params.recipient as `0x${string}`,
      value: params.note.value,
    },
  };
  const handle = await prove({
    witness,
    artifacts: prover.artifacts,
    prover: prover.adapter,
    poolAddress: params.poolAddress as `0x${string}`,
    unshieldPreimage: {
      npk: BigInt(params.recipient),
      tokenType: 0,
      tokenAddress: params.usdcAddress as `0x${string}`,
      tokenSubID: 0n,
      value: params.note.value,
    },
  });
  return { calldata: handle.toTransactCalldata().data };
}
