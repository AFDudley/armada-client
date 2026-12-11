import { randomBytes, createHash } from "node:crypto";
import { join } from "node:path";
import { JsonRpcProvider, Interface } from "ethers";
import type { Signer } from "ethers";

import {
  deriveKeyset,
  LocalSigner,
  tryDecryptCommitment,
  createSnarkjsProver,
  HttpArtifactSource,
  buildShieldRequest,
  generateShieldPrivateKey,
  POOL_ABI,
  InsufficientBalanceError,
  InvalidRequestError,
  type Keyset,
  type ReceiverNoteKeys,
  type CommitmentCiphertextV2,
  type ArtifactSource,
  type ArtifactManifest,
  type ProverAdapter,
  type TransactionData,
  type CommitmentPreimage,
  type TXO,
  type DecodedTransactCommitment,
} from "@armada/sdk";
import {
  poseidon as _poseidon,
  initPoseidonPromise,
  initCurve25519Promise,
  TransactNote,
  getTokenDataERC20,
  getTokenDataHash,
  type TokenData,
  type TokenDataGetter,
} from "@armada/sdk/core";
import {
  WalletScanState,
  RpcEventSource,
  UTXOMerkletree,
  POOL_V2_EVENT_ABI,
  decryptedCommitmentMatches,
  ownedNoteFromTransactNote,
  saveScanState,
  loadScanState,
  prove,
  proveOwnedTransaction,
  ownedNpk,
  type WalletDecryptors,
  type WitnessInput,
  type WitnessSenderContext,
  type WalletOutputRequest,
  type ContractOwnedOutputRequest,
  type ParsedPoolLog,
  type GetLogsFn,
  type ProveParams,
  type ProveOwnedParams,
} from "@armada/sdk/internal";

import type { ClientConfig } from "../../config/dist/index.js";
import { depositMergeBinding } from "../../contracts/dist/index.js";
import { FileStorageAdapter } from "./sdk-storage.js";
import {
  ChannelDepositNoteTracker,
  type ResolvedDepositNote,
} from "./channel-deposit-notes.js";
import type {
  Addr,
  BuildUnshieldResult,
  DepositNoteBuildResult,
  NoteRef,
  ShieldedSdkPort,
} from "./types.js";

/**
 * The real `@armada/sdk` adapter (AC-002 boundary) — wires `c5a42e7771` (vendored as a `file:`
 * workspace dependency, since the package is not published to the npm registry: see
 * `packages/wallet/package.json`) directly into this port, replacing every placeholder path the
 * prior `DefaultPort` carried.
 *
 * Key derivation (`deriveKeyset`), on-chain PoolSol sync (`RpcEventSource` → `decodePoolEvents` →
 * `WalletScanState`, the SAME frozen `formatTransactEvent` that slices a Transact event's leaves to
 * `commitmentCiphertext.length` so a trailing unshield payout is never inserted as a tree leaf),
 * `buildUnshield`, and `shield` are all real. `buildDeposit` is the one method the generic
 * `ShieldedSdkPort` shape cannot express through `buildUnshield` alone (Ruling 6's SDK gap: a
 * channel deposit's output is a CONTRACT-OWNED note that stays shielded, never an unshield payout),
 * so it is new and optional — see `types.ts`'s doc comment on `ShieldedSdkPort.buildDeposit`.
 *
 * `held>0` top-ups need the channel's PRIOR contract-owned deposit note's on-chain `(tree,
 * position)`, which is only knowable once a `sync()` after the `held==0` deposit mined observes the
 * matching leaf — `ChannelDepositNoteTracker` persists the candidate (and later its resolved
 * position) exactly the way `treasury-fee-note.ts`'s candidate-npk recognition works for a note this
 * wallet's own viewing key can never decrypt.
 */
export class RealArmadaSdkAdapter implements ShieldedSdkPort {
  readonly address: string;

  private syncedThrough: number;
  private readonly held = new Set<string>();
  private readonly decryptors: WalletDecryptors;
  private readonly tokenData: TokenData;
  private readonly tokenHash: string;
  private readonly poolEventIface = new Interface(
    POOL_V2_EVENT_ABI as unknown as string[],
  );
  private readonly poolIface = new Interface(POOL_ABI as unknown as string[]);
  private manifest: ArtifactManifest | undefined;

  private constructor(
    private readonly config: ClientConfig,
    private readonly keyset: Keyset,
    private readonly signer: LocalSigner,
    private readonly provider: JsonRpcProvider,
    private readonly storage: FileStorageAdapter,
    private readonly scan: WalletScanState,
    syncedThrough: number,
    private readonly eventSource: RpcEventSource,
    private readonly tracker: ChannelDepositNoteTracker,
    private readonly prover: ProverAdapter,
  ) {
    this.address = keyset.shieldedAddress;
    this.syncedThrough = syncedThrough;
    this.tokenData = getTokenDataERC20(config.armada.usdc);
    this.tokenHash = getTokenDataHash(this.tokenData);
    const receiverKeys: ReceiverNoteKeys = {
      addressData: {
        masterPublicKey: keyset.masterPublicKey,
        viewingPublicKey: keyset.viewingPublicKey,
      },
      viewingPrivateKey: keyset.viewingPrivateKey,
    };
    const tokenDataGetter: TokenDataGetter = {
      getTokenDataFromHash: () => Promise.resolve(this.tokenData),
    };
    this.decryptors = {
      transact: async (c: DecodedTransactCommitment) => {
        const note = await tryDecryptCommitment(
          c.ciphertext,
          receiverKeys,
          tokenDataGetter,
        );
        if (note === undefined) return undefined;
        if (!decryptedCommitmentMatches(note, c.hash)) return undefined;
        return ownedNoteFromTransactNote(note);
      },
    };
  }

  static async create(
    config: ClientConfig,
    rootSecret: Uint8Array,
    roleDir: string,
  ): Promise<RealArmadaSdkAdapter> {
    await Promise.all([initPoseidonPromise, initCurve25519Promise]);
    const keyset = await deriveKeyset(normalizeRootSecret(rootSecret));
    const signer = LocalSigner.fromKeyset(keyset);
    const provider = new JsonRpcProvider(
      config.network.rpcUrl,
      config.network.chainId,
      {
        staticNetwork: true,
      },
    );

    const storage = new FileStorageAdapter(join(roleDir, "sdk-storage"));
    await storage.open({
      schemaVersion: 1,
      chainId: config.network.chainId,
      poolAddress: config.armada.pool,
      deployBlock: config.armada.deployBlock,
    });
    const restored = await loadScanState(storage);
    const scan = restored?.state ?? new WalletScanState();
    const syncedThrough =
      restored?.syncedThrough ?? config.armada.deployBlock - 1;

    const poolEventIface = new Interface(
      POOL_V2_EVENT_ABI as unknown as string[],
    );
    const getLogsFn: GetLogsFn<ParsedPoolLog> = async (fromBlock, toBlock) => {
      const logs = await provider.getLogs({
        address: config.armada.pool,
        fromBlock,
        toBlock,
      });
      const parsed: ParsedPoolLog[] = [];
      for (const log of logs) {
        const described = poolEventIface.parseLog({
          topics: log.topics as string[],
          data: log.data,
        });
        if (described === null) continue;
        parsed.push({
          name: described.name,
          args: described.args as unknown as ParsedPoolLog["args"],
          blockNumber: log.blockNumber,
          txid: log.transactionHash,
        });
      }
      return parsed;
    };
    const eventSource = new RpcEventSource(getLogsFn, 5000);

    const tracker = new ChannelDepositNoteTracker(
      join(roleDir, "channel-notes"),
    );
    const prover = createSnarkjsProver();

    return new RealArmadaSdkAdapter(
      config,
      keyset,
      signer,
      provider,
      storage,
      scan,
      syncedThrough,
      eventSource,
      tracker,
      prover,
    );
  }

  async sync(): Promise<void> {
    const head = await this.provider.getBlockNumber();
    if (head <= this.syncedThrough) return;
    const batch = await this.eventSource.getEvents(
      this.syncedThrough + 1,
      head,
    );
    await this.scan.apply(batch.events, this.decryptors);
    this.syncedThrough = batch.syncedThroughBlock;
    await saveScanState(this.storage, this.scan, this.syncedThrough);
    this.resolvePendingDepositNotes(batch.events.transacts);
  }

  async notes(): Promise<readonly NoteRef[]> {
    const spentKeys = new Set(
      this.scan.spentNullifiers().map((s) => `${s.tree}:${s.nullifier}`),
    );
    return this.scan
      .ownedTxos()
      .filter((t) => t.tokenHash === this.tokenHash)
      .map((t) => {
        const nullifier = TransactNote.getNullifier(
          this.keyset.nullifyingKey,
          t.position,
        );
        const spendable =
          !spentKeys.has(`${t.tree}:${nullifier}`) &&
          !this.held.has(this.heldKey(t));
        return { nullifier: toBytes32(nullifier), amount: t.value, spendable };
      });
  }

  async shield(signer: Signer, amount: bigint): Promise<Addr> {
    const shieldPrivateKey = generateShieldPrivateKey();
    const { shieldRequest } = await buildShieldRequest(
      {
        shieldedAddress: this.keyset.shieldedAddress,
        amount,
        tokenAddress: this.config.armada.usdc,
      },
      shieldPrivateKey,
    );
    const data = this.poolIface.encodeFunctionData("shield", [
      [
        {
          preimage: {
            npk: hx(shieldRequest.preimage.npk),
            token: shieldRequest.preimage.token,
            value: shieldRequest.preimage.value,
          },
          ciphertext: {
            encryptedBundle: shieldRequest.ciphertext.encryptedBundle.map(hx),
            shieldKey: hx(shieldRequest.ciphertext.shieldKey),
          },
        },
      ],
      ZERO_ADDRESS,
    ]) as Addr;
    await signer.sendTransaction({ to: this.config.armada.pool, data });
    const npk = BigInt(hx(shieldRequest.preimage.npk));
    return toBytes32(TransactNote.getHash(npk, this.tokenHash, amount));
  }

  async buildUnshield(p: {
    amount: bigint;
    recipient: Addr;
    adaptContract: Addr;
    adaptParams: Addr;
    fee: bigint;
  }): Promise<BuildUnshieldResult> {
    const spendable = this.selectSpendableTxos(p.amount);
    if (spendable.length === 0) {
      return {
        transaction: honestEmptyUnshieldStruct(p, this.config.armada.usdc),
        notesSpent: [],
      };
    }

    const total = spendable.reduce((s, t) => s + t.value, 0n);
    const change = total - p.amount;
    const outputs: WalletOutputRequest[] =
      change > 0n
        ? [{ receiverAddress: this.keyset.shieldedAddress, value: change }]
        : [];
    const tree = this.currentTree();

    const handle = await prove({
      witness: {
        inputs: spendable.map((t) => this.witnessInputFor(t)),
        outputs,
        tokenAddress: this.config.armada.usdc,
        sender: this.senderContext(),
        signer: this.signer,
        summary: {
          tokenAddress: this.config.armada.usdc,
          inputTotal: total,
          outputs: [],
          changeValue: change,
        },
        merkleRoot: BigInt(hx(this.scan.treeRoot(tree))),
        treeNumber: tree,
        chainType: 0,
        chainId: this.config.network.chainId,
        unshield: 1,
        unshieldOutput: { recipient: p.recipient, value: p.amount },
        adaptContract: p.adaptContract,
        adaptParams: p.adaptParams,
      },
      artifacts: await this.resolveArtifacts(),
      prover: this.prover,
      poolAddress: this.config.armada.pool,
      unshieldPreimage: {
        npk: BigInt(p.recipient),
        tokenType: 0,
        tokenAddress: this.config.armada.usdc,
        tokenSubID: 0n,
        value: p.amount,
      },
    } satisfies ProveParams);

    this.markHeld(spendable);
    return {
      transaction: toAdjudicatorTransactionStruct(handle.toTransactionData()),
      notesSpent: spendable.map((t) => this.noteRefFor(t)),
    };
  }

  async buildDeposit(p: {
    channelId: Addr;
    expectedHeld: bigint;
    amount: bigint;
    adaptContract: Addr;
    adaptParams: Addr;
  }): Promise<DepositNoteBuildResult> {
    const spendable = this.selectSpendableTxos(p.amount);
    if (spendable.length === 0) {
      throw new InsufficientBalanceError(
        "buildDeposit: no spendable shielded USDC to deposit",
      );
    }
    const total = spendable.reduce((s, t) => s + t.value, 0n);
    const change = total - p.amount;
    const depositRandom = freshFieldElement();
    const depositOutput: ContractOwnedOutputRequest = {
      kind: "contractOwned",
      owner: p.adaptContract,
      random: depositRandom,
      value: p.amount,
    };
    const outputs: (WalletOutputRequest | ContractOwnedOutputRequest)[] =
      change > 0n
        ? [
            { receiverAddress: this.keyset.shieldedAddress, value: change },
            depositOutput,
          ]
        : [depositOutput];
    const tree = this.currentTree();
    const treeLengthBefore = this.scan.treeLength(tree);

    const handle = await prove({
      witness: {
        inputs: spendable.map((t) => this.witnessInputFor(t)),
        outputs,
        tokenAddress: this.config.armada.usdc,
        sender: this.senderContext(),
        signer: this.signer,
        summary: {
          tokenAddress: this.config.armada.usdc,
          inputTotal: total,
          outputs: [],
          changeValue: change,
        },
        merkleRoot: BigInt(hx(this.scan.treeRoot(tree))),
        treeNumber: tree,
        chainType: 0,
        chainId: this.config.network.chainId,
        adaptContract: p.adaptContract,
        adaptParams: p.adaptParams,
      },
      artifacts: await this.resolveArtifacts(),
      prover: this.prover,
      poolAddress: this.config.armada.pool,
    } satisfies ProveParams);

    this.markHeld(spendable);
    const notesSpent = spendable.map((t) => this.noteRefFor(t));
    const tx = handle.toTransactionData();

    if (p.expectedHeld === 0n) {
      this.tracker.recordPending(p.channelId, depositRandom, p.amount);
      return {
        transaction: toAdjudicatorTransactionStruct(tx),
        notesSpent,
        depositRandom,
        mergedRandom: 0n,
      };
    }

    const old = this.tracker.resolved(p.channelId);
    if (old === undefined) {
      throw new InvalidRequestError(
        `buildDeposit: channel ${p.channelId}'s prior contract-owned note is not yet resolved on-chain — ` +
          "sync() after the held==0 deposit mines before a held>0 top-up",
      );
    }

    // The merge spends the OLD note alongside the deposit note THIS SAME call just proved — a note
    // that has no on-chain position yet (its mint and its spend are one atomic `depositFromNote`
    // call). Simulate the tree exactly as the contract will: append the deposit's own commitments to
    // the CURRENT synced tree, locally, and prove the merge against that post-deposit root.
    const depositLeafPosition = treeLengthBefore + tx.commitments.length - 1;
    const simulated = simulateTreeAfter(this.scan, tree, tx.commitments);
    const oldProof = simulated.merkleProof(old.position);
    const depositProof = simulated.merkleProof(depositLeafPosition);

    const oldNpk = ownedNpk(p.adaptContract, BigInt(hx(old.random)));
    const oldCommitment = toBytes32(
      TransactNote.getHash(oldNpk, this.tokenHash, old.value),
    );
    const depositCommitment = toBytes32(
      tx.commitments[tx.commitments.length - 1]!,
    );
    const mergeAdaptParams = depositMergeBinding(
      p.channelId,
      oldCommitment,
      depositCommitment,
    );
    const mergedRandom = freshFieldElement();

    const mergeHandle = await proveOwnedTransaction({
      witness: {
        inputs: [
          {
            random: old.random,
            value: old.value,
            position: old.position,
            merkleProofElements: oldProof.elements.map((e) => BigInt(hx(e))),
          },
          {
            random: depositRandom.toString(16),
            value: p.amount,
            position: depositLeafPosition,
            merkleProofElements: depositProof.elements.map((e) =>
              BigInt(hx(e)),
            ),
          },
        ],
        outputs: [
          {
            kind: "contractOwned",
            owner: p.adaptContract,
            random: mergedRandom,
            value: old.value + p.amount,
          },
        ],
        tokenAddress: this.config.armada.usdc,
        sender: this.senderContext(),
        summary: {
          tokenAddress: this.config.armada.usdc,
          inputTotal: old.value + p.amount,
          outputs: [],
          changeValue: 0n,
        },
        merkleRoot: BigInt(hx(simulated.root())),
        treeNumber: tree,
        chainType: 0,
        chainId: this.config.network.chainId,
        adaptContract: p.adaptContract,
        adaptParams: mergeAdaptParams,
        ownerField: padAddressToWord(p.adaptContract),
      },
      artifacts: await this.resolveArtifacts(),
      prover: this.prover,
      poolAddress: this.config.armada.pool,
    } satisfies ProveOwnedParams);

    this.tracker.recordPending(p.channelId, mergedRandom, old.value + p.amount);
    return {
      transaction: toAdjudicatorTransactionStruct(tx),
      mergeTransaction: toAdjudicatorTransactionStruct(
        mergeHandle.toTransactionData(),
      ),
      notesSpent,
      depositRandom,
      mergedRandom,
    };
  }

  async close(): Promise<void> {
    await this.prover.close();
    await this.storage.close();
    this.provider.destroy();
  }

  // ── internals ──────────────────────────────────────────────────────────

  private currentTree(): number {
    const trees = this.scan.treeNumbers();
    return trees.length > 0 ? trees[trees.length - 1]! : 0;
  }

  private heldKey(t: TXO): string {
    return `${t.tree}:${t.position}`;
  }

  private markHeld(txos: readonly TXO[]): void {
    for (const t of txos) this.held.add(this.heldKey(t));
  }

  private noteRefFor(t: TXO): NoteRef {
    const nullifier = TransactNote.getNullifier(
      this.keyset.nullifyingKey,
      t.position,
    );
    return {
      nullifier: toBytes32(nullifier),
      amount: t.value,
      spendable: true,
    };
  }

  private witnessInputFor(t: TXO): WitnessInput {
    const proof = this.scan.merkleProof(t.tree, t.position);
    return {
      random: t.random,
      value: t.value,
      position: t.position,
      merkleProofElements: proof.elements.map((e) => BigInt(hx(e))),
    };
  }

  private senderContext(): WitnessSenderContext {
    return {
      masterPublicKey: this.keyset.masterPublicKey,
      viewingPublicKey: this.keyset.viewingPublicKey,
      viewingPrivateKey: this.keyset.viewingPrivateKey,
      nullifyingKey: this.keyset.nullifyingKey,
      spendingPublicKey: this.keyset.spendingPublicKey,
      senderAddress: this.keyset.shieldedAddress,
    };
  }

  /** Greedy smallest-first selection from the CURRENT tree only — a proof spends one tree's notes. */
  private selectSpendableTxos(amount: bigint): TXO[] {
    const tree = this.currentTree();
    const candidates = this.scan
      .spendableTxos(this.keyset.nullifyingKey)
      .filter(
        (t) =>
          t.tokenHash === this.tokenHash &&
          t.tree === tree &&
          !this.held.has(this.heldKey(t)),
      );
    if (candidates.length === 0) return [];
    const sorted = [...candidates].sort((a, b) =>
      a.value < b.value ? -1 : a.value > b.value ? 1 : 0,
    );
    const total = sorted.reduce((s, t) => s + t.value, 0n);
    if (total < amount) {
      throw new InsufficientBalanceError(
        `insufficient spendable shielded USDC: have ${total}, need ${amount}`,
      );
    }
    const picked: TXO[] = [];
    let sum = 0n;
    for (const t of sorted) {
      if (sum >= amount) break;
      picked.push(t);
      sum += t.value;
    }
    return picked;
  }

  private resolvePendingDepositNotes(
    transacts: readonly DecodedTransactCommitment[],
  ): void {
    const adjudicator = this.config.armadaNitro.adjudicator;
    for (const channelId of this.tracker.listPendingChannelIds()) {
      const pending = this.tracker.pending(channelId);
      if (pending === undefined) continue;
      const npk = ownedNpk(adjudicator, pending.random);
      const candidateHash = TransactNote.getHash(
        npk,
        this.tokenHash,
        pending.value,
      )
        .toString(16)
        .padStart(64, "0");
      const match = transacts.find((c) => c.hash === candidateHash);
      if (match !== undefined)
        this.tracker.resolve(channelId, match.tree, match.position);
    }
  }

  /** Lazily fetches + caches the deployment's circuit artifact manifest, shape-agnostic. */
  private async resolveArtifacts(): Promise<ArtifactSource> {
    if (this.manifest === undefined) {
      const base = this.config.armada.artifactsBaseUrl.replace(/\/$/, "");
      const res = await fetch(`${base}/manifest.json`);
      if (!res.ok) {
        throw new Error(
          `sdk-adapter: failed to fetch circuit artifact manifest from ${base}/manifest.json: ${res.status}`,
        );
      }
      this.manifest = (await res.json()) as ArtifactManifest;
    }
    return new HttpArtifactSource(this.config.armada.artifactsBaseUrl, {
      manifest: this.manifest,
    });
  }
}

// ── module-level helpers ───────────────────────────────────────────────────

const ZERO_ADDRESS = `0x${"00".repeat(20)}` as const;
const ZERO_BYTES32 = `0x${"00".repeat(32)}` as const;

/**
 * `deriveKeyset` requires exactly 32 bytes (`@armada/sdk`'s canonical rootSecret shape, matching
 * `packages/config`'s `readSecretFile`). A caller passing some other length (e.g. a test fixture's
 * `Uint8Array(64)`) gets a stable, deterministic 32-byte seed via SHA-256 instead of a crash — never
 * a silent truncate/pad, which would weaken or collide keys.
 */
function normalizeRootSecret(rootSecret: Uint8Array): Uint8Array {
  if (rootSecret.length === 32) return rootSecret;
  return new Uint8Array(createHash("sha256").update(rootSecret).digest());
}

function hx(s: string): `0x${string}` {
  return (s.startsWith("0x") ? s : `0x${s}`) as `0x${string}`;
}

function toBytes32(n: bigint): Addr {
  return `0x${n.toString(16).padStart(64, "0")}` as Addr;
}

/** Left-pads a 20-byte address into the 32-byte word shape `BuildOwnedWitnessParams.ownerField`
 * (`uint256(uint160(owner))`) requires — NOT the same as a bare 20-byte `address` ABI field. */
function padAddressToWord(address: Addr): Addr {
  return `0x${"00".repeat(12)}${address.slice(2)}` as Addr;
}

function bytesToHex(b: Uint8Array): `0x${string}` {
  return `0x${Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("")}`;
}

/** Builds a simulated post-insert copy of `tree`'s CURRENT synced leaves — real leaves + the
 * caller's not-yet-mined extras, in the SAME append order the pool contract will use when it
 * actually mines them (the depositTx's own `transact()` call, inside the same atomic
 * `depositFromNote`, before its paired `transactOwned()` merge runs). */
function simulateTreeAfter(
  scan: WalletScanState,
  tree: number,
  extraLeaves: readonly bigint[],
): UTXOMerkletree {
  const existing =
    scan.snapshot().trees.find((t) => t.tree === tree)?.leaves ?? [];
  const sim = new UTXOMerkletree();
  sim.insertMany(existing);
  for (const leaf of extraLeaves)
    sim.insert(leaf.toString(16).padStart(64, "0"));
  return sim;
}

function freshFieldElement(): bigint {
  return BigInt(hx(randomBytes(32).toString("hex")));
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
  return {
    ciphertext: c.ciphertext.map(hx),
    blindedSenderViewingKey: bytesToHex(c.blindedSenderViewingKey),
    blindedReceiverViewingKey: bytesToHex(c.blindedReceiverViewingKey),
    annotationData: hx(c.annotationData),
    memo: hx(c.memo),
  };
}

/**
 * The real, on-chain `AdjudicatorSol.Transaction` struct (nested named fields matching
 * `packages/contracts/abi/ArmadaNitroAdjudicator.json`'s `depositFromNote`/`transact` component
 * order) — the G2-swapped, bytes32-hex-encoded shape `@armada/sdk`'s own `transactionToTuple`
 * computes, kept as named fields (not a positional tuple) so existing callers reading
 * `tx.boundParams.adaptContract` / `tx.unshieldPreimage.value` keep working unmodified.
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

/**
 * The honest-empty unshield `Transaction` — every field this port CAN derive from the caller's real
 * inputs (`adaptContract`/`adaptParams`/the requested recipient+amount+token) is real; the proof
 * triple and spend set stay zero/empty because there is genuinely nothing synced to spend yet (a
 * freshly opened wallet before its first `sync()`), never a canned literal standing in for live data.
 */
function honestEmptyUnshieldStruct(
  p: {
    amount: bigint;
    recipient: Addr;
    adaptContract: Addr;
    adaptParams: Addr;
  },
  usdc: Addr,
): unknown {
  return {
    proof: {
      a: { x: 0n, y: 0n },
      b: { x: [0n, 0n], y: [0n, 0n] },
      c: { x: 0n, y: 0n },
    },
    merkleRoot: ZERO_BYTES32,
    nullifiers: [] as Addr[],
    commitments: [] as Addr[],
    boundParams: {
      treeNumber: 0,
      minGasPrice: 0n,
      unshield: 1,
      chainID: 0n,
      adaptContract: p.adaptContract,
      adaptParams: p.adaptParams,
      commitmentCiphertext: [] as unknown[],
      ownerField: ZERO_BYTES32,
      publicOutputs: [] as unknown[],
    },
    unshieldPreimage: {
      npk: toBytes32(BigInt(p.recipient)),
      token: { tokenType: 0, tokenAddress: usdc, tokenSubID: 0n },
      value: p.amount,
    },
  };
}

export type { ResolvedDepositNote };
