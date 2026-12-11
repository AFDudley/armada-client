// ABOUTME: Real Groth16 proving + verification for the shapes `sdk-adapter.ts`'s `buildDeposit`
// ABOUTME: proves — held==0 (plain transact() w/ ContractOwnedOutputRequest) and held>0 (2x1_owned
// ABOUTME: transactOwned() merge) — against the REAL compiled armada-circuits artifacts on this
// ABOUTME: workstation, zero mocks. Also proves the Transact-event unshield-slicing invariant
// ABOUTME: `WalletScanState`'s sync depends on. Skips (never fails) a shape whose real circuit
// ABOUTME: artifacts are absent from this checkout.

import { test } from "node:test";
import assert from "node:assert";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

import {
  deriveKeyset,
  LocalSigner,
  createSnarkjsProver,
  createTransferNote,
  type Keyset,
  type ArtifactSet,
  type ArtifactSource,
  type ArtifactManifest,
  type Groth16Proof,
} from "@armada/sdk";
import {
  initPoseidonPromise,
  initCurve25519Promise,
  poseidon,
  TransactNote,
  getTokenDataERC20,
  getTokenDataHash,
} from "@armada/sdk/core";
import {
  UTXOMerkletree,
  decodePoolEvents,
  prove,
  proveOwnedTransaction,
  ownedNpk,
  hashSpendBoundParams,
  type ParsedPoolLog,
} from "@armada/sdk/internal";
import { FilesystemArtifactSource } from "@armada/sdk/node";

import {
  depositBinding,
  depositMergeBinding,
} from "../../contracts/dist/index.js";

const USDC = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48" as const;
const POOL = "0x00000000000000000000000000000000000000aa" as const;
const ADJUDICATOR = "0x00000000000000000000000000000000000000ad" as const;
const CHANNEL_ID = `0x${"09".repeat(32)}` as const;

// Plain (non-owned) Transact circuit — a dev build on this workstation (never vendored into this
// repo), the shape `held==0`'s plain transact()-with-contract-owned-output deposit proves against.
const PLAIN_BUILD_DIR =
  "/home/rix/code/git_puller/repos/armada-circuits/.scratch/distinct-wt/build/2x2";
const PLAIN_WASM_PATH = join(PLAIN_BUILD_DIR, "main_2x2_js", "main_2x2.wasm");
const PLAIN_ZKEY_PATH = join(PLAIN_BUILD_DIR, "final.zkey");
const PLAIN_VKEY_PATH = join(PLAIN_BUILD_DIR, "vkey.json");
const PLAIN_ARTIFACTS_PRESENT =
  existsSync(PLAIN_WASM_PATH) &&
  existsSync(PLAIN_ZKEY_PATH) &&
  existsSync(PLAIN_VKEY_PATH);

// Real armada-circuits 32-shape owned release (dev-20261209) — the packaged layout `held>0`'s
// 2x1_owned transactOwned() merge proves against.
const OWNED_RELEASE_DIR =
  "/home/rix/code/git_puller/repos/armada-circuits/.worktrees/w1-circuits-owned-shapes/release/dev-20261209";
const OWNED_MANIFEST_PATH = join(OWNED_RELEASE_DIR, "manifest.json");
const OWNED_ARTIFACTS_PRESENT = existsSync(OWNED_MANIFEST_PATH);
const OWNED_MANIFEST: ArtifactManifest = OWNED_ARTIFACTS_PRESENT
  ? (JSON.parse(readFileSync(OWNED_MANIFEST_PATH, "utf8")) as ArtifactManifest)
  : {};

function nToHex(n: bigint): string {
  return n.toString(16).padStart(64, "0");
}

function plainArtifacts(): ArtifactSource {
  return {
    resolve: (): Promise<ArtifactSet> =>
      Promise.resolve({
        wasm: new Uint8Array(readFileSync(PLAIN_WASM_PATH)),
        zkey: new Uint8Array(readFileSync(PLAIN_ZKEY_PATH)),
        vkey: JSON.parse(readFileSync(PLAIN_VKEY_PATH, "utf8")) as object,
      }),
  };
}

test("unshield-slicing: formatTransactEvent never inserts a trailing unshield commitment as a tree leaf", async () => {
  // A real Transact event carries one `hash` per commitment (incl. a trailing PUBLIC unshield
  // payout, which never gets a tree leaf) but a `ciphertext` ONLY for the commitments that are
  // actual tree leaves — `formatTransactEvent` must slice to `ciphertext.length`, never `hash.length`.
  const log: ParsedPoolLog = {
    name: "Transact",
    blockNumber: 100,
    txid: "0xdeadbeef",
    args: {
      treeNumber: 0,
      startPosition: 5,
      hash: [
        `0x${"11".repeat(32)}`,
        `0x${"22".repeat(32)}`,
        `0x${"33".repeat(32)}` /* unshield payout */,
      ],
      ciphertext: [
        {
          ciphertext: [
            `0x${"aa".repeat(32)}`,
            `0x${"bb".repeat(32)}`,
            `0x${"cc".repeat(32)}`,
            `0x${"dd".repeat(32)}`,
          ],
          blindedSenderViewingKey: `0x${"ee".repeat(32)}`,
          blindedReceiverViewingKey: `0x${"ff".repeat(32)}`,
          annotationData: "0x",
          memo: "0x",
        },
        {
          ciphertext: [
            `0x${"a1".repeat(32)}`,
            `0x${"b1".repeat(32)}`,
            `0x${"c1".repeat(32)}`,
            `0x${"d1".repeat(32)}`,
          ],
          blindedSenderViewingKey: `0x${"e1".repeat(32)}`,
          blindedReceiverViewingKey: `0x${"f1".repeat(32)}`,
          annotationData: "0x",
          memo: "0x",
        },
      ],
    },
  };
  const decoded = decodePoolEvents([log]);
  assert.strictEqual(
    decoded.transacts.length,
    2,
    "only the 2 ciphertext-bearing commitments decode as leaves",
  );
  assert.strictEqual(
    decoded.transacts[0]!.position,
    5,
    "first leaf lands at startPosition",
  );
  assert.strictEqual(
    decoded.transacts[1]!.position,
    6,
    "second leaf is the next position",
  );
  assert.ok(
    decoded.transacts.every((c) => c.hash !== "33".repeat(32)),
    "the trailing unshield payout's hash is NEVER among the decoded tree leaves",
  );
});

test(
  "buildDeposit(held==0): proves + verifies a REAL Groth16 plain transact() with a contract-owned deposit output",
  { skip: !PLAIN_ARTIFACTS_PRESENT },
  async () => {
    await initPoseidonPromise;
    await initCurve25519Promise;
    const sender: Keyset = await deriveKeyset(new Uint8Array(32).fill(0x66));
    const signer = await LocalSigner.fromRootSecret(
      new Uint8Array(32).fill(0x66),
    );

    const tokenData = getTokenDataERC20(USDC);
    const tree = new UTXOMerkletree();
    const inputValues = [100n, 200n];
    const notes = inputValues.map((value) =>
      createTransferNote({
        receiverAddressData: {
          masterPublicKey: sender.masterPublicKey,
          viewingPublicKey: sender.viewingPublicKey,
        },
        senderAddressData: {
          masterPublicKey: sender.masterPublicKey,
          viewingPublicKey: sender.viewingPublicKey,
        },
        value,
        tokenData,
      }),
    );
    const tokenHash = getTokenDataHash(tokenData);
    for (const note of notes) tree.insert(nToHex(note.hash));
    const total = inputValues.reduce((a, b) => a + b, 0n);
    const depositValue = 50n;
    const changeValue = total - depositValue;
    const depositRandom = 0x0ddn;

    const inputs = notes.map((n, i) => ({
      random: n.random,
      value: n.value,
      position: i,
      merkleProofElements: tree
        .merkleProof(i)
        .elements.map((e) => BigInt(`0x${e}`)),
    }));

    const prover = createSnarkjsProver();
    try {
      const handle = await prove({
        witness: {
          inputs,
          outputs: [
            { receiverAddress: sender.shieldedAddress, value: changeValue },
            {
              kind: "contractOwned",
              owner: ADJUDICATOR,
              random: depositRandom,
              value: depositValue,
            },
          ],
          tokenAddress: USDC,
          sender: {
            masterPublicKey: sender.masterPublicKey,
            viewingPublicKey: sender.viewingPublicKey,
            viewingPrivateKey: sender.viewingPrivateKey,
            nullifyingKey: sender.nullifyingKey,
            spendingPublicKey: sender.spendingPublicKey,
            senderAddress: sender.shieldedAddress,
          },
          signer,
          summary: {
            tokenAddress: USDC,
            inputTotal: total,
            outputs: [],
            changeValue,
          },
          merkleRoot: BigInt(`0x${tree.root()}`),
          treeNumber: 0,
          chainType: 0,
          chainId: 31337,
          adaptContract: ADJUDICATOR,
          adaptParams: depositBinding(CHANNEL_ID, 0n),
        },
        artifacts: plainArtifacts(),
        prover,
        poolAddress: POOL,
      });

      assert.strictEqual(
        handle.isValid,
        true,
        "prove()'s own self-check verified the real Groth16 proof",
      );
      const tx = handle.toTransactionData();

      // Independent re-verification: resolve the SAME real artifacts again and call the prover's
      // `verify()` (snarkjs.groth16.verify) against the calldata's own public signals — not just
      // trusting prove()'s internal self-check.
      const resolved = await plainArtifacts().resolve({
        nullifiers: 2,
        commitments: 2,
      });
      const boundParamsHash = hashSpendBoundParams(
        tx.boundParams,
        tx.boundParams.commitmentCiphertext,
      );
      const publicSignals = [
        tx.merkleRoot,
        boundParamsHash,
        ...tx.nullifiers,
        ...tx.commitments,
      ];
      const reverified = await prover.verify(
        tx.proof as Groth16Proof,
        publicSignals,
        resolved.vkey,
      );
      assert.strictEqual(
        reverified,
        true,
        "an independent snarkjs.groth16.verify call accepts the real proof",
      );

      // The deposit note is a CONTRACT-OWNED output: disclosed via publicOutputs (no receiver to
      // encrypt a ciphertext to), with npk = ownedNpk(adjudicator, depositRandom) — never a wallet key.
      assert.strictEqual(tx.boundParams.publicOutputs.length, 1);
      const disclosed = tx.boundParams.publicOutputs[0]!;
      assert.strictEqual(disclosed.npk, ownedNpk(ADJUDICATOR, depositRandom));
      assert.strictEqual(disclosed.value, depositValue);
      assert.strictEqual(
        disclosed.tokenAddress.toLowerCase(),
        USDC.toLowerCase(),
      );

      // Value conservation: spend == change + deposit.
      assert.strictEqual(
        inputValues.reduce((a, b) => a + b, 0n),
        changeValue + depositValue,
      );

      // The deposit commitment hashes to EXACTLY the output commitment the proof binds (index 1 —
      // the wallet change note is index 0, per assembleOutputs' wallet-outputs-first ordering).
      const recomputed = poseidon([
        disclosed.npk,
        BigInt(`0x${tokenHash}`),
        disclosed.value,
      ]);
      assert.strictEqual(tx.commitments[1], recomputed);
    } finally {
      await prover.close();
    }
  },
);

test(
  "buildDeposit(held>0): proves + verifies a REAL Groth16 2x1_owned transactOwned() merge of the prior channel note with a fresh deposit",
  { skip: !OWNED_ARTIFACTS_PRESENT },
  async () => {
    await initPoseidonPromise;
    const tokenData = getTokenDataERC20(USDC);
    const tokenHash = getTokenDataHash(tokenData);
    const tree = new UTXOMerkletree();
    // `ownerField` is the 32-byte WORD shape (`uint256(uint160(owner))`), never the bare 20-byte
    // `address` — `BuildOwnedWitnessParams.ownerField`'s own doc comment, and
    // `transact-owned.test.ts`'s `OWNER_FIELD` constant uses the same zero-padded form.
    const OWNER_FIELD = `0x${"00".repeat(12)}${ADJUDICATOR.slice(2)}` as const;

    // The channel's PRIOR contract-owned deposit note (from an earlier held==0 call) and the FRESH
    // deposit note this held>0 top-up just proved via a plain transact() — both contract-owned,
    // `npk = ownedNpk(adjudicator, random)`, inserted as real leaves in the SAME append-only tree
    // (exactly `sdk-adapter.ts`'s `simulateTreeAfter` mirrors for the not-yet-mined deposit leaf).
    const oldRandom = 0xaa11n;
    const oldValue = 300n;
    const depositRandom = 0xbb22n;
    const depositValue = 120n;
    const mergedRandom = 0xcc33n;

    const oldNpk = ownedNpk(ADJUDICATOR, oldRandom);
    const depositNpk = ownedNpk(ADJUDICATOR, depositRandom);
    const oldLeaf = TransactNote.getHash(oldNpk, tokenHash, oldValue);
    const depositLeaf = TransactNote.getHash(
      depositNpk,
      tokenHash,
      depositValue,
    );
    tree.insert(nToHex(oldLeaf));
    tree.insert(nToHex(depositLeaf));

    const oldCommitment = `0x${nToHex(oldLeaf)}` as const;
    const depositCommitment = `0x${nToHex(depositLeaf)}` as const;
    const mergeAdaptParams = depositMergeBinding(
      CHANNEL_ID,
      oldCommitment,
      depositCommitment,
    );

    const artifacts = new FilesystemArtifactSource(OWNED_RELEASE_DIR, {
      manifest: OWNED_MANIFEST,
    });
    const prover = createSnarkjsProver();
    try {
      const shape = { nullifiers: 2, commitments: 1, owned: true as const };
      const resolved = await artifacts.resolve(shape);
      assert.ok(
        resolved.wasm.length > 0 && resolved.zkey.length > 0,
        "real 2x1_owned artifacts resolved",
      );

      const ownerKeyset: Keyset = await deriveKeyset(
        new Uint8Array(32).fill(0x44),
      );
      const handle = await proveOwnedTransaction({
        witness: {
          inputs: [
            {
              random: oldRandom.toString(16),
              value: oldValue,
              position: 0,
              merkleProofElements: tree
                .merkleProof(0)
                .elements.map((e) => BigInt(`0x${e}`)),
            },
            {
              random: depositRandom.toString(16),
              value: depositValue,
              position: 1,
              merkleProofElements: tree
                .merkleProof(1)
                .elements.map((e) => BigInt(`0x${e}`)),
            },
          ],
          outputs: [
            {
              kind: "contractOwned",
              owner: ADJUDICATOR,
              random: mergedRandom,
              value: oldValue + depositValue,
            },
          ],
          tokenAddress: USDC,
          sender: {
            masterPublicKey: ownerKeyset.masterPublicKey,
            viewingPublicKey: ownerKeyset.viewingPublicKey,
            viewingPrivateKey: ownerKeyset.viewingPrivateKey,
            nullifyingKey: ownerKeyset.nullifyingKey,
            spendingPublicKey: ownerKeyset.spendingPublicKey,
            senderAddress: ownerKeyset.shieldedAddress,
          },
          summary: {
            tokenAddress: USDC,
            inputTotal: oldValue + depositValue,
            outputs: [],
            changeValue: 0n,
          },
          merkleRoot: BigInt(`0x${tree.root()}`),
          treeNumber: 0,
          chainType: 0,
          chainId: 31337,
          adaptContract: ADJUDICATOR,
          adaptParams: mergeAdaptParams,
          ownerField: OWNER_FIELD,
        },
        artifacts,
        prover,
        poolAddress: POOL,
      });

      assert.strictEqual(
        handle.isValid,
        true,
        "proveOwnedTransaction()'s own self-check verified the real proof",
      );
      const tx = handle.toTransactionData();

      // Independent re-verification against the N+M+3 public-signal layout TransactOwned.circom pins.
      const publicSignals = [
        tx.merkleRoot,
        hashSpendBoundParams(
          tx.boundParams,
          tx.boundParams.commitmentCiphertext,
        ),
        ...tx.nullifiers,
        ...tx.commitments,
        BigInt(OWNER_FIELD),
      ];
      const reverified = await prover.verify(
        tx.proof as Groth16Proof,
        publicSignals,
        resolved.vkey,
      );
      assert.strictEqual(
        reverified,
        true,
        "an independent snarkjs.groth16.verify call accepts the real merge proof",
      );

      assert.strictEqual(
        tx.boundParams.ownerField.toLowerCase(),
        OWNER_FIELD.toLowerCase(),
      );
      assert.strictEqual(
        tx.nullifiers.length,
        2,
        "the merge spends BOTH the old and the fresh deposit note",
      );
      assert.strictEqual(
        tx.commitments.length,
        1,
        "exactly one merged output note",
      );

      // The merged note conserves value: old + deposit == merged.
      const mergedNpk = ownedNpk(ADJUDICATOR, mergedRandom);
      const mergedCommitment = poseidon([
        mergedNpk,
        BigInt(`0x${tokenHash}`),
        oldValue + depositValue,
      ]);
      assert.strictEqual(tx.commitments[0], mergedCommitment);

      // `depositMergeBinding`'s on-chain binding round-trips through the proved adaptParams unchanged.
      assert.strictEqual(tx.boundParams.adaptParams, mergeAdaptParams);
    } finally {
      await prover.close();
    }
  },
);
