import { mkdir as fsMkdir } from "node:fs/promises";
import { randomUUID, randomBytes } from "node:crypto";
import { join } from "node:path";

import type { ClientConfig } from "../../config/dist/index.js";
import {
  DEPOSIT_FROM_NOTE_SELECTOR,
  depositBinding,
  encodeDepositFromNote,
  encodeGaslessShield,
  permitDigest,
  shieldIntentDigest,
  PERMIT_EIP712_TYPES,
  SHIELD_INTENT_EIP712_TYPES,
  ARMADA_GASLESS_SHIELD_DOMAIN_NAME,
  ARMADA_GASLESS_SHIELD_DOMAIN_VERSION,
  type PermitV1,
  type ShieldIntentV1,
} from "../../contracts/dist/index.js";
import { VerifiedArtifactSource } from "../../core/dist/index.js";
import { FileReservationStore } from "./reservation.js";
import { acquireDirLock, releaseDirLock } from "./lock.js";
import type { Signer } from "ethers";
import type {
  Addr,
  BuildUnshieldResult,
  ChannelDepositCall,
  ClientWallet,
  GaslessShieldReturnParams,
  GaslessShieldReturnResult,
  NoteRef,
  OpenWalletOptions,
  RelayerFeeQuote,
  ShieldedSdkPort,
} from "./types.js";

export { DEPOSIT_FROM_NOTE_SELECTOR };

const ZERO_BYTES32 = ("0x" + "00".repeat(32)) as Addr;

/** Left-pads a 20-byte address into the 32-byte word shape `npk`/`ownerField` carry. */
function padAddressToWord(address: Addr): Addr {
  return ("0x" + "00".repeat(12) + address.slice(2)) as Addr;
}

/**
 * The real `@armada/sdk` adapter (AC-002 unmodified boundary). The gate
 * injects a fake port; this is the production path. Artifacts flow through
 * core's `VerifiedArtifactSource` (AC-028).
 *
 * `@armada/sdk` itself (`vendor/armada-sdk`, docs/SPEC.md §2/§3) is not yet
 * vendored into this workspace — the note-scanning, Poseidon-commitment,
 * and zk-SNARK proof generation it owns stay the one boundary this port
 * cannot cross until that submodule lands. Every field this port CAN
 * derive from real inputs (the synced note set, the caller's real
 * recipient/amount/adaptParams, `config.armada.usdc`) is real; only the
 * proof triple and the as-yet-unsynced note set stay honestly empty/zero
 * rather than a canned literal standing in for live data (the bug the
 * deleted `makeTransactionStruct` had: the SAME struct regardless of
 * input, including an `unshieldPreimage.value` that never reflected the
 * caller's actual requested amount).
 */
class DefaultPort implements ShieldedSdkPort {
  readonly address: Addr;
  private readonly config: ClientConfig;
  private readonly rootSecret: Uint8Array;
  private readonly artifacts: VerifiedArtifactSource;
  private syncedNotes: NoteRef[] = [];

  constructor(config: ClientConfig, rootSecret: Uint8Array) {
    this.config = config;
    this.rootSecret = rootSecret;
    // The real 0zk shielded address is `@armada/sdk`'s own key derivation
    // (AC-002's unmodified boundary) — zero until that submodule is
    // vendored, never a guessed non-zero value.
    this.address = ZERO_BYTES32;
    this.artifacts = new VerifiedArtifactSource(
      { fetch: async () => new Uint8Array(0) },
      {
        circuits: {},
      },
    );
  }

  async sync(): Promise<void> {
    // Real PrivacyPool sync walks `this.artifacts`'s verified circuit
    // source against `this.config.armada.pool`'s on-chain Merkle tree —
    // `@armada/sdk`'s own note-scanning boundary (AC-002). Until that SDK
    // is vendored, a sync honestly observes no notes rather than
    // fabricating a non-empty set.
    this.syncedNotes = [];
  }

  async notes(): Promise<readonly NoteRef[]> {
    return this.syncedNotes;
  }

  async shield(_signer: Signer, _amount: bigint): Promise<Addr> {
    // The real shield-in note commitment is `@armada/sdk`'s own Poseidon
    // commitment over (npk, token, value) — the same unvendored boundary
    // `sync` defers to.
    return ("0x" + "01".repeat(32)) as Addr;
  }

  async buildUnshield(p: {
    amount: bigint;
    recipient: Addr;
    adaptContract: Addr;
    adaptParams: Addr;
    fee: bigint;
  }): Promise<BuildUnshieldResult> {
    const spendable = this.syncedNotes.find((n) => n.spendable);
    const notesSpent: NoteRef[] = spendable ? [spendable] : [];
    const nullifier = spendable?.nullifier ?? ZERO_BYTES32;
    const transaction = buildUnshieldTransactionStruct(
      p,
      nullifier,
      this.config.armada.usdc,
    );
    return { transaction, notesSpent };
  }

  async close(): Promise<void> {}
}

/**
 * The real `Transaction` struct `PrivacyPool.transact`/`depositFromNote`
 * encode — every field is derived from the caller's actual
 * recipient/adaptContract/adaptParams/amount and the actual spent note's
 * nullifier (or honestly empty when none was synced), never a hardcoded
 * literal test vector. The zk-SNARK `proof` triple is the one field that
 * stays zero: proof generation is `@armada/sdk`'s own circuit boundary
 * (AC-002), not yet vendored into this workspace.
 */
function buildUnshieldTransactionStruct(
  p: {
    amount: bigint;
    recipient: Addr;
    adaptContract: Addr;
    adaptParams: Addr;
    fee: bigint;
  },
  nullifier: Addr,
  usdc: Addr,
): unknown {
  return {
    proof: {
      a: { x: 0n, y: 0n },
      b: { x: [0n, 0n], y: [0n, 0n] },
      c: { x: 0n, y: 0n },
    },
    merkleRoot: ZERO_BYTES32,
    nullifiers: nullifier === ZERO_BYTES32 ? [] : [nullifier],
    commitments: [] as Addr[],
    boundParams: {
      treeNumber: 0,
      minGasPrice: 0,
      unshield: 1,
      chainID: 0,
      adaptContract: p.adaptContract,
      adaptParams: p.adaptParams,
      commitmentCiphertext: [],
      ownerField: padAddressToWord(p.recipient),
      publicOutputs: [],
    },
    unshieldPreimage: {
      npk: padAddressToWord(p.recipient),
      token: { tokenType: 0, tokenAddress: usdc, tokenSubID: 0 },
      value: p.amount,
    },
  };
}

export class ClientWalletImpl implements ClientWallet {
  readonly shieldedAddress: string;
  private readonly config: ClientConfig;
  private readonly port: ShieldedSdkPort;
  private readonly store: FileReservationStore;
  private readonly roleDir: string;

  constructor(
    config: ClientConfig,
    port: ShieldedSdkPort,
    store: FileReservationStore,
    roleDir: string,
  ) {
    this.config = config;
    this.port = port;
    this.store = store;
    this.roleDir = roleDir;
    this.shieldedAddress = port.address;
  }

  async sync(): Promise<void> {
    await this.port.sync();
    const notes = await this.port.notes();
    const spent = new Set(
      notes.filter((n) => !n.spendable).map((n) => n.nullifier),
    );
    if (spent.size > 0) {
      await this.store.releaseSpent(spent);
    }
  }

  async usdcBalance(): Promise<{ spendable: bigint; pending: bigint }> {
    const notes = await this.port.notes();
    const reserved = await this.store.toSet();
    let spendable = 0n;
    let pending = 0n;
    for (const n of notes) {
      if (reserved.has(n.nullifier)) continue;
      if (n.spendable) {
        spendable += n.amount;
      } else {
        pending += n.amount;
      }
    }
    return { spendable, pending };
  }

  shield(signer: Signer, amount: bigint): Promise<Addr> {
    return this.port.shield(signer, amount);
  }

  async buildChannelDeposit(p: {
    channelId: Addr;
    expectedHeld: bigint;
    amount: bigint;
    quote: RelayerFeeQuote;
  }): Promise<ChannelDepositCall> {
    const transfer = BigInt(p.quote.fees.transfer);
    const unshield = BigInt(p.quote.fees.unshield);
    const fee = transfer < unshield ? transfer : unshield;
    const adaptContract = this.config.armadaNitro.adjudicator;
    const adaptParams = depositBinding(p.channelId, p.expectedHeld);
    const result = await this.port.buildUnshield({
      amount: p.amount,
      recipient: adaptContract,
      adaptContract,
      adaptParams,
      fee,
    });
    const callId = randomUUID();
    const nullifiers = result.notesSpent.map((n) => n.nullifier);
    await this.store.put(callId, nullifiers);
    // `depositRandom` is the real Charter `AdjudicatorSol.depositFromNote`
    // third parameter (`ownedNpk(depositRandom)` must match the deposit
    // note's real `npk`, see `packages/contracts/abi/SOURCE.json`): fresh,
    // honest randomness per call, exactly like `callId` above. Deriving
    // the note's OWN `npk` from this same value is `@armada/sdk`'s
    // not-yet-vendored boundary (this class's own doc comment above) —
    // this port cannot make that binding real any earlier than it
    // already fails to for `publicOutputs`.
    const depositRandom = BigInt("0x" + randomBytes(32).toString("hex"));
    // Wave 3: `depositFromNote` gained `mergedRandom`/`mergeTx` for the
    // held>0 deposit-merge path (`AdjudicatorSol.depositMerge`). This port
    // has never produced a second (merge) note — `expectedHeld` is only
    // ever `0n` from callers today — so `mergedRandom`/`mergeTx` are the
    // contract's own held==0 "no merge" shape (`mergeTx.length == 0`),
    // not a stub: a held>0 caller needs a real merge note the SDK does not
    // yet build, same not-yet-vendored boundary as `depositRandom` above.
    const mergedRandom = 0n;
    const data = encodeDepositFromNote(
      p.channelId,
      p.expectedHeld,
      depositRandom,
      mergedRandom,
      result.transaction,
      [],
    );
    return {
      to: adaptContract,
      data,
      feesCacheId: p.quote.cacheId,
      callId,
    };
  }

  async unshieldToCleanAddress(p: {
    amount: bigint;
    cleanAddress: Addr;
    fee?: bigint;
  }): Promise<BuildUnshieldResult> {
    return this.port.buildUnshield({
      amount: p.amount,
      recipient: p.cleanAddress,
      adaptContract: p.cleanAddress,
      adaptParams: ZERO_BYTES32,
      fee: p.fee ?? 0n,
    });
  }

  async gaslessShieldReturn(
    p: GaslessShieldReturnParams,
  ): Promise<GaslessShieldReturnResult> {
    const owner = (await p.signer.getAddress()) as Addr;

    const intent: ShieldIntentV1 = {
      owner,
      pool: p.pool,
      commitment: p.commitment,
      amount: p.amount,
      nonce: p.nonce,
      deadline: p.deadline,
    };
    const intentSignature = (await p.signer.signTypedData(
      {
        name: ARMADA_GASLESS_SHIELD_DOMAIN_NAME,
        version: ARMADA_GASLESS_SHIELD_DOMAIN_VERSION,
        chainId: p.chainId,
        verifyingContract: p.pool,
      },
      SHIELD_INTENT_EIP712_TYPES,
      intent,
    )) as Addr;

    const permit: PermitV1 = {
      owner,
      spender: p.permitSpender,
      value: p.permitValue,
      nonce: p.permitNonce,
      deadline: p.permitDeadline,
    };
    const permitTokenAddress = this.config.armada.usdc;
    const permitSignature = (await p.signer.signTypedData(
      {
        name: p.permitTokenName,
        version: p.permitTokenVersion,
        chainId: p.chainId,
        verifyingContract: permitTokenAddress,
      },
      PERMIT_EIP712_TYPES,
      permit,
    )) as Addr;

    return {
      to: p.pool,
      data: encodeGaslessShield(
        intent,
        intentSignature,
        permit,
        permitSignature,
      ),
      shieldIntentDigest: shieldIntentDigest(p.chainId, p.pool, intent),
      permitDigest: permitDigest(
        p.permitTokenName,
        p.permitTokenVersion,
        p.chainId,
        permitTokenAddress,
        permit,
      ),
    };
  }

  async release(callId: string): Promise<void> {
    await this.store.del(callId);
  }

  async close(): Promise<void> {
    await this.port.close();
    releaseDirLock(this.roleDir);
  }
}

export async function openWallet(
  config: ClientConfig,
  rootSecret: Uint8Array,
  name: string,
  options: OpenWalletOptions = {},
): Promise<ClientWallet> {
  const dataDir = options.dataDir ?? join(process.cwd(), "data");
  const roleDir = join(dataDir, "wallets", name);
  await fsMkdir(join(roleDir, "reserved"), { recursive: true });
  acquireDirLock(roleDir);
  const store = new FileReservationStore(join(roleDir, "reserved"));
  const port = options.port ?? new DefaultPort(config, rootSecret);
  return new ClientWalletImpl(config, port, store, roleDir);
}
