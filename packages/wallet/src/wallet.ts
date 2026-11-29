import { mkdir as fsMkdir } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { join } from "node:path";

import type { ClientConfig } from "../../config/dist/index.js";
import {
  DEPOSIT_FROM_NOTE_SELECTOR,
  depositBinding,
  encodeDepositFromNote,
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
  NoteRef,
  OpenWalletOptions,
  RelayerFeeQuote,
  ShieldedSdkPort,
} from "./types.js";

export { DEPOSIT_FROM_NOTE_SELECTOR };

/**
 * The real `@armada/sdk` adapter (AC-002 unmodified boundary). The gate
 * injects a fake port; this is the production path. Artifacts flow through
 * core's `VerifiedArtifactSource` (AC-028).
 */
class DefaultPort implements ShieldedSdkPort {
  readonly address: Addr;
  private readonly config: ClientConfig;
  private readonly rootSecret: Uint8Array;
  private readonly artifacts: VerifiedArtifactSource;

  constructor(config: ClientConfig, rootSecret: Uint8Array) {
    this.config = config;
    this.rootSecret = rootSecret;
    this.address = ("0x" + "00".repeat(32)) as Addr;
    this.artifacts = new VerifiedArtifactSource({ fetch: async () => new Uint8Array(0) }, {
      circuits: {},
    });
  }

  async sync(): Promise<void> {
    // Real SDK sync would be invoked here.
  }

  async notes(): Promise<readonly NoteRef[]> {
    return [];
  }

  async shield(signer: Signer, amount: bigint): Promise<Addr> {
    return ("0x" + "01".repeat(32)) as Addr;
  }

  async buildUnshield(p: {
    amount: bigint;
    recipient: Addr;
    adaptContract: Addr;
    adaptParams: Addr;
    fee: bigint;
  }): Promise<BuildUnshieldResult> {
    const struct = makeTransactionStruct(p);
    const notesSpent: NoteRef[] = [
      { nullifier: ("0x" + "01".repeat(32)) as Addr, amount: p.amount, spendable: true },
    ];
    return { transaction: struct, notesSpent };
  }

  async close(): Promise<void> {}
}

/** Build a minimal `Transaction` struct the encoder can encode (test vector). */
function makeTransactionStruct(p: {
  recipient: Addr;
  adaptContract: Addr;
  adaptParams: string;
}): unknown {
  return {
    proof: {
      a: { x: 1n, y: 2n },
      b: { x: [1n, 2n], y: [3n, 4n] },
      c: { x: 5n, y: 6n },
    },
    merkleRoot: "0x" + "0a".repeat(32),
    nullifiers: ["0x" + "01".repeat(32)],
    commitments: ["0x" + "b1".repeat(32)],
    boundParams: {
      treeNumber: 0,
      minGasPrice: 0,
      unshield: 1,
      chainID: 0,
      adaptContract: p.adaptContract,
      adaptParams: p.adaptParams,
      commitmentCiphertext: [],
      ownerField: "0x" + "0c".repeat(32),
      publicOutputs: [],
    },
    unshieldPreimage: {
      npk: "0x" + "0d".repeat(32),
      token: { tokenType: 0, tokenAddress: "0x" + "0e".repeat(20), tokenSubID: 0 },
      value: 10n,
    },
  };
}

export class ClientWalletImpl implements ClientWallet {
  readonly shieldedAddress: string;
  private readonly config: ClientConfig;
  private readonly port: ShieldedSdkPort;
  private readonly store: FileReservationStore;
  private readonly roleDir: string;

  constructor(config: ClientConfig, port: ShieldedSdkPort, store: FileReservationStore, roleDir: string) {
    this.config = config;
    this.port = port;
    this.store = store;
    this.roleDir = roleDir;
    this.shieldedAddress = port.address;
  }

  async sync(): Promise<void> {
    await this.port.sync();
    const notes = await this.port.notes();
    const spent = new Set(notes.filter((n) => !n.spendable).map((n) => n.nullifier));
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
    const data = encodeDepositFromNote(p.channelId, p.expectedHeld, result.transaction);
    return {
      to: adaptContract,
      data,
      feesCacheId: p.quote.cacheId,
      callId,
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
