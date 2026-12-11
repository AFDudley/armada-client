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
import { RealArmadaSdkAdapter } from "./sdk-adapter.js";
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
    const adaptContract = this.config.armadaNitro.adjudicator;
    const adaptParams = depositBinding(p.channelId, p.expectedHeld);

    let transaction: unknown;
    let mergeTx: unknown[];
    let depositRandom: bigint;
    let mergedRandom: bigint;
    let notesSpent: readonly NoteRef[];

    if (this.port.buildDeposit) {
      // Real path: a plain transact() producing the deposit's contract-owned output (held==0), plus
      // a real transactOwned() merge of the channel's prior note with this one (held>0) — see
      // `sdk-adapter.ts`'s `buildDeposit`.
      const result = await this.port.buildDeposit({
        channelId: p.channelId,
        expectedHeld: p.expectedHeld,
        amount: p.amount,
        adaptContract,
        adaptParams,
      });
      transaction = result.transaction;
      mergeTx =
        result.mergeTransaction !== undefined ? [result.mergeTransaction] : [];
      depositRandom = result.depositRandom;
      mergedRandom = result.mergedRandom;
      notesSpent = result.notesSpent;
    } else {
      // Fallback for an injected port with no funds to spend (the test/`--verify-wallet` gate's
      // `FakePort`, which implements only the base `ShieldedSdkPort` shape): reuses `buildUnshield`
      // for its honestly-empty-or-real notesSpent/transaction, with a fresh, real `depositRandom` and
      // the contract's own held==0 "no merge" shape (`mergeTx.length == 0`).
      const transfer = BigInt(p.quote.fees.transfer);
      const unshield = BigInt(p.quote.fees.unshield);
      const fee = transfer < unshield ? transfer : unshield;
      const result = await this.port.buildUnshield({
        amount: p.amount,
        recipient: adaptContract,
        adaptContract,
        adaptParams,
        fee,
      });
      transaction = result.transaction;
      mergeTx = [];
      depositRandom = BigInt("0x" + randomBytes(32).toString("hex"));
      mergedRandom = 0n;
      notesSpent = result.notesSpent;
    }

    const callId = randomUUID();
    const nullifiers = notesSpent.map((n) => n.nullifier);
    await this.store.put(callId, nullifiers);
    const data = encodeDepositFromNote(
      p.channelId,
      p.expectedHeld,
      depositRandom,
      mergedRandom,
      transaction,
      mergeTx,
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
  const port =
    options.port ??
    (await RealArmadaSdkAdapter.create(config, rootSecret, roleDir));
  return new ClientWalletImpl(config, port, store, roleDir);
}
