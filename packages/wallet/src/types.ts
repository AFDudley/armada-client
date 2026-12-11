import type { Signer } from "ethers";

/** 0x-prefixed wire identifier (address or 32-byte hash). */
export type Addr = `0x${string}`;

/** Relayer-v2 `GET /fees` wire format. */
export interface RelayerFeeQuote {
  readonly cacheId: string;
  readonly expiresAt: number;
  readonly chainId: number;
  readonly broadcasterRailgunAddress: string;
  readonly fees: Record<string, string>;
}

/** A relayer-ready call: `depositFromNote` calldata bound to a channel. */
export interface ChannelDepositCall {
  to: Addr;
  data: Addr;
  feesCacheId: string;
  callId: string;
}

/** One shielded note. */
export interface NoteRef {
  readonly nullifier: Addr;
  readonly amount: bigint;
  readonly spendable: boolean;
}

/** Result of a built (not yet mined) unshield: the Transaction struct + notes it spent. */
export interface BuildUnshieldResult {
  readonly transaction: unknown;
  readonly notesSpent: readonly NoteRef[];
}

/**
 * Result of a real `buildDeposit` build (held==0 and held>0 both land here) — the real adapter's
 * ONLY way to hand back a deposit-shaped `Transaction`/`transactOwned Transaction` pair, since a
 * plain `buildUnshield` cannot express a contract-owned, stays-shielded output (Ruling 6's SDK gap,
 * see `sdk-adapter.ts`'s module doc comment). Optional on `ShieldedSdkPort` so the test/gate `FakePort`
 * (which has no funds to spend) keeps working unmodified via `ClientWalletImpl`'s fallback path.
 */
export interface DepositNoteBuildResult {
  /** The plain `transact()` Transaction producing the deposit's contract-owned output. */
  readonly transaction: unknown;
  /** The `transactOwned()` Transaction merging the prior channel note with this deposit (held>0 only). */
  readonly mergeTransaction?: unknown;
  readonly notesSpent: readonly NoteRef[];
  readonly depositRandom: bigint;
  readonly mergedRandom: bigint;
}

/**
 * Port over a shielded SDK (instance: `sync`, `balances`, `planTransfer`,
 * `prove`, `transactionToTuple`). Implementations wrap the unmodified SDK
 * boundary (AC-002); tests and the `--verify-wallet` gate inject a fake port.
 */
export interface ShieldedSdkPort {
  readonly address: string;
  sync(): Promise<void>;
  notes(): Promise<readonly NoteRef[]>;
  shield(signer: Signer, amount: bigint): Promise<Addr>;
  buildUnshield(p: {
    amount: bigint;
    recipient: Addr;
    adaptContract: Addr;
    adaptParams: Addr;
    fee: bigint;
  }): Promise<BuildUnshieldResult>;
  /**
   * Real channel-deposit construction (held==0 plain-transact + held>0 transactOwned merge) — see
   * `DepositNoteBuildResult`. Optional: a fake/no-funds port omits it and `ClientWalletImpl` falls
   * back to its pre-existing `buildUnshield`-based construction.
   */
  buildDeposit?(p: {
    channelId: Addr;
    expectedHeld: bigint;
    amount: bigint;
    adaptContract: Addr;
    adaptParams: Addr;
  }): Promise<DepositNoteBuildResult>;
  close(): Promise<void>;
}

export interface ClientWallet {
  readonly shieldedAddress: string;
  sync(): Promise<void>;
  usdcBalance(): Promise<{ spendable: bigint; pending: bigint }>;
  shield(signer: Signer, amount: bigint): Promise<Addr>;
  buildChannelDeposit(p: {
    channelId: Addr;
    expectedHeld: bigint;
    amount: bigint;
    quote: RelayerFeeQuote;
  }): Promise<ChannelDepositCall>;
  /**
   * Builds a live PrivacyPool unshield transaction targeting a plain
   * recipient (a MetaLeX-derived clean engagement address, not a channel
   * adjudicator) — the `fund-from-pool` half of AC-038: the daemon's
   * `POST /metalex/fund-from-pool` only ever accepts a target this wallet
   * actually unshielded into, never a channel deposit's own `adaptContract`
   * framing.
   */
  unshieldToCleanAddress(p: {
    amount: bigint;
    cleanAddress: Addr;
    fee?: bigint;
  }): Promise<BuildUnshieldResult>;
  /**
   * Builds the `gaslessShield` return calldata (AC-038's outbound half):
   * signs an `ArmadaGaslessShield` v1 `ShieldIntent` plus an EIP-2612
   * `Permit` over the SAME USDC token this wallet's `config.armada.usdc`
   * names, and ABI-encodes both into `GaslessShieldWrapper.gaslessShield`
   * calldata (`0x6e53fbcb`) — the relayer broadcasts this through
   * `POST /relay` exactly like any other allow-listed hub target, never a
   * second submission path.
   */
  gaslessShieldReturn(
    p: GaslessShieldReturnParams,
  ): Promise<GaslessShieldReturnResult>;
  release(callId: string): Promise<void>;
  close(): Promise<void>;
}

/** Parameters for `ClientWallet.gaslessShieldReturn` — see its doc comment. */
export interface GaslessShieldReturnParams {
  readonly signer: Signer;
  readonly chainId: number;
  /** The `GaslessShieldWrapper`/`PrivacyPool` target — `ShieldIntent`'s EIP-712 verifying contract. */
  readonly pool: Addr;
  /** The note commitment being (re)shielded. */
  readonly commitment: Addr;
  readonly amount: bigint;
  readonly nonce: bigint;
  readonly deadline: bigint;
  readonly permitSpender: Addr;
  readonly permitValue: bigint;
  readonly permitNonce: bigint;
  readonly permitDeadline: bigint;
  /** The permitted ERC-20 token's own `name()`/`version()` — EIP-2612's domain is keyed by these, never `ArmadaGaslessShield`'s. */
  readonly permitTokenName: string;
  readonly permitTokenVersion: string;
}

/** Result of `ClientWallet.gaslessShieldReturn` — see its doc comment. */
export interface GaslessShieldReturnResult {
  readonly to: Addr;
  readonly data: Addr;
  readonly shieldIntentDigest: Addr;
  readonly permitDigest: Addr;
}

export interface OpenWalletOptions {
  /** Inject a `ShieldedSdkPort` (the gate and tests pass a fake port). */
  port?: ShieldedSdkPort;
  /** Data directory for per-role storage; defaults to `<cwd>/data`. */
  dataDir?: string;
}
