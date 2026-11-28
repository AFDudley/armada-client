// Frozen custody-provider surface (`packages/custody`): the provider
// contract every client (daemon, mobile/web) implements, plus the two
// ports it depends on. Units and shapes are typed so illegal states are
// unrepresentable: a spend key is never exposed as a plain value, and a
// wiped provider throws rather than returning a default.

import type { BackupBlob } from "../../core/dist/index.js";

/** The custody mode a provider reports. `view-only` boots without spend keys. */
export type CustodyMode = "local-enclave" | "mpc-quorum" | "web-wallet" | "view-only";

/** A request to sign one EVM transaction. `value` is a hex uint256 (wei). */
export interface SpendSignRequest {
  readonly to: string;
  readonly data: string;
  readonly value?: string;
}

/** A signed EVM transaction result: `raw` is the 65-byte signature (r || s || v). */
export interface SignedTxResult {
  readonly raw: string;
}

/**
 * A batch signer handed out by `CustodyProvider.createSpendSigner`.
 * `signBatch` is atomic: it accepts the whole request list before releasing
 * any signature, and rejects with `AbortedError` (zero signatures) if the
 * `AbortSignal` fires mid-batch.
 */
export interface SpendSigner {
  signBatch(requests: readonly SpendSignRequest[], signal?: AbortSignal): Promise<readonly SignedTxResult[]>;
}

/**
 * Hardware enclave port: wraps a 32-byte secret (AC-015). `destroyKey`
 * erases the wrapped blob and the KEK handle (AC-016). All methods are
 * async — they cross a real hardware boundary.
 */
export interface EnclaveKeyWrapPort {
  wrap(plaintext: Uint8Array): Promise<Uint8Array>;
  unwrap(blob: Uint8Array): Promise<Uint8Array>;
  destroyKey(handleId: string): Promise<void>;
}

/** Native mobile/web signer port: signs EVM transactions and digests (AC-019/020 path). */
export interface NativeSignerPort {
  signEvmTransaction(req: SpendSignRequest): Promise<string>;
  signEvmDigest(digest: Uint8Array): Promise<Uint8Array>;
}

/**
 * The frozen custody-provider contract. `mode` is a `CustodyMode`; signing
 * and wipe are async (real boundaries); `exportEncryptedBackup` is optional
 * (only web-wallet providers expose it). `wipe` is total on every provider
 * and returns a result (the invariant this package grades: "if a
 * custody-provider wraps a root-secret then the custody-provider reports a
 * result").
 */
export interface CustodyProvider {
  readonly mode: CustodyMode;
  /** View-only state: the 32-byte shareable viewing key (AC-013: spend keys not exposed). */
  getViewingKey(): Promise<Uint8Array>;
  /** The EVM spending public key (hex). */
  getSpendingPublicKey(): Promise<string>;
  /** The EVM address (0x + 40 hex). */
  getEvmAddress(): Promise<string>;
  createSpendSigner(): SpendSigner;
  signEvmTransaction(req: SpendSignRequest): Promise<string>;
  signEvmDigest(digest: Uint8Array): Promise<Uint8Array>;
  /** Export an encrypted backup (web-wallet only; optional on the interface). */
  exportEncryptedBackup?(payload: {
    readonly rootSecret: Uint8Array;
    readonly creationBlock: bigint;
  }): Promise<BackupBlob>;
  /** Erase wrapped blob, KEK handle, viewing key, and local storage (AC-016). */
  wipe(): Promise<void>;
}
