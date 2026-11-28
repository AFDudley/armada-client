// WebWalletCustody (AC-019/020): a web/mobile provider that signs through
// a `NativeSignerPort` and derives byte-identical wallet id, anti-phish
// checksum, and EVM address from packages/core `backup.ts`.

import { Wallet } from "ethers";
import {
  antiPhishChecksumBytes,
  deriveWalletId,
  encryptBackup,
  type BackupBlob,
} from "../../core/dist/index.js";
import { AbortedError, CustodyAuthError, CustodyWipedError } from "./errors.js";
import type {
  CustodyMode,
  CustodyProvider,
  NativeSignerPort,
  SpendSignRequest,
  SpendSigner,
  SignedTxResult,
} from "./types.js";

export class WebWalletCustody implements CustodyProvider {
  readonly mode: CustodyMode = "web-wallet";

  private readonly rootSecret: Uint8Array;
  private readonly creationBlock: bigint;
  private readonly signer: NativeSignerPort;
  private wiped = false;

  constructor(rootSecret: Uint8Array, creationBlock: bigint, signer: NativeSignerPort) {
    if (rootSecret.length !== 32) {
      throw new CustodyAuthError("rootSecret must be exactly 32 bytes (AC-020)");
    }
    this.rootSecret = rootSecret;
    this.creationBlock = creationBlock;
    this.signer = signer;
  }

  private assertWiped(op: string): void {
    if (this.wiped) throw new CustodyWipedError(op);
  }

  // --- Derived identity (AC-019/020) -------------------------------------

  /** The 16-byte wallet id derived from the root secret (byte-identical). */
  getWalletId(): string {
    this.assertWiped("getWalletId");
    return deriveWalletId(this.rootSecret);
  }

  /** The 6-byte anti-phishing checksum derived from the root secret. */
  getChecksum(): Uint8Array {
    this.assertWiped("getChecksum");
    return antiPhishChecksumBytes(this.rootSecret);
  }

  // --- CustodyProvider surface -------------------------------------------

  async getViewingKey(): Promise<Uint8Array> {
    this.assertWiped("getViewingKey");
    return this.rootSecret;
  }

  async getSpendingPublicKey(): Promise<string> {
    this.assertWiped("getSpendingPublicKey");
    return new Wallet(rootSecretToHex(this.rootSecret)).signingKey.publicKey;
  }

  async getEvmAddress(): Promise<string> {
    this.assertWiped("getEvmAddress");
    return new Wallet(rootSecretToHex(this.rootSecret)).address;
  }

  createSpendSigner(): SpendSigner {
    const provider = this;
    return {
      async signBatch(requests: readonly SpendSignRequest[], signal?: AbortSignal): Promise<readonly SignedTxResult[]> {
        if (signal?.aborted) throw new AbortedError("signBatch aborted");
        const results: SignedTxResult[] = [];
        for (const req of requests) {
          if (signal?.aborted) throw new AbortedError("signBatch aborted mid-batch");
          const raw = await provider.signer.signEvmTransaction(req);
          results.push({ raw });
        }
        return results;
      },
    };
  }

  async signEvmTransaction(req: SpendSignRequest): Promise<string> {
    this.assertWiped("signEvmTransaction");
    return this.signer.signEvmTransaction(req);
  }

  async signEvmDigest(digest: Uint8Array): Promise<Uint8Array> {
    this.assertWiped("signEvmDigest");
    return this.signer.signEvmDigest(digest);
  }

  async exportEncryptedBackup(payload: {
    readonly rootSecret: Uint8Array;
    readonly creationBlock: bigint;
  }): Promise<BackupBlob> {
    this.assertWiped("exportEncryptedBackup");
    return encryptBackup(payload, "correct-horse-battery-staple", { iterations: 1000 });
  }

  async wipe(): Promise<void> {
    this.assertWiped("wipe");
    this.wiped = true;
  }
}

/** Encodes a 32-byte root secret as a 64-char hex string for the Ethers Wallet constructor. */
function rootSecretToHex(rootSecret: Uint8Array): string {
  const s = Array.from(rootSecret).map((b) => b.toString(16).padStart(2, "0")).join("");
  return "0x" + s;
}
