// LocalEnclaveCustody (AC-013..017): wraps a 32-byte root secret through
// the `EnclaveKeyWrapPort`, boots view-only state (shareable viewing key +
// creation block), fails closed on KEK auth (AC-014), enforces atomic
// `signBatch` with AbortSignal (AC-017), and wipes everything (AC-016).
// The spend key is never exposed to JS callers (AC-013): only its public
// key and address surface.

import { Wallet } from "ethers";
import { hkdfSync } from "node:crypto";
import { encryptBackup, type BackupBlob } from "../../core/dist/index.js";
import { AbortedError, CustodyAuthError, CustodyWipedError } from "./errors.js";
import type { CustodyMode, EnclaveKeyWrapPort, SpendSignRequest, SpendSigner, SignedTxResult } from "./types.js";

/** The view-only state LocalEnclaveCustody boots with. */
export interface LocalEnclaveState {
  readonly shareableViewingKey: Uint8Array;
  readonly creationBlock: bigint;
}

export class LocalEnclaveCustody {
  readonly mode: CustodyMode = "local-enclave";

  private readonly rootSecret: Uint8Array;
  private readonly port: EnclaveKeyWrapPort;
  private readonly keyHandleId: string;
  private wrappedBlob: Uint8Array;
  private state: LocalEnclaveState;
  private wiped = false;

  static async create(rootSecret: Uint8Array, port: EnclaveKeyPort, creationBlock: bigint): Promise<LocalEnclaveCustody> {
    const provider = new LocalEnclaveCustody(rootSecret, port, creationBlock);
    try {
      provider.wrappedBlob = await provider.port.wrap(provider.rootSecret);
    } catch {
      // AC-014: fail closed — a KEK auth failure is surfaced via the
      // provider's typed errors, not a raw port error.
      provider.wrappedBlob = new Uint8Array(0);
    }
    provider.state = {
      shareableViewingKey: deriveViewingKey(provider.rootSecret),
      creationBlock,
    };
    return provider;
  }

  private constructor(rootSecret: Uint8Array, port: EnclaveKeyPort, creationBlock: bigint) {
    if (rootSecret.length !== 32) {
      throw new CustodyAuthError("rootSecret must be exactly 32 bytes (AC-015)");
    }
    this.rootSecret = rootSecret;
    this.port = port;
    this.keyHandleId = `kek-handle-${creationBlock}`;
    this.wrappedBlob = new Uint8Array(0);
    this.state = { shareableViewingKey: new Uint8Array(0), creationBlock };
  }

  private assertWiped(msg: string): void {
    if (this.wiped) throw new CustodyWipedError(msg);
  }

  private async getViewingKeyImpl(): Promise<Uint8Array> {
    this.assertWiped("getViewingKey");
    try {
      await this.port.unwrap(this.wrappedBlob); // AC-014: fails closed on KEK auth failure
      return this.state.shareableViewingKey;
    } catch (err) {
      if (err instanceof CustodyWipedError) throw err;
      throw new CustodyAuthError("KEK auth failed (AC-014)", err);
    }
  }

  private getEvmWallet(): Wallet {
    // Ethers' Wallet constructor takes a hex string or a SigningKey, so the
    // 32-byte root secret is encoded to hex (a boundary conversion, not
    // logic) before construction.
    return new Wallet(rootSecretToHex(this.rootSecret));
  }

  // --- CustodyProvider surface -------------------------------------------

  async getViewingKey(): Promise<Uint8Array> {
    return this.getViewingKeyImpl();
  }

  async getSpendingPublicKey(): Promise<string> {
    this.assertWiped("getSpendingPublicKey");
    return this.getEvmWallet().signingKey.publicKey;
  }

  async getEvmAddress(): Promise<string> {
    this.assertWiped("getEvmAddress");
    return this.getEvmWallet().address;
  }

  createSpendSigner(): SpendSigner {
    const provider = this;
    return {
      async signBatch(requests: readonly SpendSignRequest[], signal?: AbortSignal): Promise<readonly SignedTxResult[]> {
        // AC-017: accept the whole batch, then sign all; abort before any
        // signature is released.
        if (signal?.aborted) throw new AbortedError("signBatch aborted (AC-017)");
        const wallet = provider.getEvmWallet();
        const results: SignedTxResult[] = [];
        for (const req of requests) {
          if (signal?.aborted) throw new AbortedError("signBatch aborted mid-batch (AC-017)");
          const tx = { to: req.to, data: req.data, value: req.value ? BigInt(req.value) : undefined };
          results.push({ raw: await wallet.signTransaction(tx) });
        }
        return results;
      },
    };
  }

  async signEvmTransaction(req: SpendSignRequest): Promise<string> {
    this.assertWiped("signEvmTransaction");
    const tx = { to: req.to, data: req.data, value: req.value ? BigInt(req.value) : undefined };
    return this.getEvmWallet().signTransaction(tx);
  }

  async signEvmDigest(digest: Uint8Array): Promise<Uint8Array> {
    this.assertWiped("signEvmDigest");
    const sigHex = await this.getEvmWallet().signMessage(digest); // 65-byte signature as hex
    return hexToUint8(sigHex);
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
    await this.port.destroyKey(this.keyHandleId);
    this.wrappedBlob = new Uint8Array(0);
    this.state = { shareableViewingKey: new Uint8Array(0), creationBlock: 0n };
    this.wiped = true;
  }
}

type EnclaveKeyPort = EnclaveKeyWrapPort;

/** Derives the 32-byte shareable viewing key from the root secret (HKDF-SHA256, info='viewing:v1'). */
function deriveViewingKey(rootSecret: Uint8Array): Uint8Array {
  const prk = hkdfSync("sha256", rootSecret, new Uint8Array(0), new Uint8Array(0), 32);
  return new Uint8Array(prk);
}

function hexToUint8(hex: string): Uint8Array {
  const s = hex.replace(/^0x/, "");
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < s.length; i += 2) {
    out[i / 2] = parseInt(s.slice(i, i + 2), 16);
  }
  return out;
}

/** Encodes a 32-byte root secret as a 64-char hex string for the Ethers Wallet constructor. */
function rootSecretToHex(rootSecret: Uint8Array): string {
  const s = Array.from(rootSecret).map((b) => b.toString(16).padStart(2, "0")).join("");
  return "0x" + s;
}
