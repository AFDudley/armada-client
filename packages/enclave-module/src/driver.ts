// Explicit in-memory AES-256-GCM driver for Node 18 contract tests.
// It is the thin shell over node:crypto: real, hermetic (no mocks in the
// e2e path). It simulates the hardware KEK wrap/unwrap and the GrapheneOS
// attestation report a co-signer checks.

import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import type { GrapheneAttestation, NativeEnclaveDriver } from "./types.js";

/**
 * An in-memory AES-256-GCM driver. `aes-256-gcm` with a 32-byte master key
 * stands in for the Titan M2 StrongBox KEK; a 12-byte nonce + 16-byte GCM
 * tag round-trips the blob.
 */
export class InMemoryDriver implements NativeEnclaveDriver {
  readonly attestation: GrapheneAttestation;
  private readonly aesKey: Uint8Array;
  private readonly handleId: string;
  private destroyed = false;

  constructor(options?: { attestation?: GrapheneAttestation; handleId?: string }) {
    this.aesKey = new Uint8Array(randomBytes(32)); // 32-byte master key (simulated KEK)
    this.handleId = options?.handleId ?? "in-memory-kek";
    this.attestation =
      options?.attestation ?? {
        keyId: this.handleId,
        attested: true,
        deviceLocked: true,
        verifiedBootState: "SELF_SIGNED",
        verifiedBootKeySha256: "sha256-verified-boot-key",
        apkDigest: "sha256-apk-digest",
      };
  }

  async wrap(plaintext: Uint8Array): Promise<Uint8Array> {
    const nonce = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", this.aesKey, nonce);
    const enc = cipher.update(plaintext);
    cipher.final();
    const tag = cipher.getAuthTag();
    const out = new Uint8Array(12 + enc.length + 16);
    out.set(nonce, 0);
    out.set(enc, 12);
    out.set(tag, 12 + enc.length);
    return out;
  }

  async unwrap(blob: Uint8Array): Promise<Uint8Array> {
    const nonce = blob.slice(0, 12);
    const enc = blob.slice(12, blob.length - 16);
    const tag = blob.slice(blob.length - 16);
    const decipher = createDecipheriv("aes-256-gcm", this.aesKey, nonce);
    decipher.setAuthTag(tag);
    const pt = decipher.update(enc);
    decipher.final();
    return pt;
  }

  async destroyKey(handleId: string): Promise<void> {
    if (handleId !== this.handleId) return;
    this.destroyed = true;
  }

  async getAttestation(): Promise<GrapheneAttestation> {
    return { ...this.attestation };
  }

  /** The in-memory driver reports `ok` when the KEK is alive (not wiped). */
  get live(): boolean {
    return !this.destroyed;
  }
}

/** Factory returning a fresh in-memory driver for hermetic tests. */
export function makeInMemoryDriver(options?: { attestation?: GrapheneAttestation; handleId?: string }): NativeEnclaveDriver {
  return new InMemoryDriver(options);
}
