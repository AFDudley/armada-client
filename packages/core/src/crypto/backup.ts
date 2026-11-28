// armada-interface backup interoperability (`AC-019`, `AC-020`): exact
// key-derivation and AES-256-GCM envelope format compatible with
// `armada-interface/src/lib/crypto/kdf.ts`, implemented with Node 18
// `node:crypto` only — zero external dependencies.
//
// Typed domain model: `BackupPayload` carries every invariant a consumer
// needs (a 32-byte root secret, a uint64 creation block); illegal envelope
// shapes (wrong payload length, out-of-range iteration count, wrong
// nonce/tag length) are refused at the boundary (`encryptBackup`/
// `decryptBackup`), never left for a caller to re-check.

import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  hkdfSync,
  pbkdf2Sync,
  randomBytes,
} from "node:crypto";

// --- Typed domain model -----------------------------------------------------

/** A 65-byte secp256k1 signature (r || s || v) used as HKDF input key material. */
export type RootSecretSignature = Uint8Array;

export type BackupVersion = "armada-backup-v1" | "armada-backup-v2";

/** The decrypted backup contents: root secret plus the block the wallet was created at. */
export interface BackupPayload {
  /** 32 bytes. */
  readonly rootSecret: Uint8Array;
  /** uint64; always `0n` for `armada-backup-v1` (the field did not exist in that format). */
  readonly creationBlock: bigint;
}

/** An encrypted backup envelope: AES-256-GCM over a `BackupPayload`, keyed by PBKDF2(passphrase, salt). */
export interface BackupBlob {
  readonly version: BackupVersion;
  readonly salt: Uint8Array;
  readonly iterations: number;
  /** 12 bytes. */
  readonly nonce: Uint8Array;
  readonly ciphertext: Uint8Array;
  /** 16 bytes. */
  readonly tag: Uint8Array;
}

/** Thrown on any backup derivation/encode/decode failure — including a failed-closed decrypt. */
export class BackupError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BackupError";
  }
}

// --- Constants ---------------------------------------------------------------

const ROOT_SECRET_SIG_LEN = 65;
const ROOT_SECRET_LEN = 32;
const WALLET_ID_LEN = 16;
const CHECKSUM_LEN = 6;
const NONCE_LEN = 12;
const TAG_LEN = 16;
const SALT_LEN = 16;
const V1_PAYLOAD_LEN = 32;
const V2_PAYLOAD_LEN = 40;
const ENTROPY_FLOOR_BITS = 64;
const AES_KEY_LEN = 32;
const HMAC_SHA256_LEN = 32;

export const DEFAULT_PBKDF2_ITERATIONS = 600_000;
export const PBKDF2_ITERATIONS_MAX = 10_000_000;

const ROOT_SECRET_SALT = Buffer.from("armada-v1", "utf8");
const ROOT_SECRET_INFO = Buffer.from("root", "utf8");
const WALLET_ID_INFO = Buffer.from("armada-wallet-id:v1", "utf8");
const CHECKSUM_SUFFIX = Buffer.from("armada-check", "utf8");

// --- Derivation ---------------------------------------------------------------

/** Derives the 32-byte root secret from a 65-byte signature via HKDF-SHA-256 (salt='armada-v1', info='root'). */
export function deriveRootSecret(signature: RootSecretSignature): Uint8Array {
  if (signature.length !== ROOT_SECRET_SIG_LEN) {
    throw new BackupError(
      `deriveRootSecret: signature must be ${ROOT_SECRET_SIG_LEN} bytes, got ${signature.length}`,
    );
  }
  const okm = hkdfSync("sha256", signature, ROOT_SECRET_SALT, ROOT_SECRET_INFO, ROOT_SECRET_LEN);
  return new Uint8Array(okm);
}

/** RFC 5869 HKDF-Expand only: `prk` is used directly as the pseudorandom key (no Extract step). */
function hkdfExpand(prk: Uint8Array, info: Uint8Array, length: number): Uint8Array {
  const blocks = Math.ceil(length / HMAC_SHA256_LEN);
  if (blocks > 255) {
    throw new BackupError("hkdfExpand: requested length too long for a single HKDF-Expand");
  }
  let previous: Uint8Array = Buffer.alloc(0);
  const out: Uint8Array[] = [];
  for (let i = 1; i <= blocks; i++) {
    const hmac = createHmac("sha256", prk);
    hmac.update(previous);
    hmac.update(info);
    hmac.update(Uint8Array.of(i));
    previous = hmac.digest();
    out.push(previous);
  }
  return new Uint8Array(Buffer.concat(out).subarray(0, length));
}

/** Derives a 16-byte wallet id (hex) from the root secret via HKDF-Expand only (info='armada-wallet-id:v1'). */
export function deriveWalletId(rootSecret: Uint8Array): string {
  const expanded = hkdfExpand(rootSecret, WALLET_ID_INFO, WALLET_ID_LEN);
  return Buffer.from(expanded).toString("hex");
}

/** First 6 bytes of SHA-256(rootSecret || 'armada-check') — an anti-phishing display checksum. */
export function antiPhishChecksumBytes(rootSecret: Uint8Array): Uint8Array {
  const digest = createHash("sha256")
    .update(Buffer.concat([Buffer.from(rootSecret), CHECKSUM_SUFFIX]))
    .digest();
  return new Uint8Array(digest.subarray(0, CHECKSUM_LEN));
}

/** Formats a 6-byte checksum as `'xxxx xxxx xxxx'` (3 groups of 4 hex chars). */
export function formatChecksumDisplay(checksum: Uint8Array): string {
  if (checksum.length !== CHECKSUM_LEN) {
    throw new BackupError(
      `formatChecksumDisplay: checksum must be ${CHECKSUM_LEN} bytes, got ${checksum.length}`,
    );
  }
  const hex = Buffer.from(checksum).toString("hex");
  return `${hex.slice(0, 4)} ${hex.slice(4, 8)} ${hex.slice(8, 12)}`;
}

/** Throws `BackupError` unless `secret` carries at least a 2^64 keyspace (>= 8 bytes). */
export function assertEntropyFloor(secret: Uint8Array): void {
  const bits = secret.length * 8;
  if (bits < ENTROPY_FLOOR_BITS) {
    throw new BackupError(
      `assertEntropyFloor: secret has ${bits} bits of keyspace, need >= ${ENTROPY_FLOOR_BITS} (2^64)`,
    );
  }
}

// --- Encrypted backup envelope ------------------------------------------------

export interface EncryptBackupOptions {
  /** Test-only override of the PBKDF2 iteration count; still capped at `PBKDF2_ITERATIONS_MAX`. */
  readonly iterations?: number;
}

function assertIterationsInRange(iterations: number): void {
  if (!Number.isInteger(iterations) || iterations < 1 || iterations > PBKDF2_ITERATIONS_MAX) {
    throw new BackupError(
      `PBKDF2 iteration count out of range: ${iterations} (max ${PBKDF2_ITERATIONS_MAX})`,
    );
  }
}

function encodeUint64BE(value: bigint): Buffer {
  if (value < 0n || value > 0xffffffffffffffffn) {
    throw new BackupError(`creationBlock out of uint64 range: ${value}`);
  }
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(value);
  return buf;
}

/**
 * Encrypts `payload` as an `armada-backup-v2` envelope: AES-256-GCM over
 * `[32B rootSecret | 8B uint64-BE creationBlock]`, keyed by
 * `PBKDF2-SHA-256(passphrase, salt, iterations)`. `armada-backup-v1` is
 * read-only (see `decryptBackup`) — this function never produces it.
 */
export function encryptBackup(
  payload: BackupPayload,
  passphrase: string,
  options: EncryptBackupOptions = {},
): BackupBlob {
  if (payload.rootSecret.length !== ROOT_SECRET_LEN) {
    throw new BackupError(
      `encryptBackup: rootSecret must be ${ROOT_SECRET_LEN} bytes, got ${payload.rootSecret.length}`,
    );
  }
  const iterations = options.iterations ?? DEFAULT_PBKDF2_ITERATIONS;
  assertIterationsInRange(iterations);

  const plaintext = Buffer.concat([
    Buffer.from(payload.rootSecret),
    encodeUint64BE(payload.creationBlock),
  ]);
  const salt = randomBytes(SALT_LEN);
  const nonce = randomBytes(NONCE_LEN);
  const key = pbkdf2Sync(passphrase, salt, iterations, AES_KEY_LEN, "sha256");
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();

  return {
    version: "armada-backup-v2",
    salt: new Uint8Array(salt),
    iterations,
    nonce: new Uint8Array(nonce),
    ciphertext: new Uint8Array(ciphertext),
    tag: new Uint8Array(tag),
  };
}

/**
 * Decrypts `blob`. Fails closed (throws `BackupError`) on a wrong passphrase
 * or any 1-bit ciphertext/tag tamper — AES-256-GCM authentication rejects
 * the forgery before any plaintext is returned. Reads `armada-backup-v1`
 * (32-byte legacy payload, `creationBlock = 0n`) read-only, alongside
 * `armada-backup-v2`.
 */
export function decryptBackup(blob: BackupBlob, passphrase: string): BackupPayload {
  assertIterationsInRange(blob.iterations);
  if (blob.nonce.length !== NONCE_LEN) {
    throw new BackupError(`decryptBackup: nonce must be ${NONCE_LEN} bytes, got ${blob.nonce.length}`);
  }
  if (blob.tag.length !== TAG_LEN) {
    throw new BackupError(`decryptBackup: tag must be ${TAG_LEN} bytes, got ${blob.tag.length}`);
  }

  const key = pbkdf2Sync(passphrase, Buffer.from(blob.salt), blob.iterations, AES_KEY_LEN, "sha256");
  const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(blob.nonce));
  decipher.setAuthTag(Buffer.from(blob.tag));

  let plaintext: Buffer;
  try {
    plaintext = Buffer.concat([decipher.update(Buffer.from(blob.ciphertext)), decipher.final()]);
  } catch {
    throw new BackupError(
      "decryptBackup: authentication failed (wrong passphrase or tampered ciphertext/tag)",
    );
  }

  if (blob.version === "armada-backup-v2") {
    if (plaintext.length !== V2_PAYLOAD_LEN) {
      throw new BackupError(
        `decryptBackup: armada-backup-v2 payload must be ${V2_PAYLOAD_LEN} bytes, got ${plaintext.length}`,
      );
    }
    return {
      rootSecret: new Uint8Array(plaintext.subarray(0, ROOT_SECRET_LEN)),
      creationBlock: Buffer.from(plaintext.subarray(ROOT_SECRET_LEN)).readBigUInt64BE(0),
    };
  }

  if (plaintext.length !== V1_PAYLOAD_LEN) {
    throw new BackupError(
      `decryptBackup: armada-backup-v1 payload must be ${V1_PAYLOAD_LEN} bytes, got ${plaintext.length}`,
    );
  }
  return { rootSecret: new Uint8Array(plaintext), creationBlock: 0n };
}
