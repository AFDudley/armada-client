// AES-256-GCM encrypted-backup parity (AC-019, AC-020): the mobile consumer
// app delegates entirely to `packages/core`'s `backup.ts`, which is the
// single place the key-derivation and AEAD envelope format are stated. This
// file holds zero cryptographic logic of its own — it exists only to name
// the mobile-facing entrypoints, so the envelope `apps/consumer` writes is
// byte-for-byte the same one `apps/web` (`armada-interface`) and
// `apps/institutional` read.

import {
  decryptBackup,
  encryptBackup,
  type BackupBlob,
  type BackupPayload,
  type EncryptBackupOptions,
} from "../../../packages/core/dist/index.js";

export type { BackupBlob, BackupPayload, EncryptBackupOptions };

/** Encrypts a mobile backup envelope — byte-for-byte compatible with `apps/web` and `armada-interface` (AC-019, AC-020). */
export function createMobileBackup(
  payload: BackupPayload,
  passphrase: string,
  options?: EncryptBackupOptions,
): BackupBlob {
  return encryptBackup(payload, passphrase, options);
}

/** Restores a mobile backup envelope; fails closed (throws `BackupError`) on a wrong passphrase or tampered ciphertext. */
export function restoreMobileBackup(blob: BackupBlob, passphrase: string): BackupPayload {
  return decryptBackup(blob, passphrase);
}
