import { closeSync, existsSync, openSync, unlinkSync } from "node:fs";
import { join } from "node:path";

/**
 * Per-role exclusive OS file lock (AC-007): a `wx` (O_EXCL) lockfile in the
 * role directory. A second `openWallet` on the same name throws on the
 * existing lockfile; distinct names use distinct directories and open
 * concurrently.
 */

/** Acquire the exclusive lock on `dir`; throws if another role/process holds it. */
export function acquireDirLock(dir: string): void {
  const lockPath = join(dir, "lock");
  // O_EXCL (wx): throws ELOCKED if the file already exists.
  const fd = openSync(lockPath, "wx");
  closeSync(fd);
}

/** Release the lock (delete the lockfile) on wallet close. */
export function releaseDirLock(dir: string): void {
  const lockPath = join(dir, "lock");
  if (existsSync(lockPath)) unlinkSync(lockPath);
}
