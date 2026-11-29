// EnclaveKeyWrapAdapter — implements the custody `EnclaveKeyWrapPort` over a
// `NativeEnclaveDriver`. Fails closed on auth cancel/error (AC-014), and a
// complete `destroyKey` wipe invalidates subsequent unwraps (AC-016).
//
// The adapter is the imperative shell: it moves bytes between the native
// driver and the typed port, and throws the custody-typed errors the
// downstream judge branches on. No logic beyond the port contract.

import {
  type EnclaveKeyWrapPort,
  CustodyAuthError,
  CustodyWipedError,
} from "../../custody/dist/index.js";
import type { NativeEnclaveDriver } from "./types.js";

/**
 * Adapters a port over a driver: `wrap`/`unwrap`/`destroyKey` on the port
 * delegate to the driver, and failures map to the typed custody errors
 * the judge branches on.
 */
export class EnclaveKeyWrapAdapter implements EnclaveKeyWrapPort {
  private readonly driver: NativeEnclaveDriver;
  private readonly handleId: string;
  private destroyed = false;

  constructor(driver: NativeEnclaveDriver, handleId?: string) {
    this.driver = driver;
    this.handleId = handleId ?? "enclave-kek";
  }

  /** Wrap a 32-byte plaintext (AC-015). Fails closed on auth failure (AC-014). */
  async wrap(plaintext: Uint8Array): Promise<Uint8Array> {
    try {
      return await this.driver.wrap(plaintext);
    } catch (err) {
      throw new CustodyAuthError("enclave KEK wrap auth failed (AC-014)", err);
    }
  }

  /** Unwrap a wrapped blob. A complete `destroyKey` wipe invalidates this (AC-016). */
  async unwrap(blob: Uint8Array): Promise<Uint8Array> {
    if (this.destroyed) {
      throw new CustodyWipedError("enclave KEK wiped; subsequent unwrap invalid (AC-016)");
    }
    try {
      return await this.driver.unwrap(blob);
    } catch (err) {
      throw new CustodyAuthError("enclave KEK unwrap auth failed (AC-014)", err);
    }
  }

  /** Erase the KEK handle; subsequent `unwrap` throws (AC-016). */
  async destroyKey(handleId: string): Promise<void> {
    // Wipe the adapter's own KEK when the caller names it (or leaves it
    // blank); other handles leave this adapter untouched (fail-closed).
    if (handleId !== this.handleId && handleId !== "") return;
    this.destroyed = true;
    await this.driver.destroyKey(handleId || this.handleId);
  }
}
