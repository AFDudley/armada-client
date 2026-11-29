// @armada-client/enclave-module — native enclave bridge types (AC-014/015/016/025).
//
// Strict-TS ESM. The module wraps a 32-byte secret through a hardware
// enclave (Android StrongBox Titan M2, iOS Secure Enclave) and verifies
// GrapheneOS Titan M2 attestation. Every quantity and verdict is a typed
// value, never a bare string or free-text reason: the downstream judge
// branches on the type, not on prose.

/**
 * A driver moves bytes between the world (native code) and this module's
 * typed model. It is the imperative shell — thin adapters only; the pure
 * logic lives in the functional core (adapter + verifier below).
 *
 * `wrap`/`unwrap` cross the real hardware boundary (async). `destroyKey`
 * erases the KEK handle (AC-016).
 */
export interface NativeEnclaveDriver {
  wrap(plaintext: Uint8Array): Promise<Uint8Array>;
  unwrap(blob: Uint8Array): Promise<Uint8Array>;
  destroyKey(handleId: string): Promise<void>;
  /** Reports the live attestation for the co-signer to check (AC-025). */
  getAttestation(): Promise<GrapheneAttestation>;
}

/** A minimal envelope for a wrapped blob: the 32-byte secret wrapped by the KEK (AC-015). */
export interface EnclaveWrapResult {
  readonly blob: Uint8Array;
}

/**
 * The attestation record a co-signer checks (AC-025). Every field is typed;
 * `keyId`/`attested`/`deviceLocked`/`verifiedBootState`/`apkDigest` are the
 * observations the verifier judges.
 */
export interface GrapheneAttestation {
  readonly keyId: string;
  readonly attested: boolean;
  readonly deviceLocked: boolean;
  readonly verifiedBootState: string;
  readonly verifiedBootKeySha256: string;
  readonly apkDigest: string;
}

/**
 * The pinned policy the verifier checks an attestation against (AC-025).
 * A co-signer supplies this; the verifier asserts the attestation matches
 * the pinned GrapheneOS verified-boot key SHA-256 and pinned APK digest.
 */
export interface GrapheneAttestationPolicy {
  readonly verifiedBootKeySha256: string;
  readonly apkDigest: string;
}

/** The result a co-signer reports after checking an attestation (the goal's invariant). */
export interface AttestationVerificationResult {
  readonly ok: boolean;
  readonly keyId: string;
  readonly reason: "PASS" | "FAIL";
  readonly details: string;
}
