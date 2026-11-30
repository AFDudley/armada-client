// Typed custody errors (AC-014/016/017): each names exactly one failure
// mode. A judge (the merge gate) branches on the class, never on a
// free-text reason — that is the anti-pattern this package removes.

/** Thrown when a KEK auth failure or cancellation fails closed (AC-014). */
export class CustodyAuthError extends Error {
  readonly cause?: unknown;
  constructor(message: string, cause?: unknown) {
    super(message);
    this.cause = cause;
    this.name = "CustodyAuthError";
  }
}

/** Thrown by any subsequent viewing or signing call after `wipe()` (AC-016). */
export class CustodyWipedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CustodyWipedError";
  }
}

/** Thrown when `signBatch` is aborted before releasing any signature (AC-017). */
export class AbortedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AbortedError";
  }
}

/** Thrown when an Operator-role device attempts a spend-signature operation it must never hold key shares for (AC-026). */
export class OperatorRoleViolationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OperatorRoleViolationError";
  }
}

/** Thrown when a Hardened Co-Signer's recomputed spend-intent digest does not match the coordinator's digest (AC-022). */
export class SpendIntentDigestMismatchError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SpendIntentDigestMismatchError";
  }
}

/** Thrown when a verified spend-intent fails a local policy check; `reason` names exactly which bound was violated (AC-023). */
export class PolicyRejectedError extends Error {
  readonly reason: "cap-exceeded" | "token-not-allowed" | "destination-not-allowed" | "quorum-below-minimum";
  constructor(reason: PolicyRejectedError["reason"]) {
    super(`spend-intent rejected by local policy: ${reason}`);
    this.name = "PolicyRejectedError";
    this.reason = reason;
  }
}

/** Thrown when a GrapheneOS Pixel Titan M2 attestation does not match the pinned policy (AC-025). */
export class AttestationRejectedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AttestationRejectedError";
  }
}

/** Thrown when fewer than `threshold` fresh-epoch partial signatures are available to release a signature (AC-021). */
export class QuorumThresholdError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "QuorumThresholdError";
  }
}

/** Thrown when a partial signature carries a share epoch older than the quorum's current epoch — a `quorum_change`-evicted share (AC-027). */
export class StaleShareEpochError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "StaleShareEpochError";
  }
}

/** Thrown when a partial signature comes from a co-signer no longer in the current quorum member set — a `quorum_change`-evicted co-signer (AC-021, AC-027). */
export class EvictedMemberShareError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "EvictedMemberShareError";
  }
}
