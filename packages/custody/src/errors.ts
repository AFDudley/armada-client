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
