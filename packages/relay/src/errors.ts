/**
 * Relayer-v2 error vocabulary, ported without Express. `RelayError` is the
 * single failure type the pipeline emits; the HTTP status map is copied
 * from relayer-v2's `http/errors.ts`.
 */

export type RelayErrorCode =
  | "INVALID_CHAIN"
  | "INVALID_TARGET"
  | "INVALID_DATA"
  | "FEE_TOO_LOW"
  | "FEE_EXPIRED"
  | "FEE_INSUFFICIENT"
  | "GAS_ESTIMATION_FAILED"
  | "DUPLICATE_TX"
  | "RELAYER_BUSY"
  | "SUBMISSION_FAILED"
  | "RATE_LIMITED";

/**
 * The exact status map copied from relayer-v2's `http/errors.ts`. The
 * pipeline's `RelayError` carries the code; a future HTTP layer maps code ->
 * status through this table.
 */
export const HTTP_STATUS_OF: Record<RelayErrorCode, number> = {
  INVALID_CHAIN: 400,
  INVALID_TARGET: 400,
  INVALID_DATA: 400,
  FEE_TOO_LOW: 402,
  FEE_EXPIRED: 402,
  FEE_INSUFFICIENT: 402,
  GAS_ESTIMATION_FAILED: 422,
  DUPLICATE_TX: 409,
  RELAYER_BUSY: 503,
  SUBMISSION_FAILED: 502,
  RATE_LIMITED: 429,
};

import { Addr } from "./types.js";

/** A typed relay failure carrying its code and (for DUPLICATE_TX) the prior txHash. */
export class RelayError extends Error {
  readonly code: RelayErrorCode;
  /** The prior transaction hash, present only for DUPLICATE_TX. */
  readonly priorTxHash?: Addr;

  constructor(code: RelayErrorCode, message: string, priorTxHash?: Addr) {
    super(message);
    this.code = code;
    this.priorTxHash = priorTxHash;
    this.name = "RelayError";
  }

  /** The HTTP status this code maps to (the HTTP layer's concern, AC-012). */
  get status(): number {
    return HTTP_STATUS_OF[this.code];
  }
}
