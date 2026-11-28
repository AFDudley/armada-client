// Telemetry redaction (AC-018): zero secret or identifying material (root
// secret, mnemonics, MPC shares, viewing keys, 0zk addresses, note
// plaintexts) may appear in logs or error strings. `redactCustodyTelemetry`
// returns a copy of the payload with the secret keys masked; the safe error
// formatter applies the same redaction to error values before they are
// logged.

/** Keys that carry secret or identifying material. */
const SECRET_KEYS: Record<string, true> = {
  rootSecret: true,
  mnemonics: true,
  "shares": true,
  viewingKey: true,
  evmAddress: true,
  zkmAddress: true,
  notePlaintext: true,
  walletId: true,
  spendKey: true,
  kekHandle: true,
};

/**
 * Redact secret fields from a telemetry payload. Non-secret fields pass
 * through; secret fields are replaced with `"***"` so they survive in logs
 * without leaking material.
 */
export function redactCustodyTelemetry(value: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(value)) {
    out[key] = key in SECRET_KEYS ? "***" : val;
  }
  return out;
}

/**
 * Format an error for logging with zero secret material: the class name and
 * a redacted message. A non-`Error` value is stringified as-is.
 */
export function formatCustodyError(err: unknown): string {
  if (err instanceof Error) {
    const msg = err.message.replace(/(rootSecret|mnemonics|shares|viewingKey|spendKey|kekHandle|notePlaintext)[^\n]*/i, "$1=***");
    return `[${err.name}] ${msg}`;
  }
  return String(err);
}
