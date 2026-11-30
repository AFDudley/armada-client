// Formatted USDC balances. USDC carries 6 decimals on-chain; `UsdcMicros` is
// the base-unit newtype (never a bare `number` — a balance large enough to
// lose precision in a float must never silently round).

/** USDC base units (1 USDC = 1_000_000 `UsdcMicros`). Always non-negative. */
export type UsdcMicros = bigint & { readonly __brand: "UsdcMicros" };

const MICROS_PER_USDC = 1_000_000n;

/** Constructs a `UsdcMicros` from a non-negative base-unit integer; throws on a negative value. */
export function usdcMicros(value: bigint): UsdcMicros {
  if (value < 0n) {
    throw new RangeError("UsdcMicros must be non-negative");
  }
  return value as UsdcMicros;
}

/**
 * Formats `amount` as a fixed 6-decimal USDC display string with thousands
 * separators on the integer part, e.g. `usdcMicros(1_234_560_000n)` ->
 * `"1,234.56"`. Trailing zero fractional digits beyond the first two are
 * dropped unless `options.fullPrecision` is set.
 */
export function formatUsdcBalance(
  amount: UsdcMicros,
  options: { readonly fullPrecision?: boolean } = {},
): string {
  if (options.fullPrecision) {
    const whole = amount / MICROS_PER_USDC;
    const frac = amount % MICROS_PER_USDC;
    return `${whole.toLocaleString("en-US")}.${frac.toString().padStart(6, "0")}`;
  }
  // Round to 2 decimals using integer arithmetic only (never a float on the
  // base-unit value): round micros to the nearest 10_000 (hundredths of a
  // USDC), carrying into the whole part on overflow.
  const centiUnit = 10_000n;
  const roundedCenti = (amount + centiUnit / 2n) / centiUnit;
  const whole = roundedCenti / 100n;
  const centi = roundedCenti % 100n;
  return `${whole.toLocaleString("en-US")}.${centi.toString().padStart(2, "0")}`;
}
