/**
 * Shared relay types. `Addr` is a `0x`-prefixed wire identifier (20-byte
 * address or 32-byte hash on the wire). Function signatures use the `Addr`
 * alias (a type-position template literal type compiles; in function
 * parameter/return positions the `0x` prefix trips the TS 5.9 scanner).
 */

/** A 0x-prefixed address or 32-byte hash (wire type, AC-003/AC-012). */
export type Addr = `0x${string}`;

export { RelayerFeeQuote as FeeSchedule } from "../../wallet/dist/index.js";
