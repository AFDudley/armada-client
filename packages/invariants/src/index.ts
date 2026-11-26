import {
  INVARIANT_IDS,
  INVARIANTS,
  type InvariantId,
  type InvariantRecord,
} from "./invariants_gen.js";

export { INVARIANT_IDS, INVARIANTS, type InvariantId, type InvariantRecord };

export interface RegistryVerification {
  readonly ok: boolean;
  readonly count: number;
  readonly rootId: InvariantId;
}

export function lookupInvariantById(id: InvariantId): InvariantRecord {
  return INVARIANTS[id];
}

export function verifyInvariantRegistry(): RegistryVerification {
  const roots = INVARIANT_IDS.filter((id) => INVARIANTS[id].parent === null);
  if (roots.length !== 1) {
    throw new Error(`Expected exactly 1 root invariant, found ${roots.length}`);
  }
  const seen = new Set<string>(INVARIANT_IDS);
  for (const id of INVARIANT_IDS) {
    const rec = INVARIANTS[id];
    if (rec.parent !== null && !seen.has(rec.parent)) {
      throw new Error(`Missing parent ${rec.parent} for invariant ${id}`);
    }
  }
  return {
    ok: true,
    count: INVARIANT_IDS.length,
    rootId: roots[0],
  };
}

export function isRelayerEnabledByConfig(relayer?: {
  readonly enabled?: boolean;
}): boolean {
  return relayer?.enabled === true;
}

export function reserveNullifierIds(
  reserved: ReadonlySet<string>,
  nullifiers: readonly string[],
): ReadonlySet<string> {
  const next = new Set<string>(reserved);
  for (const nullifier of nullifiers) {
    if (next.has(nullifier)) {
      throw new Error(`Nullifier already reserved: ${nullifier}`);
    }
    next.add(nullifier);
  }
  return next;
}

export function validateStaticFeeSchedule(fees: {
  readonly transfer: string;
  readonly unshield: string;
}): boolean {
  const digits = /^[0-9]+$/;
  return digits.test(fees.transfer) && digits.test(fees.unshield);
}
