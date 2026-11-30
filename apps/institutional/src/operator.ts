// Operator mode (AC-026): proposes spend intents and previews local policy
// against them, holding zero key shares. Every method here delegates to
// `MpcQuorumCustody`'s Operator-safe surface (`proposeSpendIntent` /
// `previewPolicy`) — this file never touches a `PartialSignature` or any
// other signing-shaped value, by construction.

import type {
  MpcQuorumCustody,
  PolicyVerdict,
  SpendIntentContext,
  VerifiedIntent,
} from "../../../packages/custody/dist/index.js";

export interface ProposedSpendIntent {
  readonly digest: Uint8Array;
  readonly intent: VerifiedIntent;
  readonly policyPreview: PolicyVerdict;
}

/**
 * Builds the proposal an Operator broadcasts to the quorum's Hardened
 * Co-Signers: the spend-intent digest (AC-022) plus a local policy preview
 * (AC-023) the Operator can show the requester before any co-signer is
 * asked to act. The Operator device never holds a key share, so this is the
 * entire Operator-side signing-adjacent surface (AC-026).
 */
export function proposeSpendIntent(
  operator: MpcQuorumCustody,
  ctx: SpendIntentContext,
  intent: VerifiedIntent,
): ProposedSpendIntent {
  const { digest } = operator.proposeSpendIntent(ctx);
  const policyPreview = operator.previewPolicy(intent);
  return { digest, intent, policyPreview };
}
