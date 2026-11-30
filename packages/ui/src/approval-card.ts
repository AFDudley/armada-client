// Institutional approval card view-model: what a Hardened Co-Signer sees for
// one pending spend-intent in the approval queue. Carries a truncated digest
// *preview* for on-screen comparison, never the signing key share or any
// other secret material (zero secret logging).

import type { UsdcMicros } from "./balance.js";

export type ApprovalCardStatus = "pending" | "approved" | "rejected";

export interface QuorumProgress {
  readonly collected: number;
  readonly threshold: number;
}

export interface InstitutionalApprovalCard {
  readonly intentId: string;
  readonly destination: string;
  readonly amountMicros: UsdcMicros;
  readonly status: ApprovalCardStatus;
  readonly quorumProgress: QuorumProgress;
  /** First 8 hex chars of the spend-intent digest, for on-screen operator/co-signer comparison. */
  readonly digestPreview: string;
}

/** Builds the card's digest preview from a full 32-byte spend-intent digest. */
export function digestPreviewFromBytes(digest: Uint8Array): string {
  return Array.from(digest.slice(0, 4))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/** Advances a card to `approved`, incrementing the quorum's collected count. */
export function approveCard(card: InstitutionalApprovalCard): InstitutionalApprovalCard {
  if (card.status !== "pending") return card;
  const collected = Math.min(card.quorumProgress.collected + 1, card.quorumProgress.threshold);
  const status: ApprovalCardStatus = collected >= card.quorumProgress.threshold ? "approved" : "pending";
  return { ...card, status, quorumProgress: { ...card.quorumProgress, collected } };
}

/** Marks a card `rejected`; terminal — a rejected card never re-enters `pending`. */
export function rejectCard(card: InstitutionalApprovalCard): InstitutionalApprovalCard {
  if (card.status !== "pending") return card;
  return { ...card, status: "rejected" };
}
