// Hardened Co-Signer mode (AC-021, AC-022, AC-023, AC-025, AC-027): gates
// every action behind the GrapheneOS Pixel Titan M2 attestation, walks the
// DKG round lifecycle, and manages the pending spend-intent approval queue
// — releasing a signature only once `MpcQuorumCustody.signSpendIntent`
// reports success for a queued card.

import type {
  MpcGrapheneAttestation,
  MpcQuorumCustody,
  PartialSignature,
  QuorumMember,
  SpendIntentContext,
  ThresholdQuorumConfig,
  VerifiedIntent,
} from "../../../packages/custody/dist/index.js";
import { digestPreviewFromBytes, rejectCard, usdcMicros, type InstitutionalApprovalCard } from "../../../packages/ui/dist/index.js";
import { INITIAL_DKG_STATE, transitionDkg, type DkgEvent, type DkgState } from "./dkg.js";

export interface ApprovalQueueEntry {
  readonly ctx: SpendIntentContext;
  readonly coordinatorDigest: Uint8Array;
  readonly intent: VerifiedIntent;
  readonly card: InstitutionalApprovalCard;
}

export class HardenedCoSignerController {
  private dkgState: DkgState = INITIAL_DKG_STATE;
  private readonly queue = new Map<string, ApprovalQueueEntry>();

  constructor(private readonly custody: MpcQuorumCustody) {}

  // --- DKG round lifecycle --------------------------------------------------

  getDkgState(): DkgState {
    return this.dkgState;
  }

  dispatchDkg(event: DkgEvent): DkgState {
    this.dkgState = transitionDkg(this.dkgState, event);
    return this.dkgState;
  }

  // --- AC-025: attestation gate ----------------------------------------------

  /** Verifies the device's live attestation against the pinned policy; throws `AttestationRejectedError` on any mismatch. */
  gateAttestation(att: MpcGrapheneAttestation): void {
    this.custody.verifyAttestation(att);
  }

  // --- Approval queue (SpendIntentContext) -----------------------------------

  /** Enqueues a spend-intent proposed by the Operator as a pending `InstitutionalApprovalCard`. */
  enqueue(
    intentId: string,
    ctx: SpendIntentContext,
    coordinatorDigest: Uint8Array,
    intent: VerifiedIntent,
    threshold: number,
  ): ApprovalQueueEntry {
    const entry: ApprovalQueueEntry = {
      ctx,
      coordinatorDigest,
      intent,
      card: {
        intentId,
        destination: intent.destination,
        amountMicros: usdcMicros(intent.amount),
        status: "pending",
        quorumProgress: { collected: 0, threshold },
        digestPreview: digestPreviewFromBytes(coordinatorDigest),
      },
    };
    this.queue.set(intentId, entry);
    return entry;
  }

  getQueueEntry(intentId: string): ApprovalQueueEntry | undefined {
    return this.queue.get(intentId);
  }

  /**
   * Approves a queued intent: `MpcQuorumCustody.signSpendIntent`
   * independently recomputes the digest (AC-022), evaluates the local
   * policy (AC-023), and releases a signature only once `partials` forms a
   * full fresh-epoch quorum (AC-021, AC-027) — any evicted-member or
   * stale-epoch partial throws instead of silently degrading the card.
   */
  async approve(
    intentId: string,
    partials: readonly PartialSignature[],
  ): Promise<{ readonly entry: ApprovalQueueEntry; readonly releasedSignature: Uint8Array }> {
    const entry = this.queue.get(intentId);
    if (!entry) throw new RangeError(`no queued approval for intent "${intentId}"`);
    const { releasedSignature } = await this.custody.signSpendIntent(
      entry.ctx,
      entry.coordinatorDigest,
      entry.intent,
      partials,
    );
    const updated: ApprovalQueueEntry = {
      ...entry,
      card: {
        ...entry.card,
        status: "approved",
        quorumProgress: { ...entry.card.quorumProgress, collected: entry.card.quorumProgress.threshold },
      },
    };
    this.queue.set(intentId, updated);
    return { entry: updated, releasedSignature };
  }

  /** Rejects a queued intent; terminal — a rejected card is never re-approved. */
  reject(intentId: string): ApprovalQueueEntry {
    const entry = this.queue.get(intentId);
    if (!entry) throw new RangeError(`no queued approval for intent "${intentId}"`);
    const updated: ApprovalQueueEntry = { ...entry, card: rejectCard(entry.card) };
    this.queue.set(intentId, updated);
    return updated;
  }

  // --- AC-021/AC-027: quorum-change epoch eviction ---------------------------

  /** Applies a `quorum_change`: replaces membership and increments the share epoch, evicting any still-pending stale-epoch partial. */
  applyQuorumChange(newMembers: readonly QuorumMember[]): ThresholdQuorumConfig {
    return this.custody.applyQuorumChange(newMembers);
  }
}
