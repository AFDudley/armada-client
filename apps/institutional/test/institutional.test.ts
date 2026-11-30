import * as assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  AttestationRejectedError,
  MpcQuorumCustody,
  StaleShareEpochError,
  type MpcAttestationPolicy,
  type MpcGrapheneAttestation,
  type PartialSignature,
  type SpendIntentContext,
  type SpendPolicy,
  type ThresholdQuorumConfig,
  type VerifiedIntent,
} from "../../../packages/custody/dist/index.js";
import {
  HardenedCoSignerController,
  INITIAL_DKG_STATE,
  proposeSpendIntent,
  transitionDkg,
} from "../src/index.js";

// --- Fixtures ----------------------------------------------------------------

function baseCtx(): SpendIntentContext {
  return {
    nullifiers: [new Uint8Array(32).fill(1)],
    commitmentsOut: [new Uint8Array(32).fill(2)],
    merkleRoot: new Uint8Array(32).fill(3),
    boundParams: new Uint8Array([4, 5]),
    commitmentCiphertext: new Uint8Array([6, 7]),
  };
}

function baseQuorum(): ThresholdQuorumConfig {
  return {
    members: [
      { id: "co-signer-a", role: "hardened-co-signer" },
      { id: "co-signer-b", role: "hardened-co-signer" },
    ],
    groupPublicKeyHex: "0xgrouppubkey",
    groupViewingKey: new Uint8Array(32).fill(9),
    evmAddress: "0x0000000000000000000000000000000000000099",
    threshold: 2,
    shareEpoch: 1,
  };
}

const policy: SpendPolicy = {
  maxTxAmount: 1_000_000n,
  allowedTokens: [1],
  allowedDestinations: ["0x0000000000000000000000000000000000000002"],
  minQuorum: 2,
};

const intent: VerifiedIntent = {
  amount: 500n,
  tokenId: 1,
  destination: "0x0000000000000000000000000000000000000002",
  coSigners: 2,
};

const attestationPolicy: MpcAttestationPolicy = {
  verifiedBootKey: "pinned-boot-key-sha256",
  apkDigest: "pinned-apk-digest",
};

function passingAttestation(): MpcGrapheneAttestation {
  return {
    keyId: "co-signer-a",
    attested: true,
    deviceLocked: true,
    verifiedBootState: "SELF_SIGNED",
    verifiedBootKey: attestationPolicy.verifiedBootKey,
    apkDigest: attestationPolicy.apkDigest,
  };
}

function freshPartials(quorum: ThresholdQuorumConfig): PartialSignature[] {
  return quorum.members.slice(0, quorum.threshold).map((m, i) => ({
    member: m.id,
    shareEpoch: quorum.shareEpoch,
    payload: new Uint8Array([i, i + 1]),
  }));
}

function makeCoSigner(quorum: ThresholdQuorumConfig = baseQuorum()): MpcQuorumCustody {
  return new MpcQuorumCustody({ quorum, role: "hardened-co-signer", policy, attestationPolicy });
}

function makeOperator(quorum: ThresholdQuorumConfig = baseQuorum()): MpcQuorumCustody {
  return new MpcQuorumCustody({ quorum, role: "operator", policy });
}

// --- Operator (AC-026) -------------------------------------------------------

describe("Operator mode (AC-026): propose + policy preview, zero key shares", () => {
  it("proposes a spend intent with a digest and a policy preview", () => {
    const proposal = proposeSpendIntent(makeOperator(), baseCtx(), intent);
    assert.equal(proposal.digest.length, 32);
    assert.deepEqual(proposal.policyPreview, { approved: true });
  });

  it("surfaces a policy rejection in the preview without touching any signing path", () => {
    const proposal = proposeSpendIntent(makeOperator(), baseCtx(), { ...intent, amount: 2_000_000n });
    assert.deepEqual(proposal.policyPreview, { approved: false, reason: "cap-exceeded" });
  });
});

// --- DKG round lifecycle -----------------------------------------------------

describe("transitionDkg", () => {
  it("walks start -> round1-complete -> round2-complete -> complete", () => {
    let state = transitionDkg(INITIAL_DKG_STATE, { type: "start", participants: ["a", "b"] });
    assert.deepEqual(state, { kind: "round1", participants: ["a", "b"] });
    state = transitionDkg(state, { type: "round1-complete" });
    assert.deepEqual(state, { kind: "round2", participants: ["a", "b"] });
    state = transitionDkg(state, { type: "round2-complete", groupPublicKeyHex: "0xgrp", evmAddress: "0xaddr" });
    assert.deepEqual(state, { kind: "complete", groupPublicKeyHex: "0xgrp", evmAddress: "0xaddr" });
  });

  it("aborts from any in-progress round with a typed reason", () => {
    const round1 = transitionDkg(INITIAL_DKG_STATE, { type: "start", participants: ["a", "b"] });
    const aborted = transitionDkg(round1, { type: "abort", reason: "participant-mismatch" });
    assert.deepEqual(aborted, { kind: "aborted", reason: "participant-mismatch" });
  });
});

// --- Hardened Co-Signer: attestation gate + approval queue + epoch eviction --

describe("HardenedCoSignerController (AC-021, AC-022, AC-023, AC-025, AC-027)", () => {
  it("refuses to approve before the attestation gate passes", async () => {
    const controller = new HardenedCoSignerController(makeCoSigner());
    const digest = makeOperator().proposeSpendIntent(baseCtx()).digest;
    controller.enqueue("intent-1", baseCtx(), digest, intent, 2);
    await assert.rejects(() => controller.approve("intent-1", freshPartials(baseQuorum())), AttestationRejectedError);
  });

  it("approves and releases a signature once attested with a full fresh-epoch quorum", async () => {
    const quorum = baseQuorum();
    const custody = makeCoSigner(quorum);
    const controller = new HardenedCoSignerController(custody);
    controller.gateAttestation(passingAttestation());

    const digest = makeOperator(quorum).proposeSpendIntent(baseCtx()).digest;
    controller.enqueue("intent-1", baseCtx(), digest, intent, quorum.threshold);
    const { entry, releasedSignature } = await controller.approve("intent-1", freshPartials(quorum));

    assert.equal(entry.card.status, "approved");
    assert.equal(entry.card.quorumProgress.collected, quorum.threshold);
    assert.equal(releasedSignature.length, 32);
  });

  it("rejecting a queued card is terminal", async () => {
    const controller = new HardenedCoSignerController(makeCoSigner());
    controller.gateAttestation(passingAttestation());
    const digest = makeOperator().proposeSpendIntent(baseCtx()).digest;
    controller.enqueue("intent-1", baseCtx(), digest, intent, 2);
    const rejected = controller.reject("intent-1");
    assert.equal(rejected.card.status, "rejected");
  });

  it("evicts a stale-epoch partial after quorum_change instead of approving (AC-021/AC-027)", async () => {
    const quorum = baseQuorum();
    const custody = makeCoSigner(quorum);
    const controller = new HardenedCoSignerController(custody);
    controller.gateAttestation(passingAttestation());

    const digest = makeOperator(quorum).proposeSpendIntent(baseCtx()).digest;
    controller.enqueue("intent-1", baseCtx(), digest, intent, quorum.threshold);
    const stalePartials = freshPartials(quorum);

    controller.applyQuorumChange([
      { id: "co-signer-a", role: "hardened-co-signer" },
      { id: "co-signer-d", role: "hardened-co-signer" },
    ]);

    await assert.rejects(() => controller.approve("intent-1", stalePartials), StaleShareEpochError);
  });
});
