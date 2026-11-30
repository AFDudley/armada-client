import * as assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  AbortedError,
  AttestationRejectedError,
  EvictedMemberShareError,
  MpcQuorumCustody,
  OperatorRoleViolationError,
  PolicyRejectedError,
  QuorumThresholdError,
  SpendIntentDigestMismatchError,
  StaleShareEpochError,
  V1_NOISE_X25519_P256,
  aggregatePartialSignatures,
  computeSpendIntentDigest,
  evaluateSpendPolicy,
  negotiatePeerChannel,
  quorumChange,
  verifyMpcAttestation,
  type MpcGrapheneAttestation,
  type MpcAttestationPolicy,
  type PartialSignature,
  type SpendIntentContext,
  type SpendPolicy,
  type ThresholdQuorumConfig,
  type VerifiedIntent,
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
      { id: "co-signer-c", role: "hardened-co-signer" },
    ],
    groupPublicKeyHex: "0xgrouppubkey",
    groupViewingKey: new Uint8Array(32).fill(9),
    evmAddress: "0x0000000000000000000000000000000000000099",
    threshold: 2,
    shareEpoch: 1,
  };
}

function basePolicy(): SpendPolicy {
  return {
    maxTxAmount: 1_000_000n,
    allowedTokens: [1],
    allowedDestinations: ["0x0000000000000000000000000000000000000002"],
    minQuorum: 2,
  };
}

function baseIntent(): VerifiedIntent {
  return { amount: 500n, tokenId: 1, destination: "0x0000000000000000000000000000000000000002", coSigners: 2 };
}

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
    payload: new Uint8Array([i, i + 1, i + 2]),
  }));
}

// --- AC-022: spend-intent digest --------------------------------------------

describe("computeSpendIntentDigest (AC-022)", () => {
  it("is deterministic", () => {
    const ctx = baseCtx();
    assert.deepEqual(computeSpendIntentDigest(ctx), computeSpendIntentDigest(ctx));
  });

  it("matches the known-answer digest computed from Rust's compute_spend_intent_digest for the same fixture", () => {
    // Cross-checked against `armada_mobile_core::intent::compute_spend_intent_digest`
    // with nullifiers=[[1;32]], commitments_out=[[2;32]], merkle_root=[3;32],
    // bound_params=[4,5], commitment_ciphertext=[6,7].
    const digest = Buffer.from(computeSpendIntentDigest(baseCtx())).toString("hex");
    assert.equal(digest, "cb84471a1a6156165ddf2d8081889e4ca39502eb7bb7f0c63e25239808873a16");
  });

  it("flips the digest on a single-bit difference in any field", () => {
    const ctx = baseCtx();
    const mutated = { ...ctx, merkleRoot: new Uint8Array(ctx.merkleRoot) };
    mutated.merkleRoot[0] ^= 0x01;
    assert.notDeepEqual(computeSpendIntentDigest(ctx), computeSpendIntentDigest(mutated));
  });

  it("rejects a non-32-byte nullifier at the boundary", () => {
    const ctx = { ...baseCtx(), nullifiers: [new Uint8Array(31)] };
    assert.throws(() => computeSpendIntentDigest(ctx), RangeError);
  });
});

// --- AC-023: local policy ----------------------------------------------------

describe("evaluateSpendPolicy (AC-023)", () => {
  it("approves an intent within every bound", () => {
    assert.deepEqual(evaluateSpendPolicy(basePolicy(), baseIntent()), { approved: true });
  });

  it("rejects cap-exceeded before any other check", () => {
    const verdict = evaluateSpendPolicy(basePolicy(), { ...baseIntent(), amount: 2_000_000n });
    assert.deepEqual(verdict, { approved: false, reason: "cap-exceeded" });
  });

  it("rejects an unlisted token", () => {
    const verdict = evaluateSpendPolicy(basePolicy(), { ...baseIntent(), tokenId: 9 });
    assert.deepEqual(verdict, { approved: false, reason: "token-not-allowed" });
  });

  it("rejects an unlisted destination", () => {
    const verdict = evaluateSpendPolicy(basePolicy(), { ...baseIntent(), destination: "0xdead" });
    assert.deepEqual(verdict, { approved: false, reason: "destination-not-allowed" });
  });

  it("rejects below-minimum quorum", () => {
    const verdict = evaluateSpendPolicy(basePolicy(), { ...baseIntent(), coSigners: 1 });
    assert.deepEqual(verdict, { approved: false, reason: "quorum-below-minimum" });
  });
});

// --- AC-021/AC-027: quorum threshold + epoch eviction -----------------------

describe("aggregatePartialSignatures / quorumChange (AC-021, AC-027)", () => {
  it("aggregates a full fresh-epoch quorum deterministically", () => {
    const quorum = baseQuorum();
    const partials = freshPartials(quorum);
    const digest = aggregatePartialSignatures(quorum, partials);
    assert.equal(digest.length, 32);
    assert.deepEqual(digest, aggregatePartialSignatures(quorum, [...partials].reverse()));
  });

  it("rejects below-threshold partials (AC-021)", () => {
    const quorum = baseQuorum();
    assert.throws(() => aggregatePartialSignatures(quorum, freshPartials(quorum).slice(0, 1)), QuorumThresholdError);
  });

  it("rejects a partial from an evicted (non-member) co-signer", () => {
    const quorum = baseQuorum();
    const partials = [...freshPartials(quorum), { member: "ghost", shareEpoch: 1, payload: new Uint8Array([1]) }];
    assert.throws(() => aggregatePartialSignatures(quorum, partials), EvictedMemberShareError);
  });

  it("quorumChange increments the share epoch and evicts stale partials (AC-027)", () => {
    const quorum = baseQuorum();
    const stalePartials = freshPartials(quorum);
    const changed = quorumChange(quorum, [
      { id: "co-signer-a", role: "hardened-co-signer" },
      { id: "co-signer-d", role: "hardened-co-signer" },
    ]);
    assert.equal(changed.shareEpoch, quorum.shareEpoch + 1);
    assert.equal(changed.groupPublicKeyHex, quorum.groupPublicKeyHex);
    assert.throws(() => aggregatePartialSignatures(changed, stalePartials), StaleShareEpochError);
  });

  it("quorumChange caps the threshold at the new member count", () => {
    const quorum = { ...baseQuorum(), threshold: 5 };
    const changed = quorumChange(quorum, [{ id: "co-signer-a", role: "hardened-co-signer" }]);
    assert.equal(changed.threshold, 1);
  });
});

// --- AC-025: GrapheneOS Pixel Titan M2 attestation --------------------------

describe("verifyMpcAttestation (AC-025)", () => {
  it("passes a SELF_SIGNED, locked, pinned-key attestation", () => {
    assert.deepEqual(verifyMpcAttestation(passingAttestation(), attestationPolicy), {
      ok: true,
      keyId: "co-signer-a",
      reason: "PASS",
    });
  });

  it("rejects an unlocked device", () => {
    const result = verifyMpcAttestation({ ...passingAttestation(), deviceLocked: false }, attestationPolicy);
    assert.equal(result.ok, false);
  });

  it("rejects an unpinned verified-boot key", () => {
    const result = verifyMpcAttestation({ ...passingAttestation(), verifiedBootKey: "wrong" }, attestationPolicy);
    assert.equal(result.ok, false);
  });
});

// --- AC-029: versioned CipherSuiteId peer channel ---------------------------

describe("negotiatePeerChannel (AC-029)", () => {
  it("opens a channel for the pinned v1 suite with an attested peer", () => {
    const result = negotiatePeerChannel(V1_NOISE_X25519_P256, {
      id: "peer-1",
      identityKeyDigestHex: "0xabc",
      attested: true,
    });
    assert.deepEqual(result, {
      ok: true,
      cipherSuite: V1_NOISE_X25519_P256,
      peer: { id: "peer-1", identityKeyDigestHex: "0xabc", attested: true },
    });
  });

  it("rejects an unknown cipher suite", () => {
    const result = negotiatePeerChannel(
      { version: 2, name: "unknown" },
      { id: "peer-1", identityKeyDigestHex: "0xabc", attested: true },
    );
    assert.deepEqual(result, { ok: false, reason: "unknown-cipher-suite" });
  });

  it("rejects an unattested peer", () => {
    const result = negotiatePeerChannel(V1_NOISE_X25519_P256, {
      id: "peer-1",
      identityKeyDigestHex: "0xabc",
      attested: false,
    });
    assert.deepEqual(result, { ok: false, reason: "unattested-peer" });
  });
});

// --- MpcQuorumCustody: Operator vs Hardened Co-Signer (AC-026) --------------

describe("MpcQuorumCustody — Operator (AC-026)", () => {
  it("never holds key shares: every signing member refuses with OperatorRoleViolationError", async () => {
    const custody = new MpcQuorumCustody({ quorum: baseQuorum(), role: "operator", policy: basePolicy() });
    await assert.rejects(() => custody.signEvmTransaction({ to: "0x1", data: "0x" }), OperatorRoleViolationError);
    await assert.rejects(() => custody.signEvmDigest(new Uint8Array(32)), OperatorRoleViolationError);
    await assert.rejects(
      () => custody.createSpendSigner().signBatch([{ to: "0x1", data: "0x" }]),
      OperatorRoleViolationError,
    );
    assert.throws(() => custody.verifyAttestation(passingAttestation()), OperatorRoleViolationError);
    await assert.rejects(
      () => custody.signSpendIntent(baseCtx(), computeSpendIntentDigest(baseCtx()), baseIntent(), []),
      OperatorRoleViolationError,
    );
  });

  it("proposes a spend intent and previews policy without any key material", () => {
    const custody = new MpcQuorumCustody({ quorum: baseQuorum(), role: "operator", policy: basePolicy() });
    const { digest } = custody.proposeSpendIntent(baseCtx());
    assert.equal(digest.length, 32);
    assert.deepEqual(custody.previewPolicy(baseIntent()), { approved: true });
  });

  it("still reports view-only identity (group pubkey / EVM address)", async () => {
    const quorum = baseQuorum();
    const custody = new MpcQuorumCustody({ quorum, role: "operator", policy: basePolicy() });
    assert.equal(await custody.getSpendingPublicKey(), quorum.groupPublicKeyHex);
    assert.equal(await custody.getEvmAddress(), quorum.evmAddress);
  });
});

describe("MpcQuorumCustody — Hardened Co-Signer (AC-021, AC-022, AC-023, AC-025, AC-027)", () => {
  function makeCoSigner(quorum: ThresholdQuorumConfig = baseQuorum()): MpcQuorumCustody {
    return new MpcQuorumCustody({
      quorum,
      role: "hardened-co-signer",
      policy: basePolicy(),
      attestationPolicy,
    });
  }

  it("requires a pinned attestation policy at construction", () => {
    assert.throws(
      () => new MpcQuorumCustody({ quorum: baseQuorum(), role: "hardened-co-signer", policy: basePolicy() }),
      AttestationRejectedError,
    );
  });

  it("refuses signSpendIntent until verifyAttestation passes (AC-025)", async () => {
    const custody = makeCoSigner();
    await assert.rejects(
      () => custody.signSpendIntent(baseCtx(), computeSpendIntentDigest(baseCtx()), baseIntent(), []),
      AttestationRejectedError,
    );
  });

  it("releases a signature once attested, digest-matched, policy-approved, and quorum-complete", async () => {
    const quorum = baseQuorum();
    const custody = makeCoSigner(quorum);
    custody.verifyAttestation(passingAttestation());
    const digest = computeSpendIntentDigest(baseCtx());
    const result = await custody.signSpendIntent(baseCtx(), digest, baseIntent(), freshPartials(quorum));
    assert.deepEqual(result.digest, digest);
    assert.equal(result.releasedSignature.length, 32);
  });

  it("aborts on a 1-bit spend-intent digest mismatch (AC-022)", async () => {
    const quorum = baseQuorum();
    const custody = makeCoSigner(quorum);
    custody.verifyAttestation(passingAttestation());
    const wrongDigest = computeSpendIntentDigest(baseCtx());
    wrongDigest[0] ^= 0x01;
    await assert.rejects(
      () => custody.signSpendIntent(baseCtx(), wrongDigest, baseIntent(), freshPartials(quorum)),
      SpendIntentDigestMismatchError,
    );
  });

  it("rejects a policy violation before touching the quorum (AC-023)", async () => {
    const quorum = baseQuorum();
    const custody = makeCoSigner(quorum);
    custody.verifyAttestation(passingAttestation());
    const digest = computeSpendIntentDigest(baseCtx());
    const overCap = { ...baseIntent(), amount: 2_000_000n };
    await assert.rejects(
      () => custody.signSpendIntent(baseCtx(), digest, overCap, freshPartials(quorum)),
      PolicyRejectedError,
    );
  });

  it("evicts a stale-epoch partial after quorum_change instead of releasing (AC-027)", async () => {
    const quorum = baseQuorum();
    const custody = makeCoSigner(quorum);
    custody.verifyAttestation(passingAttestation());
    const stalePartials = freshPartials(quorum);
    custody.applyQuorumChange([
      { id: "co-signer-a", role: "hardened-co-signer" },
      { id: "co-signer-d", role: "hardened-co-signer" },
    ]);
    const digest = computeSpendIntentDigest(baseCtx());
    await assert.rejects(
      () => custody.signSpendIntent(baseCtx(), digest, baseIntent(), stalePartials),
      StaleShareEpochError,
    );
  });

  it("solo mpc-quorum signing is refused even for an attested Hardened Co-Signer (true quorum property)", async () => {
    const custody = makeCoSigner();
    custody.verifyAttestation(passingAttestation());
    await assert.rejects(() => custody.signEvmTransaction({ to: "0x1", data: "0x" }), QuorumThresholdError);
  });

  it("signBatch honors AbortSignal before touching the quorum (AC-017 convention)", async () => {
    const custody = makeCoSigner();
    custody.verifyAttestation(passingAttestation());
    const controller = new AbortController();
    controller.abort();
    await assert.rejects(
      () => custody.createSpendSigner().signBatch([{ to: "0x1", data: "0x" }], controller.signal),
      AbortedError,
    );
  });

  it("wipe() clears the attestation gate; a subsequent call throws CustodyWipedError", async () => {
    const custody = makeCoSigner();
    custody.verifyAttestation(passingAttestation());
    await custody.wipe();
    await assert.rejects(() => custody.getSpendingPublicKey(), { name: "CustodyWipedError" });
  });
});
