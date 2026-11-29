// GrapheneOS Titan M2 attestation verifier (AC-025). A pure function in the
// functional core: takes an attestation + pinned policy and returns the
// result a co-signer reports (goal's invariant). Distinct outcomes get
// distinct typed values, never free-text.

import type {
  AttestationVerificationResult,
  GrapheneAttestation,
  GrapheneAttestationPolicy,
} from "./types.js";

/**
 * Verify a GrapheneOS Titan M2 attestation against a pinned policy.
 *
 * The verifier asserts (AC-025):
 *  - `attested === true` and `deviceLocked === true` (SELF_SIGNED verified
 *    boot, Titan M2 StrongBox-backed),
 *  - `verifiedBootState === "SELF_SIGNED"`,
 *  - the attestation's `verifiedBootKeySha256` matches the pinned policy
 *    `verifiedBootKeySha256`,
 *  - the attestation's `apkDigest` matches the pinned policy `apkDigest`
 *    (pinned APK digest).
 *
 * Unlocked, software-key, or unpinned attestations are rejected.
 */
export function verifyGrapheneAttestation(
  att: GrapheneAttestation,
  policy: GrapheneAttestationPolicy
): AttestationVerificationResult {
  const matches =
    att.attested === true
      && att.deviceLocked === true
      && att.verifiedBootState === "SELF_SIGNED"
      && att.verifiedBootKeySha256 === policy.verifiedBootKeySha256
      && att.apkDigest === policy.apkDigest;

  return {
    ok: matches,
    keyId: att.keyId,
    reason: matches ? "PASS" : "FAIL",
    details: matches
      ? "GrapheneOS Titan M2 attestation matches the pinned policy"
      : "GrapheneOS Titan M2 attestation does not match the pinned policy",
  };
}
