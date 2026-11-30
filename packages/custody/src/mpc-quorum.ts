// MpcQuorumCustody (AC-021..023, AC-025..027, AC-029): the institutional
// dual-curve threshold-quorum `CustodyProvider`. Mirrors
// `packages/rust-core/src/{intent,policy,mpc,channel}.rs` byte-for-byte on
// every digest (SHA-256 with the same domain-separation prefixes), so a
// TypeScript co-signer and the Rust co-signer agree on every digest they
// exchange.
//
// A single mpc-quorum device — Operator or Hardened Co-Signer — can never
// unilaterally produce a spend signature (that is what "quorum" means): the
// frozen `CustodyProvider.signEvmTransaction` / `signEvmDigest` /
// `createSpendSigner().signBatch` members therefore always refuse with a
// typed error on this provider. The real release path is `signSpendIntent`,
// which requires a full quorum's worth of fresh-epoch partial signatures.
//
// Hermes-safe (iOS mobile wiring, pebble arc-583): zero `node:*` imports.
// Every SHA-256 digest below is computed via `ethers`'s `sha256`/`concat`
// over byte arrays assembled with `getBytes`/`toUtf8Bytes` — streaming a
// hash over N byte strings and hashing their concatenation are the same
// SHA-256 digest, so this stays byte-identical to the Rust co-signer and to
// the previous `node:crypto` implementation.

import { concat, getBytes, sha256, toUtf8Bytes } from "ethers";
import {
  AbortedError,
  AttestationRejectedError,
  CustodyWipedError,
  EvictedMemberShareError,
  OperatorRoleViolationError,
  PolicyRejectedError,
  QuorumThresholdError,
  SpendIntentDigestMismatchError,
  StaleShareEpochError,
} from "./errors.js";
import type {
  CustodyMode,
  CustodyProvider,
  SpendSignRequest,
  SpendSigner,
} from "./types.js";

// --- AC-026: Operator vs Hardened Co-Signer role separation ----------------

/** `operator` holds zero key shares (propose + policy-preview only); `hardened-co-signer` holds a share and must pass the attestation gate before it signs. */
export type DeviceRole = "operator" | "hardened-co-signer";

export interface QuorumMember {
  readonly id: string;
  readonly role: DeviceRole;
}

// --- AC-021 / AC-027: dual-curve threshold quorum ---------------------------

/**
 * The dual-curve institutional quorum a device holds (AC-021): the 0zk
 * shielded group public key (exposed as `groupPublicKeyHex`), the
 * HubCustodian EVM address, a t-of-n `threshold`, and the current
 * `shareEpoch` (incremented by `quorumChange`, AC-027).
 */
export interface ThresholdQuorumConfig {
  readonly members: readonly QuorumMember[];
  readonly groupPublicKeyHex: string;
  readonly groupViewingKey: Uint8Array;
  readonly evmAddress: string;
  readonly threshold: number;
  readonly shareEpoch: number;
}

/** A partial signature from one co-signer (AC-021, AC-027). */
export interface PartialSignature {
  readonly member: string;
  readonly shareEpoch: number;
  readonly payload: Uint8Array;
}

/**
 * Replace the quorum's member set (AC-021, AC-027): preserves the group
 * public key, viewing key, and EVM address identically while incrementing
 * `shareEpoch`, so any partial signature from an evicted co-signer or an old
 * epoch is rejected by `aggregatePartialSignatures` (via `signSpendIntent`).
 */
export function quorumChange(
  quorum: ThresholdQuorumConfig,
  newMembers: readonly QuorumMember[],
): ThresholdQuorumConfig {
  return {
    ...quorum,
    members: newMembers,
    threshold: Math.min(quorum.threshold, newMembers.length),
    shareEpoch: quorum.shareEpoch + 1,
  };
}

/**
 * Aggregate partial signatures from the current members of the quorum
 * (AC-021, AC-027): every partial must come from a current member at the
 * current share epoch — one evicted-member or stale-epoch partial aborts
 * the whole release, it is never silently filtered out. The result is a
 * SHA-256 digest with domain separation (`"mpc-agg-v1"`), byte-identical to
 * Rust's `aggregate_partial_signatures`.
 */
export function aggregatePartialSignatures(
  quorum: ThresholdQuorumConfig,
  partials: readonly PartialSignature[],
): Uint8Array {
  const memberIds = new Set(quorum.members.map((m) => m.id));
  const valid: PartialSignature[] = [];
  for (const sig of partials) {
    if (!memberIds.has(sig.member)) {
      throw new EvictedMemberShareError(
        `partial signature from a non-member (evicted) co-signer "${sig.member}" (AC-021/AC-027)`,
      );
    }
    if (sig.shareEpoch !== quorum.shareEpoch) {
      throw new StaleShareEpochError(
        `partial signature from "${sig.member}" carries share epoch ${sig.shareEpoch}, current is ${quorum.shareEpoch} (AC-027)`,
      );
    }
    valid.push(sig);
  }
  if (valid.length < quorum.threshold) {
    throw new QuorumThresholdError(`insufficient quorum: ${valid.length}/${quorum.threshold} (AC-021)`);
  }
  const sorted = [...valid].sort((a, b) => {
    if (a.member !== b.member) return a.member < b.member ? -1 : 1;
    return compareBytes(a.payload, b.payload);
  });
  const parts: Uint8Array[] = [toUtf8Bytes("mpc-agg-v1")];
  for (const sig of sorted) {
    parts.push(toUtf8Bytes(sig.member));
    parts.push(getBytes(sig.payload));
  }
  return getBytes(sha256(concat(parts)));
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    if (a[i] !== b[i]) return a[i]! - b[i]!;
  }
  return a.length - b.length;
}

// --- AC-022: spend-intent digest ---------------------------------------------

/** The complete spend-intent context a co-signer verifies (AC-022), matching Rust's `SpendIntentContext`. */
export interface SpendIntentContext {
  /** 32-byte nullifier digests of the spent inputs. */
  readonly nullifiers: readonly Uint8Array[];
  /** 32-byte output commitment digests. */
  readonly commitmentsOut: readonly Uint8Array[];
  /** 32-byte merkle root over the spend-intent witness. */
  readonly merkleRoot: Uint8Array;
  readonly boundParams: Uint8Array;
  readonly commitmentCiphertext: Uint8Array;
}

/**
 * Compute the spend-intent digest (AC-022): SHA-256 over a deterministic
 * encoding with domain separation (`"mpc-intent-v1"`), byte-identical to
 * Rust's `compute_spend_intent_digest`. A 1-bit difference in any field
 * changes the digest, so `signSpendIntent` refuses to release a signature
 * when the digests differ.
 */
export function computeSpendIntentDigest(ctx: SpendIntentContext): Uint8Array {
  for (const n of ctx.nullifiers) assertLen32(n, "nullifier");
  for (const c of ctx.commitmentsOut) assertLen32(c, "commitment");
  assertLen32(ctx.merkleRoot, "merkleRoot");
  if (ctx.boundParams.length > 255) throw new RangeError("boundParams must be <= 255 bytes");
  if (ctx.commitmentCiphertext.length > 255) throw new RangeError("commitmentCiphertext must be <= 255 bytes");
  if (ctx.nullifiers.length > 0xffff) throw new RangeError("nullifiers count must be <= 65535");
  if (ctx.commitmentsOut.length > 255) throw new RangeError("commitmentsOut count must be <= 255");

  const nLen = ctx.nullifiers.length;
  const parts: Uint8Array[] = [
    toUtf8Bytes("mpc-intent-v1"),
    Uint8Array.of((nLen >> 8) & 0xff, nLen & 0xff),
  ];
  for (const n of ctx.nullifiers) parts.push(getBytes(n));
  parts.push(Uint8Array.of(ctx.commitmentsOut.length & 0xff));
  for (const c of ctx.commitmentsOut) parts.push(getBytes(c));
  parts.push(getBytes(ctx.merkleRoot));
  parts.push(Uint8Array.of(ctx.boundParams.length & 0xff));
  parts.push(getBytes(ctx.boundParams));
  parts.push(Uint8Array.of(ctx.commitmentCiphertext.length & 0xff));
  parts.push(getBytes(ctx.commitmentCiphertext));
  return getBytes(sha256(concat(parts)));
}

function assertLen32(bytes: Uint8Array, label: string): void {
  if (bytes.length !== 32) throw new RangeError(`${label} must be exactly 32 bytes`);
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) if (a[i] !== b[i]) return false;
  return true;
}

// --- AC-023: local policy check ---------------------------------------------

/** A spend-intent's transaction fields, verified against `coordinatorDigest` before policy evaluation (AC-023). */
export interface VerifiedIntent {
  /** Spend amount in base units. */
  readonly amount: bigint;
  readonly tokenId: number;
  readonly destination: string;
  /** How many co-signers co-signed this intent. */
  readonly coSigners: number;
}

/** The local spend-policy bounds a co-signer enforces (AC-023), matching Rust's `SpendPolicy`. */
export interface SpendPolicy {
  readonly maxTxAmount: bigint;
  readonly allowedTokens: readonly number[];
  readonly allowedDestinations: readonly string[];
  readonly minQuorum: number;
}

export type PolicyFailReason =
  | "cap-exceeded"
  | "token-not-allowed"
  | "destination-not-allowed"
  | "quorum-below-minimum";

export type PolicyVerdict = { readonly approved: true } | { readonly approved: false; readonly reason: PolicyFailReason };

/** Deterministically evaluate a verified spend-intent against the policy (AC-023), matching Rust's `evaluate_policy` check order. */
export function evaluateSpendPolicy(policy: SpendPolicy, intent: VerifiedIntent): PolicyVerdict {
  if (intent.amount > policy.maxTxAmount) return { approved: false, reason: "cap-exceeded" };
  if (!policy.allowedTokens.includes(intent.tokenId)) return { approved: false, reason: "token-not-allowed" };
  if (!policy.allowedDestinations.includes(intent.destination)) {
    return { approved: false, reason: "destination-not-allowed" };
  }
  if (intent.coSigners < policy.minQuorum) return { approved: false, reason: "quorum-below-minimum" };
  return { approved: true };
}

// --- AC-025: GrapheneOS Pixel Titan M2 attestation --------------------------

/** The attestation record a Hardened Co-Signer checks (AC-025). */
export interface MpcGrapheneAttestation {
  readonly keyId: string;
  readonly attested: boolean;
  readonly deviceLocked: boolean;
  readonly verifiedBootState: string;
  readonly verifiedBootKey: string;
  readonly apkDigest: string;
}

/** The pinned policy an attestation is checked against (AC-025): the GrapheneOS AVB root key digest and the pinned APK digest. */
export interface MpcAttestationPolicy {
  readonly verifiedBootKey: string;
  readonly apkDigest: string;
}

export interface MpcAttestationResult {
  readonly ok: boolean;
  readonly keyId: string;
  readonly reason: "PASS" | "FAIL";
}

/**
 * Verify a GrapheneOS Pixel Titan M2 attestation against a pinned policy
 * (AC-025): `attested`, `deviceLocked`, `verifiedBootState === "SELF_SIGNED"`,
 * and the pinned `verifiedBootKey` + `apkDigest` must all match.
 */
export function verifyMpcAttestation(
  att: MpcGrapheneAttestation,
  policy: MpcAttestationPolicy,
): MpcAttestationResult {
  const matches =
    att.attested === true
      && att.deviceLocked === true
      && att.verifiedBootState === "SELF_SIGNED"
      && att.verifiedBootKey === policy.verifiedBootKey
      && att.apkDigest === policy.apkDigest;
  return { ok: matches, keyId: att.keyId, reason: matches ? "PASS" : "FAIL" };
}

// --- AC-029: versioned CipherSuiteId peer channel negotiation ---------------

/** A versioned peer-channel cipher-suite identifier (AC-029). */
export interface CipherSuiteId {
  readonly version: number;
  readonly name: string;
}

/** The only cipher suite in v1 (AC-029): Noise X25519 + StrongBox P-256 identity, zero runtime PQ code. */
export const V1_NOISE_X25519_P256: CipherSuiteId = { version: 1, name: "V1NoiseX25519P256" };

export interface ChannelPeer {
  readonly id: string;
  readonly identityKeyDigestHex: string;
  /** Whether the peer's StrongBox P-256 identity key is attested. */
  readonly attested: boolean;
}

export type PeerChannelRejectReason = "unknown-cipher-suite" | "unattested-peer";

export type PeerChannelResult =
  | { readonly ok: true; readonly cipherSuite: CipherSuiteId; readonly peer: ChannelPeer }
  | { readonly ok: false; readonly reason: PeerChannelRejectReason };

/**
 * Open a peer channel (AC-029): authenticates the peer via its attested
 * StrongBox P-256 identity key and rejects unknown `CipherSuiteId` values or
 * unattested peers, matching Rust's `open_peer_channel`.
 */
export function negotiatePeerChannel(suite: CipherSuiteId, peer: ChannelPeer): PeerChannelResult {
  if (suite.version !== V1_NOISE_X25519_P256.version || suite.name !== V1_NOISE_X25519_P256.name) {
    return { ok: false, reason: "unknown-cipher-suite" };
  }
  if (!peer.attested) {
    return { ok: false, reason: "unattested-peer" };
  }
  return { ok: true, cipherSuite: suite, peer };
}

// --- MpcQuorumCustody ---------------------------------------------------------

export interface MpcQuorumCustodyOptions {
  readonly quorum: ThresholdQuorumConfig;
  readonly role: DeviceRole;
  readonly policy: SpendPolicy;
  /** Required when `role === "hardened-co-signer"` (AC-025); an Operator never gates on attestation since it never signs. */
  readonly attestationPolicy?: MpcAttestationPolicy;
  readonly cipherSuite?: CipherSuiteId;
}

/**
 * The institutional MPC quorum custody provider (AC-021..023, AC-025..027,
 * AC-029). `mode = "mpc-quorum"`.
 *
 * - Operator (`role: "operator"`): holds zero key shares. It may
 *   `proposeSpendIntent` and `previewPolicy`, but every signing member —
 *   `signEvmTransaction`, `signEvmDigest`, `createSpendSigner`,
 *   `signSpendIntent` — refuses with `OperatorRoleViolationError` (AC-026).
 * - Hardened Co-Signer (`role: "hardened-co-signer"`): holds a key share.
 *   `verifyAttestation` must pass the pinned GrapheneOS Titan M2 policy
 *   (AC-025) before any signing member is usable; `signSpendIntent` then
 *   recomputes and checks the spend-intent digest (AC-022), evaluates the
 *   local policy (AC-023), and releases a signature only once a full
 *   fresh-epoch quorum of partials is present (AC-021, AC-027).
 */
export class MpcQuorumCustody implements CustodyProvider {
  readonly mode: CustodyMode = "mpc-quorum";

  private quorum: ThresholdQuorumConfig;
  private readonly role: DeviceRole;
  private readonly policy: SpendPolicy;
  private readonly attestationPolicy: MpcAttestationPolicy | undefined;
  private readonly cipherSuite: CipherSuiteId;
  private attestationVerified = false;
  private wiped = false;

  constructor(opts: MpcQuorumCustodyOptions) {
    if (opts.role === "hardened-co-signer" && !opts.attestationPolicy) {
      throw new AttestationRejectedError(
        "a hardened-co-signer MpcQuorumCustody requires a pinned attestation policy (AC-025)",
      );
    }
    this.quorum = opts.quorum;
    this.role = opts.role;
    this.policy = opts.policy;
    this.attestationPolicy = opts.attestationPolicy;
    this.cipherSuite = opts.cipherSuite ?? V1_NOISE_X25519_P256;
  }

  private assertWiped(op: string): void {
    if (this.wiped) throw new CustodyWipedError(op);
  }

  /** AC-026: refuses any key-share operation on an Operator device. */
  private assertNotOperator(op: string): void {
    if (this.role === "operator") {
      throw new OperatorRoleViolationError(`Operator devices hold zero key shares: refused "${op}" (AC-026)`);
    }
  }

  /** AC-025: refuses signing on a Hardened Co-Signer until its attestation has passed. */
  private assertAttestationGate(op: string): void {
    if (this.role === "hardened-co-signer" && !this.attestationVerified) {
      throw new AttestationRejectedError(`"${op}" refused: Titan M2 attestation not verified (AC-025)`);
    }
  }

  // --- CustodyProvider surface -------------------------------------------

  async getViewingKey(): Promise<Uint8Array> {
    this.assertWiped("getViewingKey");
    return this.quorum.groupViewingKey;
  }

  async getSpendingPublicKey(): Promise<string> {
    this.assertWiped("getSpendingPublicKey");
    return this.quorum.groupPublicKeyHex;
  }

  async getEvmAddress(): Promise<string> {
    this.assertWiped("getEvmAddress");
    return this.quorum.evmAddress;
  }

  /**
   * A single mpc-quorum device can never unilaterally produce a signature —
   * that is structurally what "quorum" means. Refuses for every role; the
   * real release path is `signSpendIntent` with a full quorum of partials.
   */
  createSpendSigner(): SpendSigner {
    const provider = this;
    return {
      async signBatch(_requests: readonly SpendSignRequest[], signal?: AbortSignal): Promise<never> {
        provider.assertWiped("signBatch");
        provider.assertNotOperator("signBatch");
        provider.assertAttestationGate("signBatch");
        if (signal?.aborted) throw new AbortedError("signBatch aborted (AC-017)");
        throw new QuorumThresholdError(
          "solo mpc-quorum signing is not possible; collect a full quorum via signSpendIntent (AC-021)",
        );
      },
    };
  }

  async signEvmTransaction(_req: SpendSignRequest): Promise<never> {
    this.assertWiped("signEvmTransaction");
    this.assertNotOperator("signEvmTransaction");
    this.assertAttestationGate("signEvmTransaction");
    throw new QuorumThresholdError(
      "solo mpc-quorum signing is not possible; collect a full quorum via signSpendIntent (AC-021)",
    );
  }

  async signEvmDigest(_digest: Uint8Array): Promise<never> {
    this.assertWiped("signEvmDigest");
    this.assertNotOperator("signEvmDigest");
    this.assertAttestationGate("signEvmDigest");
    throw new QuorumThresholdError(
      "solo mpc-quorum signing is not possible; collect a full quorum via signSpendIntent (AC-021)",
    );
  }

  async wipe(): Promise<void> {
    this.assertWiped("wipe");
    this.attestationVerified = false;
    this.wiped = true;
  }

  // --- AC-025: Hardened Co-Signer attestation gate ------------------------

  /** Verifies a live attestation against the pinned policy; throws `AttestationRejectedError` on any mismatch. */
  verifyAttestation(att: MpcGrapheneAttestation): MpcAttestationResult {
    this.assertNotOperator("verifyAttestation");
    if (!this.attestationPolicy) {
      throw new AttestationRejectedError("no pinned attestation policy configured (AC-025)");
    }
    const result = verifyMpcAttestation(att, this.attestationPolicy);
    this.attestationVerified = result.ok;
    if (!result.ok) {
      throw new AttestationRejectedError(
        `GrapheneOS Pixel Titan M2 attestation rejected for key ${result.keyId} (AC-025)`,
      );
    }
    return result;
  }

  // --- AC-023: Operator propose + policy preview (zero key shares) -------

  /** Computes the spend-intent digest to broadcast to co-signers; available to both roles (AC-026: never touches key material). */
  proposeSpendIntent(ctx: SpendIntentContext): { readonly digest: Uint8Array } {
    return { digest: computeSpendIntentDigest(ctx) };
  }

  /** Previews the local policy verdict for an intent without signing (AC-023); available to an Operator (zero key shares). */
  previewPolicy(intent: VerifiedIntent): PolicyVerdict {
    return evaluateSpendPolicy(this.policy, intent);
  }

  // --- AC-021/022/023/027: Hardened Co-Signer verified quorum release -----

  /**
   * Independently recomputes the spend-intent digest and rejects any
   * mismatch (AC-022), evaluates the local policy (AC-023), then releases a
   * signature only once a full fresh-epoch quorum of partials is present
   * (AC-021); any evicted-member or stale-epoch partial aborts the release
   * instead of being silently dropped (AC-027).
   */
  async signSpendIntent(
    ctx: SpendIntentContext,
    coordinatorDigest: Uint8Array,
    intent: VerifiedIntent,
    partials: readonly PartialSignature[],
  ): Promise<{ readonly digest: Uint8Array; readonly releasedSignature: Uint8Array }> {
    this.assertWiped("signSpendIntent");
    this.assertNotOperator("signSpendIntent");
    this.assertAttestationGate("signSpendIntent");

    const digest = computeSpendIntentDigest(ctx);
    if (!bytesEqual(digest, coordinatorDigest)) {
      throw new SpendIntentDigestMismatchError(
        "recomputed spend-intent digest does not match the coordinator's digest (AC-022)",
      );
    }

    const verdict = evaluateSpendPolicy(this.policy, intent);
    if (!verdict.approved) {
      throw new PolicyRejectedError(verdict.reason);
    }

    const releasedSignature = aggregatePartialSignatures(this.quorum, partials);
    return { digest, releasedSignature };
  }

  // --- AC-021/AC-027: quorum-change epoch eviction ------------------------

  /** Applies a `quorum_change`: replaces membership, preserves the group keys, increments the share epoch (AC-021, AC-027). */
  applyQuorumChange(newMembers: readonly QuorumMember[]): ThresholdQuorumConfig {
    this.quorum = quorumChange(this.quorum, newMembers);
    return this.quorum;
  }

  getQuorum(): ThresholdQuorumConfig {
    return this.quorum;
  }

  // --- AC-029: versioned CipherSuiteId peer channel negotiation -----------

  negotiatePeerChannel(peer: ChannelPeer): PeerChannelResult {
    return negotiatePeerChannel(this.cipherSuite, peer);
  }
}
