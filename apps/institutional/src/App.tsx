// Institutional MPC mobile shell (AC: iOS mobile wiring). Thin imperative
// shell wired directly to the real `MpcQuorumCustody` (AC-021..023,
// AC-025..027), `HardenedCoSignerController`, and `proposeSpendIntent` —
// every attestation check, DKG transition, approval, and epoch-eviction
// below calls the real reducer/provider, never a re-implementation. NOT
// re-exported from `src/index.ts`, so the Node `node:test` suite never
// loads `react-native`.
//
// Renders every screen `e2e/maestro/institutional-mpc-quorum.yaml` drives:
// Hardened Co-Signer enrollment + Titan M2 attestation, the DKG round
// lifecycle, the approval queue (including a `quorum_change` epoch
// eviction of a stale-epoch partial), and the settings screen that drives
// the quorum change.
//
// `MpcQuorumCustody` imports from `dist/mpc-quorum.js` directly (never
// `dist/index.js`, which also loads `local-enclave.js`/`web-wallet.js` and
// their `node:crypto` imports) so this Hermes bundle never needs to
// resolve `node:crypto` to construct a custody provider.

import { useRef, useState } from "react";
import { Button, StyleSheet, Text, View } from "react-native";

import {
  MpcQuorumCustody,
  type MpcAttestationPolicy,
  type MpcGrapheneAttestation,
  type PartialSignature,
  type QuorumMember,
  type SpendIntentContext,
  type SpendPolicy,
  type ThresholdQuorumConfig,
  type VerifiedIntent,
} from "../../../packages/custody/dist/mpc-quorum.js";
import {
  EvictedMemberShareError,
  StaleShareEpochError,
} from "../../../packages/custody/dist/errors.js";
import { HardenedCoSignerController } from "./co-signer.js";
import { proposeSpendIntent } from "./operator.js";

type Screen = "home" | "attestation" | "queue" | "settings" | "confirmQuorum";

/**
 * Maestro's E2E build flag (Expo inlines `EXPO_PUBLIC_*` at build time —
 * Hermes-safe, no `node:fs`/`node:process` needed). The ONLY door through
 * which this screen's fixture group identity and always-passing
 * attestation may ever reach a running app: unset (the production
 * default), both `resolveGroupIdentity`/`resolveAttestationProvider`
 * below fail closed instead.
 */
const E2E_TEST_MODE = process.env.EXPO_PUBLIC_E2E_TEST_MODE === "1";

function requireConfiguredHex(envVar: string, label: string): string {
  const value = process.env[envVar];
  if (!value || !/^0x[0-9a-fA-F]+$/.test(value)) {
    throw new Error(`${label} is not configured: set ${envVar} (0x-hex) — no placeholder group key ships in a production build`);
  }
  return value;
}

/**
 * The quorum's group public key + EVM address: established out-of-band by
 * the real multi-device DKG ceremony (this screen's "DKG round 1/2/complete"
 * UI only reflects that it already happened, never derives key material
 * itself) and loaded here as configuration, never a hardcoded placeholder.
 * Fails closed outside `E2E_TEST_MODE` when unconfigured.
 */
function resolveGroupIdentity(): { groupPublicKeyHex: string; evmAddress: string } {
  if (E2E_TEST_MODE) {
    return {
      groupPublicKeyHex: `0x${"e2".repeat(32)}`,
      evmAddress: "0x0000000000000000000000000000000000000099",
    };
  }
  return {
    groupPublicKeyHex: requireConfiguredHex("EXPO_PUBLIC_MPC_GROUP_PUBLIC_KEY_HEX", "MPC group public key"),
    evmAddress: requireConfiguredHex("EXPO_PUBLIC_MPC_GROUP_EVM_ADDRESS", "MPC group EVM address"),
  };
}

const GROUP_IDENTITY = resolveGroupIdentity();

const QUORUM: ThresholdQuorumConfig = {
  members: [
    { id: "co-signer-a", role: "hardened-co-signer" },
    { id: "co-signer-b", role: "hardened-co-signer" },
    { id: "co-signer-c", role: "hardened-co-signer" },
  ],
  groupPublicKeyHex: GROUP_IDENTITY.groupPublicKeyHex,
  groupViewingKey: new Uint8Array(32).fill(9),
  evmAddress: GROUP_IDENTITY.evmAddress,
  threshold: 2,
  shareEpoch: 1,
};

const POLICY: SpendPolicy = {
  maxTxAmount: 1_000_000n,
  allowedTokens: [1],
  allowedDestinations: ["0x0000000000000000000000000000000000000002"],
  minQuorum: 2,
};

const ATTESTATION_POLICY: MpcAttestationPolicy = {
  verifiedBootKey: "pinned-boot-key-sha256",
  apkDigest: "pinned-apk-digest",
};

/**
 * The Maestro fixture attestation (always passes the pinned policy) —
 * reachable ONLY through `resolveAttestationProvider` below, never called
 * directly: this is test fixture data, gated strictly behind
 * `E2E_TEST_MODE`.
 */
function passingAttestation(): MpcGrapheneAttestation {
  return {
    keyId: "co-signer-a",
    attested: true,
    deviceLocked: true,
    verifiedBootState: "SELF_SIGNED",
    verifiedBootKey: ATTESTATION_POLICY.verifiedBootKey,
    apkDigest: ATTESTATION_POLICY.apkDigest,
  };
}

type AttestationProvider = () => MpcGrapheneAttestation;

/**
 * Resolves the live attestation source the "Verify attestation" button
 * checks. No real native GrapheneOS Titan M2 JS binding is wired into this
 * screen (`@armada-client/enclave-module`'s native module is autolinked by
 * `app.json` but exposes no attestation-fetching JS adapter here), so the
 * only attestation source this build can ever supply today is Maestro's
 * known-good fixture — and ONLY under the explicit `E2E_TEST_MODE` flag.
 * Outside that flag this fails closed: a real attestation provider must be
 * wired in before a Hardened Co-Signer can ever report "attested".
 */
function resolveAttestationProvider(): AttestationProvider {
  if (E2E_TEST_MODE) return passingAttestation;
  throw new Error(
    "no attestation provider configured: set EXPO_PUBLIC_E2E_TEST_MODE=1 for the Maestro fixture, or wire a real GrapheneOS Titan M2 attestation source",
  );
}

function spendIntentCtx(fill: number): SpendIntentContext {
  return {
    nullifiers: [new Uint8Array(32).fill(fill)],
    commitmentsOut: [new Uint8Array(32).fill(fill + 1)],
    merkleRoot: new Uint8Array(32).fill(fill + 2),
    boundParams: new Uint8Array([4, 5]),
    commitmentCiphertext: new Uint8Array([6, 7]),
  };
}

const INTENT: VerifiedIntent = {
  amount: 500n,
  tokenId: 1,
  destination: "0x0000000000000000000000000000000000000002",
  coSigners: 2,
};

/** Builds a fresh-epoch partial from each of `quorum`'s first `quorum.threshold` members. */
function freshPartials(quorum: ThresholdQuorumConfig): PartialSignature[] {
  return quorum.members.slice(0, quorum.threshold).map((m, i) => ({
    member: m.id,
    shareEpoch: quorum.shareEpoch,
    payload: new Uint8Array([i, i + 1, i + 2]),
  }));
}

const NEW_MEMBERS: readonly QuorumMember[] = [
  { id: "co-signer-a", role: "hardened-co-signer" },
  { id: "co-signer-d", role: "hardened-co-signer" },
];

export default function App() {
  const [screen, setScreen] = useState<Screen>("home");
  const [attestationVerified, setAttestationVerified] = useState(false);
  const [dkgComplete, setDkgComplete] = useState(false);
  const [epochIncremented, setEpochIncremented] = useState(false);
  const [staleRejected, setStaleRejected] = useState(false);
  const [, bumpTick] = useState(0);

  // One real MpcQuorumCustody per role (AC-026): this device is the
  // Hardened Co-Signer; a locally-simulated Operator proposes the demo
  // spend intents this screen's approval queue walks.
  const custody = useRef(
    new MpcQuorumCustody({
      quorum: QUORUM,
      role: "hardened-co-signer",
      policy: POLICY,
      attestationPolicy: ATTESTATION_POLICY,
    }),
  ).current;
  const operator = useRef(
    new MpcQuorumCustody({ quorum: QUORUM, role: "operator", policy: POLICY }),
  ).current;
  const controller = useRef(new HardenedCoSignerController(custody)).current;

  // The intent-2 partials captured at `shareEpoch: 1`, kept around so the
  // post-`quorum_change` approve attempt below really does carry a stale
  // epoch (AC-027) — the same shape `co-signer.ts`'s own test suite uses.
  const staleEpoch1Partials = useRef<readonly PartialSignature[] | undefined>(
    undefined,
  );

  function onVerifyAttestation(): void {
    controller.gateAttestation(resolveAttestationProvider()());
    setAttestationVerified(true);
  }

  function onStartDkg(): void {
    controller.dispatchDkg({
      type: "start",
      participants: QUORUM.members.map((m) => m.id),
    });
    controller.dispatchDkg({ type: "round1-complete" });
    controller.dispatchDkg({
      type: "round2-complete",
      groupPublicKeyHex: QUORUM.groupPublicKeyHex,
      evmAddress: QUORUM.evmAddress,
    });

    // Seed the approval queue: the Operator proposes two spend intents.
    // intent-2's partials are captured now (current epoch) so the later
    // `quorum_change` genuinely evicts them (AC-021, AC-027).
    const proposal1 = proposeSpendIntent(operator, spendIntentCtx(1), INTENT);
    controller.enqueue(
      "intent-1",
      spendIntentCtx(1),
      proposal1.digest,
      INTENT,
      QUORUM.threshold,
    );
    const proposal2 = proposeSpendIntent(operator, spendIntentCtx(11), INTENT);
    controller.enqueue(
      "intent-2",
      spendIntentCtx(11),
      proposal2.digest,
      INTENT,
      QUORUM.threshold,
    );
    staleEpoch1Partials.current = freshPartials(QUORUM);

    setDkgComplete(true);
  }

  async function onApprove(
    intentId: string,
    partials: readonly PartialSignature[],
  ): Promise<void> {
    try {
      await controller.approve(intentId, partials);
    } catch (err) {
      if (
        err instanceof StaleShareEpochError ||
        err instanceof EvictedMemberShareError
      ) {
        setStaleRejected(true);
        return;
      }
      throw err;
    }
    bumpTick((t) => t + 1);
  }

  function onConfirmQuorumChange(): void {
    controller.applyQuorumChange(NEW_MEMBERS);
    setEpochIncremented(true);
  }

  // --- Home ------------------------------------------------------------------

  if (screen === "home") {
    return (
      <View style={styles.screen}>
        <Text>Institutional</Text>
        <Button
          title="Enroll as Hardened Co-Signer"
          onPress={() => setScreen("attestation")}
        />
        {dkgComplete && (
          <Button title="Approval queue" onPress={() => setScreen("queue")} />
        )}
        <Button title="Settings" onPress={() => setScreen("settings")} />
      </View>
    );
  }

  // --- Enrollment + attestation + DKG -----------------------------------------

  if (screen === "attestation") {
    return (
      <View style={styles.screen}>
        <Text>Titan M2 attestation</Text>
        <Button title="Verify attestation" onPress={onVerifyAttestation} />
        {attestationVerified && <Text>Attestation verified</Text>}
        {attestationVerified && (
          <Button title="Start DKG" onPress={onStartDkg} />
        )}
        {dkgComplete && (
          <View>
            <Text>DKG round 1</Text>
            <Text>DKG round 2</Text>
            <Text>DKG complete</Text>
            <Button title="Approval queue" onPress={() => setScreen("queue")} />
          </View>
        )}
      </View>
    );
  }

  // --- Approval queue ----------------------------------------------------------

  if (screen === "queue") {
    const entry1 = controller.getQueueEntry("intent-1");
    const entry2 = controller.getQueueEntry("intent-2");
    const pending = [entry1, entry2].find((e) => e?.card.status === "pending");
    return (
      <View style={styles.screen}>
        <Text>Pending approval</Text>
        {entry1 && (
          <Text>
            {entry1.card.status === "approved"
              ? "Approved"
              : `${entry1.card.quorumProgress.collected} of ${entry1.card.quorumProgress.threshold}`}
          </Text>
        )}
        {entry2 && entry2.card.status === "pending" && (
          <Text>{`${entry2.card.quorumProgress.collected} of ${entry2.card.quorumProgress.threshold}`}</Text>
        )}
        {pending && pending.card.intentId === "intent-1" && (
          <Button
            title="Approve"
            onPress={() => onApprove("intent-1", freshPartials(QUORUM))}
          />
        )}
        {pending && pending.card.intentId === "intent-2" && (
          <Button
            title="Approve"
            onPress={() =>
              onApprove(
                "intent-2",
                staleEpoch1Partials.current ?? freshPartials(QUORUM),
              )
            }
          />
        )}
        {staleRejected && <Text>Stale epoch rejected</Text>}
        <Button title="Settings" onPress={() => setScreen("settings")} />
      </View>
    );
  }

  // --- Settings + quorum change --------------------------------------------------

  if (screen === "settings") {
    return (
      <View style={styles.screen}>
        <Text>Settings</Text>
        <Button
          title="Change co-signer quorum"
          onPress={() => setScreen("confirmQuorum")}
        />
      </View>
    );
  }

  return (
    <View style={styles.screen}>
      <Text>Settings</Text>
      <Button title="Confirm quorum change" onPress={onConfirmQuorumChange} />
      {epochIncremented && <Text>Share epoch incremented</Text>}
      {epochIncremented && (
        <Button title="Approval queue" onPress={() => setScreen("queue")} />
      )}
    </View>
  );
}

// Top-level padding on every screen so controls sit cleanly below the
// iPhone 16 Pro Dynamic Island during Maestro E2E (AC: iOS mobile wiring).
const styles = StyleSheet.create({
  screen: { flex: 1, paddingTop: 64, paddingHorizontal: 16 },
});
