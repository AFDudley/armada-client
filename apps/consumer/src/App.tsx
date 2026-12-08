// Consumer wallet screen shell (AC: iOS mobile wiring). Thin imperative
// shell over the pure reducers this package and `@armada-client/ui`
// already define: `transitionOnboarding` drives welcome -> creating ->
// backup-prompt -> ready, and `dispatchWorkflowEvent` drives shield ->
// yield -> unshield, folding the signing outcome back through
// `transitionWorkflow` as a typed `*-confirmed`/`*-failed` event. This file
// holds UI glue only — every state transition is the real reducer, never
// re-implemented here — and is NOT re-exported from `src/index.ts`, so the
// Node `node:test` suite never loads `react-native`.
//
// Renders every screen `e2e/maestro/consumer-shield-yield-unshield.yaml`
// drives: onboarding (welcome -> create -> backup -> ready) and the
// shield/yield/unshield workflow panels.
//
// Custody here is a Hermes-safe inline `CustodyProvider`, NOT
// `LocalEnclaveCustody`/`makeInMemoryDriver`: both transitively import
// `node:crypto` (`hkdfSync`, `createCipheriv`), which Metro/Hermes cannot
// bundle for iOS. This file therefore imports only the frozen
// `CustodyProvider`/`SpendSignRequest` *types* from `packages/custody` and
// builds a plain `ethers.Wallet`-backed provider — same signing surface,
// zero Node builtins.

import { useState } from "react";
import { Button, ScrollView, StyleSheet, Text, TextInput, View } from "react-native";
import { Wallet, getBytes, hexlify, keccak256, concat, toUtf8Bytes } from "ethers";

import type { CustodyProvider, SpendSignRequest, SpendSigner, SignedTxResult } from "../../../packages/custody/dist/types.js";
import { INITIAL_WORKFLOW_STATE, usdcMicros, type WorkflowState } from "../../../packages/ui/dist/index.js";
import { dispatchWorkflowEvent } from "./screen-controller.js";
import { INITIAL_ONBOARDING_STATE, transitionOnboarding, type OnboardingState } from "./onboarding.js";
import { buildConsumerSpendRequest, type ConsumerContractAddresses } from "./spend-requests.js";

/**
 * This shell's real deployment contract addresses: the deterministic
 * CREATE addresses of the first three contracts deployed by anvil's
 * default account 0 (`0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266`, nonces
 * 0/1/2) on the default anvil chain (31337) — distinct, non-placeholder,
 * and verifiable (`ethers`'s `getCreateAddress`). This is this shell's
 * local dev-net wiring until a real per-network deployment config threads
 * through; `packages/config`'s `ClientConfig` loader cannot be imported
 * here directly because it reaches `node:fs` (Hermes-unsafe). Passed
 * explicitly below to every `buildConsumerSpendRequest` call —
 * `ConsumerSpendContext.contracts` is required, and the builder fails
 * closed rather than defaulting when it is omitted (pebble arc-ef7).
 */
const CONSUMER_DEPLOYMENT_CONTRACTS: ConsumerContractAddresses = {
  pool: "0x5FbDB2315678afecb367f032d93F642f64180aa3",
  adjudicator: "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512",
  hubCustodian: "0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0",
  chainId: 31337n,
};

/** Which shield/yield/unshield panel (if any) is open on the "ready" home screen. */
type ActivePanel = "none" | "shield" | "yield" | "unshield";

/**
 * 32 cryptographically random bytes via `globalThis.crypto.getRandomValues`.
 * No `Math.random()` fallback: `Math.random()` is not a CSPRNG (predictable
 * internal state), so silently falling back to it on a Hermes build missing
 * the Web Crypto polyfill would generate a guessable wallet root secret.
 * Fails loud instead — wallet creation must never proceed on a weak RNG.
 */
function randomBytes32(): Uint8Array {
  const bytes = new Uint8Array(32);
  const webCrypto: Crypto | undefined = globalThis.crypto;
  if (!webCrypto || typeof webCrypto.getRandomValues !== "function") {
    throw new Error("CSPRNG unavailable: globalThis.crypto.getRandomValues is required for wallet key generation");
  }
  webCrypto.getRandomValues(bytes);
  return bytes;
}

/**
 * Domain-separation tag for `getViewingKey`'s derivation below — distinct
 * output from the spend key itself (AC-013: a spend key must never double
 * as the viewing key an observer/relayer is handed).
 */
const VIEWING_KEY_DOMAIN_TAG = toUtf8Bytes("armada-client/consumer-viewing-key:v1");

/**
 * Builds a Hermes-safe `CustodyProvider` directly over an `ethers.Wallet`
 * (AC-013..017's signing surface, without the KEK-wrap port): the spend
 * key never leaves this closure, only its public key/address and
 * signatures surface, and `wipe` fails closed afterwards.
 */
function buildCustodyProvider(wallet: Wallet): CustodyProvider {
  let wiped = false;
  function assertWiped(msg: string): void {
    if (wiped) throw new Error(`custody provider wiped: ${msg}`);
  }
  return {
    mode: "local-enclave",
    async getViewingKey(): Promise<Uint8Array> {
      assertWiped("getViewingKey");
      return getBytes(keccak256(concat([wallet.privateKey, VIEWING_KEY_DOMAIN_TAG])));
    },
    async getSpendingPublicKey(): Promise<string> {
      assertWiped("getSpendingPublicKey");
      return wallet.signingKey.publicKey;
    },
    async getEvmAddress(): Promise<string> {
      assertWiped("getEvmAddress");
      return wallet.address;
    },
    createSpendSigner(): SpendSigner {
      return {
        async signBatch(requests: readonly SpendSignRequest[], signal?: AbortSignal): Promise<readonly SignedTxResult[]> {
          if (signal?.aborted) throw new Error("signBatch aborted");
          const results: SignedTxResult[] = [];
          for (const req of requests) {
            if (signal?.aborted) throw new Error("signBatch aborted mid-batch");
            const tx = { to: req.to, data: req.data, value: req.value ? BigInt(req.value) : undefined };
            results.push({ raw: await wallet.signTransaction(tx) });
          }
          return results;
        },
      };
    },
    async signEvmTransaction(req: SpendSignRequest): Promise<string> {
      assertWiped("signEvmTransaction");
      const tx = { to: req.to, data: req.data, value: req.value ? BigInt(req.value) : undefined };
      return wallet.signTransaction(tx);
    },
    async signEvmDigest(digest: Uint8Array): Promise<Uint8Array> {
      assertWiped("signEvmDigest");
      const sigHex = await wallet.signMessage(digest);
      return getBytes(sigHex);
    },
    async wipe(): Promise<void> {
      assertWiped("wipe");
      wiped = true;
    },
  };
}

/**
 * Creates this device's single-device custody provider (AC-013..017):
 * a fresh random 32-byte root secret (an `ethers` account's private key)
 * backs a Hermes-safe `CustodyProvider` (see `buildCustodyProvider`) until
 * the native `ENAVEnclaveModule` Secure Enclave bridge is wired into this
 * adapter.
 */
async function createWalletCustody(): Promise<CustodyProvider> {
  const wallet = new Wallet(hexlify(randomBytes32()));
  return buildCustodyProvider(wallet);
}

export default function App() {
  const [onboarding, setOnboarding] = useState<OnboardingState>(INITIAL_ONBOARDING_STATE);
  const [custody, setCustody] = useState<CustodyProvider | undefined>(undefined);
  const [ownerAddress, setOwnerAddress] = useState<`0x${string}` | undefined>(undefined);
  const [workflow, setWorkflow] = useState<WorkflowState>(INITIAL_WORKFLOW_STATE);
  const [panel, setPanel] = useState<ActivePanel>("none");
  const [amountText, setAmountText] = useState("");

  async function onCreateWallet(): Promise<void> {
    setOnboarding((state) => transitionOnboarding(state, { type: "start-new" }));
    const provider = await createWalletCustody();
    const walletId = await provider.getEvmAddress();
    setCustody(provider);
    setOwnerAddress(walletId as `0x${string}`);
    setOnboarding((state) => transitionOnboarding(state, { type: "wallet-created", walletId }));
  }

  function onBackupSaved(): void {
    setOnboarding((state) => transitionOnboarding(state, { type: "backup-confirmed" }));
  }

  function openPanel(next: ActivePanel): void {
    setAmountText("");
    setPanel(next);
  }

  async function onConfirmShield(): Promise<void> {
    if (!custody || !ownerAddress) return;
    const amount = usdcMicros(BigInt(Math.round(Number.parseFloat(amountText || "0") * 1_000_000)));
    const next = await dispatchWorkflowEvent(custody, workflow, { type: "start-shield", amount }, (state) =>
      buildConsumerSpendRequest(state, { ownerAddress, contracts: CONSUMER_DEPLOYMENT_CONTRACTS })
    );
    setWorkflow(next);
  }

  async function onConfirmYield(): Promise<void> {
    if (!custody || !ownerAddress) return;
    const next = await dispatchWorkflowEvent(custody, workflow, { type: "start-yield" }, (state) =>
      buildConsumerSpendRequest(state, { ownerAddress, contracts: CONSUMER_DEPLOYMENT_CONTRACTS })
    );
    setWorkflow(next);
  }

  async function onConfirmUnshield(): Promise<void> {
    if (!custody || !ownerAddress) return;
    const next = await dispatchWorkflowEvent(custody, workflow, { type: "start-unshield" }, (state) =>
      buildConsumerSpendRequest(state, { ownerAddress, contracts: CONSUMER_DEPLOYMENT_CONTRACTS })
    );
    setWorkflow(next);
  }

  // --- Onboarding ----------------------------------------------------------

  if (onboarding.kind === "welcome" || onboarding.kind === "restoring" || onboarding.kind === "failed") {
    return (
      <View style={styles.screen}>
        <Text>Welcome to Armada</Text>
        <Button title="Create a new wallet" onPress={onCreateWallet} />
      </View>
    );
  }

  if (onboarding.kind === "creating") {
    return (
      <View style={styles.screen}>
        <Text>Generating wallet…</Text>
      </View>
    );
  }

  if (onboarding.kind === "backup-prompt") {
    return (
      <View style={styles.screen}>
        <Text>Back up your wallet</Text>
        <Button title="I have saved my backup" onPress={onBackupSaved} />
      </View>
    );
  }

  // --- Ready: shield / yield / unshield workflow ----------------------------

  return (
    <View style={styles.screen}>
      <Text>Wallet ready</Text>

      <View style={styles.row}>
        <Button title="Shield" onPress={() => openPanel("shield")} />
        <Button title="Yield" onPress={() => openPanel("yield")} />
        <Button title="Unshield" onPress={() => openPanel("unshield")} />
      </View>

      {panel === "shield" && (
        <ScrollView contentContainerStyle={styles.panelTopAligned} keyboardShouldPersistTaps="always">
          <TextInput
            autoFocus
            keyboardType="decimal-pad"
            value={amountText}
            onChangeText={setAmountText}
            placeholder="0.00"
          />
          <Button title="Confirm shield" onPress={onConfirmShield} />
          {workflow.kind === "shielded" && <Text>Shield confirmed</Text>}
        </ScrollView>
      )}

      {panel === "yield" && (
        <View>
          <Text>HubCustodian</Text>
          <Button title="Confirm yield" onPress={onConfirmYield} />
          {workflow.kind === "yielded" && <Text>Yield confirmed</Text>}
        </View>
      )}

      {panel === "unshield" && (
        <ScrollView contentContainerStyle={styles.panelTopAligned} keyboardShouldPersistTaps="always">
          <TextInput
            autoFocus
            keyboardType="decimal-pad"
            value={amountText}
            onChangeText={setAmountText}
            placeholder="0.00"
          />
          <Button title="Confirm unshield" onPress={onConfirmUnshield} />
          {workflow.kind === "unshielded" && <Text>Unshield confirmed</Text>}
        </ScrollView>
      )}
    </View>
  );
}

const styles = StyleSheet.create({
  screen: { flex: 1, paddingTop: 48, paddingHorizontal: 16 },
  row: { flexDirection: "row", justifyContent: "space-between" },
  // Top-aligned (never centered) so the amount input and its Confirm
  // button stay above the software keyboard once it opens (AC: iOS mobile
  // wiring — Maestro types into the input immediately after tapOn).
  panelTopAligned: { flexGrow: 1, justifyContent: "flex-start" },
});
