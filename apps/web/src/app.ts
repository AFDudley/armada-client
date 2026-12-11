/**
 * Browser UI controller & view renderer for the Stage 0 (S0-2) end-to-end
 * flow: Shield USDC -> Open HubCustodian Yield Channel -> Accrue Interest ->
 * Watchtower Dispute Protection -> Settle via SHIELD -> Unshield to EOA.
 *
 * Every transition is decided by the daemon's `core_model::step` (via
 * `api.ts`'s `postAction`) — this file only reads form inputs, calls the
 * typed client, and renders whatever `ClientMode`/`ClientEffect` came back.
 * No `node:*` import, no duplicated state-machine logic.
 */

import {
  getHealth,
  getState,
  postAction,
  backupExport,
  backupRestore,
  getLogs,
  getWatchtowerResponses,
  getFees,
  getHubCustodianStatus,
  getActionReceipts,
  createMetalexEngagement,
  getMetalexEngagements,
  signAndRelayMetalexAgreement,
  fundFromPool,
  fundFromNitro,
  returnToPool,
  submitEoi,
  recallEoi,
  signDealAndPay,
  DaemonApiError,
  type ClientEvent,
  type BackupEnvelope,
} from "./api.js";
import {
  ethChainId,
  ethBlockNumber,
  ethGetTransactionReceipt,
  detectEip1193Provider,
  Eip1193RpcAdapter,
  getPoolTreeStatus,
  tryLoadArmadaWasm,
  readArmadaWasmVersion,
} from "./browser-chain.js";

function requireElement<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (el === null) {
    throw new Error(`missing element #${id}`);
  }
  return el as T;
}

function requireNumber(input: HTMLInputElement): number {
  const value = Number(input.value);
  if (!Number.isFinite(value) || value < 0) {
    throw new Error(`invalid amount in #${input.id}: ${input.value}`);
  }
  return value;
}

class App {
  private readonly baseUrlInput = requireElement<HTMLInputElement>("base-url");
  private readonly modeDisplay = requireElement<HTMLElement>("mode-display");
  private readonly log = requireElement<HTMLElement>("log");
  private backupEnvelope: BackupEnvelope | null = null;
  private activeMode: "daemon" | "standalone" = "daemon";

  private baseUrl(): string {
    return this.baseUrlInput.value.replace(/\/$/, "");
  }

  private rpcUrl(): string {
    return requireElement<HTMLInputElement>("rpc-url").value.replace(/\/$/, "");
  }

  /**
   * Toggles between Daemon Mode (HTTP API client, `baseUrl()`) and
   * Standalone Browser RPC Mode (direct `fetch`-based JSON-RPC, `rpcUrl()`)
   * — purely a UI-surface switch; neither mode re-derives the other's
   * state-machine logic (`postAction` still owns daemon mode, a future
   * `WasmCoreAdapter` would own standalone mode — see `browser-chain.ts`).
   */
  setMode(mode: "daemon" | "standalone"): void {
    this.activeMode = mode;
    requireElement<HTMLElement>("active-mode-output").textContent = mode;
    requireElement<HTMLElement>("standalone-panel").classList.toggle(
      "is-hidden",
      mode !== "standalone",
    );
  }

  private appendLog(line: string): void {
    this.log.textContent = `${this.log.textContent ?? ""}${line}\n`;
    this.log.scrollTop = this.log.scrollHeight;
  }

  private async refreshState(): Promise<void> {
    const state = await getState(this.baseUrl());
    this.modeDisplay.textContent = JSON.stringify(state.mode, null, 2);
  }

  private async runEvent(event: ClientEvent): Promise<void> {
    try {
      const response = await postAction(this.baseUrl(), event);
      this.appendLog(
        `${event.type} -> accepted=${response.accepted} effect=${response.effect.type} mode=${JSON.stringify(response.mode)}`,
      );
      await this.refreshState();
    } catch (err) {
      const message =
        err instanceof DaemonApiError
          ? `${err.status}: ${err.message}`
          : String(err);
      this.appendLog(`error: ${message}`);
    }
  }

  async connect(): Promise<void> {
    try {
      const health = await getHealth(this.baseUrl());
      this.appendLog(
        `connected: core_model=${health.core_model} relayer_enabled=${health.relayer_enabled}`,
      );
      await this.refreshState();
    } catch (err) {
      const message =
        err instanceof DaemonApiError
          ? `${err.status}: ${err.message}`
          : String(err);
      this.appendLog(`connect failed: ${message}`);
    }
  }

  async shield(): Promise<void> {
    const amount = requireNumber(
      requireElement<HTMLInputElement>("shield-amount"),
    );
    await this.runEvent({ type: "Shield", amount });
  }

  async openYieldChannel(): Promise<void> {
    const channel_id = requireNumber(
      requireElement<HTMLInputElement>("channel-id"),
    );
    const amount = requireNumber(
      requireElement<HTMLInputElement>("channel-amount"),
    );
    await this.runEvent({ type: "OpenYieldChannel", channel_id, amount });
  }

  async accrueYield(): Promise<void> {
    const delta = requireNumber(
      requireElement<HTMLInputElement>("accrue-delta"),
    );
    await this.runEvent({ type: "AccrueYield", delta });
  }

  async registerChallenge(): Promise<void> {
    const challenge_turn = requireNumber(
      requireElement<HTMLInputElement>("challenge-turn"),
    );
    await this.runEvent({ type: "ChallengeRegistered", challenge_turn });
  }

  async settle(): Promise<void> {
    await this.runEvent({ type: "SettleShield" });
  }

  async unshield(): Promise<void> {
    const amount = requireNumber(
      requireElement<HTMLInputElement>("unshield-amount"),
    );
    await this.runEvent({ type: "Unshield", amount });
  }

  async backupExportAction(): Promise<void> {
    const output = requireElement<HTMLElement>("backup-envelope");
    try {
      const passphrase =
        requireElement<HTMLInputElement>("backup-passphrase").value;
      const root_secret_hex =
        requireElement<HTMLInputElement>("backup-root-secret").value;
      const creation_block = requireNumber(
        requireElement<HTMLInputElement>("backup-creation-block"),
      );
      const envelope = await backupExport(this.baseUrl(), {
        root_secret_hex,
        creation_block,
        passphrase,
      });
      this.backupEnvelope = envelope;
      output.textContent = JSON.stringify(envelope, null, 2);
    } catch (err) {
      const message =
        err instanceof DaemonApiError
          ? `${err.status}: ${err.message}`
          : String(err);
      output.textContent = `error: ${message}`;
    }
  }

  async backupRestoreAction(): Promise<void> {
    const output = requireElement<HTMLElement>("backup-envelope");
    try {
      if (this.backupEnvelope === null) {
        throw new Error("no backup envelope to restore — export first");
      }
      const passphrase =
        requireElement<HTMLInputElement>("backup-passphrase").value;
      const payload = await backupRestore(this.baseUrl(), {
        ...this.backupEnvelope,
        passphrase,
      });
      output.textContent = JSON.stringify(payload, null, 2);
    } catch (err) {
      const message =
        err instanceof DaemonApiError
          ? `${err.status}: ${err.message}`
          : String(err);
      output.textContent = `error: ${message}`;
    }
  }

  async refreshLogs(): Promise<void> {
    const output = requireElement<HTMLElement>("logs-output");
    try {
      const fromBlockInput =
        requireElement<HTMLInputElement>("logs-from-block").value;
      const toBlockInput =
        requireElement<HTMLInputElement>("logs-to-block").value;
      const contractInput =
        requireElement<HTMLInputElement>("logs-contract").value;
      const params: {
        fromBlock?: number;
        toBlock?: number;
        contract?: string;
      } = {};
      if (fromBlockInput !== "") {
        params.fromBlock = Number(fromBlockInput);
      }
      if (toBlockInput !== "") {
        params.toBlock = Number(toBlockInput);
      }
      if (contractInput !== "") {
        params.contract = contractInput;
      }
      const response = await getLogs(this.baseUrl(), params);
      output.textContent = JSON.stringify(response, null, 2);
    } catch (err) {
      const message =
        err instanceof DaemonApiError
          ? `${err.status}: ${err.message}`
          : String(err);
      output.textContent = `error: ${message}`;
    }
  }

  async refreshWatchtower(): Promise<void> {
    const output = requireElement<HTMLElement>("watchtower-output");
    try {
      const response = await getWatchtowerResponses(this.baseUrl());
      output.textContent = JSON.stringify(response.responses, null, 2);
    } catch (err) {
      const message =
        err instanceof DaemonApiError
          ? `${err.status}: ${err.message}`
          : String(err);
      output.textContent = `error: ${message}`;
    }
  }

  async refreshFees(): Promise<void> {
    const output = requireElement<HTMLElement>("fees-output");
    try {
      const quote = await getFees(this.baseUrl());
      output.textContent = JSON.stringify(quote, null, 2);
    } catch (err) {
      if (err instanceof DaemonApiError && err.status === 404) {
        output.textContent = "relayer disabled";
        return;
      }
      const message =
        err instanceof DaemonApiError
          ? `${err.status}: ${err.message}`
          : String(err);
      output.textContent = `error: ${message}`;
    }
  }

  /**
   * MetaLeX Act 1 (cyberSign, pebble arc-326): creates an ephemeral
   * engagement — the daemon enforces AC-036 monotonic non-reuse via
   * `core_model::engagement_step` before ever deriving the clean address,
   * so a resubmitted/lower index comes back `accepted: false`, never an
   * exception. "0 ETH" is the invariant a freshly derived engagement
   * address carries BY CONSTRUCTION (it has never been disclosed before
   * this call), not a live chain read — this panel has no RPC
   * credentials of its own, only the daemon's HTTP API.
   */
  async metalexCreateEngagement(): Promise<void> {
    const output = requireElement<HTMLElement>("metalex-engagement-output");
    try {
      const root_secret_hex = requireElement<HTMLInputElement>(
        "metalex-root-secret",
      ).value;
      const persona_tag = requireElement<HTMLInputElement>(
        "metalex-persona-tag",
      ).value;
      const index = requireNumber(
        requireElement<HTMLInputElement>("metalex-index"),
      );
      const response = await createMetalexEngagement(this.baseUrl(), {
        root_secret_hex,
        persona_tag,
        kind: "ephemeral",
        index,
      });
      if (response.accepted) {
        output.textContent = `address: ${response.address}\nbalance: 0 ETH (freshly derived — never funded)`;
      } else {
        output.textContent = `rejected: ${response.rejection}`;
      }
    } catch (err) {
      const message =
        err instanceof DaemonApiError
          ? `${err.status}: ${err.message}`
          : String(err);
      output.textContent = `error: ${message}`;
    }
  }

  async metalexRefreshEngagements(): Promise<void> {
    const output = requireElement<HTMLElement>("metalex-engagements-list");
    try {
      const response = await getMetalexEngagements(this.baseUrl());
      output.textContent = JSON.stringify(response.engagements, null, 2);
    } catch (err) {
      const message =
        err instanceof DaemonApiError
          ? `${err.status}: ${err.message}`
          : String(err);
      output.textContent = `error: ${message}`;
    }
  }

  /**
   * Signs and relays a cyberSign agreement: the daemon verifies the real
   * on-chain `CyberAgreementRegistry.agreements(contractId)` has
   * `finalizer == address(0)` before ever deriving a signature, signs the
   * EIP-712 `SignatureData` digest with the engagement's own key (zero
   * raw key material crosses this HTTP call — only the derived address
   * and the final signature do), and submits `signContractFor` through
   * the daemon's relayer pipeline.
   */
  async metalexSignAndRelay(): Promise<void> {
    const output = requireElement<HTMLElement>("metalex-sign-output");
    try {
      const root_secret_hex = requireElement<HTMLInputElement>(
        "metalex-root-secret",
      ).value;
      const persona_tag = requireElement<HTMLInputElement>(
        "metalex-persona-tag",
      ).value;
      const index = requireNumber(
        requireElement<HTMLInputElement>("metalex-index"),
      );
      const chain_id = requireNumber(
        requireElement<HTMLInputElement>("metalex-chain-id"),
      );
      const contract_id_hex = requireElement<HTMLInputElement>(
        "metalex-contract-id",
      ).value;
      const legal_contract_uri =
        requireElement<HTMLInputElement>("metalex-legal-uri").value;
      const response = await signAndRelayMetalexAgreement(this.baseUrl(), {
        root_secret_hex,
        persona_tag,
        index,
        chain_id,
        contract_id_hex,
        legal_contract_uri,
        global_fields: [],
        party_fields: [],
        global_values: [],
        party_values: [],
        fill_unallocated: false,
        secret: "",
      });
      output.textContent = `txHash: ${response.tx_hash}\nsigner: ${response.signer}\nonChainSignatureVerified: ${String(response.on_chain_signature_verified)}`;
    } catch (err) {
      const message =
        err instanceof DaemonApiError
          ? `${err.status}: ${err.message}`
          : String(err);
      output.textContent = `error: ${message}`;
    }
  }

  /**
   * MetaLeX Act 2 (cyberRAISE, pebble arc-da3; M7/arc-622d adds the
   * "Fund via Nitro Hub" source): funds the engagement's derived clean
   * address ("0xClean_3" in the pebble statement) either from the
   * configured `PrivacyPool` (the daemon refuses unless a real inbound
   * ERC-20 `Transfer` log confirms the pool as the EXCLUSIVE source —
   * AC-038 inbound provenance, never a client-claimed amount) or from the
   * armada-nitro `HubCustodian`'s own standing inventory
   * (`POST /metalex/fund-from-nitro`): a co-signed off-chain channel
   * update (AC-031) plus a real FROST-signed `HubCustodian.execute`
   * payout, both re-verified daemon-side — this panel only ever passes
   * the operator-supplied FROST signature fields straight
   * through, never deriving or holding that key material itself.
   */
  async cyberraiseFundFromPool(): Promise<void> {
    const output = requireElement<HTMLElement>("cyberraise-output");
    try {
      const chain_id = requireNumber(
        requireElement<HTMLInputElement>("cyberraise-chain-id"),
      );
      const target_address = requireElement<HTMLInputElement>(
        "cyberraise-clean-address",
      ).value;
      const source = requireElement<HTMLSelectElement>(
        "cyberraise-funding-source",
      ).value;
      if (source === "armada_nitro_hub") {
        const response = await fundFromNitro(this.baseUrl(), {
          chain_id,
          target_address,
          channel_id_hex: requireElement<HTMLInputElement>(
            "cyberraise-nitro-channel-id",
          ).value,
          amount_hex: requireElement<HTMLInputElement>(
            "cyberraise-nitro-amount-hex",
          ).value,
          channel_update_digest_hex: requireElement<HTMLInputElement>(
            "cyberraise-nitro-channel-update-digest",
          ).value,
          channel_update_signature_hex: requireElement<HTMLInputElement>(
            "cyberraise-nitro-channel-update-signature",
          ).value,
          execute_signature_commitment_x_hex: requireElement<HTMLInputElement>(
            "cyberraise-nitro-execute-commitment-x",
          ).value,
          execute_signature_commitment_y_hex: requireElement<HTMLInputElement>(
            "cyberraise-nitro-execute-commitment-y",
          ).value,
          execute_signature_z_hex: requireElement<HTMLInputElement>(
            "cyberraise-nitro-execute-z",
          ).value,
        });
        output.textContent = response.accepted
          ? `funded via Nitro Hub: address=${response.address} channelUpdateVerified=${String(response.channel_update_verified)} payoutStatus=${String(response.payout_status)}`
          : `rejected: ${response.rejection}`;
        return;
      }
      const response = await fundFromPool(this.baseUrl(), {
        chain_id,
        target_address,
        source: "privacy_pool",
      });
      output.textContent = response.accepted
        ? `funded: address=${response.address} source=${response.source}`
        : `rejected: ${response.rejection}`;
    } catch (err) {
      const message =
        err instanceof DaemonApiError
          ? `${err.status}: ${err.message}`
          : String(err);
      output.textContent = `error: ${message}`;
    }
  }

  /** Submits a `RoundManager` EOI — refused unless the engagement is already funded from the pool (AC-038 reuse). */
  async cyberraiseSubmitEoi(): Promise<void> {
    const output = requireElement<HTMLElement>("cyberraise-output");
    try {
      const response = await submitEoi(this.baseUrl(), {
        root_secret_hex: requireElement<HTMLInputElement>("metalex-root-secret")
          .value,
        persona_tag: requireElement<HTMLInputElement>("metalex-persona-tag")
          .value,
        index: requireNumber(requireElement<HTMLInputElement>("metalex-index")),
        chain_id: requireNumber(
          requireElement<HTMLInputElement>("cyberraise-chain-id"),
        ),
        round_manager: requireElement<HTMLInputElement>(
          "cyberraise-round-manager",
        ).value,
        round_id_hex: requireElement<HTMLInputElement>("cyberraise-round-id")
          .value,
        amount_hex: requireElement<HTMLInputElement>("cyberraise-amount-hex")
          .value,
      });
      output.textContent = `submitEOI txHash: ${response.tx_hash}\nsigner: ${response.signer}`;
    } catch (err) {
      const message =
        err instanceof DaemonApiError
          ? `${err.status}: ${err.message}`
          : String(err);
      output.textContent = `error: ${message}`;
    }
  }

  /** Reads the real on-chain `CyberAgreementRegistry` finalizer (refusing unless it is exactly this engagement's own address — AC-036 non-reuse) then signs and pays the `DealManager` deal. */
  async cyberraiseSignDealAndPay(): Promise<void> {
    const output = requireElement<HTMLElement>("cyberraise-output");
    try {
      const response = await signDealAndPay(this.baseUrl(), {
        root_secret_hex: requireElement<HTMLInputElement>("metalex-root-secret")
          .value,
        persona_tag: requireElement<HTMLInputElement>("metalex-persona-tag")
          .value,
        index: requireNumber(requireElement<HTMLInputElement>("metalex-index")),
        chain_id: requireNumber(
          requireElement<HTMLInputElement>("cyberraise-chain-id"),
        ),
        cyber_agreement_registry: requireElement<HTMLInputElement>(
          "cyberraise-cyber-agreement-registry",
        ).value,
        deal_manager: requireElement<HTMLInputElement>(
          "cyberraise-deal-manager",
        ).value,
        deal_id_hex: requireElement<HTMLInputElement>("cyberraise-round-id")
          .value,
        amount_hex: requireElement<HTMLInputElement>("cyberraise-amount-hex")
          .value,
      });
      output.textContent = `payDeal txHash: ${response.tx_hash}\nsigner: ${response.signer}\nfinalizerVerified: ${String(response.finalizer_verified)}`;
    } catch (err) {
      const message =
        err instanceof DaemonApiError
          ? `${err.status}: ${err.message}`
          : String(err);
      output.textContent = `error: ${message}`;
    }
  }

  /** Recalls (withdraws) a previously submitted EOI from `RoundManager`. */
  async cyberraiseRecallEoi(): Promise<void> {
    const output = requireElement<HTMLElement>("cyberraise-output");
    try {
      const response = await recallEoi(this.baseUrl(), {
        root_secret_hex: requireElement<HTMLInputElement>("metalex-root-secret")
          .value,
        persona_tag: requireElement<HTMLInputElement>("metalex-persona-tag")
          .value,
        index: requireNumber(requireElement<HTMLInputElement>("metalex-index")),
        chain_id: requireNumber(
          requireElement<HTMLInputElement>("cyberraise-chain-id"),
        ),
        round_manager: requireElement<HTMLInputElement>(
          "cyberraise-round-manager",
        ).value,
        round_id_hex: requireElement<HTMLInputElement>("cyberraise-round-id")
          .value,
      });
      output.textContent = `recallEOI txHash: ${response.tx_hash}\nsigner: ${response.signer}`;
    } catch (err) {
      const message =
        err instanceof DaemonApiError
          ? `${err.status}: ${err.message}`
          : String(err);
      output.textContent = `error: ${message}`;
    }
  }

  /**
   * Returns remaining proceeds to a `"0zk..."` shielded destination — the
   * daemon classifies the destination and gaslessly shields back to the
   * pool once a real outbound `Transfer` log confirms it (AC-038 outbound
   * provenance); `destination` echoed back here IS the shielded 0zk
   * balance's new home, the closest "shielded 0zk USDC balance" display
   * this credential-free browser panel can honestly show without a live
   * Railgun wallet scan of its own.
   */
  async cyberraiseReturnToPool(): Promise<void> {
    const output = requireElement<HTMLElement>("cyberraise-output");
    try {
      const chain_id = requireNumber(
        requireElement<HTMLInputElement>("cyberraise-chain-id"),
      );
      const source_address = requireElement<HTMLInputElement>(
        "cyberraise-clean-address",
      ).value;
      const destination = requireElement<HTMLInputElement>(
        "cyberraise-zero-zk-destination",
      ).value;
      const response = await returnToPool(this.baseUrl(), {
        chain_id,
        source_address,
        destination,
      });
      output.textContent = response.accepted
        ? `returned to 0zk: shielded 0zk USDC destination=${response.destination}`
        : `rejected: ${response.rejection}`;
    } catch (err) {
      const message =
        err instanceof DaemonApiError
          ? `${err.status}: ${err.message}`
          : String(err);
      output.textContent = `error: ${message}`;
    }
  }

  // -------------------------------------------------------------------------
  // Standalone Browser RPC Mode — direct `fetch`-based JSON-RPC, EIP-1193,
  // and live-RPC `PoolSol` reads (`browser-chain.ts`); zero daemon involved.
  // -------------------------------------------------------------------------

  async rpcConnect(): Promise<void> {
    const output = requireElement<HTMLElement>("rpc-status-output");
    try {
      const [chainId, blockNumber] = await Promise.all([
        ethChainId(this.rpcUrl()),
        ethBlockNumber(this.rpcUrl()),
      ]);
      output.textContent = `chainId: ${chainId}\nblockNumber: ${blockNumber}`;
    } catch (err) {
      output.textContent = `error: ${String(err)}`;
    }
  }

  async detectEip1193(): Promise<void> {
    const output = requireElement<HTMLElement>("eip1193-output");
    const provider = detectEip1193Provider();
    if (provider === null) {
      output.textContent = "(not detected — no window.ethereum)";
      return;
    }
    try {
      const chainId = await new Eip1193RpcAdapter(provider).chainId();
      output.textContent = `detected: window.ethereum, chainId=${chainId}`;
    } catch (err) {
      output.textContent = `detected, but request failed: ${String(err)}`;
    }
  }

  async refreshPoolTree(): Promise<void> {
    const output = requireElement<HTMLElement>("pool-tree-output");
    try {
      const poolAddress =
        requireElement<HTMLInputElement>("pool-address").value;
      const status = await getPoolTreeStatus(this.rpcUrl(), poolAddress);
      output.textContent = `merkleRoot: ${status.merkleRoot}\nnextLeafIndex: ${status.nextLeafIndex}\ntreeNumber: ${status.treeNumber}`;
    } catch (err) {
      output.textContent = `error: ${String(err)}`;
    }
  }

  async checkWasmCore(): Promise<void> {
    const badge = requireElement<HTMLElement>("wasm-status");
    const wasmUrl = requireElement<HTMLInputElement>("wasm-url").value;
    const status = await tryLoadArmadaWasm(wasmUrl);
    if (status.state !== "ready") {
      badge.dataset.state = "unavailable";
      badge.textContent = `unavailable: ${status.reason}`;
      return;
    }
    try {
      const version = readArmadaWasmVersion(status.instance);
      badge.dataset.state = "ready";
      badge.textContent = `ready: ${version}`;
    } catch (err) {
      badge.dataset.state = "unavailable";
      badge.textContent = `unavailable: ${String(err)}`;
    }
  }

  // -------------------------------------------------------------------------
  // HubCustodian live status (daemon mode; `GET /hub-custodian/status`).
  // -------------------------------------------------------------------------

  async refreshHubCustodian(): Promise<void> {
    const output = requireElement<HTMLElement>("hubcustodian-output");
    try {
      const status = await getHubCustodianStatus(this.baseUrl());
      requireElement<HTMLElement>("hubcustodian-group-key-x").textContent =
        status.group_key_x_hex;
      requireElement<HTMLElement>("hubcustodian-group-key-y").textContent =
        status.group_key_y_hex;
      requireElement<HTMLElement>("hubcustodian-nonce").textContent =
        status.nonce_hex;
      output.textContent = JSON.stringify(status, null, 2);
    } catch (err) {
      if (err instanceof DaemonApiError && err.status === 404) {
        output.textContent =
          "HubCustodian disabled (daemon started without --hub-custodian)";
        return;
      }
      const message =
        err instanceof DaemonApiError
          ? `${err.status}: ${err.message}`
          : String(err);
      output.textContent = `error: ${message}`;
    }
  }

  // -------------------------------------------------------------------------
  // Action Tx Receipts — daemon mode lists `GET /action/receipts`;
  // standalone mode reads the single real receipt directly off-chain via
  // `eth_getTransactionReceipt` (there is no daemon to list anything from).
  // -------------------------------------------------------------------------

  async checkActionReceipt(): Promise<void> {
    const output = requireElement<HTMLElement>("action-receipts-output");
    const txHash =
      requireElement<HTMLInputElement>("receipt-tx-hash").value.trim();
    try {
      if (this.activeMode === "standalone") {
        if (txHash === "") {
          throw new Error(
            "standalone mode needs a tx hash to look up — the daemon's receipt list is unavailable",
          );
        }
        const receipt = await ethGetTransactionReceipt(this.rpcUrl(), txHash);
        output.textContent =
          receipt === null
            ? `(no receipt yet for ${txHash})`
            : JSON.stringify(receipt, null, 2);
        return;
      }
      const response = await getActionReceipts(this.baseUrl());
      const receipts =
        txHash === ""
          ? response.receipts
          : response.receipts.filter((r) => r.tx_hash === txHash);
      output.textContent = JSON.stringify(receipts, null, 2);
    } catch (err) {
      const message =
        err instanceof DaemonApiError
          ? `${err.status}: ${err.message}`
          : String(err);
      output.textContent = `error: ${message}`;
    }
  }
}

function bindClick(id: string, handler: () => Promise<void>): void {
  requireElement<HTMLButtonElement>(id).addEventListener("click", () => {
    handler().catch((err: unknown) => {
      console.error(err);
    });
  });
}

function main(): void {
  const app = new App();
  bindClick("btn-connect", () => app.connect());
  bindClick("btn-shield", () => app.shield());
  bindClick("btn-open-channel", () => app.openYieldChannel());
  bindClick("btn-accrue", () => app.accrueYield());
  bindClick("btn-challenge", () => app.registerChallenge());
  bindClick("btn-settle", () => app.settle());
  bindClick("btn-unshield", () => app.unshield());
  bindClick("btn-backup-export", () => app.backupExportAction());
  bindClick("btn-backup-restore", () => app.backupRestoreAction());
  bindClick("btn-logs-refresh", () => app.refreshLogs());
  bindClick("btn-watchtower-refresh", () => app.refreshWatchtower());
  bindClick("btn-fees-refresh", () => app.refreshFees());
  bindClick("btn-metalex-create-engagement", () =>
    app.metalexCreateEngagement(),
  );
  bindClick("btn-metalex-engagements-refresh", () =>
    app.metalexRefreshEngagements(),
  );
  bindClick("btn-metalex-sign-and-relay", () => app.metalexSignAndRelay());
  bindClick("btn-cyberraise-fund-from-pool", () =>
    app.cyberraiseFundFromPool(),
  );
  bindClick("btn-cyberraise-submit-eoi", () => app.cyberraiseSubmitEoi());
  bindClick("btn-cyberraise-sign-deal-and-pay", () =>
    app.cyberraiseSignDealAndPay(),
  );
  bindClick("btn-cyberraise-recall-eoi", () => app.cyberraiseRecallEoi());
  bindClick("btn-cyberraise-return-to-pool", () =>
    app.cyberraiseReturnToPool(),
  );
  bindClick("btn-rpc-connect", () => app.rpcConnect());
  bindClick("btn-eip1193-detect", () => app.detectEip1193());
  bindClick("btn-pool-tree-refresh", () => app.refreshPoolTree());
  bindClick("btn-wasm-check", () => app.checkWasmCore());
  bindClick("btn-hubcustodian-refresh", () => app.refreshHubCustodian());
  bindClick("btn-receipt-check", () => app.checkActionReceipt());
  requireElement<HTMLInputElement>("mode-daemon").addEventListener(
    "change",
    () => app.setMode("daemon"),
  );
  requireElement<HTMLInputElement>("mode-standalone").addEventListener(
    "change",
    () => app.setMode("standalone"),
  );
  app.setMode("daemon");
}

document.addEventListener("DOMContentLoaded", main);
