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

import "./global-polyfill.js";
import { toBeHex, ZeroHash } from "ethers";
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
  postRegisterCheckpoint,
  openChannel,
  getChannel,
  proposeTurn,
  signTurn,
  createMetalexEngagement,
  getMetalexEngagements,
  signAndRelayMetalexAgreement,
  fundFromPool,
  fundFromNitro,
  returnToPool,
  submitEoi,
  recallEoi,
  signDealAndPay,
  getConfig,
  postPoolSync,
  postPoolMerkleProof,
  postHubSwapFund,
  postHubSwapFundHubUsdc,
  postHubSwapQuote,
  postHubSwapCountersign,
  getHubInventory,
  postHubVaultWrap,
  postHubVaultShieldWaUsdc,
  postHubVaultDepositWaUsdc,
  postWalletRedeemWaUsdc,
  DaemonApiError,
  type ActionReceipt,
  type ClientEvent,
  type ClientMode,
  type BackupEnvelope,
  type DaemonConfig,
  type WireFixedPart,
  type WireVariablePart,
  type WireChannelSignature,
  type NitroTurnOutcome,
} from "./api.js";
import {
  buildDualAssetOutcome,
  addressToDestinationBytes32,
  computeOwnedNoteNpk,
  buildPerAssetShieldTransferTx,
  applyAtomicSwapBalances,
  readWaUsdcPreviewDeposit,
  readWaUsdcConvertToAssets,
  type DualAssetChannelBalances,
  type Option2SwapAssets,
} from "./option2-swap.js";
import {
  ethChainId,
  ethBlockNumber,
  ethGetTransactionReceipt,
  detectEip1193Provider,
  Eip1193RpcAdapter,
  getPoolTreeStatus,
  getErc20Balance,
  waitForTransactionReceipt,
  tryLoadArmadaWasm,
  type SnarkjsGlobal,
  type ReleaseManifest,
} from "./browser-chain.js";
import {
  initBrowserWallet,
  createLiveDaemonProver,
  createLiveBrowserProver,
  createDaemonRustProver,
  createBrowserSnarkjsProver,
  buildLiveShieldTx,
  buildLiveDepositFromNoteTx,
  buildLiveConcludeAndTransferTxs,
  buildLiveUnshieldTx,
  scanPoolMerkleTree,
  type BrowserWallet,
  type SpendableNote,
  computeChannelId,
  computeSettleNpk,
  type AdjudicatorFixedPart,
  type AdjudicatorSingleAssetExit,
  type AdjudicatorChannelSignature,
  type ConcludeAndTransferFinalState,
} from "./wallet-flow.js";
import type { ArmadaWasmCore } from "@armada-client/wasm-core";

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

/** Best-effort optional global `snarkjs` — absent until Standalone Browser
 * Mode's `ensureSnarkjsLoaded` lazy-loads the vendor script. */
function getSnarkjsGlobal(): SnarkjsGlobal | undefined {
  const globalWithSnarkjs = globalThis as { snarkjs?: SnarkjsGlobal };
  return globalWithSnarkjs.snarkjs;
}

class App {
  private readonly baseUrlInput = requireElement<HTMLInputElement>("base-url");
  private readonly modeDisplay = requireElement<HTMLElement>("mode-display");
  private readonly log = requireElement<HTMLElement>("log");
  private backupEnvelope: BackupEnvelope | null = null;
  private activeMode: "daemon" | "standalone" = "daemon";
  private daemonConfig: DaemonConfig | null = null;
  private hubPeerConfig: DaemonConfig | null = null;
  private wasmCore: ArmadaWasmCore | null = null;
  private livePoolSyncedThrough = 0;
  private liveShieldedNote:
    | (SpendableNote & { commitmentHex: string; tokenAddress?: string })
    | null = null;
  private liveHeldNote:
    | (SpendableNote & { channelId: string; commitmentHex: string })
    | null = null;
  private liveFixedPart: AdjudicatorFixedPart | null = null;
  private liveChannelParticipants: readonly string[] = [];
  // ADR-0017 Option 2 — the channel's own dual-asset `[USDC, waUSDC]`
  // ledger (I2), and the Hub Custodian's own real on-chain `waUSDC`
  // deposit note held by the channel (`AdjudicatorSol.depositFromNote`'s
  // own public `depositRandom` calldata — see `#hub-wausdc-held-note-*`
  // in `index.html`), spent by `#btn-settle`'s `transfer(assetIndex=1)`.
  private liveOption2Assets: Option2SwapAssets | null = null;
  private liveOption2Balances: DualAssetChannelBalances | null = null;
  private hubWaUsdcHeldNote:
    | (SpendableNote & { commitmentHex: string })
    | null = null;
  private standaloneWallet: BrowserWallet | null = null;
  private standaloneShieldedNote: SpendableNote | null = null;
  private standaloneMode: ClientMode = { type: "Idle" };
  private dashboardIntervalArmed = false;

  private baseUrl(): string {
    return this.baseUrlInput.value.replace(/\/$/, "");
  }

  private hubPeerUrl(): string | null {
    const val = requireElement<HTMLInputElement>("hub-peer-url").value.trim();
    return val === "" ? null : val.replace(/\/$/, "");
  }

  private rpcUrl(): string {
    return requireElement<HTMLInputElement>("rpc-url").value.replace(/\/$/, "");
  }

  private toWireFixedPart(fp: AdjudicatorFixedPart): WireFixedPart {
    return {
      participants: [...fp.participants],
      channel_nonce: Number(fp.channelNonce),
      app_definition: fp.appDefinition,
      challenge_duration: Number(fp.challengeDuration),
    };
  }

  private toWireVariablePart(vp: {
    readonly outcome: readonly AdjudicatorSingleAssetExit[];
    readonly appData: string;
    readonly turnNum: number;
    readonly isFinal: boolean;
  }): WireVariablePart {
    return {
      outcome: vp.outcome.map((e) => ({
        asset: e.asset,
        asset_metadata: {
          asset_type: e.assetMetadata.assetType,
          metadata_hex: e.assetMetadata.metadata,
        },
        allocations: e.allocations.map((a) => ({
          destination: a.destination,
          amount: `0x${a.amount.toString(16)}`,
          allocation_type: a.allocationType,
          metadata_hex: a.metadata,
        })),
      })),
      app_data_hex: vp.appData,
      turn_num: vp.turnNum,
      is_final: vp.isFinal,
    };
  }

  private toAdjudicatorSig(
    sig: WireChannelSignature,
  ): AdjudicatorChannelSignature {
    return { v: sig.v, r: sig.r, s: sig.s, raw: sig.raw_hex };
  }

  private freshRandomHex16(): string {
    const bytes = new Uint8Array(16);
    globalThis.crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  /** A fresh 32-byte hex root secret — used for a throwaway in-browser
   * wallet (the Hub's own funding wallet in `hubSelfFundWaUsdc`), never
   * persisted. */
  private freshRandomHex32(): string {
    const bytes = new Uint8Array(32);
    globalThis.crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  /** Co-signs a Nitro channel turn live across Alice's daemon (ECDSA) and the
   * configured Hub Custodian FROST peer daemon (2-of-3 FROST EIP-1271 96-byte
   * signature), verifying both signatures cryptographically on both daemons.
   * For non-final turns, automatically arms Alice's watchtower via
   * `POST /watchtower/register-checkpoint`. Private — driven only from a
   * real button handler below (`liveSettle`), never a standalone CDP hook. */
  private async coSignLiveTurn(params: {
    readonly outcome?: readonly AdjudicatorSingleAssetExit[];
    readonly appData?: string;
    readonly turnNum: number;
    readonly isFinal: boolean;
    readonly registerWatchtower?: boolean;
  }): Promise<{
    readonly channelId: string;
    readonly sigs: readonly AdjudicatorChannelSignature[];
    readonly outcome: NitroTurnOutcome;
  }> {
    const hubUrl = this.hubPeerUrl();
    if (hubUrl === null || this.hubPeerConfig === null) {
      throw new Error(
        "no Hub Custodian FROST peer connected — set #hub-peer-url and connect() first",
      );
    }
    if (this.liveHeldNote === null || this.liveFixedPart === null) {
      throw new Error("no live channel open — open a channel first");
    }
    const aliceAddr = this.daemonConfig?.peer_address ?? null;
    const hubAddr = this.hubPeerConfig.peer_address ?? null;
    if (aliceAddr === null || hubAddr === null) {
      throw new Error("daemon or hub peer missing peer_address in /config");
    }
    const channelId = this.liveHeldNote.channelId;
    const wireVp = this.toWireVariablePart({
      outcome: params.outcome ?? [],
      appData: params.appData ?? "0x",
      turnNum: params.turnNum,
      isFinal: params.isFinal,
    });
    const aliceProp = await proposeTurn(this.baseUrl(), {
      channel_id: channelId,
      variable_part: wireVp,
    });
    const hubResp = await proposeTurn(hubUrl, {
      channel_id: channelId,
      variable_part: wireVp,
      proposer: aliceAddr,
      proposer_sig: aliceProp.sig,
    });
    const aliceOutcome = await signTurn(this.baseUrl(), {
      channel_id: channelId,
      signer: hubAddr,
      sig: hubResp.sig,
    });
    if (aliceOutcome.status !== "unanimous") {
      throw new Error(
        `turn ${params.turnNum} did not reach unanimity: ${JSON.stringify(aliceOutcome)}`,
      );
    }
    if (params.registerWatchtower !== false && !params.isFinal) {
      await postRegisterCheckpoint(this.baseUrl(), {
        channel_id: aliceOutcome.channel_nonce,
        held_turn: aliceOutcome.held_turn,
        calldata_hex: aliceOutcome.calldata_hex,
      });
    }
    return {
      channelId,
      sigs: [
        this.toAdjudicatorSig(aliceProp.sig),
        this.toAdjudicatorSig(hubResp.sig),
      ],
      outcome: aliceOutcome,
    };
  }

  /**
   * ADR-0017 Option 2 (I3/AC-041) — co-signs a dual-asset `[USDC, waUSDC]`
   * Nitro turn where Alice signs her own proposed turn FIRST
   * (`POST /channels/propose-turn` against her own daemon, self-signed),
   * then submits that already-Alice-signed turn to the Hub's Lean-proved
   * `core_model::hub_swap_step` signing gate (`POST /hub/swap/countersign`)
   * instead of the plain `/channels/propose-turn` `coSignLiveTurn` above
   * uses — AC-041's whole point is that the Hub never blind-signs a swap
   * turn through the generic route. Only then merges the Hub's real
   * 96-byte 2-of-3 FROST signature on Alice's daemon.
   */
  private async coSignOption2SwapTurn(params: {
    readonly outcome: readonly AdjudicatorSingleAssetExit[];
    readonly appData?: string;
    readonly turnNum: number;
    readonly isFinal: boolean;
    readonly registerWatchtower?: boolean;
    readonly userDest?: string;
    /** Only valid alongside `isFinal: true` — a fresh 16-byte random for a
     * 2-output `1x2_owned` final SHIELD settlement's Hub output note
     * (`crates/daemon/src/hub_option2.rs::handle_swap_countersign`'s
     * `hub_settle_random_hex` gate). */
    readonly hubSettleRandomHex?: string;
  }): Promise<{
    readonly channelId: string;
    readonly sigs: readonly AdjudicatorChannelSignature[];
    readonly outcome: NitroTurnOutcome;
    readonly hubSwapState: string;
  }> {
    const hubUrl = this.hubPeerUrl();
    if (hubUrl === null || this.hubPeerConfig === null) {
      throw new Error(
        "no Hub Custodian FROST peer connected — set #hub-peer-url and connect() first",
      );
    }
    if (this.liveHeldNote === null) {
      throw new Error("no live Option 2 channel open — open a channel first");
    }
    const aliceAddr = this.daemonConfig?.peer_address ?? null;
    const hubAddr = this.hubPeerConfig.peer_address ?? null;
    if (aliceAddr === null || hubAddr === null) {
      throw new Error("daemon or hub peer missing peer_address in /config");
    }
    const channelId = this.liveHeldNote.channelId;
    const wireVp = this.toWireVariablePart({
      outcome: params.outcome,
      appData: params.appData ?? "0x",
      turnNum: params.turnNum,
      isFinal: params.isFinal,
    });
    const aliceProp = await proposeTurn(this.baseUrl(), {
      channel_id: channelId,
      variable_part: wireVp,
    });
    const hubResp = await postHubSwapCountersign(hubUrl, {
      channel_id: channelId,
      variable_part: wireVp,
      proposer: aliceAddr,
      proposer_sig: aliceProp.sig,
      ...(params.userDest !== undefined ? { user_dest: params.userDest } : {}),
      ...(params.hubSettleRandomHex !== undefined
        ? { hub_settle_random_hex: params.hubSettleRandomHex }
        : {}),
    });
    const aliceOutcome = await signTurn(this.baseUrl(), {
      channel_id: channelId,
      signer: hubAddr,
      sig: hubResp.sig,
    });
    if (aliceOutcome.status !== "unanimous") {
      throw new Error(
        `Option 2 turn ${params.turnNum} did not reach unanimity: ${JSON.stringify(aliceOutcome)}`,
      );
    }
    if (params.registerWatchtower !== false && !params.isFinal) {
      await postRegisterCheckpoint(this.baseUrl(), {
        channel_id: aliceOutcome.channel_nonce,
        held_turn: aliceOutcome.held_turn,
        calldata_hex: aliceOutcome.calldata_hex,
      });
    }
    return {
      channelId,
      sigs: [
        this.toAdjudicatorSig(aliceProp.sig),
        this.toAdjudicatorSig(hubResp.sig),
      ],
      outcome: aliceOutcome,
      hubSwapState: hubResp.hub_swap_state,
    };
  }

  /**
   * Toggles between Daemon Mode (HTTP API client, `baseUrl()`) and
   * Standalone Browser RPC Mode (direct `fetch`-based JSON-RPC, `rpcUrl()`)
   * — purely a UI-surface switch; neither mode re-derives the other's
   * state-machine logic (`postAction` still owns daemon mode, the real
   * `ArmadaWasmCore` from `tryLoadArmadaWasm` owns standalone mode — see
   * `browser-chain.ts`).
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

  private isLiveCapable(): boolean {
    return (
      this.daemonConfig?.capabilities.live_executor === true &&
      this.daemonConfig.capabilities.prover === true &&
      this.daemonConfig.capabilities.pool_wallet === true
    );
  }

  /** ADR-0017 Option 2 — live-capable, a connected Hub Custodian FROST
   * peer, and a daemon configured with a real `waUSDC` ERC-4626 vault
   * address (Wave B1's own `GET /config` `contracts.wa_usdc`). */
  private isOption2Capable(): boolean {
    return (
      this.isLiveCapable() &&
      this.hubPeerUrl() !== null &&
      this.daemonConfig?.contracts.wa_usdc != null
    );
  }

  private requireWasmCore(): ArmadaWasmCore {
    if (this.wasmCore === null) {
      throw new Error("armada_wasm.wasm core not loaded — connect() first");
    }
    return this.wasmCore;
  }

  private requireLiveContracts(): {
    usdc: string;
    pool: string;
    adjudicator: string;
    consensusApp: string | null;
    waUsdc: string | null;
  } {
    const contracts = this.daemonConfig?.contracts;
    if (
      contracts?.usdc == null ||
      contracts.pool == null ||
      contracts.adjudicator == null
    ) {
      throw new Error(
        "daemon config has no usdc/pool/adjudicator address — connect() first",
      );
    }
    return {
      usdc: contracts.usdc,
      pool: contracts.pool,
      adjudicator: contracts.adjudicator,
      consensusApp: contracts.consensus_app ?? null,
      waUsdc: contracts.wa_usdc ?? null,
    };
  }

  /** ADR-0017 Option 2 (W10-2, hub self-funding) — zero-cheese: the Hub
   * Custodian funds its OWN side of a fresh Option 2 swap channel with a
   * REAL on-chain `waUSDC` deposit, never a DOM-injected held-note
   * random/value. Reads the Hub's own live inventory + the real Aave v3
   * `waUSDC.previewDeposit(shieldNet)` rate to size a gross shield amount
   * with a small safety buffer, wraps more USDC into `waUSDC` on the Hub's
   * own vault if its balance is short, shields it from a fresh in-browser
   * Hub funding wallet, and broadcasts a real `depositFromNote(waUSDC)`
   * against `channelIdHex` via the Hub's own `POST /hub/vault/
   * deposit-wausdc` — which persists the held-note identity server-side
   * so `GET /hub/swap/channel/<id>` recovers it after a reload/restart. */
  private async hubSelfFundWaUsdc(
    hubUrl: string,
    channelIdHex: string,
    shieldNet: bigint,
    contracts: { adjudicator: string; pool: string; waUsdc: string },
  ): Promise<bigint> {
    const inventory = await getHubInventory(hubUrl);
    const expectedShares = await readWaUsdcPreviewDeposit(
      this.rpcUrl(),
      contracts.waUsdc,
      shieldNet,
    );
    const hubWaUsdcNeeded = expectedShares + 200_000n;
    const hubShieldGross = (hubWaUsdcNeeded * 200n) / 199n + 2n;
    if (BigInt(inventory.wa_usdc_balance) < hubShieldGross) {
      await postHubVaultWrap(hubUrl, {
        assets: (hubShieldGross + 1_000_000n).toString(10),
      });
    }
    const hubWallet = await initBrowserWallet(this.freshRandomHex32());
    const hubShieldPlan = await buildLiveShieldTx(
      hubWallet,
      contracts.waUsdc,
      contracts.pool,
      hubShieldGross,
    );
    await postHubVaultShieldWaUsdc(hubUrl, {
      shares: hubShieldGross.toString(10),
      shield_calldata: hubShieldPlan.shieldCalldata,
    });
    await this.livePoolSync();
    const hubProof = await postPoolMerkleProof(
      this.baseUrl(),
      hubShieldPlan.commitmentHex,
    );
    const hubNote: SpendableNote = {
      random: hubShieldPlan.randomHex,
      value: hubShieldPlan.netAmount,
      position: hubProof.leaf_index,
    };
    const prover = createLiveDaemonProver(
      createDaemonRustProver(this.baseUrl()),
    );
    const hubDepositPlan = await buildLiveDepositFromNoteTx(
      hubWallet,
      this.requireWasmCore(),
      prover,
      {
        note: hubNote,
        merkleRoot: BigInt(hubProof.merkle_root),
        merkleProofElements: hubProof.path_elements.map((e) => BigInt(e)),
        treeNumber: hubProof.tree_number,
        usdcAddress: contracts.waUsdc,
        poolAddress: contracts.pool,
        adjudicatorAddress: contracts.adjudicator,
        channelId: channelIdHex,
        expectedHeld: 0n,
        chainId: this.daemonConfig?.chain_id ?? 0,
      },
    );
    const deposited = await postHubVaultDepositWaUsdc(hubUrl, {
      channel_id: channelIdHex,
      deposit_calldata: hubDepositPlan.calldata,
      deposit_random_hex: hubDepositPlan.depositRandomHex,
      deposit_commitment_hex: hubDepositPlan.depositCommitment,
      value: hubShieldPlan.netAmount.toString(10),
    });
    this.hubWaUsdcHeldNote = {
      random: deposited.deposit_random_hex,
      value: BigInt(deposited.value),
      position: -1,
      commitmentHex: deposited.deposit_commitment_hex,
    };
    return BigInt(deposited.value);
  }

  private async liveWallet(): Promise<BrowserWallet> {
    const rootSecretHex =
      requireElement<HTMLInputElement>("wallet-root-secret").value;
    return initBrowserWallet(rootSecretHex);
  }

  /** Syncs the daemon's `PoolScanner` over every block since the last live
   * sync this session ran (never from genesis on every call). */
  private async livePoolSync(): Promise<void> {
    const toBlock = await ethBlockNumber(this.rpcUrl());
    if (toBlock < this.livePoolSyncedThrough) {
      return;
    }
    await postPoolSync(this.baseUrl(), {
      from_block: this.livePoolSyncedThrough,
      to_block: toBlock,
    });
    this.livePoolSyncedThrough = toBlock + 1;
  }

  private async liveShield(grossAmount: bigint): Promise<void> {
    const output = requireElement<HTMLElement>("action-receipts-output");
    try {
      const wallet = await this.liveWallet();
      const contracts = this.requireLiveContracts();
      const plan = await buildLiveShieldTx(
        wallet,
        contracts.usdc,
        contracts.pool,
        grossAmount,
      );
      const response = await postAction(
        this.baseUrl(),
        { type: "Shield", amount: Number(plan.netAmount) },
        { calldata: plan.shieldCalldata },
      );
      this.appendLog(
        `Shield (live) -> accepted=${response.accepted} effect=${response.effect.type}`,
      );
      await this.livePoolSync();
      this.liveShieldedNote = {
        random: plan.randomHex,
        value: plan.netAmount,
        position: -1,
        commitmentHex: plan.commitmentHex,
      };
      await this.refreshState();
      output.textContent = JSON.stringify(
        {
          step: "shield",
          netAmount: plan.netAmount.toString(10),
          commitment: plan.commitmentHex,
        },
        null,
        2,
      );
    } catch (err) {
      this.appendLog(`live shield error: ${String(err)}`);
    }
  }

  private async liveOpenChannel(
    channelId: number,
    amount: number,
  ): Promise<void> {
    const output = requireElement<HTMLElement>("action-receipts-output");
    try {
      if (this.liveShieldedNote === null) {
        throw new Error("no live shielded note yet — run live Shield first");
      }
      const wallet = await this.liveWallet();
      const wasmCore = this.requireWasmCore();
      const contracts = this.requireLiveContracts();
      await this.livePoolSync();
      const proof = await postPoolMerkleProof(
        this.baseUrl(),
        this.liveShieldedNote.commitmentHex,
      );
      const note: SpendableNote = {
        random: this.liveShieldedNote.random,
        value: this.liveShieldedNote.value,
        position: proof.leaf_index,
      };
      let channelIdHex: string;
      if (
        this.liveChannelParticipants.length > 0 &&
        contracts.consensusApp !== null
      ) {
        const fixedPart: AdjudicatorFixedPart = {
          participants: [...this.liveChannelParticipants],
          channelNonce: BigInt(channelId),
          appDefinition: contracts.consensusApp,
          challengeDuration: 1000n,
        };
        this.liveFixedPart = fixedPart;
        channelIdHex = computeChannelId(fixedPart);
      } else {
        this.liveFixedPart = null;
        channelIdHex = toBeHex(BigInt(channelId), 32);
      }
      const prover = createLiveDaemonProver(
        createDaemonRustProver(this.baseUrl()),
      );
      const depositPlan = await buildLiveDepositFromNoteTx(
        wallet,
        wasmCore,
        prover,
        {
          note,
          merkleRoot: BigInt(proof.merkle_root),
          merkleProofElements: proof.path_elements.map((e) => BigInt(e)),
          treeNumber: proof.tree_number,
          usdcAddress: contracts.usdc,
          poolAddress: contracts.pool,
          adjudicatorAddress: contracts.adjudicator,
          channelId: channelIdHex,
          expectedHeld: 0n,
          chainId: this.daemonConfig?.chain_id ?? 0,
        },
      );
      const response = await postAction(
        this.baseUrl(),
        { type: "OpenYieldChannel", channel_id: channelId, amount },
        { calldata: depositPlan.calldata },
      );
      this.appendLog(
        `OpenYieldChannel (live) -> accepted=${response.accepted} effect=${response.effect.type}`,
      );
      await this.livePoolSync();
      this.liveHeldNote = {
        random: depositPlan.depositRandomHex,
        value: this.liveShieldedNote.value,
        position: -1,
        channelId: channelIdHex,
        commitmentHex: depositPlan.depositCommitment,
      };
      // When a live Hub Custodian FROST peer is configured, co-sign turn 0 over
      // HTTP between Alice's daemon (ECDSA) and Hub Custodian daemon (2-of-3 FROST).
      // ADR-0017 Option 2: when the daemon is also configured with a real
      // `waUSDC` vault (`contracts.waUsdc`), Turn 0's canonical outcome is
      // the dual-asset `[USDC, waUSDC]` exit `userUsdc=netAmount, hubUsdc=0,
      // userWaUsdc=0, hubWaUsdc=#hub-wausdc-amount` (I4) instead of an empty
      // outcome, and the Hub's own real on-chain `waUSDC` funding is
      // registered via `POST /hub/swap/fund` once Turn 0 is unanimous.
      const hubUrl = this.hubPeerUrl();
      if (
        hubUrl !== null &&
        this.hubPeerConfig?.peer_address != null &&
        this.daemonConfig?.peer_address != null &&
        this.liveFixedPart !== null
      ) {
        const wireFp = this.toWireFixedPart(this.liveFixedPart);
        const aliceAddr = this.daemonConfig.peer_address;
        const hubAddr = this.hubPeerConfig.peer_address;
        let initialOutcome: readonly AdjudicatorSingleAssetExit[] = [];
        if (contracts.waUsdc !== null) {
          const hubWaUsdc = await this.hubSelfFundWaUsdc(
            hubUrl,
            channelIdHex,
            this.liveShieldedNote.value,
            {
              adjudicator: contracts.adjudicator,
              pool: contracts.pool,
              waUsdc: contracts.waUsdc,
            },
          );
          this.liveOption2Assets = {
            usdc: contracts.usdc,
            waUsdc: contracts.waUsdc,
          };
          this.liveOption2Balances = {
            userUsdc: this.liveShieldedNote.value,
            hubUsdc: 0n,
            userWaUsdc: 0n,
            hubWaUsdc,
          };
          initialOutcome = buildDualAssetOutcome({
            assets: this.liveOption2Assets,
            userDest: addressToDestinationBytes32(aliceAddr),
            hubDest: addressToDestinationBytes32(hubAddr),
            balances: this.liveOption2Balances,
            allocationType: 0,
          });
        }
        const wireOutcome = this.toWireVariablePart({
          outcome: initialOutcome,
          appData: "0x",
          turnNum: 0,
          isFinal: false,
        }).outcome;
        const aliceOpen = await openChannel(this.baseUrl(), {
          fixed_part: wireFp,
          initial_outcome: wireOutcome,
          kind: { kind: "Ledger" },
        });
        const hubOpen = await openChannel(hubUrl, {
          fixed_part: wireFp,
          initial_outcome: wireOutcome,
          kind: { kind: "Ledger" },
          proposer: aliceAddr,
          proposer_sig: aliceOpen.sig,
        });
        const openOutcome = await signTurn(this.baseUrl(), {
          channel_id: aliceOpen.channel_id,
          signer: hubAddr,
          sig: hubOpen.sig,
        });
        if (openOutcome.status !== "unanimous") {
          throw new Error(
            `channel open turn 0 did not reach unanimity: ${JSON.stringify(openOutcome)}`,
          );
        }
        if (contracts.waUsdc !== null && this.liveOption2Balances !== null) {
          await postHubSwapFund(hubUrl, {
            channel_id: aliceOpen.channel_id,
            channel_nonce: channelId,
            user_usdc: this.liveOption2Balances.userUsdc.toString(10),
            hub_wa_usdc: this.liveOption2Balances.hubWaUsdc.toString(10),
          });
        }
        this.appendLog(
          `HubCustodian FROST channel turn 0 co-signed: channelId=${aliceOpen.channel_id}`,
        );
      }
      await this.refreshState();
      void this.refreshLiveDashboard();
      output.textContent = JSON.stringify(
        {
          step: "openChannel",
          depositCommitment: depositPlan.depositCommitment,
        },
        null,
        2,
      );
    } catch (err) {
      this.appendLog(`live open-channel error: ${String(err)}`);
    }
  }

  /**
   * The daemon's own already-committed `SubmitConcludeShield` route
   * (`crates/daemon/src/executor.rs`) validates `calldata` as a real
   * `ArmadaNitroAdjudicator.conclude()` call and its real, Groth16-proved
   * `transfer_calldata` (`ArmadaNitroAdjudicator.transfer(assetIndex,
   * channelId, outcomeBytes, stateHash, indices, remainderRandom,
   * transactions)` — matches `armada-charter-lifecycle/scenarios.ts`'s own
   * `transfer` step). The real co-signed `FixedPart`/`SignedVariablePart`
   * is produced here, live, via `coSignLiveTurn`/`coSignOption2SwapTurn`
   * below — never injected from outside the class.
   */
  private async liveSettle(): Promise<void> {
    const output = requireElement<HTMLElement>("action-receipts-output");
    try {
      const state = await getState(this.baseUrl());
      if (state.mode.type === "Settling") {
        const response = await postAction(this.baseUrl(), {
          type: "SettleShield",
        });
        this.appendLog(
          `SettleShield (live) -> accepted=${response.accepted} effect=${response.effect.type}`,
        );
        await this.refreshState();
        return;
      }
      if (state.mode.type !== "Challenged") {
        throw new Error(
          `SettleShield (live) needs mode Challenged or Settling, got ${state.mode.type}`,
        );
      }
      if (this.liveHeldNote === null || this.liveFixedPart === null) {
        throw new Error(
          "no live held note/fixedPart tracked — open a channel first",
        );
      }
      if (
        this.isOption2Capable() &&
        this.liveOption2Assets !== null &&
        this.liveOption2Balances !== null
      ) {
        await this.liveOption2Settle(output);
        return;
      }
      const wallet = await this.liveWallet();
      const contracts = this.requireLiveContracts();
      const settleRandomHex = this.freshRandomHex16();
      const settleNpkHex = computeSettleNpk(
        wallet.keyset.masterPublicKey,
        settleRandomHex,
      );
      const finalOutcome: readonly AdjudicatorSingleAssetExit[] = [
        {
          asset: contracts.usdc,
          assetMetadata: { assetType: 0, metadata: "0x" },
          allocations: [
            {
              destination: settleNpkHex,
              amount: this.liveHeldNote.value,
              allocationType: 3, // AllocationType.SHIELD
              metadata: "0x",
            },
            {
              destination: ZeroHash,
              amount: 0n,
              allocationType: 3,
              metadata: "0x",
            },
          ],
        },
      ];
      const coSigned = await this.coSignLiveTurn({
        outcome: finalOutcome,
        appData: "0x",
        turnNum: 3,
        isFinal: true,
        registerWatchtower: false,
      });
      const finalSettlement: ConcludeAndTransferFinalState = {
        channelId: this.liveHeldNote.channelId,
        settleRandomHex,
        fixedPart: this.liveFixedPart,
        finalSignedState: {
          variablePart: {
            outcome: finalOutcome,
            appData: "0x",
            turnNum: 3n,
            isFinal: true,
          },
          sigs: coSigned.sigs,
        },
      };
      this.appendLog(
        `HubCustodian FROST final SHIELD settlement co-signed (turn 3)`,
      );
      await this.livePoolSync();
      const proof = await postPoolMerkleProof(
        this.baseUrl(),
        this.liveHeldNote.commitmentHex,
      );
      const heldNote: SpendableNote = {
        random: this.liveHeldNote.random,
        value: this.liveHeldNote.value,
        position: proof.leaf_index,
      };
      const prover = createLiveDaemonProver(
        createDaemonRustProver(this.baseUrl()),
      );
      const plan = await buildLiveConcludeAndTransferTxs(wallet, prover, {
        ...finalSettlement,
        usdcAddress: contracts.usdc,
        adjudicatorAddress: contracts.adjudicator,
        poolAddress: contracts.pool,
        chainId: this.daemonConfig?.chain_id ?? 0,
        heldNote,
        merkleRoot: BigInt(proof.merkle_root),
        merkleProofElements: proof.path_elements.map((e) => BigInt(e)),
        treeNumber: proof.tree_number,
      });
      const response = await postAction(
        this.baseUrl(),
        { type: "SettleShield" },
        {
          calldata: plan.concludeCalldata,
          transfer_calldata: plan.transferCalldata,
        },
      );
      this.appendLog(
        `SettleShield (live, conclude+transfer) -> accepted=${response.accepted} effect=${response.effect.type}`,
      );
      await this.livePoolSync();
      this.liveShieldedNote = {
        random: plan.settleRandomHex,
        value: plan.totalAmount,
        position: -1,
        commitmentHex: plan.settleCommitmentHex,
      };
      await this.refreshState();
      output.textContent = JSON.stringify(
        { step: "settle", settlementCommitment: plan.settleCommitmentHex },
        null,
        2,
      );
    } catch (err) {
      this.appendLog(`live settle error: ${String(err)}`);
    }
  }

  /**
   * ADR-0017 Option 2 (I5/I7) final settlement: co-signs Turn 3
   * (`turn_num=3, isFinal=true`, `allocationType=3` SHIELD) — automatically
   * picks `assetIndex=1` (`waUSDC`) when `finalBalances.userWaUsdc > 0`
   * (`SettleDirectWaUsdc`, matching `crates/daemon/src/hub_option2.rs`'s
   * own `before.user_wa_usdc > 0` branch) or `assetIndex=0` (`USDC`)
   * otherwise (`SettleUsdc`), paying Alice's own balance on that asset to
   * her fresh `settleNpk`. When the Hub ALSO holds a nonzero balance on
   * that same asset (e.g. the small self-funding buffer left over after
   * an atomic swap), a 2-output `1x2_owned` close pays the Hub's leftover
   * to a real `HubCustodianSol`-owned note (`computeOwnedNoteNpk`) instead
   * of a bare ForceMove destination — never left stranded on a plain
   * address allocation. Submits `conclude()` plus an INDEPENDENT per-asset
   * `AdjudicatorSol.transfer(assetIndex, ...)` that spends only the
   * settled asset's own channel-held note (`./option2-swap.js::
   * buildPerAssetShieldTransferTx`), leaving the OTHER asset completely
   * untouched in the adjudicator for later redemption.
   */
  private async liveOption2Settle(output: HTMLElement): Promise<void> {
    const hubUrl = this.hubPeerUrl();
    if (
      hubUrl === null ||
      this.liveHeldNote === null ||
      this.liveFixedPart === null ||
      this.liveOption2Assets === null ||
      this.liveOption2Balances === null
    ) {
      throw new Error("Option 2 settle needs an open live Option 2 channel");
    }
    const hubAddr = this.hubPeerConfig?.peer_address ?? null;
    if (hubAddr === null) {
      throw new Error("Hub peer missing peer_address in /config");
    }
    const wallet = await this.liveWallet();
    const contracts = this.requireLiveContracts();
    const finalBalances = this.liveOption2Balances;
    const assetIndex = finalBalances.userWaUsdc > 0n ? 1 : 0;
    const assetAddress =
      assetIndex === 1 ? this.liveOption2Assets.waUsdc : contracts.usdc;
    const hubAmountOnAsset =
      assetIndex === 1 ? finalBalances.hubWaUsdc : finalBalances.hubUsdc;
    const settleRandomHex = this.freshRandomHex16();
    const settleNpkHex = computeSettleNpk(
      wallet.keyset.masterPublicKey,
      settleRandomHex,
    );
    const hubSettleRandomHex =
      hubAmountOnAsset > 0n ? this.freshRandomHex16() : undefined;
    const hubDest =
      hubSettleRandomHex !== undefined
        ? computeOwnedNoteNpk(hubAddr, hubSettleRandomHex)
        : addressToDestinationBytes32(hubAddr);
    const finalOutcome = buildDualAssetOutcome({
      assets: this.liveOption2Assets,
      userDest: settleNpkHex,
      hubDest,
      balances: finalBalances,
      allocationType: 3, // AllocationType.SHIELD
    });
    const coSigned = await this.coSignOption2SwapTurn({
      outcome: finalOutcome,
      appData: "0x",
      turnNum: 3,
      isFinal: true,
      registerWatchtower: false,
      userDest: settleNpkHex,
      hubSettleRandomHex,
    });
    this.appendLog(
      `HubCustodian FROST final SHIELD settlement co-signed (turn 3, Option 2, assetIndex=${assetIndex}) hub_swap_state=${coSigned.hubSwapState}`,
    );
    await this.livePoolSync();
    const settledHeldNoteSource =
      assetIndex === 1 ? this.hubWaUsdcHeldNote : this.liveHeldNote;
    if (settledHeldNoteSource === null) {
      throw new Error(
        `no held note tracked for assetIndex=${assetIndex} — open and fund the channel first`,
      );
    }
    const heldProof = await postPoolMerkleProof(
      this.baseUrl(),
      settledHeldNoteSource.commitmentHex,
    );
    const heldNote: SpendableNote = {
      random: settledHeldNoteSource.random,
      value: settledHeldNoteSource.value,
      position: heldProof.leaf_index,
    };
    const prover = createLiveDaemonProver(
      createDaemonRustProver(this.baseUrl()),
    );
    const plan = await buildPerAssetShieldTransferTx(wallet, prover, {
      fixedPart: this.liveFixedPart,
      finalSignedState: {
        variablePart: {
          outcome: finalOutcome,
          appData: "0x",
          turnNum: 3n,
          isFinal: true,
        },
        sigs: coSigned.sigs,
      },
      channelId: this.liveHeldNote.channelId,
      assetIndex,
      assetAddress,
      adjudicatorAddress: contracts.adjudicator,
      poolAddress: contracts.pool,
      chainId: this.daemonConfig?.chain_id ?? 0,
      heldNote,
      merkleRoot: BigInt(heldProof.merkle_root),
      merkleProofElements: heldProof.path_elements.map((e) => BigInt(e)),
      treeNumber: heldProof.tree_number,
      settleRandomHex,
      ...(hubAmountOnAsset > 0n
        ? { hubAddress: hubAddr, hubSettleRandomHex }
        : {}),
    });
    const response = await postAction(
      this.baseUrl(),
      { type: "SettleShield" },
      {
        calldata: plan.concludeCalldata,
        transfer_calldata: plan.transferCalldata,
      },
    );
    this.appendLog(
      `SettleShield (live, Option 2 conclude + per-asset transfer) -> accepted=${response.accepted} effect=${response.effect.type}`,
    );
    await this.livePoolSync();
    this.liveShieldedNote = {
      random: settleRandomHex,
      value: plan.payoutAmount,
      position: -1,
      commitmentHex: plan.settleCommitmentHex,
      tokenAddress: assetAddress,
    };
    await this.refreshState();
    void this.refreshLiveDashboard();
    output.textContent = JSON.stringify(
      {
        step: "settle",
        settlementCommitment: plan.settleCommitmentHex,
        assetIndex: plan.assetIndex,
        assetAddress: plan.assetAddress,
      },
      null,
      2,
    );
  }

  /** Unshields `liveShieldedNote` directly — after `liveSettle` above, this
   * is Alice's real settlement note (`owner = asOwnerField(masterPublicKey)`,
   * minted by the `transfer()` proof's SHIELD output), spendable here with
   * an ordinary EdDSA-signed plain `transact()` because its `npk` formula
   * is identical to a real wallet note's (`scenarios.ts::asOwnerField`'s
   * own doc comment). Falls back to the original `liveShield` note when a
   * channel was never opened/settled at all. */
  private async liveUnshield(amount: bigint): Promise<void> {
    const output = requireElement<HTMLElement>("action-receipts-output");
    try {
      if (this.liveShieldedNote === null) {
        throw new Error(
          "no live shielded note tracked — run live Shield first",
        );
      }
      const wallet = await this.liveWallet();
      const contracts = this.requireLiveContracts();
      await this.livePoolSync();
      const proof = await postPoolMerkleProof(
        this.baseUrl(),
        this.liveShieldedNote.commitmentHex,
      );
      const note: SpendableNote = {
        random: this.liveShieldedNote.random,
        value: this.liveShieldedNote.value,
        position: proof.leaf_index,
      };
      const prover = createLiveDaemonProver(
        createDaemonRustProver(this.baseUrl()),
      );
      // After a settled Option 2 channel, `liveShieldedNote` is Alice's real
      // `waUSDC` settlement note (I5/I7) — unshield that exact ERC-20
      // instead of the daemon's own configured `usdc`.
      const plan = await buildLiveUnshieldTx(wallet, prover, {
        note,
        merkleRoot: BigInt(proof.merkle_root),
        merkleProofElements: proof.path_elements.map((e) => BigInt(e)),
        treeNumber: proof.tree_number,
        usdcAddress: this.liveShieldedNote.tokenAddress ?? contracts.usdc,
        poolAddress: contracts.pool,
        recipient:
          this.daemonConfig?.wallet_address ?? wallet.keyset.shieldedAddress,
        chainId: this.daemonConfig?.chain_id ?? 0,
      });
      const response = await postAction(
        this.baseUrl(),
        { type: "Unshield", amount: Number(amount) },
        { calldata: plan.calldata },
      );
      this.appendLog(
        `Unshield (live) -> accepted=${response.accepted} effect=${response.effect.type}`,
      );
      this.liveShieldedNote = null;
      await this.refreshState();
      void this.refreshLiveDashboard();
      output.textContent = JSON.stringify({ step: "unshield" }, null, 2);
    } catch (err) {
      this.appendLog(`live unshield error: ${String(err)}`);
    }
  }

  /** W10-B zero-cheese auto-config: if `#base-url` is still its default
   * (or blank) and this page was actually served over `http(s)` (never a
   * `file:`/test harness), point it at `window.location.origin` — a human
   * running the one-command demo never pastes a URL. */
  private autoConfigureFromLocation(): void {
    if (typeof globalThis.location === "undefined") {
      return;
    }
    const origin = globalThis.location.origin;
    if (!/^https?:/.test(origin)) {
      return;
    }
    const baseUrlInput = requireElement<HTMLInputElement>("base-url");
    const current = baseUrlInput.value.trim();
    if (current === "" || current === "http://127.0.0.1:8080") {
      baseUrlInput.value = origin;
    }
  }

  /** W10-B zero-cheese auto-config: a human never pastes a hex root
   * secret — reuses the one already persisted in `localStorage` from a
   * prior session, or mints and persists a fresh 32-byte one. */
  private autoConfigureWalletSecret(): void {
    const input = requireElement<HTMLInputElement>("wallet-root-secret");
    if (input.value.trim() !== "") {
      return;
    }
    const storageKey = "armada-wallet-root-secret";
    try {
      const stored = globalThis.localStorage?.getItem(storageKey);
      if (stored !== null && stored !== undefined && stored !== "") {
        input.value = stored;
        return;
      }
    } catch {
      // localStorage unavailable (e.g. privacy mode) — fall through to a
      // fresh, unpersisted secret rather than blocking connect().
    }
    const fresh = `0x${this.freshRandomHex32()}`;
    input.value = fresh;
    try {
      globalThis.localStorage?.setItem(storageKey, fresh);
    } catch {
      // best-effort persistence only.
    }
  }

  /** Best-effort live KPI dashboard refresh (wallet balances, shielded
   * balance, yield channel position, Aave v3 rate, Hub inventory) — never
   * throws into its caller; every action handler calls this after its own
   * work, and `connect()` also arms a gentle 5s interval while a live
   * Option 2 session is connected. */
  async refreshLiveDashboard(): Promise<void> {
    try {
      const walletAddress = this.daemonConfig?.wallet_address ?? null;
      const usdc = this.daemonConfig?.contracts.usdc ?? null;
      const waUsdc = this.daemonConfig?.contracts.wa_usdc ?? null;
      if (walletAddress !== null && usdc !== null) {
        const usdcBalance = await getErc20Balance(
          this.rpcUrl(),
          usdc,
          walletAddress,
        );
        requireElement<HTMLElement>("kpi-wallet-usdc").textContent =
          usdcBalance.toString(10);
      }
      if (walletAddress !== null && waUsdc !== null) {
        const waUsdcBalance = await getErc20Balance(
          this.rpcUrl(),
          waUsdc,
          walletAddress,
        );
        requireElement<HTMLElement>("kpi-wallet-wausdc").textContent =
          waUsdcBalance.toString(10);
        const rate = await readWaUsdcConvertToAssets(
          this.rpcUrl(),
          waUsdc,
          10n ** 18n,
        );
        requireElement<HTMLElement>("kpi-aave-rate").textContent =
          rate.toString(10);
      }
      requireElement<HTMLElement>("kpi-shielded-balance").textContent = (
        this.liveShieldedNote?.value ?? 0n
      ).toString(10);
      if (this.liveOption2Balances !== null) {
        requireElement<HTMLElement>("kpi-channel-usdc").textContent =
          this.liveOption2Balances.userUsdc.toString(10);
        requireElement<HTMLElement>("kpi-channel-wausdc").textContent =
          this.liveOption2Balances.userWaUsdc.toString(10);
        const waUsdcValueInUsdc =
          waUsdc !== null && this.liveOption2Balances.userWaUsdc > 0n
            ? await readWaUsdcConvertToAssets(
                this.rpcUrl(),
                waUsdc,
                this.liveOption2Balances.userWaUsdc,
              )
            : 0n;
        requireElement<HTMLElement>("kpi-channel-usd-value").textContent = (
          this.liveOption2Balances.userUsdc + waUsdcValueInUsdc
        ).toString(10);
      }
      const hubUrl = this.hubPeerUrl();
      if (hubUrl !== null) {
        const inventory = await getHubInventory(hubUrl);
        requireElement<HTMLElement>("kpi-hub-inventory").textContent =
          `usdc=${inventory.usdc_balance} waUsdc=${inventory.wa_usdc_balance}`;
      }
      const receipts = await getActionReceipts(this.baseUrl());
      this.renderReceiptsTable(receipts.receipts);
      requireElement<HTMLElement>("live-status-text").textContent =
        this.isLiveCapable() ? "live" : "connected";
    } catch {
      // best-effort dashboard refresh — never blocks or fails an action.
    }
  }

  private renderReceiptsTable(receipts: readonly ActionReceipt[]): void {
    const body = requireElement<HTMLElement>("receipts-table-body");
    body.textContent = "";
    for (const receipt of receipts) {
      const row = body.ownerDocument.createElement("tr");
      const cells = [
        receipt.effect_kind,
        receipt.tx_hash,
        String(receipt.block_number),
        receipt.status ? "confirmed" : "reverted",
      ];
      for (const [index, text] of cells.entries()) {
        const cell = body.ownerDocument.createElement("td");
        cell.textContent = text;
        if (index === 1) {
          cell.className = "armada-tx-hash";
        }
        row.appendChild(cell);
      }
      body.appendChild(row);
    }
  }

  /** Toggles `[data-theme]` between `dark` (default) and `light` on
   * `<html>`, persisting the choice to `localStorage`. */
  toggleTheme(): void {
    const root = document.documentElement;
    const next = root.dataset.theme === "light" ? "dark" : "light";
    root.dataset.theme = next;
    try {
      globalThis.localStorage?.setItem("armada-theme", next);
    } catch {
      // best-effort persistence only.
    }
  }

  /** Applies a previously persisted theme choice, if any — called once on
   * page load, before any user interaction. */
  applyPersistedTheme(): void {
    try {
      const stored = globalThis.localStorage?.getItem("armada-theme");
      if (stored === "light" || stored === "dark") {
        document.documentElement.dataset.theme = stored;
      }
    } catch {
      // best-effort only — the CSS default (dark) applies either way.
    }
  }

  async connect(): Promise<void> {
    this.autoConfigureFromLocation();
    this.autoConfigureWalletSecret();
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
    try {
      this.daemonConfig = await getConfig(this.baseUrl());
      if (this.daemonConfig.contracts.pool !== null) {
        requireElement<HTMLInputElement>("pool-address").value =
          this.daemonConfig.contracts.pool;
      }
      this.appendLog(
        `config: chain_id=${this.daemonConfig.chain_id} live_executor=${this.daemonConfig.capabilities.live_executor} prover=${this.daemonConfig.capabilities.prover} pool_wallet=${this.daemonConfig.capabilities.pool_wallet}`,
      );
      if (this.daemonConfig.hub_peer_url != null) {
        const hubPeerInput = requireElement<HTMLInputElement>("hub-peer-url");
        if (hubPeerInput.value.trim() === "") {
          hubPeerInput.value = this.daemonConfig.hub_peer_url;
        }
      }
      if (this.daemonConfig.rpc_url != null) {
        requireElement<HTMLInputElement>("rpc-url").value =
          this.daemonConfig.rpc_url;
      }
      const hubUrl = this.hubPeerUrl();
      if (hubUrl !== null) {
        const hubCfg = await getConfig(hubUrl);
        if (
          hubCfg.peer_kind !== "hub_custodian_frost" ||
          hubCfg.peer_address == null
        ) {
          throw new Error(
            `Hub Custodian peer at ${hubUrl} is not a hub_custodian_frost peer: ${JSON.stringify(hubCfg)}`,
          );
        }
        if (
          this.daemonConfig.contracts.hub_custodian !== null &&
          hubCfg.peer_address.toLowerCase() !==
            this.daemonConfig.contracts.hub_custodian.toLowerCase()
        ) {
          throw new Error(
            `Hub Custodian peer address ${hubCfg.peer_address} does not match daemon's hub_custodian ${this.daemonConfig.contracts.hub_custodian}`,
          );
        }
        this.hubPeerConfig = hubCfg;
        if (
          this.liveChannelParticipants.length === 0 &&
          this.daemonConfig.peer_address != null
        ) {
          this.liveChannelParticipants = [
            this.daemonConfig.peer_address,
            hubCfg.peer_address,
          ];
        }
        this.appendLog(
          `hub peer connected: kind=${hubCfg.peer_kind} address=${hubCfg.peer_address}`,
        );
      } else {
        this.hubPeerConfig = null;
      }
    } catch (err) {
      if (err instanceof DaemonApiError && err.status === 404) {
        this.appendLog(
          "config: unavailable (older daemon without GET /config)",
        );
      } else {
        this.appendLog(`config failed: ${String(err)}`);
      }
    }
    const wasmUrl = requireElement<HTMLInputElement>("wasm-url").value;
    const status = await tryLoadArmadaWasm(wasmUrl);
    if (status.state === "ready") {
      this.wasmCore = status.core;
      this.appendLog(`wasm core ready: ${status.core.version()}`);
    } else {
      this.appendLog(`wasm core unavailable: ${status.reason}`);
    }
    requireElement<HTMLElement>("live-status-dot").classList.remove(
      "armada-dot--error",
    );
    requireElement<HTMLElement>("live-status-text").textContent =
      this.isLiveCapable() ? "live" : "connected";
    if (!this.dashboardIntervalArmed && this.isOption2Capable()) {
      this.dashboardIntervalArmed = true;
      globalThis.setInterval(() => {
        void this.refreshLiveDashboard();
      }, 5000);
    }
    await this.refreshLiveDashboard();
  }

  async shield(): Promise<void> {
    const amount = requireNumber(
      requireElement<HTMLInputElement>("shield-amount"),
    );
    if (this.isLiveCapable()) {
      await this.liveShield(BigInt(amount));
      return;
    }
    await this.runEvent({ type: "Shield", amount });
  }

  async openYieldChannel(): Promise<void> {
    const channel_id = requireNumber(
      requireElement<HTMLInputElement>("channel-id"),
    );
    const amount = requireNumber(
      requireElement<HTMLInputElement>("channel-amount"),
    );
    if (this.isLiveCapable()) {
      await this.liveOpenChannel(channel_id, amount);
      return;
    }
    await this.runEvent({ type: "OpenYieldChannel", channel_id, amount });
  }

  async accrueYield(): Promise<void> {
    if (this.isOption2Capable()) {
      await this.liveOption2Swap();
      return;
    }
    const delta = requireNumber(
      requireElement<HTMLInputElement>("accrue-delta"),
    );
    await this.runEvent({ type: "AccrueYield", delta });
  }

  /**
   * ADR-0017 Option 2 (I2/I3/I4/AC-041) — the atomic `USDC -> waUSDC`
   * swap: requests a live off-chain quote reading the real Aave v3
   * `waUSDC.previewDeposit` rate, builds the post-swap dual-asset Turn 2
   * outcome (I2's conservation check runs inside `applyAtomicSwapBalances`),
   * has Alice sign Turn 2 FIRST, submits it to the Hub's Lean-proved
   * signing gate, merges the Hub's FROST signature and arms Alice's
   * watchtower, then advances `core_model` so `mode` moves to
   * `ChannelOpen { turn_num: 2, ... }`.
   */
  private async liveOption2Swap(): Promise<void> {
    const output = requireElement<HTMLElement>("action-receipts-output");
    try {
      const hubUrl = this.hubPeerUrl();
      if (
        hubUrl === null ||
        this.liveOption2Assets === null ||
        this.liveOption2Balances === null ||
        this.liveHeldNote === null
      ) {
        throw new Error("no live Option 2 channel open — open a channel first");
      }
      const aliceAddr = this.daemonConfig?.peer_address ?? null;
      const hubAddr = this.hubPeerConfig?.peer_address ?? null;
      if (aliceAddr === null || hubAddr === null) {
        throw new Error("daemon or hub peer missing peer_address in /config");
      }
      const amountIn = this.liveOption2Balances.userUsdc;
      const quote = await postHubSwapQuote(hubUrl, {
        channel_id: this.liveHeldNote.channelId,
        direction: "usdc_to_wausdc",
        amount_in: amountIn.toString(10),
      });
      const after = applyAtomicSwapBalances(this.liveOption2Balances, {
        direction: quote.direction,
        amountIn: BigInt(quote.amount_in),
        amountOut: BigInt(quote.amount_out),
      });
      const outcome = buildDualAssetOutcome({
        assets: this.liveOption2Assets,
        userDest: addressToDestinationBytes32(aliceAddr),
        hubDest: addressToDestinationBytes32(hubAddr),
        balances: after,
        allocationType: 0, // AllocationType.Simple (intermediate turn)
      });
      const coSigned = await this.coSignOption2SwapTurn({
        outcome,
        appData: "0x",
        turnNum: 2,
        isFinal: false,
        registerWatchtower: true,
      });
      // Option 2 swap changes Alice's asset from USDC to waUSDC at the live
      // ERC-4626 rate; yield accrues on-chain via waUSDC.convertToAssets()
      // rather than by inflating core_model's scalar principal. Pass delta=0
      // so core_model advances turn_num (1 -> 2) without doubling balance.
      const response = await postAction(this.baseUrl(), {
        type: "AccrueYield",
        delta: 0,
      });
      this.liveOption2Balances = after;
      this.appendLog(
        `Option 2 swap (live) turn 2 hub_swap_state=${coSigned.hubSwapState} -> accepted=${response.accepted} effect=${response.effect.type}`,
      );
      await this.refreshState();
      void this.refreshLiveDashboard();
      output.textContent = JSON.stringify(
        {
          step: "swap",
          direction: quote.direction,
          amountIn: quote.amount_in,
          amountOut: quote.amount_out,
        },
        null,
        2,
      );
    } catch (err) {
      this.appendLog(`live Option 2 swap error: ${String(err)}`);
    }
  }

  async exitSwap(): Promise<void> {
    if (this.isOption2Capable()) {
      await this.liveOption2ExitSwap();
    }
  }

  /**
   * ADR-0017 Option 2 (I2/I3/I4/AC-041) — the atomic `waUSDC -> USDC` exit
   * swap: tops up the Hub's own in-channel USDC first (`POST /hub/swap/
   * fund-hub-usdc`) if its current balance would not cover the quoted
   * `amount_out`, requests a live off-chain quote reading the real Aave v3
   * `waUSDC.previewRedeem` rate, builds the post-swap dual-asset outcome
   * for the channel's own next turn (read live off `GET /channels/:id`'s
   * `latest_turn.variable_part.turn_num + 1`, never a hardcoded turn
   * number), has Alice sign it FIRST, submits it to the Hub's Lean-proved
   * signing gate, merges the Hub's FROST signature and arms Alice's
   * watchtower.
   */
  private async liveOption2ExitSwap(): Promise<void> {
    const output = requireElement<HTMLElement>("action-receipts-output");
    try {
      const hubUrl = this.hubPeerUrl();
      if (
        hubUrl === null ||
        this.liveOption2Assets === null ||
        this.liveOption2Balances === null ||
        this.liveHeldNote === null
      ) {
        throw new Error("no live Option 2 channel open — open a channel first");
      }
      const aliceAddr = this.daemonConfig?.peer_address ?? null;
      const hubAddr = this.hubPeerConfig?.peer_address ?? null;
      if (aliceAddr === null || hubAddr === null) {
        throw new Error("daemon or hub peer missing peer_address in /config");
      }
      const amountIn = this.liveOption2Balances.userWaUsdc;
      if (amountIn <= 0n) {
        throw new Error("no userWaUsdc balance to exit-swap");
      }
      const channelId = this.liveHeldNote.channelId;
      const quote = await postHubSwapQuote(hubUrl, {
        channel_id: channelId,
        direction: "wausdc_to_usdc",
        amount_in: amountIn.toString(10),
      });
      const amountOut = BigInt(quote.amount_out);
      if (this.liveOption2Balances.hubUsdc < amountOut) {
        await postHubSwapFundHubUsdc(hubUrl, {
          channel_id: channelId,
          extra_usdc: (amountOut - this.liveOption2Balances.hubUsdc).toString(
            10,
          ),
        });
      }
      const after = applyAtomicSwapBalances(this.liveOption2Balances, {
        direction: quote.direction,
        amountIn: BigInt(quote.amount_in),
        amountOut,
      });
      const outcome = buildDualAssetOutcome({
        assets: this.liveOption2Assets,
        userDest: addressToDestinationBytes32(aliceAddr),
        hubDest: addressToDestinationBytes32(hubAddr),
        balances: after,
        allocationType: 0, // AllocationType.Simple (intermediate turn)
      });
      const channelRecord = await getChannel(this.baseUrl(), channelId);
      const currentTurn =
        channelRecord.latest_turn?.variable_part.turn_num ?? 0;
      const nextTurn = currentTurn + 1;
      const coSigned = await this.coSignOption2SwapTurn({
        outcome,
        appData: "0x",
        turnNum: nextTurn,
        isFinal: false,
        registerWatchtower: true,
      });
      this.liveOption2Balances = after;
      this.appendLog(
        `Option 2 exit swap (live) turn ${nextTurn} hub_swap_state=${coSigned.hubSwapState}`,
      );
      await this.refreshState();
      void this.refreshLiveDashboard();
      output.textContent = JSON.stringify(
        {
          step: "exit-swap",
          direction: quote.direction,
          amountIn: quote.amount_in,
          amountOut: quote.amount_out,
        },
        null,
        2,
      );
    } catch (err) {
      this.appendLog(`live Option 2 exit swap error: ${String(err)}`);
    }
  }

  async registerChallenge(): Promise<void> {
    const challenge_turn = requireNumber(
      requireElement<HTMLInputElement>("challenge-turn"),
    );
    await this.runEvent({ type: "ChallengeRegistered", challenge_turn });
  }

  async settle(): Promise<void> {
    if (this.isLiveCapable()) {
      await this.liveSettle();
      return;
    }
    await this.runEvent({ type: "SettleShield" });
  }

  async unshield(): Promise<void> {
    if (this.isLiveCapable() && this.liveShieldedNote !== null) {
      // The exact tracked settlement note's own value — never a
      // DOM-guessed `#unshield-amount` once a live channel has settled.
      await this.liveUnshield(this.liveShieldedNote.value);
      return;
    }
    const amount = requireNumber(
      requireElement<HTMLInputElement>("unshield-amount"),
    );
    if (this.isLiveCapable()) {
      await this.liveUnshield(BigInt(amount));
      return;
    }
    await this.runEvent({ type: "Unshield", amount });
  }

  /** `POST /wallet/redeem-wausdc` (W10-2, hub self-funding): redeems
   * Alice's EOA `waUSDC` balance read live off-chain — never a
   * DOM-guessed share amount — for real USDC via a plain ERC-4626
   * `redeem()` call her own daemon signer authorizes directly. */
  async redeemWaUsdc(): Promise<void> {
    const output = requireElement<HTMLElement>("action-receipts-output");
    try {
      const waUsdc = this.daemonConfig?.contracts.wa_usdc ?? null;
      const walletAddress = this.daemonConfig?.wallet_address ?? null;
      if (waUsdc === null || walletAddress === null) {
        throw new Error(
          "no wa_usdc configured or wallet_address unknown — connect() first",
        );
      }
      const shares = await getErc20Balance(
        this.rpcUrl(),
        waUsdc,
        walletAddress,
      );
      if (shares <= 0n) {
        throw new Error("no waUSDC balance to redeem");
      }
      const result = await postWalletRedeemWaUsdc(this.baseUrl(), {
        shares: shares.toString(10),
      });
      this.appendLog(
        `RedeemWaUsdc (live) -> tx=${result.tx_hash} assets_received=${result.assets_received}`,
      );
      await this.refreshLiveDashboard();
      output.textContent = JSON.stringify(
        { step: "redeem-wausdc", ...result },
        null,
        2,
      );
    } catch (err) {
      this.appendLog(`live redeem waUSDC error: ${String(err)}`);
    }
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
      const version = status.core.version();
      this.wasmCore = status.core;
      badge.dataset.state = "ready";
      badge.textContent = `ready: ${version}`;
    } catch (err) {
      badge.dataset.state = "unavailable";
      badge.textContent = `unavailable: ${String(err)}`;
    }
  }

  // -------------------------------------------------------------------------
  // Live Wallet — real ERC-20 balance of the connected EIP-1193 account
  // (the funding source for a real shield), independent of daemon/
  // standalone mode.
  // -------------------------------------------------------------------------

  async refreshLiveUsdcBalance(): Promise<void> {
    const output = requireElement<HTMLElement>("live-usdc-balance");
    try {
      const usdcAddress =
        this.daemonConfig?.contracts.usdc ??
        requireElement<HTMLInputElement>("standalone-usdc-address").value;
      if (usdcAddress === "") {
        throw new Error(
          "no USDC address known — connect() (daemon mode) or fill in the standalone USDC address field",
        );
      }
      const provider = detectEip1193Provider();
      if (provider === null) {
        throw new Error("no window.ethereum detected");
      }
      const [account] = await new Eip1193RpcAdapter(provider).requestAccounts();
      const balance = await getErc20Balance(
        this.rpcUrl(),
        usdcAddress,
        account,
      );
      output.textContent = `account ${account}: ${balance.toString(10)} (raw units)`;
    } catch (err) {
      output.textContent = `error: ${String(err)}`;
    }
  }

  // -------------------------------------------------------------------------
  // Standalone Live Flow — real browser-signed shield/unshield against a
  // live `PoolSol` deployment via the connected EIP-1193 provider, with no
  // daemon involved anywhere in the path (`scanPoolMerkleTree` is this
  // mode's only source of Merkle-proof data, matching the daemon's own
  // `PoolScanner` scope — current tree only).
  // -------------------------------------------------------------------------

  private async ensureSnarkjsLoaded(): Promise<void> {
    if (getSnarkjsGlobal() !== undefined) {
      return;
    }
    const { promise, resolve, reject } = Promise.withResolvers<void>();
    const script = document.createElement("script");
    script.src = "./dist/vendor/snarkjs.min.js";
    script.addEventListener("load", () => resolve());
    script.addEventListener("error", () =>
      reject(new Error("failed to load ./dist/vendor/snarkjs.min.js")),
    );
    document.head.appendChild(script);
    await promise;
  }

  async standaloneShield(): Promise<void> {
    const output = requireElement<HTMLElement>("standalone-receipts-output");
    try {
      const rootSecretHex =
        requireElement<HTMLInputElement>("wallet-root-secret").value;
      const usdcAddress = requireElement<HTMLInputElement>(
        "standalone-usdc-address",
      ).value;
      const poolAddress =
        requireElement<HTMLInputElement>("pool-address").value;
      const grossAmount = BigInt(
        requireNumber(
          requireElement<HTMLInputElement>("standalone-shield-amount"),
        ),
      );
      const wallet = await initBrowserWallet(rootSecretHex);
      this.standaloneWallet = wallet;
      const plan = await buildLiveShieldTx(
        wallet,
        usdcAddress,
        poolAddress,
        grossAmount,
      );
      const provider = detectEip1193Provider();
      if (provider === null) {
        throw new Error("no window.ethereum detected");
      }
      const rpcAdapter = new Eip1193RpcAdapter(provider);
      const [account] = await rpcAdapter.requestAccounts();
      const approveTxHash = await rpcAdapter.sendTransaction({
        from: account,
        to: usdcAddress,
        data: plan.approveCalldata,
      });
      await waitForTransactionReceipt(this.rpcUrl(), approveTxHash);
      const shieldTxHash = await rpcAdapter.sendTransaction({
        from: account,
        to: poolAddress,
        data: plan.shieldCalldata,
      });
      await waitForTransactionReceipt(this.rpcUrl(), shieldTxHash);
      const toBlock = await ethBlockNumber(this.rpcUrl());
      const tree = await scanPoolMerkleTree(
        this.rpcUrl(),
        poolAddress,
        0,
        toBlock,
      );
      const targetLeaf = plan.commitmentHex.replace(/^0x/, "").toLowerCase();
      const position = tree
        .getLeaves()
        .findIndex((l) => l.replace(/^0x/, "").toLowerCase() === targetLeaf);
      if (position < 0) {
        throw new Error(
          `shielded commitment ${plan.commitmentHex} not found in the scanned tree`,
        );
      }
      this.standaloneShieldedNote = {
        random: plan.randomHex,
        value: plan.netAmount,
        position,
      };
      const result = this.requireWasmCore().step(this.standaloneMode, {
        type: "Shield",
        amount: Number(plan.netAmount),
      });
      this.standaloneMode = result.mode;
      this.modeDisplay.textContent = JSON.stringify(result.mode, null, 2);
      output.textContent = JSON.stringify(
        {
          approveTxHash,
          shieldTxHash,
          netAmount: plan.netAmount.toString(10),
          commitment: plan.commitmentHex,
        },
        null,
        2,
      );
    } catch (err) {
      output.textContent = `error: ${String(err)}`;
    }
  }

  async standaloneUnshield(): Promise<void> {
    const output = requireElement<HTMLElement>("standalone-receipts-output");
    try {
      if (
        this.standaloneWallet === null ||
        this.standaloneShieldedNote === null
      ) {
        throw new Error("run Standalone: Shield first");
      }
      await this.ensureSnarkjsLoaded();
      const circuitsBaseUrl = requireElement<HTMLInputElement>(
        "circuits-base-url",
      ).value.replace(/\/$/, "");
      const manifestResponse = await fetch(`${circuitsBaseUrl}/manifest.json`);
      if (!manifestResponse.ok) {
        throw new Error(
          `fetch ${circuitsBaseUrl}/manifest.json failed: HTTP ${manifestResponse.status}`,
        );
      }
      const manifest = (await manifestResponse.json()) as ReleaseManifest;
      const usdcAddress = requireElement<HTMLInputElement>(
        "standalone-usdc-address",
      ).value;
      const poolAddress =
        requireElement<HTMLInputElement>("pool-address").value;
      const provider = detectEip1193Provider();
      if (provider === null) {
        throw new Error("no window.ethereum detected");
      }
      const rpcAdapter = new Eip1193RpcAdapter(provider);
      const [account] = await rpcAdapter.requestAccounts();
      const toBlock = await ethBlockNumber(this.rpcUrl());
      const tree = await scanPoolMerkleTree(
        this.rpcUrl(),
        poolAddress,
        0,
        toBlock,
      );
      const treeStatus = await getPoolTreeStatus(this.rpcUrl(), poolAddress);
      const transport = createBrowserSnarkjsProver(
        circuitsBaseUrl,
        manifest,
        getSnarkjsGlobal(),
      );
      const prover = createLiveBrowserProver(
        transport,
        circuitsBaseUrl,
        manifest,
      );
      const note = this.standaloneShieldedNote;
      const plan = await buildLiveUnshieldTx(this.standaloneWallet, prover, {
        note,
        merkleRoot: BigInt(tree.root()),
        merkleProofElements: tree
          .merkleProof(note.position)
          .elements.map((e) => BigInt(e)),
        treeNumber: Number(treeStatus.treeNumber),
        usdcAddress,
        poolAddress,
        recipient: account,
        chainId: await ethChainId(this.rpcUrl()),
      });
      const txHash = await rpcAdapter.sendTransaction({
        from: account,
        to: poolAddress,
        data: plan.calldata,
      });
      await waitForTransactionReceipt(this.rpcUrl(), txHash);
      const result = this.requireWasmCore().step(this.standaloneMode, {
        type: "Unshield",
        amount: Number(note.value),
      });
      this.standaloneMode = result.mode;
      this.modeDisplay.textContent = JSON.stringify(result.mode, null, 2);
      output.textContent = JSON.stringify({ txHash }, null, 2);
      this.standaloneShieldedNote = null;
    } catch (err) {
      output.textContent = `error: ${String(err)}`;
    }
  }

  // -------------------------------------------------------------------------
  // Read-only live-state inspection, exposed as `window.__armadaApp` (see
  // `main()` below) so `scripts/e2e-browser-chrome.mjs` can assert on real
  // state this single-operator UI already computed — never a seam to
  // inject fake state or drive a counterparty's own on-chain action
  // directly (every real action is a real DOM button click; see
  // `#btn-shield`/`#btn-open-channel`/`#btn-accrue`/`#btn-settle`/
  // `#btn-unshield` in `index.html`).
  // -------------------------------------------------------------------------

  getLiveContext(): {
    readonly daemonConfig: DaemonConfig | null;
    readonly liveShieldedNote:
      | (SpendableNote & { commitmentHex: string; tokenAddress?: string })
      | null;
    readonly liveHeldNote:
      | (SpendableNote & {
          readonly channelId: string;
          readonly commitmentHex: string;
        })
      | null;
    readonly liveFixedPart: AdjudicatorFixedPart | null;
    readonly liveChannelParticipants: readonly string[];
    readonly liveOption2Assets: Option2SwapAssets | null;
    readonly liveOption2Balances: DualAssetChannelBalances | null;
    readonly standaloneMode: ClientMode;
  } {
    return {
      daemonConfig: this.daemonConfig,
      liveShieldedNote: this.liveShieldedNote,
      liveHeldNote: this.liveHeldNote,
      liveFixedPart: this.liveFixedPart,
      liveChannelParticipants: this.liveChannelParticipants,
      liveOption2Assets: this.liveOption2Assets,
      liveOption2Balances: this.liveOption2Balances,
      standaloneMode: this.standaloneMode,
    };
  }

  async computeLiveSettlementNpk(settleRandomHex: string): Promise<string> {
    const wallet = await this.liveWallet();
    return computeSettleNpk(wallet.keyset.masterPublicKey, settleRandomHex);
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
  bindClick("btn-live-usdc-refresh", () => app.refreshLiveUsdcBalance());
  bindClick("btn-standalone-shield", () => app.standaloneShield());
  bindClick("btn-standalone-unshield", () => app.standaloneUnshield());
  bindClick("btn-hubcustodian-refresh", () => app.refreshHubCustodian());
  bindClick("btn-receipt-check", () => app.checkActionReceipt());
  bindClick("btn-exit-swap", () => app.exitSwap());
  bindClick("btn-redeem-wausdc", () => app.redeemWaUsdc());
  requireElement<HTMLButtonElement>("btn-theme-toggle").addEventListener(
    "click",
    () => app.toggleTheme(),
  );
  requireElement<HTMLInputElement>("mode-daemon").addEventListener(
    "change",
    () => app.setMode("daemon"),
  );
  requireElement<HTMLInputElement>("mode-standalone").addEventListener(
    "change",
    () => app.setMode("standalone"),
  );
  const initialMode =
    typeof globalThis.location !== "undefined" &&
    new URLSearchParams(globalThis.location.search).get("mode") === "standalone"
      ? "standalone"
      : "daemon";
  if (initialMode === "standalone") {
    requireElement<HTMLInputElement>("mode-standalone").checked = true;
  }
  app.setMode(initialMode);
  app.applyPersistedTheme();
  const globalWithArmadaApp = globalThis as { __armadaApp?: App };
  globalWithArmadaApp.__armadaApp = app;
  // W10-B zero-cheese auto-config: a human running the one-command demo
  // never clicks Connect — only a real `http(s)` daemon page load (never a
  // `file:` static open or `?mode=standalone` zero-daemon host) auto-connects.
  if (
    initialMode === "daemon" &&
    typeof globalThis.location !== "undefined" &&
    /^https?:/.test(globalThis.location.protocol)
  ) {
    void app.connect();
  }
}

document.addEventListener("DOMContentLoaded", main);
