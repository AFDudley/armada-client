/**
 * Typed browser fetch client for `crates/daemon`'s HTTP API — the ONLY
 * place `apps/web` talks to the daemon. Every transition the UI can trigger
 * is already decided by `core_model::step` on the Rust side; this module
 * carries zero duplicated state-machine logic, only typed request/response
 * shapes that mirror `crates/daemon/src/dto.rs` byte-for-byte (docs/process.md
 * "the browser end-goal: shield -> HubCustodian yield -> shield out").
 *
 * ZERO `node:*` imports: this module runs in a real browser tab, and is
 * exercised directly under Node by `scripts/test.mjs --verify-stage0-e2e`
 * via the platform-global `fetch`, which both environments provide.
 */

export type RejectionReason =
  | "ZeroAmount"
  | "InsufficientBalance"
  | "ChannelAlreadyOpen"
  | "NoActiveChannel"
  | "StaleTurn"
  | "InvalidTransition";

export type ClientMode =
  | { type: "Idle" }
  | { type: "Shielded"; balance: number }
  | {
      type: "ChannelOpen";
      channel_id: number;
      principal: number;
      accrued_yield: number;
      turn_num: number;
    }
  | {
      type: "Challenged";
      channel_id: number;
      challenge_turn: number;
      principal: number;
      accrued_yield: number;
    }
  | { type: "Settling"; channel_id: number; total: number }
  | { type: "Unshielded" };

export type ClientEvent =
  | { type: "Shield"; amount: number }
  | { type: "OpenYieldChannel"; channel_id: number; amount: number }
  | { type: "AccrueYield"; delta: number }
  | { type: "ChallengeRegistered"; challenge_turn: number }
  | { type: "SettleShield" }
  | { type: "Unshield"; amount: number };

export type ClientEffect =
  | { type: "None" }
  | { type: "SubmitShield"; amount: number }
  | { type: "SubmitDepositFromNote"; channel_id: number; amount: number }
  | { type: "SubmitCheckpoint"; channel_id: number; held_turn: number }
  | { type: "SubmitConcludeShield"; channel_id: number; total: number }
  | { type: "SubmitUnshield"; amount: number }
  | { type: "Reject"; reason: RejectionReason };

export interface HealthResponse {
  status: "healthy";
  core_model: string;
  relayer_enabled: boolean;
  mode: ClientMode;
}

export interface HistoryEntry {
  event: ClientEvent;
  effect: ClientEffect;
  mode: ClientMode;
}

export interface StateResponse {
  mode: ClientMode;
  history_count: number;
  events: HistoryEntry[];
}

export interface ActionResponse {
  accepted: boolean;
  mode: ClientMode;
  effect: ClientEffect;
  receipt?: ActionReceipt;
  receipts?: readonly ActionReceipt[];
}

/** Raised when the daemon's HTTP response cannot be the typed shape above —
 * a transport or protocol failure, never a domain rejection (a domain
 * rejection is `ActionResponse.accepted === false`, not an exception). */
export class DaemonApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "DaemonApiError";
  }
}

async function getJson<T>(url: string): Promise<T> {
  const response = await fetch(url);
  if (!response.ok) {
    throw new DaemonApiError(
      response.status,
      `GET ${url} failed with status ${response.status}`,
    );
  }
  return (await response.json()) as T;
}

export async function getHealth(baseUrl: string): Promise<HealthResponse> {
  return getJson<HealthResponse>(`${baseUrl}/health`);
}

export async function getState(baseUrl: string): Promise<StateResponse> {
  return getJson<StateResponse>(`${baseUrl}/state`);
}

export interface DaemonConfig {
  readonly chain_id: number;
  readonly contracts: {
    readonly usdc: string | null;
    readonly pool: string | null;
    readonly adjudicator: string | null;
    readonly hub_custodian: string | null;
    readonly consensus_app: string | null;
    readonly wa_usdc?: string | null;
  };
  readonly wallet_address: string | null;
  readonly peer_address?: string | null;
  readonly peer_kind?: "eoa" | "hub_custodian_frost" | null;
  /** W10-2: the Hub Custodian daemon's own `--hub-peer-url`, when this
   * daemon was started with one (Alice's EOA daemon pointed at its Hub
   * peer) — `null`/absent when unconfigured. */
  readonly hub_peer_url?: string | null;
  /** W10-2: this daemon's own `--rpc-url`, echoed back so a browser
   * client can auto-configure itself without a human pasting it. */
  readonly rpc_url?: string | null;
  readonly capabilities: {
    readonly live_executor: boolean;
    readonly prover: boolean;
    readonly pool_wallet: boolean;
    readonly nitro_peer: boolean;
    readonly relayer: boolean;
    readonly hub_vault?: boolean;
  };
}

/** `GET /config` (`crates/daemon/src/server.rs::get_config`): every
 * configured contract address plus this daemon's own real on-chain
 * broadcast identity and which optional subsystems are actually wired —
 * answerable even from a pure, RPC-less daemon instance. */
export async function getConfig(baseUrl: string): Promise<DaemonConfig> {
  return getJson<DaemonConfig>(`${baseUrl}/config`);
}

export interface PoolMerkleProofResponse {
  readonly commitment: string;
  readonly tree_number: number;
  readonly leaf_index: number;
  readonly merkle_root: string;
  readonly path_elements: readonly string[];
}

/** `POST /pool/merkle-proof` (`crates/daemon/src/server.rs::pool_merkle_proof`):
 * looks up the daemon's own `PoolWalletState`'s real `MerkleTree16` proof
 * for a commitment this wallet's own scanner already recorded. `404` means
 * the commitment was never recorded, or belongs to an already rolled-over
 * tree (`MerkleTree16` only ever keeps the CURRENT tree's own leaves). */
export async function postPoolMerkleProof(
  baseUrl: string,
  commitment: string,
): Promise<PoolMerkleProofResponse> {
  return postJson<PoolMerkleProofResponse>(
    baseUrl,
    "/pool/merkle-proof",
    { commitment },
    [200],
  );
}

/**
 * Dispatch one `ClientEvent` through the daemon's `core_model::step`.
 * `200` (accepted) and `422` (`ClientEffect::Reject`) both decode to a typed
 * `ActionResponse` — a domain rejection is data, not a thrown error. Any
 * other status is a transport failure and throws.
 */
export async function postAction(
  baseUrl: string,
  event: ClientEvent,
  opts?: { calldata?: string; transfer_calldata?: string },
): Promise<ActionResponse> {
  const body = opts === undefined ? event : { ...event, ...opts };
  const response = await fetch(`${baseUrl}/action`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (response.status !== 200 && response.status !== 422) {
    throw new DaemonApiError(
      response.status,
      `POST ${baseUrl}/action failed with status ${response.status}`,
    );
  }
  return (await response.json()) as ActionResponse;
}

export interface PoolStatusResponse {
  readonly tree_number: number;
  readonly next_leaf_index: number;
  readonly merkle_root: string;
  readonly tracked_notes: number;
}

/** `GET /pool/status` (`crates/daemon/src/server.rs::pool_status`): the
 * daemon's own in-process `PoolScanner`'s Merkle tree position. `404` means
 * the daemon was started without `--pool-wallet`. */
export async function getPoolStatus(
  baseUrl: string,
): Promise<PoolStatusResponse> {
  return getJson<PoolStatusResponse>(`${baseUrl}/pool/status`);
}

export interface PoolSyncResponse extends PoolStatusResponse {
  readonly ingested: number;
}

/** `POST /pool/sync` (`crates/daemon/src/server.rs::pool_sync`): syncs the
 * daemon's `PoolScanner` over `[from_block, to_block]` and returns the
 * post-sync status plus `ingested` (the number of logs just applied). */
export async function postPoolSync(
  baseUrl: string,
  request: { from_block: number; to_block: number },
): Promise<PoolSyncResponse> {
  return postJson<PoolSyncResponse>(baseUrl, "/pool/sync", request, [200]);
}

export interface ProveRequest {
  readonly shape: string;
  readonly inputs: Readonly<Record<string, readonly string[]>>;
}

export interface G1PointHex {
  readonly x: string;
  readonly y: string;
}

export interface G2PointHex {
  readonly x: readonly [string, string];
  readonly y: readonly [string, string];
}

export interface ProveResponse {
  readonly proof: {
    readonly a: G1PointHex;
    readonly b: G2PointHex;
    readonly c: G1PointHex;
  };
  readonly public_signals: readonly string[];
}

/** `POST /prover/prove` (`crates/daemon/src/server.rs::prover_prove`):
 * every input signal is an array of `0x`-prefixed hex BN254 scalar-field
 * elements (a scalar signal still supplies a one-element array). Returns
 * the already-self-verified real Groth16 proof as `0x`-hex coordinates.
 * `404` means the daemon was started without `--prover`. */
export async function postProverProve(
  baseUrl: string,
  request: ProveRequest,
): Promise<ProveResponse> {
  return postJson<ProveResponse>(baseUrl, "/prover/prove", request, [200]);
}

export interface BackupEnvelope {
  suite: number;
  salt_hex: string;
  iterations: number;
  nonce_hex: string;
  ciphertext_hex: string;
  tag_hex: string;
}

export interface BackupPayload {
  root_secret_hex: string;
  creation_block: number;
}

export interface LogEvent {
  block_hash: string;
  block_number: number;
  contract: string;
  event_name: string;
  data: unknown;
}

export interface LogsResponse {
  events: LogEvent[];
  next_block: number;
}

export interface WatchtowerResponseEntry {
  block_hash: string;
  block_number: number;
  channel_id: number;
  held_turn: number;
}

export interface WatchtowerResponsesResponse {
  responses: WatchtowerResponseEntry[];
}

export interface FeeQuote {
  cache_id: string;
  expires_at_ms: number;
  chain_id: number;
  broadcaster_railgun_address: string;
  fees: Record<string, string>;
}

/**
 * Encrypt the given root secret into a portable `BackupEnvelope` under the
 * supplied passphrase (`crates/daemon/src/routes.rs::backup_export`).
 */
export async function backupExport(
  baseUrl: string,
  request: {
    root_secret_hex: string;
    creation_block: number;
    passphrase: string;
  },
): Promise<BackupEnvelope> {
  const response = await fetch(`${baseUrl}/backup/export`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(request),
  });
  if (response.status !== 200) {
    throw new DaemonApiError(
      response.status,
      `POST ${baseUrl}/backup/export failed with status ${response.status}`,
    );
  }
  return (await response.json()) as BackupEnvelope;
}

/**
 * Decrypt a previously exported `BackupEnvelope` back into the root secret
 * (`crates/daemon/src/routes.rs::backup_restore`).
 */
export async function backupRestore(
  baseUrl: string,
  request: BackupEnvelope & { passphrase: string },
): Promise<BackupPayload> {
  const response = await fetch(`${baseUrl}/backup/restore`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(request),
  });
  if (response.status !== 200) {
    throw new DaemonApiError(
      response.status,
      `POST ${baseUrl}/backup/restore failed with status ${response.status}`,
    );
  }
  return (await response.json()) as BackupPayload;
}

/**
 * Fetch canonical indexed events (`crates/daemon/src/watcher.rs::get_logs`),
 * paging via `next_block` as the next call's `fromBlock`.
 */
export async function getLogs(
  baseUrl: string,
  params?: { fromBlock?: number; toBlock?: number; contract?: string },
): Promise<LogsResponse> {
  const query = new URLSearchParams();
  if (params?.fromBlock !== undefined) {
    query.set("fromBlock", String(params.fromBlock));
  }
  if (params?.toBlock !== undefined) {
    query.set("toBlock", String(params.toBlock));
  }
  if (params?.contract !== undefined) {
    query.set("contract", params.contract);
  }
  const qs = query.toString();
  return getJson<LogsResponse>(
    `${baseUrl}/v1/logs${qs === "" ? "" : `?${qs}`}`,
  );
}

export async function getWatchtowerResponses(
  baseUrl: string,
): Promise<WatchtowerResponsesResponse> {
  return getJson<WatchtowerResponsesResponse>(
    `${baseUrl}/watchtower/responses`,
  );
}

/**
 * Fetch a fresh relayer fee quote. A `404` means the relayer is disabled
 * (`AppState.relayer_enabled === false`) and surfaces as a thrown
 * `DaemonApiError`, same as any other unexpected status — callers that want
 * to treat that as an expected state should check `err.status === 404`.
 */
export async function getFees(baseUrl: string): Promise<FeeQuote> {
  return getJson<FeeQuote>(`${baseUrl}/fees`);
}

/**
 * MetaLeX Act 1 (cyberSign, pebble arc-326, M5): `POST
 * /metalex/engagements` (`crates/daemon/src/metalex.rs::create_engagement`)
 * either derives a fresh engagement address (`accepted: true`) or refuses
 * AC-036's monotonic-non-reuse / persona-kind-disjointness rule
 * (`accepted: false`) — a domain rejection, never a thrown exception (the
 * daemon answers `422`, which `postJson` below treats as a valid decoded
 * response, exactly like `postAction`'s `422` handling above).
 */
export type MetalexEngagementKindRequest =
  | { kind: "ephemeral"; index: number }
  | {
      kind: "durable";
      persona_kind: "cyber_agreement" | "round" | "deal";
      id: number;
    };

export type MetalexEngagementResponse =
  | {
      accepted: true;
      idx: number;
      kind: string;
      persona: string;
      address: string;
    }
  | { accepted: false; rejection: string };

export interface MetalexEngagementListEntry {
  idx: number;
  kind: string;
  persona: string;
  address: string;
}

export interface MetalexEngagementListResponse {
  engagements: MetalexEngagementListEntry[];
}

export interface MetalexSignAndRelayRequest {
  root_secret_hex: string;
  persona_tag: string;
  index: number;
  chain_id: number;
  contract_id_hex: string;
  legal_contract_uri: string;
  global_fields: string[];
  party_fields: string[];
  global_values: string[];
  party_values: string[];
  fill_unallocated: boolean;
  secret: string;
}

export interface MetalexSignAndRelayResponse {
  tx_hash: string;
  signer: string;
  on_chain_signature_verified: boolean;
}

async function postJson<T>(
  baseUrl: string,
  path: string,
  body: unknown,
  okStatuses: number[],
): Promise<T> {
  const response = await fetch(`${baseUrl}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!okStatuses.includes(response.status)) {
    const errText = await response.text().catch(() => "");
    throw new DaemonApiError(
      response.status,
      `POST ${baseUrl}${path} failed with status ${response.status}${errText ? `: ${errText}` : ""}`,
    );
  }
  return (await response.json()) as T;
}

/** Create (or re-validate) a MetaLeX engagement — derives the clean address inside the daemon; zero raw key material crosses this call. */
export async function createMetalexEngagement(
  baseUrl: string,
  request: {
    root_secret_hex: string;
    persona_tag: string;
  } & MetalexEngagementKindRequest,
): Promise<MetalexEngagementResponse> {
  return postJson<MetalexEngagementResponse>(
    baseUrl,
    "/metalex/engagements",
    request,
    [200, 422],
  );
}

/** Every persisted MetaLeX engagement row's public fields — never the sealed metadata blob. */
export async function getMetalexEngagements(
  baseUrl: string,
): Promise<MetalexEngagementListResponse> {
  return getJson<MetalexEngagementListResponse>(
    `${baseUrl}/metalex/engagements`,
  );
}

/** Verifies the real on-chain `CyberAgreementRegistry.agreements(contractId)` has `finalizer == address(0)`, signs the EIP-712 `SignatureData` digest with the engagement's own key, and submits `signContractFor` through the daemon's relayer pipeline. */
export async function signAndRelayMetalexAgreement(
  baseUrl: string,
  request: MetalexSignAndRelayRequest,
): Promise<MetalexSignAndRelayResponse> {
  return postJson<MetalexSignAndRelayResponse>(
    baseUrl,
    "/metalex/cybersign/sign-and-relay",
    request,
    [200],
  );
}

/**
 * MetaLeX Act 2 (cyberRAISE, pebble arc-da3, M9): AC-038 pool funding/
 * return (`crates/daemon/src/metalex_funding.rs`, reused verbatim from M6
 * — never a second funding pipeline) plus the three new cyberRAISE
 * routes (`crates/daemon/src/metalex_cyberraise.rs`). Zero raw key
 * material or chain RPC credentials cross into this browser panel: every
 * derivation, signature, and provenance check happens inside the daemon.
 */
export type FundFromPoolResponse =
  | { accepted: true; source: string; address: string }
  | { accepted: false; rejection: string };

export type ReturnToPoolResponse =
  | { accepted: true; destination: string }
  | { accepted: false; rejection: string };

export interface CyberraiseActionResponse {
  tx_hash: string;
  signer: string;
  on_chain_signature_verified: boolean;
}

export interface SignDealAndPayResponse extends CyberraiseActionResponse {
  finalizer_verified: boolean;
}

/** `POST /metalex/fund-from-pool` (AC-038 inbound half) — the SAME route M6's funding panel would use. */
export async function fundFromPool(
  baseUrl: string,
  request: {
    chain_id: number;
    target_address: string;
    source: "privacy_pool" | "relayer" | "armada_nitro_hub";
  },
): Promise<FundFromPoolResponse> {
  return postJson<FundFromPoolResponse>(
    baseUrl,
    "/metalex/fund-from-pool",
    request,
    [200, 422],
  );
}

/**
 * `POST /metalex/fund-from-nitro` (M7, pebble arc-622d): the
 * HubCustodian standing-inventory Nitro-hub funding route —
 * `crates/daemon/src/metalex_nitro.rs`'s co-signed off-chain channel
 * update (AC-031), real FROST-signed `HubCustodian.execute` payout, and
 * AC-038 provenance, reused verbatim from `fundFromPool`'s own
 * `ArmadaNitroHub` source. `channel_update_signature_hex` (a 96-byte
 * ABI-encoded FROST `GroupSignature`) and the `execute_signature_*`
 * `GroupSignature` components are produced OUT-OF-BAND by the armada-nitro
 * hub's own committee — this browser panel never derives or holds that
 * key material, only passes whatever the operator supplies straight
 * through to the daemon, which re-verifies every one of them itself.
 */
export type FundFromNitroResponse =
  | {
      accepted: true;
      address: string;
      channel_update_verified: boolean;
      payout_status: boolean;
      nonce_hex: string | null;
    }
  | { accepted: false; rejection: string };

export async function fundFromNitro(
  baseUrl: string,
  request: {
    chain_id: number;
    target_address: string;
    channel_id_hex: string;
    amount_hex: string;
    channel_update_digest_hex: string;
    channel_update_signature_hex: string;
    execute_signature_commitment_x_hex: string;
    execute_signature_commitment_y_hex: string;
    execute_signature_z_hex: string;
  },
): Promise<FundFromNitroResponse> {
  return postJson<FundFromNitroResponse>(
    baseUrl,
    "/metalex/fund-from-nitro",
    request,
    [200, 422],
  );
}

/** `POST /metalex/return-to-pool` (AC-038 outbound half) — a `"0zk..."`-prefixed `destination` shields gaslessly back to the pool. */
export async function returnToPool(
  baseUrl: string,
  request: { chain_id: number; source_address: string; destination: string },
): Promise<ReturnToPoolResponse> {
  return postJson<ReturnToPoolResponse>(
    baseUrl,
    "/metalex/return-to-pool",
    request,
    [200, 422],
  );
}

/** `POST /metalex/cyberraise/submit-eoi`: signs a dynamic-domain `RoundManager` `SubmitEOI` payload and submits `submitEOI`. Requires the engagement already be `Funded`. */
export async function submitEoi(
  baseUrl: string,
  request: {
    root_secret_hex: string;
    persona_tag: string;
    index: number;
    chain_id: number;
    round_manager: string;
    round_id_hex: string;
    amount_hex: string;
  },
): Promise<CyberraiseActionResponse> {
  return postJson<CyberraiseActionResponse>(
    baseUrl,
    "/metalex/cyberraise/submit-eoi",
    request,
    [200],
  );
}

/** `POST /metalex/cyberraise/recall-eoi`: signs a dynamic-domain `RoundManager` `RecallEOI` payload and submits `recallEOI`. */
export async function recallEoi(
  baseUrl: string,
  request: {
    root_secret_hex: string;
    persona_tag: string;
    index: number;
    chain_id: number;
    round_manager: string;
    round_id_hex: string;
  },
): Promise<CyberraiseActionResponse> {
  return postJson<CyberraiseActionResponse>(
    baseUrl,
    "/metalex/cyberraise/recall-eoi",
    request,
    [200],
  );
}

/** `POST /metalex/cyberraise/sign-deal-and-pay`: refuses unless the real on-chain `CyberAgreementRegistry` finalizer is exactly this engagement's own address (AC-036 non-reuse), then signs a dynamic-domain `DealManager` `DealPayment` payload and submits `payDeal`. */
export async function signDealAndPay(
  baseUrl: string,
  request: {
    root_secret_hex: string;
    persona_tag: string;
    index: number;
    chain_id: number;
    cyber_agreement_registry: string;
    deal_manager: string;
    deal_id_hex: string;
    amount_hex: string;
  },
): Promise<SignDealAndPayResponse> {
  return postJson<SignDealAndPayResponse>(
    baseUrl,
    "/metalex/cyberraise/sign-deal-and-pay",
    request,
    [200],
  );
}

// ---------------------------------------------------------------------------
// Live on-chain daemon routes (HubCustodian status, watchtower checkpoint
// registration, action receipts, generic state-channel turn-taking) — the
// daemon mode counterpart to `browser-chain.ts`'s live-RPC reads
// (`getPoolTreeStatus`/`getErc20Balance` etc.), which standalone mode uses
// instead since it has no daemon to ask. Daemon mode never re-derives those
// RPC reads itself; it only ever asks the daemon's HTTP API, same as every
// function above.
// ---------------------------------------------------------------------------

export interface HubCustodianStatusResponse {
  enabled: boolean;
  custodian: string;
  nonce_hex: string;
  group_key_x_hex: string;
  group_key_y_hex: string;
}

/**
 * `GET /hub-custodian/status` (`crates/daemon/src/routes.rs::hub_custodian_status`):
 * `nonce()`/`groupKeyX()`/`groupKeyY()` read live off the real deployed
 * `HubCustodianSol` — never cached. A `404` means `--hub-custodian` was
 * never configured (`AppState.hub_custodian === None`); callers that want
 * to treat that as an expected "disabled" state should check
 * `err.status === 404`, same convention as `getFees`'s relayer-disabled case.
 */
export async function getHubCustodianStatus(
  baseUrl: string,
): Promise<HubCustodianStatusResponse> {
  return getJson<HubCustodianStatusResponse>(`${baseUrl}/hub-custodian/status`);
}

export interface RegisterCheckpointRequest {
  channel_id: number;
  held_turn: number;
  calldata_hex: string;
}

export interface RegisterCheckpointResponse {
  ok: boolean;
}

/**
 * `POST /watchtower/register-checkpoint` (`crates/daemon/src/watcher.rs::
 * post_register_checkpoint`): persists a caller-supplied, real co-signed
 * `checkpoint()` calldata payload for `channel_id` so a later stale
 * `ChallengeRegistered` broadcasts this EXACT registered calldata instead
 * of the watcher's empty-participants fallback. `calldata_hex` must parse
 * as `checkpoint_abi::RegisteredCheckpointCalldata` daemon-side (wrong hex
 * or wrong selector is a `400`, thrown as `DaemonApiError`, never silently
 * accepted).
 */
export async function postRegisterCheckpoint(
  baseUrl: string,
  request: RegisterCheckpointRequest,
): Promise<RegisterCheckpointResponse> {
  return postJson<RegisterCheckpointResponse>(
    baseUrl,
    "/watchtower/register-checkpoint",
    request,
    [200],
  );
}

/** One real on-chain submission the daemon made on this client's behalf — `effect_kind` is `crates/daemon/src/executor.rs::encode_receipt`'s own `PreparedTx.effect_kind` string (e.g. `"SubmitShield"`, `"RedeemWaUsdc"`), `target` the real contract address called, and `status` the real mined `eth_getTransactionReceipt` status bit — never a second, independently-typed description of what was submitted. */
export interface ActionReceipt {
  readonly effect_kind: string;
  readonly target: string;
  readonly tx_hash: string;
  readonly block_number: number;
  readonly gas_used: number;
  readonly status: boolean;
}

export interface ActionReceiptsResponse {
  readonly receipts: readonly ActionReceipt[];
}

/**
 * `GET /action/receipts`: every real on-chain transaction the daemon has
 * submitted for the `ClientEffect`s `postAction` returned (`SubmitShield`,
 * `SubmitDepositFromNote`, `SubmitCheckpoint`, `SubmitConcludeShield`,
 * `SubmitUnshield`), each carrying its real `tx_hash`/`block_number`/
 * `status` — `crates/daemon` does not wire this route in this worktree
 * yet (it is the natural next step once a submitted effect's resulting
 * transaction is tracked past `postAction`'s own synchronous response);
 * this typed client is the forward contract so `apps/web` never grows a
 * second, duplicated receipt-tracking state machine once it lands —
 * mirrors `browser-chain.ts`'s `WasmCoreAdapter` precedent for a
 * not-yet-deployed dependency.
 */
export async function getActionReceipts(
  baseUrl: string,
): Promise<ActionReceiptsResponse> {
  return getJson<ActionReceiptsResponse>(`${baseUrl}/action/receipts`);
}

/**
 * Real Nitro P2P turn-taking wire DTOs matching `crates/daemon/src/nitro_peer.rs`
 * byte-for-byte (`POST /channels/open`, `POST /channels/propose-turn`,
 * `POST /channels/sign-turn`, `GET /channels`, `GET /channels/:id`).
 */
export interface WireAllocation {
  readonly destination: string;
  readonly amount: string;
  readonly allocation_type: number;
  readonly metadata_hex: string;
}

export interface WireAssetMetadata {
  readonly asset_type: number;
  readonly metadata_hex: string;
}

export interface WireSingleAssetExit {
  readonly asset: string;
  readonly asset_metadata: WireAssetMetadata;
  readonly allocations: readonly WireAllocation[];
}

export interface WireVariablePart {
  readonly outcome: readonly WireSingleAssetExit[];
  readonly app_data_hex: string;
  readonly turn_num: number;
  readonly is_final: boolean;
}

export interface WireChannelSignature {
  readonly v: number;
  readonly r: string;
  readonly s: string;
  readonly raw_hex: string;
}

export interface WireFixedPart {
  readonly participants: readonly string[];
  readonly channel_nonce: number;
  readonly app_definition: string;
  readonly challenge_duration: number;
}

export type WireChannelKind =
  | { readonly kind: "Ledger" }
  | { readonly kind: "Virtual"; readonly ledger_channel_id: string };

export interface WireSignatureEntry {
  readonly participant: string;
  readonly sig: WireChannelSignature;
}

export interface WireTurnSnapshot {
  readonly variable_part: WireVariablePart;
  readonly sigs: readonly WireSignatureEntry[];
}

export interface NitroChannelRecord {
  readonly channel_id: string;
  readonly fixed_part: WireFixedPart;
  readonly kind: WireChannelKind;
  readonly latest_turn: WireTurnSnapshot | null;
  readonly pending_turn: WireTurnSnapshot | null;
  readonly held_collateral_commitment: string | null;
}

export type NitroTurnOutcome =
  | {
      readonly status: "partial";
      readonly signer_count: number;
      readonly participant_count: number;
    }
  | {
      readonly status: "unanimous";
      readonly channel_id: string;
      readonly channel_nonce: number;
      readonly held_turn: number;
      readonly calldata_hex: string;
    };

export interface ChannelsListResponse {
  readonly channels: readonly NitroChannelRecord[];
}

/** `GET /channels`: every state channel this daemon instance is a party to. */
export async function listChannels(
  baseUrl: string,
): Promise<ChannelsListResponse> {
  return getJson<ChannelsListResponse>(`${baseUrl}/channels`);
}

/** `GET /channels/:id`: full persisted state of one Nitro channel. */
export async function getChannel(
  baseUrl: string,
  channelIdHex: string,
): Promise<NitroChannelRecord> {
  return getJson<NitroChannelRecord>(`${baseUrl}/channels/${channelIdHex}`);
}

export interface OpenChannelRequest {
  readonly fixed_part: WireFixedPart;
  readonly initial_outcome: readonly WireSingleAssetExit[];
  readonly kind: WireChannelKind;
  readonly proposer?: string;
  readonly proposer_sig?: WireChannelSignature;
}

export interface OpenChannelResponse {
  readonly channel_id: string;
  readonly sig: WireChannelSignature;
  readonly outcome: NitroTurnOutcome;
}

/** `POST /channels/open`: proposes a new Nitro channel (or accepts a peer's proposal when `proposer` + `proposer_sig` are set). */
export async function openChannel(
  baseUrl: string,
  request: OpenChannelRequest,
): Promise<OpenChannelResponse> {
  return postJson<OpenChannelResponse>(baseUrl, "/channels/open", request, [
    200,
  ]);
}

export interface ProposeTurnRequest {
  readonly channel_id: string;
  readonly variable_part: WireVariablePart;
  readonly proposer?: string;
  readonly proposer_sig?: WireChannelSignature;
}

export interface ProposeTurnResponse {
  readonly sig: WireChannelSignature;
  readonly outcome: NitroTurnOutcome;
}

/** `POST /channels/propose-turn`: proposes the next turn (or counter-signs a peer's proposed turn when `proposer` + `proposer_sig` are set). */
export async function proposeTurn(
  baseUrl: string,
  request: ProposeTurnRequest,
): Promise<ProposeTurnResponse> {
  return postJson<ProposeTurnResponse>(
    baseUrl,
    "/channels/propose-turn",
    request,
    [200],
  );
}

export interface SignTurnRequest {
  readonly channel_id: string;
  readonly signer: string;
  readonly sig: WireChannelSignature;
}

/** `POST /channels/sign-turn`: verifies and merges a peer's signature (ECDSA or 96-byte FROST EIP-1271) into the channel's pending turn. */
export async function signTurn(
  baseUrl: string,
  request: SignTurnRequest,
): Promise<NitroTurnOutcome> {
  return postJson<NitroTurnOutcome>(baseUrl, "/channels/sign-turn", request, [
    200,
  ]);
}

// ---------------------------------------------------------------------------
// ADR-0017 Option 2 — Hub Custodian FROST daemon's vault/swap routes (Wave
// B1, `crates/daemon`'s own HTTP surface for the real Aave v3 `waUSDC`
// vault + the atomic `[USDC, waUSDC]` swap's Lean-proved `core_model::
// hub_swap_step` signing gate). Every shape below mirrors Wave B1's shared
// HTTP contract byte-for-byte; this worktree owns zero `crates/` code, so
// (same forward-contract precedent as `getActionReceipts` above) these
// typed clients land before Wave B1's routes do — `apps/web`/
// `scripts/e2e-browser-chrome.mjs` never grow a second, duplicated client
// for them once Wave B1 merges.
// ---------------------------------------------------------------------------

export interface HubInventoryResponse {
  readonly custodian: string;
  readonly usdc: string;
  readonly wa_usdc: string;
  readonly usdc_balance: string;
  readonly wa_usdc_balance: string;
  readonly max_redeem: string;
  readonly assets_per_1e18_shares: string;
}

/** `GET /hub/inventory`: the Hub Custodian's own real on-chain USDC/waUSDC balances plus its current ERC-4626 redeem capacity and share→asset rate — never cached. */
export async function getHubInventory(
  baseUrl: string,
): Promise<HubInventoryResponse> {
  return getJson<HubInventoryResponse>(`${baseUrl}/hub/inventory`);
}

export interface HubVaultWrapRequest {
  readonly assets: string;
  readonly max_slippage_bps?: number;
}

export interface HubVaultWrapResponse {
  readonly tx_hashes: readonly string[];
  readonly assets_in: string;
  readonly shares_minted: string;
  readonly preview_shares: string;
}

/** `POST /hub/vault/wrap`: the custodian approves and deposits `assets` USDC into the real Aave v3 `waUSDC` ERC-4626 vault, minting `shares_minted` real `waUSDC` on the custodian's own address. */
export async function postHubVaultWrap(
  baseUrl: string,
  request: HubVaultWrapRequest,
): Promise<HubVaultWrapResponse> {
  return postJson<HubVaultWrapResponse>(baseUrl, "/hub/vault/wrap", request, [
    200,
  ]);
}

export interface HubVaultRedeemRequest {
  readonly shares: string;
  readonly max_slippage_bps?: number;
}

export interface HubVaultRedeemResponse {
  readonly tx_hashes: readonly string[];
  readonly shares_in: string;
  readonly assets_received: string;
  readonly preview_assets: string;
}

/** `POST /hub/vault/redeem`: the custodian redeems `shares` real `waUSDC` back into USDC on the real Aave v3 vault (I7 slippage-checked against `preview_assets`). */
export async function postHubVaultRedeem(
  baseUrl: string,
  request: HubVaultRedeemRequest,
): Promise<HubVaultRedeemResponse> {
  return postJson<HubVaultRedeemResponse>(
    baseUrl,
    "/hub/vault/redeem",
    request,
    [200],
  );
}

export interface HubVaultShieldWaUsdcRequest {
  readonly shares: string;
  readonly shield_calldata: string;
}

export interface HubVaultShieldWaUsdcResponse {
  readonly tx_hashes: readonly string[];
}

/** `POST /hub/vault/shield-wausdc`: the custodian approves `shares` real `waUSDC` to `PoolSol` and submits the caller-supplied, real FROST-`execute()`'d `shield_calldata`, minting a contract-owned `waUSDC` note the custodian's own channel deposit then spends. */
export async function postHubVaultShieldWaUsdc(
  baseUrl: string,
  request: HubVaultShieldWaUsdcRequest,
): Promise<HubVaultShieldWaUsdcResponse> {
  return postJson<HubVaultShieldWaUsdcResponse>(
    baseUrl,
    "/hub/vault/shield-wausdc",
    request,
    [200],
  );
}

export interface HubSwapFundRequest {
  readonly channel_id: string;
  readonly channel_nonce: number;
  readonly user_usdc: string;
  readonly hub_wa_usdc: string;
}

export interface HubSwapFundResponse {
  readonly channel_id: string;
  readonly state: string;
  readonly user_usdc: string;
  readonly hub_wa_usdc: string;
}

/** `POST /hub/swap/fund`: registers `channel_id`'s real on-chain Turn 0 `[USDC, waUSDC]` funding with the Hub's own `core_model::hub_swap_step` state machine, so a later `/hub/swap/quote`/`/hub/swap/countersign` call has a funded channel to swap against. */
export async function postHubSwapFund(
  baseUrl: string,
  request: HubSwapFundRequest,
): Promise<HubSwapFundResponse> {
  return postJson<HubSwapFundResponse>(baseUrl, "/hub/swap/fund", request, [
    200,
  ]);
}

export interface HubSwapFundHubUsdcRequest {
  readonly channel_id: string;
  readonly extra_usdc: string;
}

export interface HubSwapFundHubUsdcResponse {
  readonly channel_id: string;
  readonly hub_usdc: string;
}

/** `POST /hub/swap/fund-hub-usdc`: tops up the Hub's own in-channel USDC balance (valid only from `HoldingYieldAsset`) — e.g. before an exit `waUSDC -> USDC` swap whose `amount_out` exceeds the Hub's current in-channel USDC. */
export async function postHubSwapFundHubUsdc(
  baseUrl: string,
  request: HubSwapFundHubUsdcRequest,
): Promise<HubSwapFundHubUsdcResponse> {
  return postJson<HubSwapFundHubUsdcResponse>(
    baseUrl,
    "/hub/swap/fund-hub-usdc",
    request,
    [200],
  );
}

export interface HubSwapQuoteRequest {
  readonly channel_id: string;
  readonly direction: "usdc_to_wausdc" | "wausdc_to_usdc";
  readonly amount_in: string;
  readonly ttl_secs?: number;
}

export interface HubSwapQuoteResponse {
  readonly channel_id: string;
  readonly direction: "usdc_to_wausdc" | "wausdc_to_usdc";
  readonly amount_in: string;
  readonly amount_out: string;
  readonly rate_assets_per_1e18_shares: string;
  readonly expires_at_unix_secs: number;
}

/** `POST /hub/swap/quote`: a live off-chain quote reading the real Aave v3 `waUSDC.previewDeposit`/`convertToAssets` rate (I4) — never itself a binding signature, only an input `quoteFromOffchainRate`-shaped payload for the caller's own `./option2-swap.js` outcome construction. */
export async function postHubSwapQuote(
  baseUrl: string,
  request: HubSwapQuoteRequest,
): Promise<HubSwapQuoteResponse> {
  return postJson<HubSwapQuoteResponse>(baseUrl, "/hub/swap/quote", request, [
    200,
  ]);
}

export interface HubSwapCountersignRequest {
  readonly channel_id: string;
  readonly variable_part: WireVariablePart;
  readonly proposer: string;
  readonly proposer_sig: WireChannelSignature;
  /** Optional 32-byte SHIELD settlement `npk` for final close turns (`is_final: true`). */
  readonly user_dest?: string;
  /** Optional 16-byte/32-byte hex random for a 2-output `1x2_owned` final
   * SHIELD settlement's Hub output note — permitted ONLY on final close
   * turns (`is_final: true`); when present `hub_dest =
   * poseidon_t3::owned_npk(custodian, random)` server-side. */
  readonly hub_settle_random_hex?: string;
}

export interface HubSwapCountersignResponse {
  readonly sig: WireChannelSignature;
  readonly outcome: NitroTurnOutcome;
  readonly hub_swap_state: string;
}

/** `POST /hub/swap/countersign` (AC-041): the Hub's Lean-proved `core_model::hub_swap_step` signing gate — verifies the proposer's own already-applied Turn FIRST (`I3`), refuses (`400`) anything that is not a valid `core_model::hub_swap_step` transition, and only then emits its own real 96-byte 2-of-3 FROST EIP-1271 signature. Never submitted to directly via `/channels/propose-turn` (that route stays ECDSA-only and rejects an Option 2 swap channel's own proposer — asserted live by Chrome's AC-041 negative check). */
export async function postHubSwapCountersign(
  baseUrl: string,
  request: HubSwapCountersignRequest,
): Promise<HubSwapCountersignResponse> {
  return postJson<HubSwapCountersignResponse>(
    baseUrl,
    "/hub/swap/countersign",
    request,
    [200],
  );
}

export interface HubVaultDepositWaUsdcRequest {
  readonly channel_id: string;
  readonly deposit_calldata: string;
  readonly deposit_random_hex: string;
  readonly deposit_commitment_hex: string;
  readonly value: string;
}

export interface HubVaultDepositWaUsdcResponse {
  readonly tx_hash: string;
  readonly block_number: number;
  readonly channel_id: string;
  readonly deposit_random_hex: string;
  readonly deposit_commitment_hex: string;
  readonly value: string;
}

/** `POST /hub/vault/deposit-wausdc` (W10-2, hub self-funding): the Hub
 * funds its OWN side of an Option 2 swap channel directly — broadcasts
 * the caller-supplied, real `ArmadaNitroAdjudicator.depositFromNote()`
 * calldata via the Hub's own gas broadcaster (never a FROST-signed
 * `HubCustodian.execute()`), and persists the Hub's own public held-note
 * identity so `getHubSwapChannel` reports it back after a reload/restart. */
export async function postHubVaultDepositWaUsdc(
  baseUrl: string,
  request: HubVaultDepositWaUsdcRequest,
): Promise<HubVaultDepositWaUsdcResponse> {
  return postJson<HubVaultDepositWaUsdcResponse>(
    baseUrl,
    "/hub/vault/deposit-wausdc",
    request,
    [200],
  );
}

export interface HubHeldNote {
  readonly deposit_random_hex: string;
  readonly deposit_commitment_hex: string;
  readonly value: string;
  readonly deposit_tx_hash: string;
}

export interface HubSwapChannelResponse {
  readonly channel_id: string;
  readonly state: string;
  readonly channel_nonce: number;
  readonly user_usdc: string;
  readonly hub_usdc: string;
  readonly user_wa_usdc: string;
  readonly hub_wa_usdc: string;
  readonly turn_num: number;
  readonly hub_wa_usdc_held_note: HubHeldNote | null;
}

/** `GET /hub/swap/channel/<channel_id>` (W10-2, hub self-funding): the
 * persisted Option 2 swap state plus any Hub-self-funded held `waUSDC`
 * note — lets a browser client recover everything cleanly after a page
 * reload or daemon restart. `404` means `channel_id` was never
 * registered via `postHubSwapFund`. */
export async function getHubSwapChannel(
  baseUrl: string,
  channelIdHex: string,
): Promise<HubSwapChannelResponse> {
  return getJson<HubSwapChannelResponse>(
    `${baseUrl}/hub/swap/channel/${channelIdHex}`,
  );
}

export interface WalletRedeemWaUsdcRequest {
  readonly shares: string;
}

export interface WalletRedeemWaUsdcResponse {
  readonly tx_hash: string;
  readonly block_number: number;
  readonly gas_used: number;
  readonly shares: string;
  readonly assets_received: string;
}

/** `POST /wallet/redeem-wausdc` (W10-2, hub self-funding): Alice's own
 * EOA daemon redeems her real `waUSDC` shares for USDC via a plain
 * ERC-4626 `redeem()` call her own signer authorizes directly — `404`
 * when the daemon was never started with `--wa-usdc`. */
export async function postWalletRedeemWaUsdc(
  baseUrl: string,
  request: WalletRedeemWaUsdcRequest,
): Promise<WalletRedeemWaUsdcResponse> {
  return postJson<WalletRedeemWaUsdcResponse>(
    baseUrl,
    "/wallet/redeem-wausdc",
    request,
    [200],
  );
}
