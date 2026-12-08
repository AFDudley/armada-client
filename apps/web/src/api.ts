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
  | { type: "ChannelOpen"; channel_id: number; principal: number; accrued_yield: number; turn_num: number }
  | { type: "Challenged"; channel_id: number; challenge_turn: number; principal: number; accrued_yield: number }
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
    throw new DaemonApiError(response.status, `GET ${url} failed with status ${response.status}`);
  }
  return (await response.json()) as T;
}

export async function getHealth(baseUrl: string): Promise<HealthResponse> {
  return getJson<HealthResponse>(`${baseUrl}/health`);
}

export async function getState(baseUrl: string): Promise<StateResponse> {
  return getJson<StateResponse>(`${baseUrl}/state`);
}

/**
 * Dispatch one `ClientEvent` through the daemon's `core_model::step`.
 * `200` (accepted) and `422` (`ClientEffect::Reject`) both decode to a typed
 * `ActionResponse` — a domain rejection is data, not a thrown error. Any
 * other status is a transport failure and throws.
 */
export async function postAction(baseUrl: string, event: ClientEvent): Promise<ActionResponse> {
  const response = await fetch(`${baseUrl}/action`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(event),
  });
  if (response.status !== 200 && response.status !== 422) {
    throw new DaemonApiError(response.status, `POST ${baseUrl}/action failed with status ${response.status}`);
  }
  return (await response.json()) as ActionResponse;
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
  request: { root_secret_hex: string; creation_block: number; passphrase: string },
): Promise<BackupEnvelope> {
  const response = await fetch(`${baseUrl}/backup/export`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(request),
  });
  if (response.status !== 200) {
    throw new DaemonApiError(response.status, `POST ${baseUrl}/backup/export failed with status ${response.status}`);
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
    throw new DaemonApiError(response.status, `POST ${baseUrl}/backup/restore failed with status ${response.status}`);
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
  return getJson<LogsResponse>(`${baseUrl}/v1/logs${qs === "" ? "" : `?${qs}`}`);
}

export async function getWatchtowerResponses(baseUrl: string): Promise<WatchtowerResponsesResponse> {
  return getJson<WatchtowerResponsesResponse>(`${baseUrl}/watchtower/responses`);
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
  | { kind: "durable"; persona_kind: "cyber_agreement" | "round" | "deal"; id: number };

export type MetalexEngagementResponse =
  | { accepted: true; idx: number; kind: string; persona: string; address: string }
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

async function postJson<T>(baseUrl: string, path: string, body: unknown, okStatuses: number[]): Promise<T> {
  const response = await fetch(`${baseUrl}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!okStatuses.includes(response.status)) {
    throw new DaemonApiError(response.status, `POST ${baseUrl}${path} failed with status ${response.status}`);
  }
  return (await response.json()) as T;
}

/** Create (or re-validate) a MetaLeX engagement — derives the clean address inside the daemon; zero raw key material crosses this call. */
export async function createMetalexEngagement(
  baseUrl: string,
  request: { root_secret_hex: string; persona_tag: string } & MetalexEngagementKindRequest
): Promise<MetalexEngagementResponse> {
  return postJson<MetalexEngagementResponse>(baseUrl, "/metalex/engagements", request, [200, 422]);
}

/** Every persisted MetaLeX engagement row's public fields — never the sealed metadata blob. */
export async function getMetalexEngagements(baseUrl: string): Promise<MetalexEngagementListResponse> {
  return getJson<MetalexEngagementListResponse>(`${baseUrl}/metalex/engagements`);
}

/** Verifies the real on-chain `CyberAgreementRegistry.agreements(contractId)` has `finalizer == address(0)`, signs the EIP-712 `SignatureData` digest with the engagement's own key, and submits `signContractFor` through the daemon's relayer pipeline. */
export async function signAndRelayMetalexAgreement(
  baseUrl: string,
  request: MetalexSignAndRelayRequest
): Promise<MetalexSignAndRelayResponse> {
  return postJson<MetalexSignAndRelayResponse>(baseUrl, "/metalex/cybersign/sign-and-relay", request, [200]);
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

export type ReturnToPoolResponse = { accepted: true; destination: string } | { accepted: false; rejection: string };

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
  request: { chain_id: number; target_address: string; source: "privacy_pool" | "relayer" | "armada_nitro_hub" }
): Promise<FundFromPoolResponse> {
  return postJson<FundFromPoolResponse>(baseUrl, "/metalex/fund-from-pool", request, [200, 422]);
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
  | { accepted: true; address: string; channel_update_verified: boolean; payout_status: boolean; nonce_hex: string | null }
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
  }
): Promise<FundFromNitroResponse> {
  return postJson<FundFromNitroResponse>(baseUrl, "/metalex/fund-from-nitro", request, [200, 422]);
}

/** `POST /metalex/return-to-pool` (AC-038 outbound half) — a `"0zk..."`-prefixed `destination` shields gaslessly back to the pool. */
export async function returnToPool(
  baseUrl: string,
  request: { chain_id: number; source_address: string; destination: string }
): Promise<ReturnToPoolResponse> {
  return postJson<ReturnToPoolResponse>(baseUrl, "/metalex/return-to-pool", request, [200, 422]);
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
  }
): Promise<CyberraiseActionResponse> {
  return postJson<CyberraiseActionResponse>(baseUrl, "/metalex/cyberraise/submit-eoi", request, [200]);
}

/** `POST /metalex/cyberraise/recall-eoi`: signs a dynamic-domain `RoundManager` `RecallEOI` payload and submits `recallEOI`. */
export async function recallEoi(
  baseUrl: string,
  request: { root_secret_hex: string; persona_tag: string; index: number; chain_id: number; round_manager: string; round_id_hex: string }
): Promise<CyberraiseActionResponse> {
  return postJson<CyberraiseActionResponse>(baseUrl, "/metalex/cyberraise/recall-eoi", request, [200]);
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
  }
): Promise<SignDealAndPayResponse> {
  return postJson<SignDealAndPayResponse>(baseUrl, "/metalex/cyberraise/sign-deal-and-pay", request, [200]);
}
