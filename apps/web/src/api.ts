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
