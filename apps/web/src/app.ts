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
  DaemonApiError,
  type ClientEvent,
  type BackupEnvelope,
} from "./api.js";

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

  private baseUrl(): string {
    return this.baseUrlInput.value.replace(/\/$/, "");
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
      const message = err instanceof DaemonApiError ? `${err.status}: ${err.message}` : String(err);
      this.appendLog(`error: ${message}`);
    }
  }

  async connect(): Promise<void> {
    try {
      const health = await getHealth(this.baseUrl());
      this.appendLog(`connected: core_model=${health.core_model} relayer_enabled=${health.relayer_enabled}`);
      await this.refreshState();
    } catch (err) {
      const message = err instanceof DaemonApiError ? `${err.status}: ${err.message}` : String(err);
      this.appendLog(`connect failed: ${message}`);
    }
  }

  async shield(): Promise<void> {
    const amount = requireNumber(requireElement<HTMLInputElement>("shield-amount"));
    await this.runEvent({ type: "Shield", amount });
  }

  async openYieldChannel(): Promise<void> {
    const channel_id = requireNumber(requireElement<HTMLInputElement>("channel-id"));
    const amount = requireNumber(requireElement<HTMLInputElement>("channel-amount"));
    await this.runEvent({ type: "OpenYieldChannel", channel_id, amount });
  }

  async accrueYield(): Promise<void> {
    const delta = requireNumber(requireElement<HTMLInputElement>("accrue-delta"));
    await this.runEvent({ type: "AccrueYield", delta });
  }

  async registerChallenge(): Promise<void> {
    const challenge_turn = requireNumber(requireElement<HTMLInputElement>("challenge-turn"));
    await this.runEvent({ type: "ChallengeRegistered", challenge_turn });
  }

  async settle(): Promise<void> {
    await this.runEvent({ type: "SettleShield" });
  }

  async unshield(): Promise<void> {
    const amount = requireNumber(requireElement<HTMLInputElement>("unshield-amount"));
    await this.runEvent({ type: "Unshield", amount });
  }

  async backupExportAction(): Promise<void> {
    const output = requireElement<HTMLElement>("backup-envelope");
    try {
      const passphrase = requireElement<HTMLInputElement>("backup-passphrase").value;
      const root_secret_hex = requireElement<HTMLInputElement>("backup-root-secret").value;
      const creation_block = requireNumber(requireElement<HTMLInputElement>("backup-creation-block"));
      const envelope = await backupExport(this.baseUrl(), { root_secret_hex, creation_block, passphrase });
      this.backupEnvelope = envelope;
      output.textContent = JSON.stringify(envelope, null, 2);
    } catch (err) {
      const message = err instanceof DaemonApiError ? `${err.status}: ${err.message}` : String(err);
      output.textContent = `error: ${message}`;
    }
  }

  async backupRestoreAction(): Promise<void> {
    const output = requireElement<HTMLElement>("backup-envelope");
    try {
      if (this.backupEnvelope === null) {
        throw new Error("no backup envelope to restore — export first");
      }
      const passphrase = requireElement<HTMLInputElement>("backup-passphrase").value;
      const payload = await backupRestore(this.baseUrl(), { ...this.backupEnvelope, passphrase });
      output.textContent = JSON.stringify(payload, null, 2);
    } catch (err) {
      const message = err instanceof DaemonApiError ? `${err.status}: ${err.message}` : String(err);
      output.textContent = `error: ${message}`;
    }
  }

  async refreshLogs(): Promise<void> {
    const output = requireElement<HTMLElement>("logs-output");
    try {
      const fromBlockInput = requireElement<HTMLInputElement>("logs-from-block").value;
      const toBlockInput = requireElement<HTMLInputElement>("logs-to-block").value;
      const contractInput = requireElement<HTMLInputElement>("logs-contract").value;
      const params: { fromBlock?: number; toBlock?: number; contract?: string } = {};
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
      const message = err instanceof DaemonApiError ? `${err.status}: ${err.message}` : String(err);
      output.textContent = `error: ${message}`;
    }
  }

  async refreshWatchtower(): Promise<void> {
    const output = requireElement<HTMLElement>("watchtower-output");
    try {
      const response = await getWatchtowerResponses(this.baseUrl());
      output.textContent = JSON.stringify(response.responses, null, 2);
    } catch (err) {
      const message = err instanceof DaemonApiError ? `${err.status}: ${err.message}` : String(err);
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
      const message = err instanceof DaemonApiError ? `${err.status}: ${err.message}` : String(err);
      output.textContent = `error: ${message}`;
    }
  }
}

function bindClick(id: string, handler: () => Promise<void>): void {
  requireElement<HTMLButtonElement>(id).addEventListener("click", () => {
    handler().catch((err: unknown) => {
      // eslint-disable-next-line no-console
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
}

document.addEventListener("DOMContentLoaded", main);
