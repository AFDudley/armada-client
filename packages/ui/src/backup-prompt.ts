// Encrypted backup prompt view-model (onboarding + settings surfaces). Carries
// only the wallet id and prompt lifecycle — never the root secret, mnemonic,
// or passphrase that `encryptBackup` (packages/core) consumes: the prompt
// asks the user to act, it never holds the material being backed up.

export type BackupPromptState =
  | { readonly kind: "not-prompted" }
  | { readonly kind: "prompting"; readonly walletId: string }
  | { readonly kind: "confirmed"; readonly walletId: string }
  | { readonly kind: "dismissed"; readonly walletId: string }
  | { readonly kind: "failed"; readonly walletId: string; readonly reason: "write-failed" | "user-cancelled" };

export type BackupPromptEvent =
  | { readonly type: "prompt"; readonly walletId: string }
  | { readonly type: "confirm" }
  | { readonly type: "dismiss" }
  | { readonly type: "fail"; readonly reason: "write-failed" | "user-cancelled" };

export const INITIAL_BACKUP_PROMPT_STATE: BackupPromptState = { kind: "not-prompted" };

/** Pure transition; an event illegal for the current state is a no-op (state unchanged). */
export function transitionBackupPrompt(
  state: BackupPromptState,
  event: BackupPromptEvent,
): BackupPromptState {
  if (state.kind === "not-prompted") {
    return event.type === "prompt" ? { kind: "prompting", walletId: event.walletId } : state;
  }
  if (state.kind === "prompting") {
    if (event.type === "confirm") return { kind: "confirmed", walletId: state.walletId };
    if (event.type === "dismiss") return { kind: "dismissed", walletId: state.walletId };
    if (event.type === "fail") return { kind: "failed", walletId: state.walletId, reason: event.reason };
    return state;
  }
  return state;
}
