// Consumer onboarding: pure, total state machine. Never carries the root
// secret or mnemonic in its state — only the wallet id surfaces once a
// wallet exists, matching the zero-secret-in-view-model convention in
// `@armada-client/ui`.

export type OnboardingState =
  | { readonly kind: "welcome" }
  | { readonly kind: "creating" }
  | { readonly kind: "backup-prompt"; readonly walletId: string }
  | { readonly kind: "restoring" }
  | { readonly kind: "ready"; readonly walletId: string }
  | { readonly kind: "failed"; readonly reason: "invalid-passphrase" | "corrupt-backup" };

export type OnboardingEvent =
  | { readonly type: "start-new" }
  | { readonly type: "wallet-created"; readonly walletId: string }
  | { readonly type: "backup-confirmed" }
  | { readonly type: "backup-dismissed" }
  | { readonly type: "start-restore" }
  | { readonly type: "restore-succeeded"; readonly walletId: string }
  | { readonly type: "restore-failed"; readonly reason: "invalid-passphrase" | "corrupt-backup" };

export const INITIAL_ONBOARDING_STATE: OnboardingState = { kind: "welcome" };

/** Pure transition; an event illegal for the current state is a no-op (state unchanged). */
export function transitionOnboarding(state: OnboardingState, event: OnboardingEvent): OnboardingState {
  switch (state.kind) {
    case "welcome":
      if (event.type === "start-new") return { kind: "creating" };
      if (event.type === "start-restore") return { kind: "restoring" };
      return state;
    case "creating":
      return event.type === "wallet-created" ? { kind: "backup-prompt", walletId: event.walletId } : state;
    case "backup-prompt":
      if (event.type === "backup-confirmed" || event.type === "backup-dismissed") {
        return { kind: "ready", walletId: state.walletId };
      }
      return state;
    case "restoring":
      if (event.type === "restore-succeeded") return { kind: "ready", walletId: event.walletId };
      if (event.type === "restore-failed") return { kind: "failed", reason: event.reason };
      return state;
    case "ready":
    case "failed":
      return state;
  }
}
