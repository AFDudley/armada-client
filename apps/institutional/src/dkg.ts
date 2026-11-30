// Distributed Key Generation (DKG) round state machine: a pure, total
// reducer over the round lifecycle a Hardened Co-Signer walks before it
// holds a usable key share. Carries only participant ids and the resulting
// public group key / EVM address — never a key share or any other secret
// material.

export type DkgAbortReason = "participant-mismatch" | "verification-failed";

export type DkgState =
  | { readonly kind: "idle" }
  | { readonly kind: "round1"; readonly participants: readonly string[] }
  | { readonly kind: "round2"; readonly participants: readonly string[] }
  | { readonly kind: "complete"; readonly groupPublicKeyHex: string; readonly evmAddress: string }
  | { readonly kind: "aborted"; readonly reason: DkgAbortReason };

export type DkgEvent =
  | { readonly type: "start"; readonly participants: readonly string[] }
  | { readonly type: "round1-complete" }
  | { readonly type: "round2-complete"; readonly groupPublicKeyHex: string; readonly evmAddress: string }
  | { readonly type: "abort"; readonly reason: DkgAbortReason };

export const INITIAL_DKG_STATE: DkgState = { kind: "idle" };

/** Pure transition; an event illegal for the current state is a no-op (state unchanged). `abort` is reachable from any non-terminal state. */
export function transitionDkg(state: DkgState, event: DkgEvent): DkgState {
  if (event.type === "abort" && state.kind !== "complete" && state.kind !== "aborted") {
    return { kind: "aborted", reason: event.reason };
  }
  switch (state.kind) {
    case "idle":
      return event.type === "start" ? { kind: "round1", participants: event.participants } : state;
    case "round1":
      return event.type === "round1-complete" ? { kind: "round2", participants: state.participants } : state;
    case "round2":
      return event.type === "round2-complete"
        ? { kind: "complete", groupPublicKeyHex: event.groupPublicKeyHex, evmAddress: event.evmAddress }
        : state;
    case "complete":
    case "aborted":
      return state;
  }
}
