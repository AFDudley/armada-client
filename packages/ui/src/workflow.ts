// Shield -> yield -> unshield workflow view-model: a pure, total state
// machine (`(State, Event) -> State'`, never mutated in place) so a screen
// controller can replay, diff, or snapshot-test any sequence of events. The
// machine never throws: an event that is illegal in the current state
// produces a typed `failed` state instead, so a caller never needs a
// try/catch around a transition.

import type { UsdcMicros } from "./balance.js";

/** Which leg of the workflow a `failed` state names. */
export type WorkflowStep = "shield" | "yield" | "unshield";

/** Why a transition was refused (illegal event for the current state). */
export type WorkflowFailureReason =
  | "illegal-transition"
  | "shield-rejected"
  | "yield-rejected"
  | "unshield-rejected";

export type WorkflowState =
  | { readonly kind: "idle" }
  | { readonly kind: "shielding"; readonly amount: UsdcMicros }
  | { readonly kind: "shielded"; readonly amount: UsdcMicros }
  | { readonly kind: "yielding"; readonly amount: UsdcMicros }
  | { readonly kind: "yielded"; readonly amount: UsdcMicros }
  | { readonly kind: "unshielding"; readonly amount: UsdcMicros }
  | { readonly kind: "unshielded"; readonly amount: UsdcMicros }
  | { readonly kind: "failed"; readonly step: WorkflowStep; readonly reason: WorkflowFailureReason };

export type WorkflowEvent =
  | { readonly type: "start-shield"; readonly amount: UsdcMicros }
  | { readonly type: "shield-confirmed" }
  | { readonly type: "shield-failed" }
  | { readonly type: "start-yield" }
  | { readonly type: "yield-confirmed" }
  | { readonly type: "yield-failed" }
  | { readonly type: "start-unshield" }
  | { readonly type: "unshield-confirmed" }
  | { readonly type: "unshield-failed" }
  | { readonly type: "reset" };

export const INITIAL_WORKFLOW_STATE: WorkflowState = { kind: "idle" };

/** Pure transition: every `(state, event)` pair has exactly one output, never thrown. */
export function transitionWorkflow(state: WorkflowState, event: WorkflowEvent): WorkflowState {
  if (event.type === "reset") {
    return INITIAL_WORKFLOW_STATE;
  }
  switch (state.kind) {
    case "idle":
      if (event.type === "start-shield") {
        return { kind: "shielding", amount: event.amount };
      }
      break;
    case "shielding":
      if (event.type === "shield-confirmed") {
        return { kind: "shielded", amount: state.amount };
      }
      if (event.type === "shield-failed") {
        return { kind: "failed", step: "shield", reason: "shield-rejected" };
      }
      break;
    case "shielded":
      if (event.type === "start-yield") {
        return { kind: "yielding", amount: state.amount };
      }
      if (event.type === "start-unshield") {
        return { kind: "unshielding", amount: state.amount };
      }
      break;
    case "yielding":
      if (event.type === "yield-confirmed") {
        return { kind: "yielded", amount: state.amount };
      }
      if (event.type === "yield-failed") {
        return { kind: "failed", step: "yield", reason: "yield-rejected" };
      }
      break;
    case "yielded":
      if (event.type === "start-unshield") {
        return { kind: "unshielding", amount: state.amount };
      }
      break;
    case "unshielding":
      if (event.type === "unshield-confirmed") {
        return { kind: "unshielded", amount: state.amount };
      }
      if (event.type === "unshield-failed") {
        return { kind: "failed", step: "unshield", reason: "unshield-rejected" };
      }
      break;
    case "unshielded":
    case "failed":
      break;
  }
  const step: WorkflowStep =
    state.kind === "failed" ? state.step : state.kind === "idle" ? "shield" : stepOf(state.kind);
  return { kind: "failed", step, reason: "illegal-transition" };
}

function stepOf(kind: WorkflowState["kind"]): WorkflowStep {
  if (kind === "shielding" || kind === "shielded") return "shield";
  if (kind === "yielding" || kind === "yielded") return "yield";
  return "unshield";
}
