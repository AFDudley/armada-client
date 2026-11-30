// Shield/yield/unshield screen controller: the imperative shell around
// `@armada-client/ui`'s pure `transitionWorkflow`. The view-model never
// performs I/O; this controller is the only place that calls into
// `@armada-client/custody` to sign, and it does so by translating the
// signing outcome into a typed workflow event — the workflow state itself
// is always produced by the pure reducer, never mutated directly.

import { transitionWorkflow, type WorkflowEvent, type WorkflowState } from "../../../packages/ui/dist/index.js";
import type { CustodyProvider, SpendSignRequest } from "../../../packages/custody/dist/index.js";

/** The typed outcome a signing attempt reports back to the workflow (confirm or fail, named per step). */
function confirmEventFor(state: WorkflowState): WorkflowEvent | undefined {
  if (state.kind === "shielding") return { type: "shield-confirmed" };
  if (state.kind === "yielding") return { type: "yield-confirmed" };
  if (state.kind === "unshielding") return { type: "unshield-confirmed" };
  return undefined;
}

function failEventFor(state: WorkflowState): WorkflowEvent | undefined {
  if (state.kind === "shielding") return { type: "shield-failed" };
  if (state.kind === "yielding") return { type: "yield-failed" };
  if (state.kind === "unshielding") return { type: "unshield-failed" };
  return undefined;
}

/**
 * Advances `state` by `event`, then — if the resulting state is a
 * "shielding"/"yielding"/"unshielding" step that needs an on-chain signature
 * — calls `custody.signEvmTransaction` and folds the outcome back through
 * `transitionWorkflow` as a `*-confirmed`/`*-failed` event. Returns the
 * final `WorkflowState`.
 */
export async function dispatchWorkflowEvent(
  custody: CustodyProvider,
  state: WorkflowState,
  event: WorkflowEvent,
  buildSpendRequest: (state: WorkflowState) => SpendSignRequest,
): Promise<WorkflowState> {
  const afterEvent = transitionWorkflow(state, event);
  const confirmEvent = confirmEventFor(afterEvent);
  if (!confirmEvent) {
    return afterEvent;
  }
  try {
    await custody.signEvmTransaction(buildSpendRequest(afterEvent));
    return transitionWorkflow(afterEvent, confirmEvent);
  } catch {
    const failEvent = failEventFor(afterEvent);
    return failEvent ? transitionWorkflow(afterEvent, failEvent) : afterEvent;
  }
}
