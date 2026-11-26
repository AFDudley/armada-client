// Generated from canonical InvariantIRRegistry (root=AC-000, count=13).
// Do not hand-edit.

export const INVARIANT_IDS = [
  "AC-000",
  "AC-001",
  "AC-002",
  "AC-003",
  "AC-004",
  "AC-005",
  "AC-006",
  "AC-007",
  "AC-008",
  "AC-009",
  "AC-010",
  "AC-011",
  "AC-012",
] as const;

export type InvariantId = (typeof INVARIANT_IDS)[number];

export type InvariantRung = "construction" | "proof" | "check";

export interface InvariantRecord {
  readonly id: InvariantId;
  readonly ace: string;
  readonly parent: InvariantId | null;
  readonly rung: InvariantRung;
  readonly stage: string;
  readonly module: string;
  readonly proofRef: string | null;
}

export const INVARIANTS: Readonly<Record<InvariantId, InvariantRecord>> = {
  "AC-000": {
    id: "AC-000",
    ace: "Every armada-client package runs unmodified on Node 18.20.4 in strict TypeScript ESM and satisfies the armada-client specification with zero skipped checks.",
    parent: null,
    rung: "check",
    stage: "phase-1",
    module: "docs/SPEC.md",
    proofRef: null,
  },
  "AC-001": {
    id: "AC-001",
    ace: "Every build and test runs on Node 18.20.4 matching nodejs-mobile-react-native (SPEC D1).",
    parent: "AC-000",
    rung: "construction",
    stage: "phase-1",
    module: "nix/pins.nix",
    proofRef: null,
  },
  "AC-002": {
    id: "AC-002",
    ace: "The wallet core uses armada-sdk unmodified without forking cryptography (SPEC D2).",
    parent: "AC-000",
    rung: "construction",
    stage: "phase-1",
    module: "docs/tasks/P1-03-armada-sdk.md",
    proofRef: null,
  },
  "AC-003": {
    id: "AC-003",
    ace: "The relayer verifies fees with armada-sdk decodeTransact and extractFeeOutput and preserves relayer-v2 HTTP wire compatibility (SPEC D3).",
    parent: "AC-000",
    rung: "check",
    stage: "phase-1",
    module: "docs/tasks/P1-07-relay.md",
    proofRef: null,
  },
  "AC-004": {
    id: "AC-004",
    ace: "The relayer accepts only pool.transact and ArmadaNitroAdjudicator.depositFromNote call shapes (SPEC D4).",
    parent: "AC-003",
    rung: "check",
    stage: "phase-1",
    module: "docs/tasks/P1-07-relay.md",
    proofRef: null,
  },
  "AC-005": {
    id: "AC-005",
    ace: "Relayer fees come from a static config schedule in raw USDC without dynamic pricing feeds (SPEC D5).",
    parent: "AC-003",
    rung: "construction",
    stage: "phase-1",
    module: "docs/tasks/P1-02-config.md",
    proofRef: null,
  },
  "AC-006": {
    id: "AC-006",
    ace: "State channels run ts-nitro nitro-node over a Waku MessageService transport using @waku/sdk 0.0.36 (SPEC D6, D7).",
    parent: "AC-000",
    rung: "construction",
    stage: "phase-2",
    module: "docs/SPEC.md",
    proofRef: null,
  },
  "AC-007": {
    id: "AC-007",
    ace: "Persistent wallet and channel storage uses abstract-level over classic-level on Linux with isolated per-role directories avoiding exclusive lock collisions (SPEC D8).",
    parent: "AC-000",
    rung: "construction",
    stage: "phase-1",
    module: "docs/tasks/P1-06-wallet.md",
    proofRef: null,
  },
  "AC-008": {
    id: "AC-008",
    ace: "Ethereum RPC, ABI encoding, and contract verification use ethers 6 against AFDudley/armada-nitro at f1a1de4 (SPEC D9, D10).",
    parent: "AC-000",
    rung: "construction",
    stage: "phase-1",
    module: "docs/tasks/P1-04-contracts.md",
    proofRef: null,
  },
  "AC-009": {
    id: "AC-009",
    ace: "Every build ships the relayer disabled by default and starts its HTTP listener only when relayer.enabled is true (SPEC D11).",
    parent: "AC-000",
    rung: "check",
    stage: "phase-1",
    module: "docs/tasks/P1-08-daemon.md",
    proofRef: null,
  },
  "AC-010": {
    id: "AC-010",
    ace: "Acceptance checks derive expected values from external tools or chain state, never mock internal modules, and prohibit skipped tests or retries to green (SPEC section 5).",
    parent: "AC-000",
    rung: "check",
    stage: "phase-1",
    module: "docs/SPEC.md",
    proofRef: null,
  },
  "AC-011": {
    id: "AC-011",
    ace: "A wallet persists committed note nullifier reservations across restarts and excludes reserved notes from note selection and spendable balance until spent on chain or released (P1-06).",
    parent: "AC-007",
    rung: "check",
    stage: "phase-1",
    module: "docs/tasks/P1-06-wallet.md",
    proofRef: null,
  },
  "AC-012": {
    id: "AC-012",
    ace: "The relay pipeline enforces strict step order (chain, target allowlist, fee cache, selector allowlist, fee verification, lock, gas estimate, dedup, submit) and fails closed with FEE_INSUFFICIENT on any decode or fee error (P1-07).",
    parent: "AC-004",
    rung: "check",
    stage: "phase-1",
    module: "docs/tasks/P1-07-relay.md",
    proofRef: null,
  },
};
