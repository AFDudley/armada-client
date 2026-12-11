/**
 * Real end-to-end WASM execution tests (W7): builds the real
 * `armada_wasm.wasm` binary via `node scripts/build-wasm.mjs`,
 * instantiates the real compiled module through
 * `loadArmadaWasm`/`WebAssembly.instantiate` (no mock, no stub — the
 * actual `.wasm` bytes this repo ships), and exercises:
 *
 * - the full shield -> HubCustodian yield -> watchtower checkpoint ->
 *   SHIELD settle -> unshield lifecycle, asserting the exact JSON
 *   `wasm_step` returns against hand-derived expected values (the Lean
 *   spec's documented `step` semantics — `crates/core-model/src/
 *   generated.rs`'s own doc comments — never a value captured by running
 *   this same build);
 * - every named rejection reason (`ZeroAmount`, `InsufficientBalance`,
 *   `StaleTurn`, `InvalidTransition`);
 * - `depositBinding`/`depositMergeBinding`/`hubCustodianOperationHash`
 *   pinned against the same `cast`/`ethers` ground-truth vectors
 *   `crates/armada-wasm/src/crypto_ffi.rs`'s own unit tests pin — an
 *   independent proof that the compiled `wasm32` binary (not just the
 *   native host build) produces the real answer;
 * - `sealBackup`/`unsealBackup` round-trip and tampered-ciphertext
 *   rejection.
 */
import * as assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { loadArmadaWasm, type ArmadaWasmCore } from "../src/index.js";

const TEST_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = join(TEST_DIR, "..", "..", "..");
const WASM_PATH = join(TEST_DIR, "..", "dist", "armada_wasm.wasm");

let core: ArmadaWasmCore;

before(() => {
  execFileSync("node", ["scripts/build-wasm.mjs"], {
    cwd: REPO_ROOT,
    stdio: "inherit",
  });
});

describe("armada-wasm core model step (real compiled wasm32 binary)", () => {
  before(async () => {
    const bytes = readFileSync(WASM_PATH);
    core = await loadArmadaWasm(bytes);
  });

  it("reports its own identity", () => {
    assert.equal(core.version(), "armada-wasm/core-model");
  });

  it("Idle + Shield(100) -> Shielded, SubmitShield, accepted", () => {
    const result = core.step({ type: "Idle" }, { type: "Shield", amount: 100 });
    assert.deepEqual(result, {
      accepted: true,
      mode: { type: "Shielded", balance: 100 },
      effect: { type: "SubmitShield", amount: 100 },
    });
  });

  it("walks the full Idle -> Shielded -> ChannelOpen -> Challenged -> Settling -> Unshielded lifecycle", () => {
    // Idle -> Shielded
    let result = core.step({ type: "Idle" }, { type: "Shield", amount: 100 });
    assert.deepEqual(result, {
      accepted: true,
      mode: { type: "Shielded", balance: 100 },
      effect: { type: "SubmitShield", amount: 100 },
    });

    // Shielded -> ChannelOpen (open the whole balance into a yield channel)
    result = core.step(result.mode, {
      type: "OpenYieldChannel",
      channel_id: 7,
      amount: 100,
    });
    assert.deepEqual(result, {
      accepted: true,
      mode: {
        type: "ChannelOpen",
        channel_id: 7,
        principal: 100,
        accrued_yield: 0,
        turn_num: 1,
      },
      effect: { type: "SubmitDepositFromNote", channel_id: 7, amount: 100 },
    });

    // ChannelOpen -> ChannelOpen (yield accrues, turn advances, no on-chain effect)
    result = core.step(result.mode, { type: "AccrueYield", delta: 20 });
    assert.deepEqual(result, {
      accepted: true,
      mode: {
        type: "ChannelOpen",
        channel_id: 7,
        principal: 100,
        accrued_yield: 20,
        turn_num: 2,
      },
      effect: { type: "None" },
    });

    // ChannelOpen -> Challenged (watchtower disputes a stale challenge turn)
    result = core.step(result.mode, {
      type: "ChallengeRegistered",
      challenge_turn: 0,
    });
    assert.deepEqual(result, {
      accepted: true,
      mode: {
        type: "Challenged",
        channel_id: 7,
        challenge_turn: 0,
        principal: 100,
        accrued_yield: 20,
      },
      effect: { type: "SubmitCheckpoint", channel_id: 7, held_turn: 2 },
    });

    // Challenged -> Settling
    result = core.step(result.mode, { type: "SettleShield" });
    assert.deepEqual(result, {
      accepted: true,
      mode: { type: "Settling", channel_id: 7, total: 120 },
      effect: { type: "SubmitConcludeShield", channel_id: 7, total: 120 },
    });

    // Settling -> Shielded (settlement finalizes)
    result = core.step(result.mode, { type: "SettleShield" });
    assert.deepEqual(result, {
      accepted: true,
      mode: { type: "Shielded", balance: 120 },
      effect: { type: "None" },
    });

    // Shielded -> Unshielded (withdraw the entire balance)
    result = core.step(result.mode, { type: "Unshield", amount: 120 });
    assert.deepEqual(result, {
      accepted: true,
      mode: { type: "Unshielded" },
      effect: { type: "SubmitUnshield", amount: 120 },
    });
  });

  it("rejects Shield(0) with ZeroAmount, mode unchanged", () => {
    const result = core.step({ type: "Idle" }, { type: "Shield", amount: 0 });
    assert.deepEqual(result, {
      accepted: false,
      mode: { type: "Idle" },
      effect: { type: "Reject", reason: "ZeroAmount" },
    });
  });

  it("rejects OpenYieldChannel over balance with InsufficientBalance, mode unchanged", () => {
    const result = core.step(
      { type: "Shielded", balance: 10 },
      { type: "OpenYieldChannel", channel_id: 1, amount: 100 },
    );
    assert.deepEqual(result, {
      accepted: false,
      mode: { type: "Shielded", balance: 10 },
      effect: { type: "Reject", reason: "InsufficientBalance" },
    });
  });

  it("rejects a higher ChallengeRegistered turn with StaleTurn, challenge_turn unchanged", () => {
    const result = core.step(
      {
        type: "Challenged",
        channel_id: 1,
        challenge_turn: 5,
        principal: 10,
        accrued_yield: 0,
      },
      { type: "ChallengeRegistered", challenge_turn: 6 },
    );
    assert.deepEqual(result, {
      accepted: false,
      mode: {
        type: "Challenged",
        channel_id: 1,
        challenge_turn: 5,
        principal: 10,
        accrued_yield: 0,
      },
      effect: { type: "Reject", reason: "StaleTurn" },
    });
  });

  it("rejects Shield while a channel is open with InvalidTransition, mode unchanged", () => {
    const result = core.step(
      {
        type: "ChannelOpen",
        channel_id: 1,
        principal: 10,
        accrued_yield: 0,
        turn_num: 1,
      },
      { type: "Shield", amount: 5 },
    );
    assert.deepEqual(result, {
      accepted: false,
      mode: {
        type: "ChannelOpen",
        channel_id: 1,
        principal: 10,
        accrued_yield: 0,
        turn_num: 1,
      },
      effect: { type: "Reject", reason: "InvalidTransition" },
    });
  });
});

describe("armada-wasm crypto primitives (real compiled wasm32 binary)", () => {
  before(async () => {
    const bytes = readFileSync(WASM_PATH);
    core = await loadArmadaWasm(bytes);
  });

  // Ground truth: `cast keccak $(cast abi-encode "f(bytes32,uint256)" <id> <held>)`
  // — the same vectors `crates/armada-crypto/src/deposit_binding.rs` and
  // `crates/armada-wasm/src/crypto_ffi.rs` pin.
  it("depositBinding matches cast ground-truth vectors", () => {
    assert.equal(
      core.depositBinding(
        "0000000000000000000000000000000000000000000000000000000000000001",
        "0",
      ),
      "0xada5013122d395ba3c54772283fb069b10426056ef8ca54750cb9bb552a59e7d",
    );
    assert.equal(
      core.depositBinding(
        "1111111111111111111111111111111111111111111111111111111111111111",
        "1000000",
      ),
      "0x9b768da0910cd9d678f93c1eb418dc9aa34d36b764aa640d1c73a8ffafd2a73d",
    );
  });

  // Ground truth: `ethers.keccak256(AbiCoder.defaultAbiCoder().encode(
  // ["bytes32","bytes32","bytes32"], [...]))` — computed independently via
  // `ethers` against the real `ArmadaNitroAdjudicator.depositMergeBinding`
  // selector `0xe85da78c`, the same vectors
  // `crates/armada-wasm/src/crypto_ffi.rs` pins.
  it("depositMergeBinding matches ethers ground-truth vectors", () => {
    assert.equal(
      core.depositMergeBinding(
        "0x0000000000000000000000000000000000000000000000000000000000000001",
        "0x0000000000000000000000000000000000000000000000000000000000000002",
        "0x0000000000000000000000000000000000000000000000000000000000000003",
      ),
      "0x6e0c627900b24bd432fe7b1f713f1b0744091a646a9fe4a65a18dfed21f2949c",
    );
  });

  // Ground truth: `cast call operationHash(uint256,address,uint256,bytes)`
  // against the real compiled `HubCustodianSol` bytecode — the same
  // vectors `crates/armada-crypto/src/hub_custodian.rs` pins.
  it("hubCustodianOperationHash matches cast ground-truth vectors", () => {
    assert.equal(
      core.hubCustodianOperationHash({
        chainId: "31337",
        custodian: "0x5FbDB2315678afecb367f032d93F642f64180aa3",
        nonce: "0",
        target: "0x1111111111111111111111111111111111111111",
        value: "0",
        dataHex: "",
      }),
      "0xef640883f3cedda60771b7fbe6af63af815058f3c0f590752fca982aed2f8f33",
    );
    assert.equal(
      core.hubCustodianOperationHash({
        chainId: "31337",
        custodian: "0x5FbDB2315678afecb367f032d93F642f64180aa3",
        nonce: "5",
        target: "0x2222222222222222222222222222222222222222",
        value: "777",
        dataHex: "deadbeef1234",
      }),
      "0x7d4023be185f3288fb001b6ccaf0b39b61aabf690123b1ade8c783ec8479973e",
    );
  });

  it("sealBackup/unsealBackup round-trips arbitrary plaintext", () => {
    const plaintextHex = "deadbeefcafef00d";
    const blob = core.sealBackup("correct horse battery staple", plaintextHex);
    const recovered = core.unsealBackup("correct horse battery staple", blob);
    assert.equal(recovered, `0x${plaintextHex}`);
  });

  it("sealBackup produces a fresh blob (fresh salt/nonce) on every call", () => {
    const first = core.sealBackup("passphrase", "cafe");
    const second = core.sealBackup("passphrase", "cafe");
    assert.notEqual(first, second);
  });

  it("unsealBackup rejects a wrong passphrase", () => {
    const blob = core.sealBackup("right passphrase", "cafe");
    assert.throws(() => core.unsealBackup("wrong passphrase", blob));
  });

  it("unsealBackup rejects a tampered ciphertext/tag", () => {
    const blob = core.sealBackup("passphrase", "cafe");
    const bytes = blob
      .slice(2)
      .match(/.{2}/g)!
      .map((b) => parseInt(b, 16));
    bytes[bytes.length - 1] ^= 0xff; // flip a tag byte
    const tampered = `0x${bytes.map((b) => b.toString(16).padStart(2, "0")).join("")}`;
    assert.throws(() => core.unsealBackup("passphrase", tampered));
  });
});
