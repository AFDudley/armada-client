import * as assert from "node:assert/strict";
import { describe, it } from "node:test";
import { Interface } from "ethers";
import {
  SHIELD_ALLOCATION_TYPE,
  DEPOSIT_FROM_NOTE_SELECTOR,
  TRANSACT_SELECTOR,
  depositBinding,
  encodeDepositFromNote,
  depositFromNoteToTransact,
  adjudicatorAbi,
} from "../src/index.js";

// Ground-truth values come from `cast` (Foundry), not from running this code.
// e.g. `cast keccak $(cast abi-encode "f(bytes32,uint256)" <id> <held>)`
// and `cast sig "depositFromNote(bytes32,uint256,struct Transaction[])"`.

function makeTx() {
  const proof = [
    [1n, 2n], // a: G1Point {x, y}
    [[1n, 2n], [3n, 4n]], // b: G2Point {x:[x0,x1], y:[y0,y1]}
    [5n, 6n], // c: G1Point
  ];
  const nullifiers = ["0x0000000000000000000000000000000000000000000000000000000000000001"];
  const commitments = ["0x0000000000000000000000000000000000000000000000000000000000000002"];
  const boundParams = [
    1, // treeNumber
    1, // minGasPrice
    0, // unshield
    31337, // chainID
    "0x0000000000000000000000000000000000000000", // adaptContract
    "0x0000000000000000000000000000000000000000000000000000000000000000", // adaptParams
    [], // commitmentCiphertext
    "0x0000000000000000000000000000000000000000000000000000000000000003", // ownerField
    [], // publicOutputs
  ];
  const unshieldPreimage = [
    "0x0000000000000000000000000000000000000000000000000000000000000005",
    [1, "0x0000000000000000000000000000000000000000", 0],
    200n,
  ];

  const transaction = [
    proof,
    "0x0000000000000000000000000000000000000000000000000000000000000006",
    nullifiers,
    commitments,
    boundParams,
    unshieldPreimage,
  ];
  return { transaction, nullifiers, commitments };
}

describe("contracts", () => {
  it("SHIELD_ALLOCATION_TYPE is 3", () => {
    assert.equal(SHIELD_ALLOCATION_TYPE, 3);
  });

  it("DEPOSIT_FROM_NOTE_SELECTOR matches cast sig", () => {
    assert.equal(DEPOSIT_FROM_NOTE_SELECTOR, "0x10a87540");
  });

  it("TRANSACT_SELECTOR is a 4-byte hex selector", () => {
    assert.match(TRANSACT_SELECTOR, /^0x[0-9a-f]{8}$/);
  });

  it("depositBinding matches cast ground-truth vectors", () => {
    assert.equal(
      depositBinding("0x0000000000000000000000000000000000000000000000000000000000000001", 0n),
      "0xada5013122d395ba3c54772283fb069b10426056ef8ca54750cb9bb552a59e7d"
    );
    assert.equal(
      depositBinding("0x1111111111111111111111111111111111111111111111111111111111111111", 1000000n),
      "0x9b768da0910cd9d678f93c1eb418dc9aa34d36b764aa640d1c73a8ffafd2a73d"
    );
    assert.equal(
      depositBinding(
        "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        12345678901234567890n
      ),
      "0x762297eb23a3887d86100effe24c0f75971609caabcf761c4338be7606ee8e0a"
    );
  });

  it("depositFromNoteToTransact round-trip preserves nullifiers/commitments", () => {
    const { transaction, nullifiers, commitments } = makeTx();
    const dfnCalldata = encodeDepositFromNote(
      "0x0000000000000000000000000000000000000000000000000000000000000001",
      0n,
      transaction
    );
    const transactCalldata = depositFromNoteToTransact(dfnCalldata);

    // Decode the transact calldata and verify the embedded Transaction preserved
    // its nullifiers/commitments.
    const txComponents =
      (adjudicatorAbi as readonly { name: string; inputs: { name: string; components: object[] }[] })
        .find((f) => f.name === "depositFromNote").inputs.find((i) => i.name === "transactions").components;
    const transactAbi = [
      {
        type: "function",
        name: "transact",
        inputs: [
          { name: "transactions", type: "tuple[]", internalType: "struct Transaction[]", components: txComponents },
        ],
      },
    ];
    const decoded = new Interface(transactAbi).decodeFunctionData("transact", transactCalldata);
    const tx0 = decoded[0][0] as readonly unknown[];
    // Positional indices: [2]=nullifiers, [3]=commitments
    assert.deepEqual(Array.from(tx0[2]), nullifiers);
    assert.deepEqual(Array.from(tx0[3]), commitments);
  });

  it("rejection of invalid calldata", () => {
    // Wrong selector / malformed calldata must throw.
    const bad = ("0x" + "12" + "0".repeat(62)) as `0x${string}`;
    assert.throws(() => depositFromNoteToTransact(bad));
  });
});
