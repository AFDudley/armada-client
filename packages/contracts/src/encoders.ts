import { AbiCoder, Interface, keccak256 } from "ethers";

import { adjudicatorAbi } from "./abi.js";

/** SHIELD allocation type (armada-nitro `SHIELD()` == 3). */
export const SHIELD_ALLOCATION_TYPE = 3;

const ADJ_IFACE = new Interface(adjudicatorAbi);

function selectorOf(iface: Interface, fnName: string): `0x${string}` {
  const fn = iface.getFunction(fnName);
  if (fn === null) throw new Error(`${fnName} not found in ABI`);
  return fn.selector as `0x${string}`;
}

/** `cast sig "depositFromNote(bytes32,uint256,uint256,struct Transaction[])"`. */
export const DEPOSIT_FROM_NOTE_SELECTOR: `0x${string}` = selectorOf(
  ADJ_IFACE,
  "depositFromNote",
);

// Extract the `Transaction` struct (the `transactions` input of depositFromNote)
// and build a minimal `transact(Transaction[])` interface for the pool.
function getTransactionStruct(): object[] {
  const dfn = adjudicatorAbi as readonly {
    name: string;
    inputs: { name: string; components: object[] }[];
  }[];
  const fn = dfn.find((f) => f.name === "depositFromNote");
  if (fn === undefined)
    throw new Error("depositFromNote not found in adjudicator ABI");
  const txInput = fn.inputs.find((i) => i.name === "transactions");
  if (txInput === undefined || txInput.components === undefined) {
    throw new Error("depositFromNote transactions input not found");
  }
  return txInput.components;
}

const TX_COMPONENTS = getTransactionStruct();

const transactAbi = [
  {
    type: "function",
    name: "transact",
    inputs: [
      {
        name: "transactions",
        type: "tuple[]",
        internalType: "struct Transaction[]",
        components: TX_COMPONENTS,
      },
    ],
  },
];
const TRANSACT_IFACE = new Interface(transactAbi);

/** Pool `transact(Transaction[])` selector, derived from the same Transaction struct. */
export const TRANSACT_SELECTOR: `0x${string}` = selectorOf(
  TRANSACT_IFACE,
  "transact",
);

/**
 * `keccak256(abi.encode(bytes32 channelId, uint256 expectedHeld))`
 * — ArmadaNitroAdjudicator.depositBinding.
 * Ground truth: `cast keccak $(cast abi-encode "f(bytes32,uint256)" <id> <held>)`.
 */
export function depositBinding(
  channelId: `0x${string}`,
  expectedHeld: bigint,
): `0x${string}` {
  const data = AbiCoder.defaultAbiCoder().encode(
    ["bytes32", "uint256"],
    [channelId, expectedHeld],
  );
  return keccak256(data) as `0x${string}`;
}

/**
 * `keccak256(abi.encode(bytes32 channelId, bytes32 oldCommitment, bytes32 depositCommitment))`
 * — ArmadaNitroAdjudicator.depositMergeBinding (Wave 3 held>0 deposit-merge binding).
 */
export function depositMergeBinding(
  channelId: `0x${string}`,
  oldCommitment: `0x${string}`,
  depositCommitment: `0x${string}`,
): `0x${string}` {
  const data = AbiCoder.defaultAbiCoder().encode(
    ["bytes32", "bytes32", "bytes32"],
    [channelId, oldCommitment, depositCommitment],
  );
  return keccak256(data) as `0x${string}`;
}

/** Calldata for `depositFromNote(channelId, expectedHeld, depositRandom, mergedRandom, [transaction], mergeTx)`. */
export function encodeDepositFromNote(
  channelId: `0x${string}`,
  expectedHeld: bigint,
  depositRandom: bigint,
  mergedRandom: bigint,
  transaction: unknown,
  mergeTx: unknown[],
): `0x${string}` {
  const values = [
    channelId,
    expectedHeld,
    depositRandom,
    mergedRandom,
    [transaction],
    mergeTx,
  ] as unknown[];
  const data = ADJ_IFACE.encodeFunctionData("depositFromNote", values);
  return data as `0x${string}`;
}

/**
 * Decodes `depositFromNote` calldata and re-encodes the embedded `Transaction[]`
 * as pool `transact` calldata. Throws on invalid selector/calldata.
 */
export function depositFromNoteToTransact(
  calldata: `0x${string}`,
): `0x${string}` {
  const result = ADJ_IFACE.decodeFunctionData("depositFromNote", calldata);
  const transactions = result[4];
  const values = [transactions] as unknown[];
  const data = TRANSACT_IFACE.encodeFunctionData("transact", values);
  return data as `0x${string}`;
}
