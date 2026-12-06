// Pure, Hermes-safe `CyberAgreementRegistry.sol` encoders/decoders (M5,
// pebble arc-326 Act 1). ZERO `node:*` imports, ZERO Node binary-buffer
// usage — only `ethers`'s `Interface`, mirroring `../hub-custodian.ts`'s
// own Hermes-safety convention exactly, so this module can be imported
// directly into a Metro/Hermes bundle (`apps/web`, a future mobile
// consumer) without pulling in `node:fs`.
//
// Every selector below is PINNED ground truth (`cast sig` against the real
// published `CyberAgreementRegistry.sol`/`cybercorps-contracts` `develop`
// source — see `crates/daemon/src/relay.rs`'s
// `METALEX_SIGN_CONTRACT_FOR_SELECTOR`/`METALEX_VOID_CONTRACT_FOR_SELECTOR`
// doc comments for `signContractFor`/`voidContractFor`'s own provenance,
// and `crates/daemon/src/metalex.rs`'s `mod abi` for `agreements`'s), never
// re-derived at runtime from a JSON ABI file this package does not vendor.
// The inline `Interface` below is only ever used to ENCODE/DECODE against
// those pinned selectors — `packages/contracts/test/contracts.test.ts`
// cross-checks every one.

import { Interface } from "ethers";

/** `signContractFor(address,bytes32,string[],bytes,bool,string)` — `cast sig` ground truth. */
export const CYBER_AGREEMENT_REGISTRY_SIGN_CONTRACT_FOR_SELECTOR: `0x${string}` = "0xb080df3a";
/** `voidContractFor(bytes32,address,bytes)` — `cast sig` ground truth. */
export const CYBER_AGREEMENT_REGISTRY_VOID_CONTRACT_FOR_SELECTOR: `0x${string}` = "0x59074800";
/** `agreements(bytes32)` — `cast sig` ground truth. */
export const CYBER_AGREEMENT_REGISTRY_AGREEMENTS_SELECTOR: `0x${string}` = "0x9e1f68c7";

// Inline ABI fragments — hand-written from `CyberAgreementRegistry.sol`'s
// real public interface, never loaded from a vendored artifact JSON (that
// read would go through `node:fs`). `agreements`'s `outputs` list is
// `AgreementData`'s scalar fields in declaration order with every
// `mapping`/dynamic-array member skipped — exactly what Solidity's
// automatic public getter returns for a struct carrying those member
// kinds, confirmed against the real deployed source.
const CYBER_AGREEMENT_REGISTRY_INLINE_ABI = [
  {
    type: "function",
    name: "signContractFor",
    inputs: [
      { name: "signer", type: "address" },
      { name: "contractId", type: "bytes32" },
      { name: "partyValues", type: "string[]" },
      { name: "signature", type: "bytes" },
      { name: "fillUnallocated", type: "bool" },
      { name: "secret", type: "string" },
    ],
  },
  {
    type: "function",
    name: "voidContractFor",
    inputs: [
      { name: "contractId", type: "bytes32" },
      { name: "party", type: "address" },
      { name: "signature", type: "bytes" },
    ],
  },
  {
    type: "function",
    name: "agreements",
    stateMutability: "view",
    inputs: [{ name: "", type: "bytes32" }],
    outputs: [
      { name: "templateId", type: "bytes32" },
      { name: "numSignatures", type: "uint256" },
      { name: "finalizer", type: "address" },
      { name: "finalized", type: "bool" },
      { name: "voided", type: "bool" },
      { name: "secretHash", type: "bytes32" },
      { name: "expiry", type: "uint256" },
    ],
  },
];

const CYBER_AGREEMENT_REGISTRY_IFACE = new Interface(CYBER_AGREEMENT_REGISTRY_INLINE_ABI);

/** Calldata for `signContractFor(signer, contractId, partyValues, signature, fillUnallocated, secret)` — `0xb080df3a`. */
export function encodeSignContractFor(
  signer: `0x${string}`,
  contractId: `0x${string}`,
  partyValues: string[],
  signature: `0x${string}`,
  fillUnallocated: boolean,
  secret: string
): `0x${string}` {
  return CYBER_AGREEMENT_REGISTRY_IFACE.encodeFunctionData("signContractFor", [
    signer,
    contractId,
    partyValues,
    signature,
    fillUnallocated,
    secret,
  ]) as `0x${string}`;
}

/** Calldata for `voidContractFor(contractId, party, signature)` — `0x59074800`. */
export function encodeVoidContractFor(
  contractId: `0x${string}`,
  party: `0x${string}`,
  signature: `0x${string}`
): `0x${string}` {
  return CYBER_AGREEMENT_REGISTRY_IFACE.encodeFunctionData("voidContractFor", [
    contractId,
    party,
    signature,
  ]) as `0x${string}`;
}

/** Calldata for `agreements(contractId)` — `0x9e1f68c7`. */
export function encodeAgreements(contractId: `0x${string}`): `0x${string}` {
  return CYBER_AGREEMENT_REGISTRY_IFACE.encodeFunctionData("agreements", [contractId]) as `0x${string}`;
}

/** `agreements(bytes32)`'s decoded scalar fields — every `mapping`/dynamic-array `AgreementData` member is absent, never guessed at. */
export interface CyberAgreement {
  readonly templateId: `0x${string}`;
  readonly numSignatures: bigint;
  readonly finalizer: `0x${string}`;
  readonly finalized: boolean;
  readonly voided: boolean;
  readonly secretHash: `0x${string}`;
  readonly expiry: bigint;
}

/** Decodes `agreements(bytes32)`'s real return data. Throws on malformed/short return data (fails closed). */
export function decodeAgreements(returnData: `0x${string}`): CyberAgreement {
  const [templateId, numSignatures, finalizer, finalized, voided, secretHash, expiry] =
    CYBER_AGREEMENT_REGISTRY_IFACE.decodeFunctionResult("agreements", returnData);
  return {
    templateId: templateId as `0x${string}`,
    numSignatures: numSignatures as bigint,
    finalizer: finalizer as `0x${string}`,
    finalized: finalized as boolean,
    voided: voided as boolean,
    secretHash: secretHash as `0x${string}`,
    expiry: expiry as bigint,
  };
}
