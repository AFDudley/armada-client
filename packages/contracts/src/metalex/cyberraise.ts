// Pure, Hermes-safe `RoundManager`/`DealManager` cyberRAISE Act 2 encoders
// + EIP-712 digest builders (M9, pebble arc-da3). ZERO `node:*` imports,
// ZERO Node binary-buffer usage — only `ethers`'s `Interface`/`AbiCoder`/
// `TypedDataEncoder`, mirroring `./cybersign.ts`/`./gasless_shield.ts`'s
// own Hermes-safety convention exactly, so this module can be imported
// directly into a Metro/Hermes bundle (`apps/web`, a future mobile
// consumer) without pulling in `node:fs`.
//
// `RoundManager`/`DealManager` are not published in a public repository
// (unlike `CyberAgreementRegistry.sol`) — see
// `crates/armada-crypto/src/metalex_eip712.rs`'s own module doc comment
// on why `SUBMIT_EOI_SELECTOR`/`RECALL_EOI_SELECTOR`/`PAY_DEAL_SELECTOR`
// below are this package's own best-available reconstruction rather than
// `cast sig`-against-real-deployed-source ground truth. They are reused
// byte-for-byte from `crates/daemon/src/metalex_cyberraise.rs`'s own
// `mod abi` selector constants — never independently re-derived here,
// since there is no external published source to re-derive them from.
// Every EIP-712 digest below IS cross-checked in
// `packages/contracts/test/contracts.test.ts` against the SAME
// known-answer vectors `crates/armada-crypto/src/metalex_eip712.rs`'s
// `submit_eoi_digest_matches_independently_computed_known_answer_vector`/
// `deal_payment_digest_matches_independently_computed_known_answer_vector`
// unit tests pin — an independent TypeScript implementation
// (`ethers.TypedDataEncoder`) reproducing the exact Rust hand-built
// `keccak256` digest, never a value this module invented.

import { Interface } from "ethers";
import type { TypedDataDomain, TypedDataField } from "ethers";
import { TypedDataEncoder } from "ethers";

/** `submitEOI(address,bytes32,uint256,bytes)` — `crates/daemon/src/metalex_cyberraise.rs::abi::SUBMIT_EOI_SELECTOR`. */
export const SUBMIT_EOI_SELECTOR: `0x${string}` = "0x0f582e9e";
/** `recallEOI(address,bytes32,bytes)` — `crates/daemon/src/metalex_cyberraise.rs::abi::RECALL_EOI_SELECTOR`. */
export const RECALL_EOI_SELECTOR: `0x${string}` = "0x961aed83";
/** `payDeal(address,bytes32,uint256,bytes)` — `crates/daemon/src/metalex_cyberraise.rs::abi::PAY_DEAL_SELECTOR`. */
export const PAY_DEAL_SELECTOR: `0x${string}` = "0x1690eaf2";

/** `RoundManager`/`DealManager`'s EIP-712 domain name/version — `crates/armada-crypto/src/metalex_eip712.rs::ROUND_MANAGER_NAME`/`_VERSION`. */
export const ROUND_MANAGER_DOMAIN_NAME = "RoundManager";
export const ROUND_MANAGER_DOMAIN_VERSION = "1";
/** `crates/armada-crypto/src/metalex_eip712.rs::DEAL_MANAGER_NAME`/`_VERSION`. */
export const DEAL_MANAGER_DOMAIN_NAME = "DealManager";
export const DEAL_MANAGER_DOMAIN_VERSION = "1";

// Inline ABI fragments for ENCODING only — `RoundManager`/`DealManager`
// have no published interface to decode a real return value against
// (unlike `CyberAgreementRegistry.agreements`, decoded in `./cybersign.ts`).
const ROUND_MANAGER_INLINE_ABI = [
  {
    type: "function",
    name: "submitEOI",
    inputs: [
      { name: "bidder", type: "address" },
      { name: "roundId", type: "bytes32" },
      { name: "amount", type: "uint256" },
      { name: "signature", type: "bytes" },
    ],
  },
  {
    type: "function",
    name: "recallEOI",
    inputs: [
      { name: "bidder", type: "address" },
      { name: "roundId", type: "bytes32" },
      { name: "signature", type: "bytes" },
    ],
  },
];

const DEAL_MANAGER_INLINE_ABI = [
  {
    type: "function",
    name: "payDeal",
    inputs: [
      { name: "payer", type: "address" },
      { name: "dealId", type: "bytes32" },
      { name: "amount", type: "uint256" },
      { name: "signature", type: "bytes" },
    ],
  },
];

const ROUND_MANAGER_IFACE = new Interface(ROUND_MANAGER_INLINE_ABI);
const DEAL_MANAGER_IFACE = new Interface(DEAL_MANAGER_INLINE_ABI);

/** `SubmitEOI(bytes32 roundId,address bidder,uint256 amount)`. */
export const SUBMIT_EOI_EIP712_TYPES: Record<string, TypedDataField[]> = {
  SubmitEOI: [
    { name: "roundId", type: "bytes32" },
    { name: "bidder", type: "address" },
    { name: "amount", type: "uint256" },
  ],
};

/** `RecallEOI(bytes32 roundId,address bidder)`. */
export const RECALL_EOI_EIP712_TYPES: Record<string, TypedDataField[]> = {
  RecallEOI: [
    { name: "roundId", type: "bytes32" },
    { name: "bidder", type: "address" },
  ],
};

/** `DealPayment(bytes32 dealId,address payer,uint256 amount)`. */
export const DEAL_PAYMENT_EIP712_TYPES: Record<string, TypedDataField[]> = {
  DealPayment: [
    { name: "dealId", type: "bytes32" },
    { name: "payer", type: "address" },
    { name: "amount", type: "uint256" },
  ],
};

export interface SubmitEoiV1 {
  readonly roundId: `0x${string}`;
  readonly bidder: `0x${string}`;
  readonly amount: bigint;
}

export interface RecallEoiV1 {
  readonly roundId: `0x${string}`;
  readonly bidder: `0x${string}`;
}

export interface DealPaymentV1 {
  readonly dealId: `0x${string}`;
  readonly payer: `0x${string}`;
  readonly amount: bigint;
}

/** `SubmitEOI`'s EIP-712 digest — dynamic domain keyed by `roundManager` (the verifying contract). */
export function submitEoiDigest(chainId: number, roundManager: `0x${string}`, data: SubmitEoiV1): `0x${string}` {
  const domain: TypedDataDomain = {
    name: ROUND_MANAGER_DOMAIN_NAME,
    version: ROUND_MANAGER_DOMAIN_VERSION,
    chainId,
    verifyingContract: roundManager,
  };
  return TypedDataEncoder.hash(domain, SUBMIT_EOI_EIP712_TYPES, data) as `0x${string}`;
}

/** `RecallEOI`'s EIP-712 digest — same dynamic `RoundManager` domain as `submitEoiDigest`. */
export function recallEoiDigest(chainId: number, roundManager: `0x${string}`, data: RecallEoiV1): `0x${string}` {
  const domain: TypedDataDomain = {
    name: ROUND_MANAGER_DOMAIN_NAME,
    version: ROUND_MANAGER_DOMAIN_VERSION,
    chainId,
    verifyingContract: roundManager,
  };
  return TypedDataEncoder.hash(domain, RECALL_EOI_EIP712_TYPES, data) as `0x${string}`;
}

/** `DealPayment`'s EIP-712 digest — dynamic domain keyed by `dealManager` (the verifying contract). */
export function dealPaymentDigest(chainId: number, dealManager: `0x${string}`, data: DealPaymentV1): `0x${string}` {
  const domain: TypedDataDomain = {
    name: DEAL_MANAGER_DOMAIN_NAME,
    version: DEAL_MANAGER_DOMAIN_VERSION,
    chainId,
    verifyingContract: dealManager,
  };
  return TypedDataEncoder.hash(domain, DEAL_PAYMENT_EIP712_TYPES, data) as `0x${string}`;
}

/** Calldata for `submitEOI(bidder, roundId, amount, signature)` — `0x0f582e9e`. */
export function encodeSubmitEoi(
  bidder: `0x${string}`,
  roundId: `0x${string}`,
  amount: bigint,
  signature: `0x${string}`
): `0x${string}` {
  return ROUND_MANAGER_IFACE.encodeFunctionData("submitEOI", [bidder, roundId, amount, signature]) as `0x${string}`;
}

/** Calldata for `recallEOI(bidder, roundId, signature)` — `0x961aed83`. */
export function encodeRecallEoi(bidder: `0x${string}`, roundId: `0x${string}`, signature: `0x${string}`): `0x${string}` {
  return ROUND_MANAGER_IFACE.encodeFunctionData("recallEOI", [bidder, roundId, signature]) as `0x${string}`;
}

/** Calldata for `payDeal(payer, dealId, amount, signature)` — `0x1690eaf2`. */
export function encodePayDeal(
  payer: `0x${string}`,
  dealId: `0x${string}`,
  amount: bigint,
  signature: `0x${string}`
): `0x${string}` {
  return DEAL_MANAGER_IFACE.encodeFunctionData("payDeal", [payer, dealId, amount, signature]) as `0x${string}`;
}
