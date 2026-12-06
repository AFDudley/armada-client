// Pure, Hermes-safe `ArmadaGaslessShield` v1 encoders/digest builders (M6,
// pebble arc-2dc). ZERO `node:*` imports — only `ethers`'s `AbiCoder`/
// `TypedDataEncoder`, mirroring `./cybersign.ts`'s own Hermes-safety
// convention so this module can be imported directly into a Metro/Hermes
// bundle without pulling in `node:fs`.
//
// `ShieldIntent`/`Permit` and the `ArmadaGaslessShield` EIP-712 domain are
// this repository's OWN type (not an externally published contract —
// `crates/armada-crypto/src/metalex_eip712.rs`'s module doc comment states
// this explicitly), so the struct layout and `GASLESS_SHIELD_SELECTOR`
// below are reused byte-for-byte from `crates/daemon/src/relay.rs`'s
// `GASLESS_SHIELD_SELECTOR_BYTES` constant — never independently
// re-derived here, since there is no external source to re-derive it
// from. Every EIP-712 digest below is cross-checked in
// `packages/contracts/test/contracts.test.ts` against the SAME
// known-answer vectors `crates/armada-crypto/src/metalex_eip712.rs`'s
// `permit_digest_matches_cast_known_answer_vector` /
// `shield_intent_digest_matches_cast_known_answer_vector` unit tests
// pin — an independent TypeScript implementation (`ethers.TypedDataEncoder`)
// reproducing the exact Rust hand-built `keccak256` digest, never a value
// this module invented.

import { AbiCoder, TypedDataEncoder } from "ethers";
import type { TypedDataDomain, TypedDataField } from "ethers";

/** `GaslessShieldWrapper.gaslessShield` — `crates/daemon/src/relay.rs::GASLESS_SHIELD_SELECTOR_BYTES`. */
export const GASLESS_SHIELD_SELECTOR: `0x${string}` = "0x6e53fbcb";

/** `ArmadaGaslessShield`'s EIP-712 domain name/version — `crates/armada-crypto/src/metalex_eip712.rs::ARMADA_GASLESS_SHIELD_NAME`/`_VERSION`. */
export const ARMADA_GASLESS_SHIELD_DOMAIN_NAME = "ArmadaGaslessShield";
export const ARMADA_GASLESS_SHIELD_DOMAIN_VERSION = "1";

/** `ShieldIntent(address owner,address pool,bytes32 commitment,uint256 amount,uint256 nonce,uint256 deadline)`. */
export const SHIELD_INTENT_EIP712_TYPES: Record<string, TypedDataField[]> = {
  ShieldIntent: [
    { name: "owner", type: "address" },
    { name: "pool", type: "address" },
    { name: "commitment", type: "bytes32" },
    { name: "amount", type: "uint256" },
    { name: "nonce", type: "uint256" },
    { name: "deadline", type: "uint256" },
  ],
};

/** EIP-2612 `Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)`. */
export const PERMIT_EIP712_TYPES: Record<string, TypedDataField[]> = {
  Permit: [
    { name: "owner", type: "address" },
    { name: "spender", type: "address" },
    { name: "value", type: "uint256" },
    { name: "nonce", type: "uint256" },
    { name: "deadline", type: "uint256" },
  ],
};

export interface ShieldIntentV1 {
  readonly owner: `0x${string}`;
  readonly pool: `0x${string}`;
  readonly commitment: `0x${string}`;
  readonly amount: bigint;
  readonly nonce: bigint;
  readonly deadline: bigint;
}

export interface PermitV1 {
  readonly owner: `0x${string}`;
  readonly spender: `0x${string}`;
  readonly value: bigint;
  readonly nonce: bigint;
  readonly deadline: bigint;
}

/** `ShieldIntent`'s EIP-712 digest — `ArmadaGaslessShield` v1's fixed domain, keyed by `pool` (the verifying contract). */
export function shieldIntentDigest(chainId: number, pool: `0x${string}`, intent: ShieldIntentV1): `0x${string}` {
  const domain: TypedDataDomain = {
    name: ARMADA_GASLESS_SHIELD_DOMAIN_NAME,
    version: ARMADA_GASLESS_SHIELD_DOMAIN_VERSION,
    chainId,
    verifyingContract: pool,
  };
  return TypedDataEncoder.hash(domain, SHIELD_INTENT_EIP712_TYPES, intent) as `0x${string}`;
}

/** EIP-2612 `Permit`'s digest — domain keyed by the permitted ERC-20 token's own `name()`/`version()`, never `ArmadaGaslessShield`'s. */
export function permitDigest(
  tokenName: string,
  tokenVersion: string,
  chainId: number,
  tokenAddress: `0x${string}`,
  permit: PermitV1
): `0x${string}` {
  const domain: TypedDataDomain = { name: tokenName, version: tokenVersion, chainId, verifyingContract: tokenAddress };
  return TypedDataEncoder.hash(domain, PERMIT_EIP712_TYPES, permit) as `0x${string}`;
}

/** Calldata for `gaslessShield(ShieldIntent,bytes,Permit,bytes)` — `0x6e53fbcb`. */
export function encodeGaslessShield(
  intent: ShieldIntentV1,
  intentSignature: `0x${string}`,
  permit: PermitV1,
  permitSignature: `0x${string}`
): `0x${string}` {
  const body = AbiCoder.defaultAbiCoder().encode(
    [
      "tuple(address owner,address pool,bytes32 commitment,uint256 amount,uint256 nonce,uint256 deadline)",
      "bytes",
      "tuple(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)",
      "bytes",
    ],
    [intent, intentSignature, permit, permitSignature]
  );
  return (GASLESS_SHIELD_SELECTOR + body.slice(2)) as `0x${string}`;
}
