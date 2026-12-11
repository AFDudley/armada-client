/**
 * `ProverTransport` — the one seam Daemon Mode and Standalone Browser Mode
 * share for Groth16 proving: Daemon Mode delegates to the Rust daemon's
 * `POST /prover/prove` (`api.ts::postProverProve`); Standalone Browser Mode
 * proves in-browser via `snarkjs` against WebCrypto-verified circuit
 * artifacts (`browser-chain.ts::fetchVerifiedCircuitArtifacts` +
 * `proveWithSnarkjs`). Both return the exact same `SnarkProofAbi` shape so
 * callers never know which transport produced a given proof.
 *
 * Zero `node:*` imports anywhere in this module.
 */
import { postProverProve } from "./api.js";
import {
  fetchVerifiedCircuitArtifacts,
  proveWithSnarkjs,
  type ReleaseManifest,
  type SnarkjsGlobal,
  type SnarkProofAbi,
} from "./browser-chain.js";

export interface ProverTransport {
  prove(
    shape: string,
    inputs: Readonly<Record<string, bigint | readonly bigint[]>>,
  ): Promise<{
    readonly proof: SnarkProofAbi;
    readonly publicSignals: readonly string[];
  }>;
}

function toHexSignalArray(value: bigint | readonly bigint[]): string[] {
  const values = Array.isArray(value) ? value : [value as bigint];
  return values.map((v) => `0x${v.toString(16)}`);
}

function hexToDecimal(hex: string): string {
  return BigInt(hex).toString(10);
}

function decodeG1(point: { readonly x: string; readonly y: string }): {
  readonly x: string;
  readonly y: string;
} {
  return { x: hexToDecimal(point.x), y: hexToDecimal(point.y) };
}

function decodeG2(point: {
  readonly x: readonly [string, string];
  readonly y: readonly [string, string];
}): {
  readonly x: readonly [string, string];
  readonly y: readonly [string, string];
} {
  return {
    x: [hexToDecimal(point.x[0]), hexToDecimal(point.x[1])],
    y: [hexToDecimal(point.y[0]), hexToDecimal(point.y[1])],
  };
}

/**
 * Delegates Groth16 proving to the Rust daemon's `POST /prover/prove`
 * (`crates/armada-prover::NativeGroth16Prover`, self-verified server-side
 * before it ever answers `200`). Every signal value — scalar or array — is
 * sent as an array of `0x`-hex BN254 field elements, matching
 * `prover_prove`'s own body parser exactly; the returned `0x`-hex proof
 * coordinates are decoded to decimal strings for ABI encoding (`ethers`
 * encodes `uint256` from decimal or hex strings identically, but the
 * on-chain `SnarkProofAbi` shape this module hands back always carries
 * decimal strings, matching `proveWithSnarkjs`'s own convention).
 */
export function createDaemonRustProver(baseUrl: string): ProverTransport {
  return {
    async prove(shape, inputs) {
      const wireInputs: Record<string, string[]> = {};
      for (const [name, value] of Object.entries(inputs)) {
        wireInputs[name] = toHexSignalArray(value);
      }
      const response = await postProverProve(baseUrl, {
        shape,
        inputs: wireInputs,
      });
      const proof: SnarkProofAbi = {
        a: decodeG1(response.proof.a),
        b: decodeG2(response.proof.b),
        c: decodeG1(response.proof.c),
      };
      return {
        proof,
        publicSignals: response.public_signals.map(hexToDecimal),
      };
    },
  };
}

/**
 * Proves entirely in-browser: fetches `shape`'s `wasm`/`zkey` artifacts
 * from `artifactsBaseUrl` (WebCrypto SHA-256 verified against `manifest`
 * before any byte is trusted — `fetchVerifiedCircuitArtifacts`), then runs
 * the real `snarkjsGlobal.groth16.fullProve` (`proveWithSnarkjs`, which
 * already applies the EIP-197 `pi_b` coordinate swap). Zero daemon
 * involved — Standalone Browser Mode's only prover.
 */
export function createBrowserSnarkjsProver(
  artifactsBaseUrl: string,
  manifest: ReleaseManifest,
  snarkjsGlobal: SnarkjsGlobal | null | undefined,
): ProverTransport {
  return {
    async prove(shape, inputs) {
      const artifacts = await fetchVerifiedCircuitArtifacts(
        artifactsBaseUrl,
        manifest,
        shape,
      );
      const decimalInputs: Record<string, string | string[]> = {};
      for (const [name, value] of Object.entries(inputs)) {
        decimalInputs[name] = Array.isArray(value)
          ? value.map((v) => v.toString(10))
          : (value as bigint).toString(10);
      }
      const result = await proveWithSnarkjs(
        snarkjsGlobal,
        shape,
        decimalInputs,
        artifacts.wasm,
        artifacts.zkey,
      );
      return { proof: result.proof, publicSignals: result.publicSignals };
    },
  };
}
