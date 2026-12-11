/**
 * `@armada-client/wasm-core` — 100% browser-safe ESM loader for the real
 * `armada-wasm` `.wasm` binary (`crates/armada-wasm`, a raw `extern "C"`
 * compile of `armada-core-model::step` and `armada-crypto`'s
 * deposit-binding/hub-custodian/backup primitives). ZERO `node:*` imports
 * anywhere in this module: `loadArmadaWasm` takes already-read
 * `ArrayBuffer`/`Uint8Array` bytes and calls the real
 * `WebAssembly.instantiate` directly, so the exact same code path runs in
 * a browser (`fetch(...).then(r => r.arrayBuffer())`) and in Node
 * (`readFileSync`, passed in by the caller) — this module itself never
 * decides how the bytes were read.
 *
 * Every domain type (`ClientMode`/`ClientEvent`/`ClientEffect`) mirrors
 * `crates/daemon/src/dto.rs`'s JSON wire shape byte-for-byte (the same
 * shape `crates/armada-wasm/src/wire.rs` encodes/decodes) — this module
 * carries no second state-machine implementation, only the typed JSON
 * envelope `wasm_step` already returns.
 */

/** `core_model::RejectionReason` — see `crates/core-model/src/generated.rs`. */
export type RejectionReason =
  | "ZeroAmount"
  | "InsufficientBalance"
  | "ChannelAlreadyOpen"
  | "NoActiveChannel"
  | "StaleTurn"
  | "InvalidTransition";

/** `core_model::ClientMode` — see `crates/core-model/src/generated.rs`. */
export type ClientMode =
  | { type: "Idle" }
  | { type: "Shielded"; balance: number }
  | {
      type: "ChannelOpen";
      channel_id: number;
      principal: number;
      accrued_yield: number;
      turn_num: number;
    }
  | {
      type: "Challenged";
      channel_id: number;
      challenge_turn: number;
      principal: number;
      accrued_yield: number;
    }
  | { type: "Settling"; channel_id: number; total: number }
  | { type: "Unshielded" };

/** `core_model::ClientEvent` — see `crates/core-model/src/generated.rs`. */
export type ClientEvent =
  | { type: "Shield"; amount: number }
  | { type: "OpenYieldChannel"; channel_id: number; amount: number }
  | { type: "AccrueYield"; delta: number }
  | { type: "ChallengeRegistered"; challenge_turn: number }
  | { type: "SettleShield" }
  | { type: "Unshield"; amount: number };

/** `core_model::ClientEffect` — see `crates/core-model/src/generated.rs`. */
export type ClientEffect =
  | { type: "None" }
  | { type: "SubmitShield"; amount: number }
  | { type: "SubmitDepositFromNote"; channel_id: number; amount: number }
  | { type: "SubmitCheckpoint"; channel_id: number; held_turn: number }
  | { type: "SubmitConcludeShield"; channel_id: number; total: number }
  | { type: "SubmitUnshield"; amount: number }
  | { type: "Reject"; reason: RejectionReason };

/** `wasm_step`'s result envelope: `{"accepted":bool,"mode":...,"effect":...}`. */
export interface StepResult {
  accepted: boolean;
  mode: ClientMode;
  effect: ClientEffect;
}

/** Arguments for `wasm_hub_custodian_operation_hash` — every numeric
 * quantity crosses the FFI boundary as a decimal string (a `U256` does not
 * fit a JS `number`), and every address/hash as a hex string, `0x`-prefix
 * optional. */
export interface HubCustodianOperationHashArgs {
  chainId: string;
  custodian: string;
  nonce: string;
  target: string;
  value: string;
  dataHex: string;
}

/** The typed, loaded `armada-wasm` core — every method is a synchronous
 * call into the already-instantiated `.wasm` module (no further `await`
 * once `loadArmadaWasm` resolves). */
export interface ArmadaWasmCore {
  /** `armada-wasm/core-model` — this FFI boundary's own identity string. */
  version(): string;
  /** Runs the real `core_model::step` and returns its typed result. */
  step(mode: ClientMode, event: ClientEvent): StepResult;
  /** `keccak256(abi.encode(bytes32, uint256))` — `ArmadaNitroAdjudicator.depositBinding`. */
  depositBinding(channelId: string, expectedHeld: string): string;
  /** `keccak256(abi.encode(bytes32, bytes32, bytes32))` — `ArmadaNitroAdjudicator.depositMergeBinding`. */
  depositMergeBinding(
    channelId: string,
    oldCommitment: string,
    depositCommitment: string,
  ): string;
  /** `HubCustodian.sol`'s `operationHash(uint256,address,uint256,bytes)`. */
  hubCustodianOperationHash(args: HubCustodianOperationHashArgs): string;
  /** Seals `plaintextHex` under a fresh `globalThis.crypto.getRandomValues`
   * salt/nonce, returning a single self-describing hex blob. */
  sealBackup(passphrase: string, plaintextHex: string): string;
  /** Opens a `sealBackup`-produced blob; throws on a wrong passphrase or
   * any tamper. */
  unsealBackup(passphrase: string, sealedBlobHex: string): string;
}

interface WasmExports {
  memory: WebAssembly.Memory;
  alloc(len: number): number;
  dealloc(ptr: number, len: number): void;
  last_result_ptr(): number;
  last_result_len(): number;
  wasm_version(): number;
  wasm_step(
    modePtr: number,
    modeLen: number,
    eventPtr: number,
    eventLen: number,
  ): number;
  wasm_deposit_binding(
    channelIdPtr: number,
    channelIdLen: number,
    expectedHeldPtr: number,
    expectedHeldLen: number,
  ): number;
  wasm_deposit_merge_binding(
    channelIdPtr: number,
    channelIdLen: number,
    oldCommitmentPtr: number,
    oldCommitmentLen: number,
    depositCommitmentPtr: number,
    depositCommitmentLen: number,
  ): number;
  wasm_hub_custodian_operation_hash(
    chainIdPtr: number,
    chainIdLen: number,
    custodianPtr: number,
    custodianLen: number,
    noncePtr: number,
    nonceLen: number,
    targetPtr: number,
    targetLen: number,
    valuePtr: number,
    valueLen: number,
    dataHexPtr: number,
    dataHexLen: number,
  ): number;
  wasm_backup_seal(
    passphrasePtr: number,
    passphraseLen: number,
    saltHexPtr: number,
    saltHexLen: number,
    nonceHexPtr: number,
    nonceHexLen: number,
    plaintextHexPtr: number,
    plaintextHexLen: number,
  ): number;
  wasm_backup_unseal(
    passphrasePtr: number,
    passphraseLen: number,
    sealedBlobHexPtr: number,
    sealedBlobHexLen: number,
  ): number;
}

const SALT_LEN = 16;
const NONCE_LEN = 12;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) {
    out += byte.toString(16).padStart(2, "0");
  }
  return out;
}

interface WasmBuffer {
  ptr: number;
  len: number;
}

function writeString(exports: WasmExports, text: string): WasmBuffer {
  const bytes = textEncoder.encode(text);
  const ptr = exports.alloc(bytes.length);
  new Uint8Array(exports.memory.buffer, ptr, bytes.length).set(bytes);
  return { ptr, len: bytes.length };
}

function readLastResult(exports: WasmExports): string {
  const ptr = exports.last_result_ptr();
  const len = exports.last_result_len();
  // Copy out before the next call can overwrite this buffer.
  const bytes = new Uint8Array(exports.memory.buffer, ptr, len).slice();
  return textDecoder.decode(bytes);
}

/** Writes every `args` string into its own `alloc`ed buffer, invokes
 * `call` with the flattened `[ptr0, len0, ptr1, len1, ...]` argument list,
 * reads `last_result`, frees every input buffer, and either returns the
 * success payload (`status === 0`) or throws the error message. */
function invoke(
  exports: WasmExports,
  args: string[],
  call: (flatArgs: number[]) => number,
): string {
  const buffers = args.map((text) => writeString(exports, text));
  try {
    const flatArgs = buffers.flatMap((b) => [b.ptr, b.len]);
    const status = call(flatArgs);
    const result = readLastResult(exports);
    if (status !== 0) {
      throw new Error(result);
    }
    return result;
  } finally {
    for (const buffer of buffers) {
      exports.dealloc(buffer.ptr, buffer.len);
    }
  }
}

class ArmadaWasmCoreImpl implements ArmadaWasmCore {
  constructor(private readonly exports: WasmExports) {}

  version(): string {
    const status = this.exports.wasm_version();
    const result = readLastResult(this.exports);
    if (status !== 0) {
      throw new Error(result);
    }
    return result;
  }

  step(mode: ClientMode, event: ClientEvent): StepResult {
    const json = invoke(
      this.exports,
      [JSON.stringify(mode), JSON.stringify(event)],
      (a) => this.exports.wasm_step(a[0], a[1], a[2], a[3]),
    );
    return JSON.parse(json) as StepResult;
  }

  depositBinding(channelId: string, expectedHeld: string): string {
    return invoke(this.exports, [channelId, expectedHeld], (a) =>
      this.exports.wasm_deposit_binding(a[0], a[1], a[2], a[3]),
    );
  }

  depositMergeBinding(
    channelId: string,
    oldCommitment: string,
    depositCommitment: string,
  ): string {
    return invoke(
      this.exports,
      [channelId, oldCommitment, depositCommitment],
      (a) =>
        this.exports.wasm_deposit_merge_binding(
          a[0],
          a[1],
          a[2],
          a[3],
          a[4],
          a[5],
        ),
    );
  }

  hubCustodianOperationHash(args: HubCustodianOperationHashArgs): string {
    return invoke(
      this.exports,
      [
        args.chainId,
        args.custodian,
        args.nonce,
        args.target,
        args.value,
        args.dataHex,
      ],
      (a) =>
        this.exports.wasm_hub_custodian_operation_hash(
          a[0],
          a[1],
          a[2],
          a[3],
          a[4],
          a[5],
          a[6],
          a[7],
          a[8],
          a[9],
          a[10],
          a[11],
        ),
    );
  }

  sealBackup(passphrase: string, plaintextHex: string): string {
    const salt = new Uint8Array(SALT_LEN);
    const nonce = new Uint8Array(NONCE_LEN);
    globalThis.crypto.getRandomValues(salt);
    globalThis.crypto.getRandomValues(nonce);
    return invoke(
      this.exports,
      [passphrase, bytesToHex(salt), bytesToHex(nonce), plaintextHex],
      (a) =>
        this.exports.wasm_backup_seal(
          a[0],
          a[1],
          a[2],
          a[3],
          a[4],
          a[5],
          a[6],
          a[7],
        ),
    );
  }

  unsealBackup(passphrase: string, sealedBlobHex: string): string {
    return invoke(this.exports, [passphrase, sealedBlobHex], (a) =>
      this.exports.wasm_backup_unseal(a[0], a[1], a[2], a[3]),
    );
  }
}

/** Instantiates the real `armada_wasm.wasm` binary and returns a typed
 * `ArmadaWasmCore`. `wasmBytes` is caller-supplied (browser: `await
 * fetch(url).then(r => r.arrayBuffer())`; Node: `readFileSync(path)`) so
 * this module never imports `node:fs` or `node:*` itself.
 *
 * The only WASM import, `armada_wasm_host.fill_random`, satisfies
 * `getrandom`'s custom backend (`crates/armada-wasm/Cargo.toml`'s
 * comment) via `globalThis.crypto.getRandomValues` — none of this
 * module's own calls actually trigger it (every salt/nonce is generated
 * here in `sealBackup`, not inside the WASM module), but the symbol must
 * resolve for `WebAssembly.instantiate` to link at all. */
export async function loadArmadaWasm(
  wasmBytes: ArrayBuffer | Uint8Array,
): Promise<ArmadaWasmCore> {
  const state: { instance?: WebAssembly.Instance } = {};
  const importObject: WebAssembly.Imports = {
    armada_wasm_host: {
      fill_random: (ptr: number, len: number): void => {
        if (!state.instance) {
          throw new Error(
            "armada-wasm: fill_random called before instantiation completed",
          );
        }
        const exports = state.instance.exports as unknown as WasmExports;
        const view = new Uint8Array(exports.memory.buffer, ptr, len);
        globalThis.crypto.getRandomValues(view);
      },
    },
  };
  // TypeScript 5.7+'s typed arrays are generic over their backing buffer
  // (`Uint8Array<ArrayBufferLike>` by default); `BufferSource` requires the
  // narrower `ArrayBufferView<ArrayBuffer>`. Every real caller backs its
  // `Uint8Array` with a plain `ArrayBuffer` (never a `SharedArrayBuffer`),
  // so this is a type-level cast, not a runtime copy.
  const bytes: Uint8Array<ArrayBuffer> =
    wasmBytes instanceof Uint8Array
      ? (wasmBytes as Uint8Array<ArrayBuffer>)
      : new Uint8Array(wasmBytes);
  const { instance: instantiated } = await WebAssembly.instantiate(
    bytes,
    importObject,
  );
  state.instance = instantiated;
  return new ArmadaWasmCoreImpl(instantiated.exports as unknown as WasmExports);
}
