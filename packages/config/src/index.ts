import { getAddress } from "ethers";
import { readFile as readFS } from "node:fs/promises";
import * as nodePath from "node:path";

// --- Typed domain model (functional core) ----------------------------------
// Illegal states are unrepresentable: parseConfig refuses (throws ConfigError)
// on unknown or missing keys, malformed addresses, negative integers, or
// non-numeric fee strings.

/** A 0x-prefixed address (20 bytes on the wire). */
export type Address = `0x${string}`;

export interface Network {
  readonly name: string;
  readonly chainId: number;
  readonly rpcUrl: string;
}

export interface Armada {
  readonly pool: Address;
  readonly usdc: Address;
  readonly deployBlock: number;
  readonly artifactsBaseUrl: string;
}

export interface ArmadaNitro {
  readonly adjudicator: Address;
  readonly consensusApp: Address;
  readonly hubCustodian?: Address;
}

/** MetaLeX cyber-agreement/round/deal contract addresses (M1). Optional at
 * the `ClientConfig` level (not every deployment configures MetaLeX yet);
 * once present, `cyberAgreementRegistry` is required — it is the one
 * contract `scripts/config-from-manifest.mjs::projectManifest` can always
 * resolve, either from the manifest or from the known Ethereum
 * mainnet/Sepolia default — while `roundManager`/`dealManager` stay
 * optional (not yet deployed on every network). */
export interface MetaLeX {
  readonly cyberAgreementRegistry: Address;
  readonly roundManager?: Address;
  readonly dealManager?: Address;
}

export interface Wallet {
  readonly rootSecretFile: string;
}

export interface Relayer {
  readonly enabled: boolean;
  readonly listen?: { readonly host: string; readonly port: number };
  readonly eoaKeyFile?: string;
  readonly shieldedRootSecretFile?: string;
  readonly feeTtlSeconds?: number;
  readonly feeBufferBps?: number;
  readonly fees?: { readonly transfer: string; readonly unshield: string };
}

export interface ClientConfig {
  readonly network: Network;
  readonly armada: Armada;
  readonly armadaNitro: ArmadaNitro;
  readonly dataDir: string;
  readonly wallet?: Wallet;
  readonly relayer?: Relayer;
  readonly metalex?: MetaLeX;
}

/** Thrown on any config parse/validate failure; `path` names the failing field. */
export class ConfigError extends Error {
  readonly path: string;
  constructor(path: string, message: string) {
    super(message);
    this.name = "ConfigError";
    this.path = path;
  }
}

// --- Pure validation helpers --------------------------------------------------

const DOTS = /^[0-9]+$/;

function isObject(v: unknown): boolean {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

/** Throws ConfigError at path `p.k` for any key of obj not in `allowed`. */
function unknownKeys(obj: unknown, p: string, allowed: string[]): void {
  if (!isObject(obj)) return;
  for (const k of Object.keys(obj as Record<string, unknown>)) {
    if (!allowed.includes(k)) {
      throw new ConfigError(`${p}.${k}`, `unknown key "${k}"`);
    }
  }
}

function toAddress(value: unknown, p: string): Address {
  if (typeof value !== "string") {
    throw new ConfigError(p, `address must be a 0x string, got ${typeof value}`);
  }
  try {
    return getAddress(value) as Address;
  } catch {
    throw new ConfigError(p, `invalid address: ${value}`);
}
}

function toNonNegInt(value: unknown, p: string): number {
  if (!Number.isInteger(value) || (value as number) < 0) {
    throw new ConfigError(p, "must be a non-negative integer");
  }
  return value as number;
}

function toString(value: unknown, p: string): string {
  if (typeof value !== "string") {
    throw new ConfigError(p, "must be a string");
  }
  return value;
}

function toFeeString(value: unknown, p: string): string {
  if (typeof value !== "string" || !DOTS.test(value)) {
    throw new ConfigError(p, "fee must be a non-negative decimal string");
  }
  return value;
}

function toBool(value: unknown, p: string): boolean {
  if (typeof value !== "boolean") {
    throw new ConfigError(p, "must be a boolean");
  }
  return value;
}

// --- Section parsers ----------------------------------------------------------

const NETWORK_KEYS = ["name", "chainId", "rpcUrl"];
const ARMADA_KEYS = ["pool", "usdc", "deployBlock", "artifactsBaseUrl"];
const ARMADA_NITRO_KEYS = ["adjudicator", "consensusApp", "hubCustodian"];
const METALEX_KEYS = ["cyberAgreementRegistry", "roundManager", "dealManager"];
const WALLET_KEYS = ["rootSecretFile"];
const RELAYER_KEYS = [
  "enabled",
  "listen",
  "eoaKeyFile",
  "shieldedRootSecretFile",
  "feeTtlSeconds",
  "feeBufferBps",
  "fees",
];
const LISTEN_KEYS = ["host", "port"];
const FEES_KEYS = ["transfer", "unshield"];

function parseNetwork(json: unknown, p: string): Network {
  if (json === undefined) {
    throw new ConfigError(p, "required section missing");
  }
  if (!isObject(json)) {
    throw new ConfigError(p, "must be a JSON object");
  }
  unknownKeys(json, p, NETWORK_KEYS);
  const obj = json as Record<string, unknown>;
  if (obj.name === undefined) throw new ConfigError(p + ".name", "missing required key");
  if (obj.chainId === undefined) throw new ConfigError(p + ".chainId", "missing required key");
  if (obj.rpcUrl === undefined) throw new ConfigError(p + ".rpcUrl", "missing required key");
  return {
    name: toString(obj.name, p + ".name"),
    chainId: toNonNegInt(obj.chainId, p + ".chainId"),
    rpcUrl: toString(obj.rpcUrl, p + ".rpcUrl"),
  };
}

function parseArmada(json: unknown, p: string): Armada {
  if (json === undefined) throw new ConfigError(p, "required section missing");
  if (!isObject(json)) throw new ConfigError(p, "must be a JSON object");
  unknownKeys(json, p, ARMADA_KEYS);
  const obj = json as Record<string, unknown>;
  if (obj.pool === undefined) throw new ConfigError(p + ".pool", "missing required key");
  if (obj.usdc === undefined) throw new ConfigError(p + ".usdc", "missing required key");
  if (obj.deployBlock === undefined) throw new ConfigError(p + ".deployBlock", "missing required key");
  if (obj.artifactsBaseUrl === undefined) throw new ConfigError(p + ".artifactsBaseUrl", "missing required key");
  return {
    pool: toAddress(obj.pool, p + ".pool"),
    usdc: toAddress(obj.usdc, p + ".usdc"),
    deployBlock: toNonNegInt(obj.deployBlock, p + ".deployBlock"),
    artifactsBaseUrl: toString(obj.artifactsBaseUrl, p + ".artifactsBaseUrl"),
  };
}

function parseArmadaNitro(json: unknown, p: string): ArmadaNitro {
  if (json === undefined) throw new ConfigError(p, "required section missing");
  if (!isObject(json)) throw new ConfigError(p, "must be a JSON object");
  unknownKeys(json, p, ARMADA_NITRO_KEYS);
  const obj = json as Record<string, unknown>;
  if (obj.adjudicator === undefined) throw new ConfigError(p + ".adjudicator", "missing required key");
  if (obj.consensusApp === undefined) throw new ConfigError(p + ".consensusApp", "missing required key");
  return {
    adjudicator: toAddress(obj.adjudicator, p + ".adjudicator"),
    consensusApp: toAddress(obj.consensusApp, p + ".consensusApp"),
    ...(obj.hubCustodian !== undefined ? { hubCustodian: toAddress(obj.hubCustodian, p + ".hubCustodian") } : {}),
  };
}

function parseMetaLeX(json: unknown, p: string): MetaLeX {
  if (!isObject(json)) throw new ConfigError(p, "must be a JSON object");
  unknownKeys(json, p, METALEX_KEYS);
  const obj = json as Record<string, unknown>;
  if (obj.cyberAgreementRegistry === undefined) {
    throw new ConfigError(p + ".cyberAgreementRegistry", "missing required key");
  }
  return {
    cyberAgreementRegistry: toAddress(obj.cyberAgreementRegistry, p + ".cyberAgreementRegistry"),
    ...(obj.roundManager !== undefined ? { roundManager: toAddress(obj.roundManager, p + ".roundManager") } : {}),
    ...(obj.dealManager !== undefined ? { dealManager: toAddress(obj.dealManager, p + ".dealManager") } : {}),
  };
}

function parseWallet(json: unknown, baseDir: string): Wallet {
  if (!isObject(json)) throw new ConfigError("wallet", "must be a JSON object");
  unknownKeys(json, "wallet", WALLET_KEYS);
  const obj = json as Record<string, unknown>;
  if (obj.rootSecretFile === undefined) throw new ConfigError("wallet.rootSecretFile", "missing required key");
  return { rootSecretFile: resolvePath(obj.rootSecretFile, baseDir, "wallet.rootSecretFile") };
}

function parseRelayer(json: unknown, baseDir: string): Relayer {
  if (!isObject(json)) throw new ConfigError("relayer", "must be a JSON object");
  unknownKeys(json, "relayer", RELAYER_KEYS);
  const obj = json as Record<string, unknown>;

  // relayer is disabled by default: when `enabled` is omitted it defaults to
  // false, and the other fields may be omitted entirely (SPEC D11).
  const enabled = "enabled" in obj ? toBool(obj.enabled, "relayer.enabled") : false;

  const out: Relayer = { enabled };

  // When enabled, every sub-field is required; when disabled, they are optional.
  if (enabled) {
    if (obj.listen === undefined) throw new ConfigError("relayer.listen", "missing required key");
    if (obj.eoaKeyFile === undefined) throw new ConfigError("relayer.eoaKeyFile", "missing required key");
    if (obj.shieldedRootSecretFile === undefined) throw new ConfigError("relayer.shieldedRootSecretFile", "missing required key");
    if (obj.feeTtlSeconds === undefined) throw new ConfigError("relayer.feeTtlSeconds", "missing required key");
    if (obj.feeBufferBps === undefined) throw new ConfigError("relayer.feeBufferBps", "missing required key");
    if (obj.fees === undefined) throw new ConfigError("relayer.fees", "missing required key");
  }

  return {
    enabled,
    listen: obj.listen !== undefined ? parseListen(obj.listen, "relayer.listen") : undefined,
    eoaKeyFile: obj.eoaKeyFile !== undefined ? resolvePath(obj.eoaKeyFile, baseDir, "relayer.eoaKeyFile") : undefined,
    shieldedRootSecretFile: obj.shieldedRootSecretFile !== undefined ? resolvePath(obj.shieldedRootSecretFile, baseDir, "relayer.shieldedRootSecretFile") : undefined,
    feeTtlSeconds: obj.feeTtlSeconds !== undefined ? toNonNegInt(obj.feeTtlSeconds, "relayer.feeTtlSeconds") : undefined,
    feeBufferBps: obj.feeBufferBps !== undefined ? toNonNegInt(obj.feeBufferBps, "relayer.feeBufferBps") : undefined,
    fees: obj.fees !== undefined ? buildFees(obj.fees) : undefined,
  };
}

function buildFees(json: unknown): { transfer: string; unshield: string } {
  if (!isObject(json)) throw new ConfigError("relayer.fees", "must be a JSON object");
  unknownKeys(json, "relayer.fees", FEES_KEYS);
  const obj = json as Record<string, unknown>;
  const fees = { transfer: "5000", unshield: "5000" };
  if (obj.transfer !== undefined) fees.transfer = toFeeString(obj.transfer, "relayer.fees.transfer");
  if (obj.unshield !== undefined) fees.unshield = toFeeString(obj.unshield, "relayer.fees.unshield");
  return fees;
}

function parseListen(json: unknown, p: string): { host: string; port: number } {
  if (json === undefined) throw new ConfigError(p, "missing required key");
  if (!isObject(json)) throw new ConfigError(p, "must be a JSON object");
  unknownKeys(json, p, LISTEN_KEYS);
  const obj = json as Record<string, unknown>;
  if (obj.host === undefined) throw new ConfigError(p + ".host", "missing required key");
  if (obj.port === undefined) throw new ConfigError(p + ".port", "missing required key");
  return { host: toString(obj.host, p + ".host"), port: toNonNegInt(obj.port, p + ".port") };
}

function resolvePath(value: unknown, baseDir: string, p: string): string {
  const s = toString(value, p);
  if (nodePath.isAbsolute(s)) return s;
  return nodePath.resolve(baseDir, s);
}

// --- Public API ---------------------------------------------------------------

/**
 * Parse and validate a JSON config into a `ClientConfig`.
 * Throws `ConfigError` naming the failing field.
 */
export function parseConfig(json: unknown, baseDir: string): ClientConfig {
  if (!isObject(json)) {
    throw new ConfigError("config", "must be a JSON object");
  }
  const obj = json as Record<string, unknown>;

  const allowedTop: Record<string, boolean> = {
    network: true,
    armada: true,
    armadaNitro: true,
    dataDir: true,
    wallet: true,
    relayer: true,
    metalex: true,
  };
  for (const k of Object.keys(obj)) {
    if (!allowedTop[k]) {
      throw new ConfigError(k, `unknown key "${k}"`);
    }
  }

  const network = parseNetwork(obj.network, "network");
  const armada = parseArmada(obj.armada, "armada");
  const armadaNitro = parseArmadaNitro(obj.armadaNitro, "armadaNitro");

  if (obj.dataDir === undefined) {
    throw new ConfigError("dataDir", "missing required key");
  }

  const dataDir = resolvePath(obj.dataDir, baseDir, "dataDir");

  return {
    network,
    armada,
    armadaNitro,
    dataDir,
    ...(obj.wallet !== undefined ? { wallet: parseWallet(obj.wallet, baseDir) } : {}),
    ...(obj.relayer !== undefined ? { relayer: parseRelayer(obj.relayer, baseDir) } : {}),
    ...(obj.metalex !== undefined ? { metalex: parseMetaLeX(obj.metalex, "metalex") } : {}),
  };
}

/** Read a config file and parse it against its own directory. */
export async function loadConfig(file: string): Promise<ClientConfig> {
  const raw = await readFS(file, "utf8");
  const json: unknown = JSON.parse(raw);
  const baseDir = nodePath.dirname(file);
  return parseConfig(json, baseDir);
}

/** Read a 0x-prefixed 32-byte hex secret file into a `Uint8Array`. */
export async function readSecretFile(file: string): Promise<Uint8Array> {
  let raw: string;
  try {
    raw = await readFS(file, "utf8");
  } catch (e) {
    const msg = e instanceof Error ? e.message : "unknown";
    throw new ConfigError("file:" + file, "secret file not found: " + msg);
  }
  const text = raw.trim();
  const m = text.match(/^0x([0-9a-fA-F]{64})$/);
  if (m === null) {
    throw new ConfigError("file:" + file, "secret file must contain a 0x-prefixed 32-byte hex secret");
  }
  const hex = m[1];
  const bytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    bytes[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

// Re-export so consumers can import getAddress for address helpers if needed.
export { getAddress };
