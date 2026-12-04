import * as assert from "node:assert/strict";
import { describe, it } from "node:test";
import { mkdtempSync, writeFileSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { getAddress } from "ethers";
import {
  ConfigError,
  parseConfig,
  readSecretFile,
  type ClientConfig,
} from "../src/index.js";

const POOL = "0x1234567890abcdef1234567890abcdef12345678";
const USDC = "abcdef1234567890abcdef1234567890abcdef12";

const validBase = {
  network: { name: "fixturenet", chainId: 31337, rpcUrl: "http://127.0.1:3334" },
  armada: {
    pool: POOL,
    usdc: USDC,
    deployBlock: 0,
    artifactsBaseUrl: "https://circuits.knowable.run/v0.1.0-dev",
  },
  armadaNitro: {
    adjudicator: "0x0000000000000000000000000000000000000003",
    consensusApp: "0x0000000000000000000000000000000000000004",
    hubCustodian: "0x0000000000000000000000000000000000000005",
  },
  dataDir: "data",
};

function makeTempSecret(hex: string): string {
  const dir = mkdtempSync(join(tmpdir(), "armada-config-"));
  const p = join(dir, "secret.txt");
  writeFileSync(p, hex + "\n", "utf8");
  return p;
}

describe("@armada-client/config parseConfig", () => {
  it("valid config round-trips with checksummed addresses and absolute dataDir", () => {
    const parsed: ClientConfig = parseConfig(validBase, "/base");
    assert.equal(parsed.armada.pool, getAddress(POOL));
    assert.equal(parsed.armada.usdc, getAddress("0x" + USDC));
    assert.equal(parsed.armadaNitro.adjudicator, getAddress("0x0000000000000000000000000000000000000003"));
    assert.equal(parsed.dataDir, "/base/data");
  });

  it("invalid address at armada.usdc throws ConfigError with path armada.usdc", () => {
    const c = {
      ...validBase,
      armada: { ...validBase.armada, usdc: "0x9012345678901234" },
    };
    assert.throws(
      () => parseConfig(c, "/base"),
      (e: unknown): boolean => e instanceof ConfigError && e.path === "armada.usdc",
    );
  });

  it("unknown key throws with dotted path", () => {
    const c = { ...validBase, network: { ...validBase.network, foo: "bar" } };
    assert.throws(
      () => parseConfig(c, "/base"),
      (e: unknown): boolean => e instanceof ConfigError && e.path === "network.foo",
    );
  });

  it("missing network.rpcUrl throws with path network.rpcUrl", () => {
    const { rpcUrl, ...rest } = validBase.network;
    const c = { ...validBase, network: rest };
    assert.throws(
      () => parseConfig(c, "/base"),
      (e: unknown): boolean => e instanceof ConfigError && e.path === "network.rpcUrl",
    );
  });

  it("non-address at armadaNitro.adjudicator throws with that path", () => {
    const c = {
      ...validBase,
      armadaNitro: { ...validBase.armadaNitro, adjudicator: "0x0123" },
    };
    assert.throws(
      () => parseConfig(c, "/base"),
      (e: unknown): boolean => e instanceof ConfigError && e.path === "armadaNitro.adjudicator",
    );
  });

  it("relayer section without `enabled` parses with enabled === false (AC-009)", () => {
    const c = { ...validBase, relayer: {} };
    const parsed = parseConfig(c, "/base");
    assert.equal(parsed.relayer?.enabled, false);
  });

  it("static decimal USDC fees are validated (AC-005)", () => {
    const good = {
      ...validBase,
      relayer: {
        enabled: true,
        listen: { host: "127.0.1", port: 8600 },
        eoaKeyFile: "data/relayer-eoa-key.txt",
        shieldedRootSecretFile: "data/relayer-secret.txt",
        feeTtlSeconds: 86400,
        feeBufferBps: 50,
        fees: { transfer: "5000", unshield: "5000" },
      },
    };
    const parsed = parseConfig(good, "/base");
    assert.equal(parsed.relayer.enabled, true);
    assert.equal(parsed.relayer.fees?.transfer, "5000");
    assert.equal(parsed.relayer.fees?.unshield, "5000");

    const bad = {
      ...validBase,
      relayer: {
        enabled: true,
        listen: { host: "127.0.1", port: 8600 },
        eoaKeyFile: "data/relayer-eoa-key.txt",
        shieldedRootSecretFile: "data/relayer-secret.txt",
        feeTtlSeconds: 86400,
        feeBufferBps: 50,
        fees: { transfer: "5.5", unshield: "5000" },
      },
    };
    assert.throws(
      () => parseConfig(bad, "/base"),
      (e: unknown): boolean => e instanceof ConfigError && e.path === "relayer.fees.transfer",
    );
  });

  it("metalex section parses with checksummed addresses; cyberAgreementRegistry is required (M1, AC-036)", () => {
    const withMetalex = {
      ...validBase,
      metalex: {
        cyberAgreementRegistry: "0xa9e808b8ecbb60bb19abf026b5b863215bc4c134",
        roundManager: "0x0000000000000000000000000000000000000011",
      },
    };
    const parsed = parseConfig(withMetalex, "/base");
    assert.equal(parsed.metalex?.cyberAgreementRegistry, getAddress("0xa9e808b8ecbb60bb19abf026b5b863215bc4c134"));
    assert.equal(parsed.metalex?.roundManager, getAddress("0x0000000000000000000000000000000000000011"));
    assert.equal(parsed.metalex?.dealManager, undefined);

    const withoutMetalex = parseConfig(validBase, "/base");
    assert.equal(withoutMetalex.metalex, undefined);

    const missingRequired = {
      ...validBase,
      metalex: { roundManager: "0x0000000000000000000000000000000000000011" },
    };
    assert.throws(
      () => parseConfig(missingRequired, "/base"),
      (e: unknown): boolean => e instanceof ConfigError && e.path === "metalex.cyberAgreementRegistry",
    );
  });
});

describe("@armada-client/config readSecretFile", () => {
  it("parses a 0x-prefixed 32-byte hex secret into 32 bytes", async () => {
    const p = makeTempSecret("0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const bytes = await readSecretFile(p);
    assert.equal(bytes.length, 32);
    assert.equal(new Set(bytes).size, 32);
    unlinkSync(p);
  });

  it("throws ConfigError on missing file or malformed secret", async () => {
    const p = makeTempSecret("0x1234");
    try {
      await readSecretFile(join(join(tmpdir(), "armada-missing-file-test"), "zzz"));
      assert.equal("should have thrown ConfigError", null);
    } catch (e) {
      assert.ok(e instanceof ConfigError, "expected ConfigError");
    }
    try {
      await readSecretFile(p);
      assert.equal("should have thrown ConfigError", null);
    } catch (e) {
      assert.ok(e instanceof ConfigError, "expected ConfigError");
    }
    unlinkSync(p);
  });
});
