import * as assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, it } from "node:test";
import {
  InMemoryDriver,
  makeInMemoryDriver,
  EnclaveKeyWrapAdapter,
  verifyGrapheneAttestation,
  type NativeEnclaveDriver,
  type GrapheneAttestation,
  type GrapheneAttestationPolicy,
  type AttestationVerificationResult,
} from "../src/index.js";
import { CustodyAuthError, CustodyWipedError } from "../../custody/dist/index.js";

const testDir = dirname(fileURLToPath(import.meta.url));
const pkgRoot = join(testDir, "..");
const repoRoot = join(pkgRoot, "..", "..");

describe("enclave-module contract (AC-014/015/016/025)", () => {
  describe("native files (AC-015)", () => {
    it("exposes the Android + iOS native sources and the allowBackup=false manifest", () => {
      const required = [
        "packages/enclave-module/expo-module.config.json",
        "packages/enclave-module/android/src/main/AndroidManifest.xml",
        "packages/enclave-module/android/src/main/java/com/armada/enclave/StrongBoxKeyWrap.kt",
        "packages/enclave-module/android/src/main/java/com/armada/enclave/GrapheneAttestation.kt",
        "packages/enclave-module/ios/SEKeyWrap.swift",
        "packages/enclave-module/ios/AppAttestPeer.swift",
      ];
      for (const rel of required) {
        assert.ok(existsSync(join(repoRoot, rel)), `missing native file: ${rel}`);
      }
      const manifest = readFileSync(join(pkgRoot, "android/src/main/AndroidManifest.xml"), "utf8");
      assert.ok(manifest.includes('android:allowBackup="false"'), "manifest must set allowBackup=false (AC-015)");
    });
  });

  describe("wrap/unwrap (AC-015)", () => {
    it("wraps and round-trips a 32-byte secret through the in-memory driver", async () => {
      const driver = makeInMemoryDriver();
      const secret = new Uint8Array(32).fill(7);
      const wrapped = await driver.wrap(secret);
      const unwrapped = await driver.unwrap(wrapped);
      // normalize the driver's output (node:crypto returns a Buffer) to a
      // plain Uint8Array before the strict deep-equal.
      const plain = new Uint8Array(unwrapped);
      assert.deepEqual(plain, secret);
    });
  });

  describe("fail-closed auth (AC-014)", () => {
    it("maps a failing driver to a typed CustodyAuthError", async () => {
      const secret = new Uint8Array(32).fill(7);
      // A driver whose wrap/unwrap throws (auth failure) must surface as a
      // typed custody error, never a raw throw.
      const driver: NativeEnclaveDriver = {
        wrap: async () => { throw new Error("kek-auth-failed"); },
        unwrap: async () => { throw new Error("kek-auth-failed"); },
        destroyKey: async () => {},
        getAttestation: async () => ({
          keyId: "h",
          attested: true,
          deviceLocked: true,
          verifiedBootState: "SELF_SIGNED",
          verifiedBootKeySha256: "k",
          apkDigest: "a",
        }),
      };
      const adapter2 = new EnclaveKeyWrapAdapter(driver);
      try {
        await adapter2.wrap(secret);
        assert.fail("expected CustodyAuthError");
      } catch (err) {
        assert.ok(err instanceof CustodyAuthError, "auth failure must fail closed (AC-014)");
      }
    });
  });

  describe("destroyKey wipe (AC-016)", () => {
    it("a complete destroyKey wipe invalidates subsequent unwraps", async () => {
      const driver = makeInMemoryDriver({ handleId: "test-kek" });
      const adapter = new EnclaveKeyWrapAdapter(driver, "test-kek");
      const secret = new Uint8Array(32).fill(7);
      const wrapped = await adapter.wrap(secret);
      await adapter.destroyKey("test-kek");
      try {
        await adapter.unwrap(wrapped);
        assert.fail("expected CustodyWipedError");
      } catch (err) {
        assert.ok(err instanceof CustodyWipedError, "subsequent unwrap must throw (AC-016)");
      }
    });
  });

  describe("GrapheneOS attestation verifier (AC-025)", () => {
    const policy: GrapheneAttestationPolicy = {
      verifiedBootKeySha256: "sha256-verified-boot-key",
      apkDigest: "sha256-apk-digest",
    };
    it("reports PASS when the attestation matches the pinned policy", () => {
      const att: GrapheneAttestation = {
        keyId: "graphene-m2",
        attested: true,
        deviceLocked: true,
        verifiedBootState: "SELF_SIGNED",
        verifiedBootKeySha256: policy.verifiedBootKeySha256,
        apkDigest: policy.apkDigest,
      };
      const result: AttestationVerificationResult = verifyGrapheneAttestation(att, policy);
      assert.ok(result.ok, "matching attestation must pass");
      assert.equal(result.reason, "PASS");
    });
    it("reports FAIL when the attestation is unlocked (not deviceLocked)", () => {
      const att: GrapheneAttestation = {
        keyId: "graphene-m2",
        attested: true,
        deviceLocked: false,
        verifiedBootState: "SELF_SIGNED",
        verifiedBootKeySha256: policy.verifiedBootKeySha256,
        apkDigest: policy.apkDigest,
      };
      const result = verifyGrapheneAttestation(att, policy);
      assert.ok(!result.ok, "an unlocked device must fail (AC-025)");
      assert.equal(result.reason, "FAIL");
    });
    it("reports FAIL when the APK digest is unpinned", () => {
      const att: GrapheneAttestation = {
        keyId: "graphene-m2",
        attested: true,
        deviceLocked: true,
        verifiedBootState: "SELF_SIGNED",
        verifiedBootKeySha256: policy.verifiedBootKeySha256,
        apkDigest: "sha256-other-apk-digest",
      };
      const result = verifyGrapheneAttestation(att, policy);
      assert.ok(!result.ok, "an unpinned APK digest must fail (AC-025)");
    });
    it("reports FAIL when verifiedBootState is not SELF_SIGNED", () => {
      const att: GrapheneAttestation = {
        keyId: "graphene-m2",
        attested: true,
        deviceLocked: true,
        verifiedBootState: "COMPOSITE",
        verifiedBootKeySha256: policy.verifiedBootKeySha256,
        apkDigest: policy.apkDigest,
      };
      const result = verifyGrapheneAttestation(att, policy);
      assert.ok(!result.ok, "a non-SELF_SIGNED verified boot must fail (AC-025)");
    });
  });
});
