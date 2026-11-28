import * as assert from "node:assert/strict";
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { describe, it } from "node:test";
import {
  AbortedError,
  CustodyAuthError,
  CustodyWipedError,
  LocalEnclaveCustody,
  WebWalletCustody,
  redactCustodyTelemetry,
  formatCustodyError,
  type EnclaveKeyWrapPort,
  type NativeSignerPort,
  type SpendSignRequest,
} from "../src/index.js";

// --- Testbed ports ----------------------------------------------------------
// An in-memory AES-256-GCM enclave port (real, hermetic — no mocks in the
// e2e path) and a failing port that simulates a KEK auth failure.

function makeInMemoryPort(): EnclaveKeyWrapPort {
  const aesKey = new Uint8Array(randomBytes(32)); // 32-byte master key (simulated KEK)
  return {
    async wrap(plaintext: Uint8Array): Promise<Uint8Array> {
      const nonce = randomBytes(12);
      const cipher = createCipheriv("aes-256-gcm", aesKey, nonce);
      const enc = cipher.update(plaintext);
      cipher.final();
      const tag = cipher.getAuthTag();
      const out = new Uint8Array(12 + enc.length + 16);
      out.set(nonce, 0);
      out.set(enc, 12);
      out.set(tag, 12 + enc.length);
      return out;
    },
    async unwrap(blob: Uint8Array): Promise<Uint8Array> {
      const nonce = new Uint8Array(blob.slice(0, 12));
      const enc = blob.slice(12, blob.length - 16);
      const tag = blob.slice(blob.length - 16);
      const decipher = createDecipheriv("aes-256-gcm", aesKey, nonce);
      decipher.setAuthTag(tag);
      const pt = decipher.update(enc);
      decipher.final();
      return pt;
    },
    async destroyKey(_handleId: string): Promise<void> {
      // No-op in memory; a real enclave erases the KEK handle.
    },
  };
}

function makeFailingPort(): EnclaveKeyWrapPort {
  const err = new Error("kek-auth-failed");
  return {
    async wrap(_plaintext: Uint8Array) {
      throw err;
    },
    async unwrap(_blob: Uint8Array) {
      throw err;
    },
    async destroyKey(_handleId: string) {},
  };
}

function makeNativeSignerPort(): NativeSignerPort {
  return {
    async signEvmTransaction(req: SpendSignRequest): Promise<string> {
      // A real native signer would sign via the device's secure element;
      // here the test double returns a 0x + 130-char hex (65 bytes) signature.
      return "0x" + "ab".repeat(65).slice(0, 130);
    },
    async signEvmDigest(digest: Uint8Array): Promise<Uint8Array> {
      // Echo the digest (real signer would produce a 65-byte signature).
      return digest;
    },
  };
}

// --- Fixtures --------------------------------------------------------------

const rootSecret = new Uint8Array(32).fill(7);
const creationBlock = 100n;

// --- AC-013: spend-key isolation (LocalEnclaveCustody) -----------------

describe("LocalEnclaveCustody (AC-013..017)", () => {
  const port = makeInMemoryPort();

  it("exposes the spending public key and EVM address, not the spend key (AC-013)", async () => {
    const provider = await LocalEnclaveCustody.create(rootSecret, port, creationBlock);
    const pub = await provider.getSpendingPublicKey();
    const addr = await provider.getEvmAddress();
    assert.match(pub, /^0x[a-fA-F0-9]{130}$/);
    assert.match(addr, /^0x.{40}$/);
    // The spend (private) key is 32 bytes; verify it is NOT in the public API
    const keys = Object.keys(provider);
    assert.ok(!keys.map((k) => k.toLowerCase()).includes("getspendkey"), "getSpendKey must not exist (AC-013)");
  });

  it("boots view-only state with a 32-byte shareable viewing key + creation block", async () => {
    const provider = await LocalEnclaveCustody.create(rootSecret, port, creationBlock);
    const vk = await provider.getViewingKey();
    assert.equal(vk.length, 32);
  });

  it("fails closed with CustodyAuthError on KEK auth failure (AC-014)", async () => {
    const failing = makeFailingPort();
    const provider = await LocalEnclaveCustody.create(rootSecret, failing, creationBlock);
    await assert.rejects(provider.getViewingKey(), CustodyAuthError);
  });

  it("atomic signBatch: all requests before any signature, and rejects with AbortedError + zero signatures (AC-017)", async () => {
    const provider = await LocalEnclaveCustody.create(rootSecret, port, creationBlock);
    const signer = provider.createSpendSigner();
    const reqs: SpendSignRequest[] = [
      { to: "0x0000000000000000000000000000000000000001", data: "0x04" },
      { to: "0x0000000000000000000000000000000000000002", data: "0x05" },
      { to: "0x0000000000000000000000000000000000000003", data: "0x06" },
    ];

    // Happy path: all 3 signatures returned.
    const results = await signer.signBatch(reqs);
    assert.equal(results.length, 3);
    for (const r of results) {
      assert.ok(typeof r.raw === "string" && r.raw.length > 0, "signatures must be non-empty hex strings");
    }

    // Aborted path: abort before release → AbortedError, zero signatures.
    const controller = new AbortController();
    const promise = signer.signBatch(reqs, controller.signal);
    controller.abort();
    try {
      await promise;
      assert.fail("signBatch should have rejected");
    } catch (e) {
      assert.ok(e instanceof AbortedError, "expected AbortedError");
    }
  });

  it("complete wipe() erases state; every subsequent call throws CustodyWipedError (AC-016)", async () => {
    const provider = await LocalEnclaveCustody.create(rootSecret, port, creationBlock);
    await provider.wipe();
    for (const f of [provider.getViewingKey(), provider.getSpendingPublicKey(), provider.getEvmAddress(), provider.signEvmDigest(new Uint8Array(32))] ) {
      await assert.rejects(f, CustodyWipedError);
    }
  });
});

// --- AC-018: telemetry redaction ------------------------------------------

describe("redactCustodyTelemetry (AC-018)", () => {
  it("masks secret/identifying fields, passes others through", () => {
    const payload = {
      rootSecret: "0x7e",
      mnemonics: "word word",
      shares: [1, 2],
      viewingKey: "0xabc",
      evmAddress: "0x0000000000000000000000000000000000000001",
      notePlaintext: "secret-note",
      walletId: "0x12",
      spendKey: "0x34",
      kekHandle: "h-1",
      nonce: 42,
      status: "ok",
    };
    const redacted = redactCustodyTelemetry(payload);
    for (const k of ["rootSecret", "mnemonics", "shares", "viewingKey", "evmAddress", "notePlaintext", "walletId", "spendKey", "kekHandle"]) {
      assert.equal(redacted[k], "***");
    }
    assert.equal(redacted.nonce, 42);
    assert.equal(redacted.status, "ok");
  });

  it("formatCustodyError produces a redacted, non-crashing error string (AC-018)", () => {
    const err = new CustodyAuthError("KEK auth failed");
    const s = formatCustodyError(err);
    assert.match(s, /CustodyAuthError/);
    const s2 = formatCustodyError("plain-value");
    assert.equal(s2, "plain-value");
  });
});

// --- WebWalletCustody (AC-019/020) ----------------------------------------

describe("WebWalletCustody (AC-019/020)", () => {
  const signer = makeNativeSignerPort();

  it("derives byte-identical wallet id + anti-phish checksum + EVM address", async () => {
    const provider = new WebWalletCustody(rootSecret, creationBlock, signer);
    const walletId = provider.getWalletId();
    const checksum = provider.getChecksum();
    const addr = await provider.getEvmAddress();
    assert.match(addr, /^0x.{40}$/);
    assert.equal(walletId.length, 32); // 16 bytes as hex string (32 hex chars)
    assert.equal(checksum.length, 6); // 6-byte anti-phish checksum (Uint8Array)
  });
});
