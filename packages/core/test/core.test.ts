import * as assert from "node:assert/strict";
import {
  createCipheriv,
  createHash,
  pbkdf2Sync,
  randomBytes,
} from "node:crypto";
import { describe, it } from "node:test";
import {
  antiPhishChecksumBytes,
  ArtifactIntegrityError,
  assertEntropyFloor,
  BackupError,
  DEFAULT_PBKDF2_ITERATIONS,
  decryptBackup,
  deriveRootSecret,
  deriveWalletId,
  encryptBackup,
  formatChecksumDisplay,
  InMemorySqlExecutor,
  NamespacedStorageAdapter,
  PBKDF2_ITERATIONS_MAX,
  VerifiedArtifactSource,
  type ArtifactKind,
  type ArtifactManifest,
  type ArtifactSource,
  type BackupBlob,
  type SqlExecutor,
  type SqlRunResult,
  type StorageNamespace,
} from "../src/index.js";

// --- storage: NamespacedStorageAdapter (AC-007) -----------------------------

describe("@armada-client/core storage: NamespacedStorageAdapter", () => {
  const namespaceA: StorageNamespace = {
    schemaVersion: 1,
    chainId: 31337,
    poolAddress: "0x5f3324b47b3CFf937BB67C30B362898E193e5216",
    deployBlock: 100,
  };
  const namespaceB: StorageNamespace = { ...namespaceA, chainId: 11155111, deployBlock: 11588108 };

  it("chain-id mismatch resets ONLY chain-derived state, preserving custody/identity records", async () => {
    const sql = new InMemorySqlExecutor();
    const adapter = await NamespacedStorageAdapter.open(sql, namespaceA);

    await adapter.put("custody:wallet-1", Uint8Array.of(1, 2, 3));
    await adapter.put("identity:did", Uint8Array.of(9, 9));
    await adapter.put("merkle:root", Uint8Array.of(4, 5));
    await adapter.put("scan:cursor", Uint8Array.of(6));
    await adapter.put("txo:0xabc", Uint8Array.of(7));

    const reopened = await NamespacedStorageAdapter.open(sql, namespaceB);

    assert.deepEqual(await reopened.get("custody:wallet-1"), Uint8Array.of(1, 2, 3));
    assert.deepEqual(await reopened.get("identity:did"), Uint8Array.of(9, 9));
    assert.equal(await reopened.get("merkle:root"), undefined);
    assert.equal(await reopened.get("scan:cursor"), undefined);
    assert.equal(await reopened.get("txo:0xabc"), undefined);
  });

  it("reopening with the SAME namespace does not reset chain-derived state", async () => {
    const sql = new InMemorySqlExecutor();
    const adapter = await NamespacedStorageAdapter.open(sql, namespaceA);
    await adapter.put("merkle:root", Uint8Array.of(4, 5));

    const reopened = await NamespacedStorageAdapter.open(sql, { ...namespaceA });

    assert.deepEqual(await reopened.get("merkle:root"), Uint8Array.of(4, 5));
  });

  it("get/put/del round-trip", async () => {
    const sql = new InMemorySqlExecutor();
    const adapter = await NamespacedStorageAdapter.open(sql, namespaceA);
    assert.equal(await adapter.get("k"), undefined);
    await adapter.put("k", Uint8Array.of(42));
    assert.deepEqual(await adapter.get("k"), Uint8Array.of(42));
    await adapter.del("k");
    assert.equal(await adapter.get("k"), undefined);
  });

  it("batch applies every op or none: a mid-batch failure leaves prior state untouched", async () => {
    const sql = new InMemorySqlExecutor();
    const adapter = await NamespacedStorageAdapter.open(sql, namespaceA);
    await adapter.put("custody:existing", Uint8Array.of(1));

    // Fault-injecting wrapper over the real SqlExecutor port: after letting
    // the schema/meta setup and the first write through, it fails the next
    // write, exercising the real withTransactionAsync rollback path on the
    // real in-memory engine rather than mocking any internal of the adapter.
    let writesLeft = 1;
    const flaky: SqlExecutor = {
      runAsync: (sqlText: string, params?: readonly unknown[]): Promise<SqlRunResult> => {
        if (/^INSERT OR REPLACE INTO kv/.test(sqlText.trim())) {
          if (writesLeft <= 0) throw new Error("injected write failure");
          writesLeft--;
        }
        return sql.runAsync(sqlText, params);
      },
      getFirstAsync: (sqlText, params) => sql.getFirstAsync(sqlText, params),
      getAllAsync: (sqlText, params) => sql.getAllAsync(sqlText, params),
      withTransactionAsync: (fn) => sql.withTransactionAsync(fn),
    };
    const flakyAdapter = await NamespacedStorageAdapter.open(flaky, namespaceA);

    await assert.rejects(
      () =>
        flakyAdapter.batch([
          { kind: "put", key: "custody:new", value: Uint8Array.of(2) },
          { kind: "put", key: "custody:new-2", value: Uint8Array.of(3) },
        ]),
      /injected write failure/,
    );

    assert.equal(await adapter.get("custody:new"), undefined);
    assert.equal(await adapter.get("custody:new-2"), undefined);
    assert.deepEqual(await adapter.get("custody:existing"), Uint8Array.of(1));
  });
});

// --- prover: VerifiedArtifactSource (AC-028) --------------------------------

describe("@armada-client/core prover: VerifiedArtifactSource", () => {
  function sha256Hex(bytes: Uint8Array): string {
    return createHash("sha256").update(bytes).digest("hex");
  }

  function fixedSource(bytesByKind: Record<ArtifactKind, Uint8Array>): ArtifactSource {
    return {
      fetch: async (_circuit: string, kind: ArtifactKind) => bytesByKind[kind],
    };
  }

  it("returns bytes whose SHA-256 matches the manifest", async () => {
    const wasm = Uint8Array.of(1, 2, 3, 4);
    const digest = sha256Hex(wasm);
    const manifest: ArtifactManifest = {
      circuits: {
        join: {
          wasm: { path: "join.wasm", sha256: digest },
          zkey: { path: "join.zkey", sha256: digest },
          vkey: { path: "join.vkey", sha256: digest },
        },
      },
    };
    const source = new VerifiedArtifactSource(
      fixedSource({ wasm, zkey: wasm, vkey: wasm }),
      manifest,
    );
    assert.deepEqual(await source.fetch("join", "wasm"), wasm);
  });

  it("throws ArtifactIntegrityError('missing-entry') when the manifest has no entry for the circuit", async () => {
    const manifest: ArtifactManifest = { circuits: {} };
    const source = new VerifiedArtifactSource(
      fixedSource({
        wasm: Uint8Array.of(1),
        zkey: Uint8Array.of(1),
        vkey: Uint8Array.of(1),
      }),
      manifest,
    );
    await assert.rejects(() => source.fetch("join", "wasm"), (err: unknown) => {
      assert.ok(err instanceof ArtifactIntegrityError);
      assert.equal(err.reason, "missing-entry");
      return true;
    });
  });

  it("throws ArtifactIntegrityError('digest-mismatch') on a single tampered bit", async () => {
    const original = Uint8Array.of(1, 2, 3, 4);
    const digest = sha256Hex(original);
    const manifest: ArtifactManifest = {
      circuits: { join: { wasm: { path: "join.wasm", sha256: digest }, zkey: { path: "", sha256: digest }, vkey: { path: "", sha256: digest } } },
    };
    const tampered = Uint8Array.from(original);
    tampered[0] ^= 0b0000_0001; // flip exactly one bit
    const source = new VerifiedArtifactSource(fixedSource({ wasm: tampered, zkey: tampered, vkey: tampered }), manifest);
    await assert.rejects(() => source.fetch("join", "wasm"), (err: unknown) => {
      assert.ok(err instanceof ArtifactIntegrityError);
      assert.equal(err.reason, "digest-mismatch");
      return true;
    });
  });
});
// --- crypto: armada-interface-compatible backup (AC-019, AC-020) -----------

describe("@armada-client/core crypto/backup: HKDF key derivation", () => {
  it("deriveRootSecret derives a deterministic 32-byte secret from a 65-byte signature", () => {
    const sig = randomBytes(65);
    const a = deriveRootSecret(sig);
    const b = deriveRootSecret(sig);
    assert.equal(a.length, 32);
    assert.deepEqual(a, b);
  });

  it("deriveRootSecret rejects a signature that is not exactly 65 bytes", () => {
    assert.throws(() => deriveRootSecret(randomBytes(64)), BackupError);
    assert.throws(() => deriveRootSecret(randomBytes(66)), BackupError);
  });

  it("deriveWalletId derives a deterministic 16-byte (32 hex char) id via HKDF-Expand", () => {
    const rootSecret = deriveRootSecret(randomBytes(65));
    const id = deriveWalletId(rootSecret);
    assert.equal(id.length, 32);
    assert.match(id, /^[0-9a-f]{32}$/);
    assert.equal(deriveWalletId(rootSecret), id);
  });

  it("antiPhishChecksumBytes + formatChecksumDisplay produce 'xxxx xxxx xxxx'", () => {
    const rootSecret = deriveRootSecret(randomBytes(65));
    const checksum = antiPhishChecksumBytes(rootSecret);
    assert.equal(checksum.length, 6);
    const display = formatChecksumDisplay(checksum);
    assert.match(display, /^[0-9a-f]{4} [0-9a-f]{4} [0-9a-f]{4}$/);
  });

  it("assertEntropyFloor rejects secrets below 2^64 keyspace and accepts >= 8 bytes", () => {
    assert.throws(() => assertEntropyFloor(randomBytes(7)), BackupError);
    assert.doesNotThrow(() => assertEntropyFloor(randomBytes(8)));
    assert.doesNotThrow(() => assertEntropyFloor(randomBytes(32)));
  });
});

describe("@armada-client/core crypto/backup: encrypted envelope", () => {
  const passphrase = "correct horse battery staple";

  it("encryptBackup/decryptBackup round-trips an armada-backup-v2 payload", () => {
    const payload = { rootSecret: randomBytes(32), creationBlock: 11588108n };
    const blob = encryptBackup(payload, passphrase, { iterations: 1000 });
    assert.equal(blob.version, "armada-backup-v2");
    assert.equal(blob.nonce.length, 12);
    assert.equal(blob.tag.length, 16);

    const decrypted = decryptBackup(blob, passphrase);
    assert.deepEqual(decrypted.rootSecret, new Uint8Array(payload.rootSecret));
    assert.equal(decrypted.creationBlock, payload.creationBlock);
  });

  it("encryptBackup defaults to 600_000 PBKDF2 iterations", () => {
    const payload = { rootSecret: randomBytes(32), creationBlock: 0n };
    const blob = encryptBackup(payload, passphrase);
    assert.equal(blob.iterations, DEFAULT_PBKDF2_ITERATIONS);
    assert.equal(DEFAULT_PBKDF2_ITERATIONS, 600_000);
  });

  // Provenance: the armada-backup-v1 wire shape is documented in this
  // package's crypto/backup.ts doc comments (32-byte payload, no
  // creationBlock field) — not reverse-engineered. Built by hand here with
  // the same PBKDF2/AES-256-GCM primitives `encryptBackup` uses, since
  // `encryptBackup` itself only ever produces the current v2 format.
  it("decryptBackup reads a legacy armada-backup-v1 32-byte payload read-only, creationBlock=0n", () => {
    const rootSecret = randomBytes(32);
    const iterations = 1000;
    const salt = randomBytes(16);
    const nonce = randomBytes(12);
    const key = pbkdf2Sync(passphrase, salt, iterations, 32, "sha256");
    const cipher = createCipheriv("aes-256-gcm", key, nonce);
    const ciphertext = Buffer.concat([cipher.update(rootSecret), cipher.final()]);
    const tag = cipher.getAuthTag();
    const blob: BackupBlob = {
      version: "armada-backup-v1",
      salt: new Uint8Array(salt),
      iterations,
      nonce: new Uint8Array(nonce),
      ciphertext: new Uint8Array(ciphertext),
      tag: new Uint8Array(tag),
    };

    const decrypted = decryptBackup(blob, passphrase);
    assert.deepEqual(decrypted.rootSecret, new Uint8Array(rootSecret));
    assert.equal(decrypted.creationBlock, 0n);
  });

  it("decryptBackup fails closed on a wrong passphrase", () => {
    const payload = { rootSecret: randomBytes(32), creationBlock: 5n };
    const blob = encryptBackup(payload, passphrase, { iterations: 1000 });
    assert.throws(() => decryptBackup(blob, "wrong passphrase"), BackupError);
  });

  it("decryptBackup fails closed on a single tampered ciphertext bit", () => {
    const payload = { rootSecret: randomBytes(32), creationBlock: 5n };
    const blob = encryptBackup(payload, passphrase, { iterations: 1000 });
    const tamperedCiphertext = Uint8Array.from(blob.ciphertext);
    tamperedCiphertext[0] ^= 0b0000_0001;
    assert.throws(
      () => decryptBackup({ ...blob, ciphertext: tamperedCiphertext }, passphrase),
      BackupError,
    );
  });

  it("decryptBackup fails closed on a single tampered auth-tag bit", () => {
    const payload = { rootSecret: randomBytes(32), creationBlock: 5n };
    const blob = encryptBackup(payload, passphrase, { iterations: 1000 });
    const tamperedTag = Uint8Array.from(blob.tag);
    tamperedTag[0] ^= 0b0000_0001;
    assert.throws(() => decryptBackup({ ...blob, tag: tamperedTag }, passphrase), BackupError);
  });

  it("encryptBackup rejects an iteration count above PBKDF2_ITERATIONS_MAX", () => {
    const payload = { rootSecret: randomBytes(32), creationBlock: 0n };
    assert.throws(
      () => encryptBackup(payload, passphrase, { iterations: PBKDF2_ITERATIONS_MAX + 1 }),
      BackupError,
    );
  });

  it("decryptBackup rejects a blob whose iteration count exceeds PBKDF2_ITERATIONS_MAX", () => {
    const payload = { rootSecret: randomBytes(32), creationBlock: 0n };
    const blob = encryptBackup(payload, passphrase, { iterations: 1000 });
    const tamperedBlob = { ...blob, iterations: PBKDF2_ITERATIONS_MAX + 1 };
    assert.throws(() => decryptBackup(tamperedBlob, passphrase), BackupError);
  });
});
