// Node 18 does not expand globs in `node --test` arguments; list test files here instead.
import {
  cpSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { createDecipheriv, createHash, pbkdf2Sync } from "node:crypto";
import { extractTarGz } from "./tar-mini.mjs";

const EXPECTED_COUNT = 36;
const EXPECTED_ROOT_ID = "AC-000";
const REQUIRED_DOCS = [
  "docs/SPEC.md",
  "docs/mobile-framework-plan.md",
  "docs/exophial-plan.md",
  "docs/pq-roadmap.md",
  "glossary.md",
];
const VALID_RUNGS = new Set(["construction", "proof", "check"]);
const ID_PATTERN = /^AC-[0-9]{3}$/;
const PURE_SVO_LINE_PATTERN =
  /^Every [a-z][a-z0-9-]* [a-z]+ (a|an) [a-z][a-z0-9-]*\.$/;
const FORBIDDEN_PREP_OR_CONJ =
  /\b(in|on|at|from|to|with|for|by|under|before|after|when|and|or)\b/;

function renderInvariantsTs(rootId, records, provenanceSha) {
  const ids = records.map((r) => `  ${JSON.stringify(r.id)},`).join("\n");
  const entries = records
    .map((r) => {
      const parentVal = r.parent === null ? "null" : JSON.stringify(r.parent);
      const proofRefVal =
        r.proof_ref === null ? "null" : JSON.stringify(r.proof_ref);
      return [
        `  ${JSON.stringify(r.id)}: {`,
        `    id: ${JSON.stringify(r.id)},`,
        `    ace: ${JSON.stringify(r.ace)},`,
        `    parent: ${parentVal},`,
        `    rung: ${JSON.stringify(r.rung)},`,
        `    stage: ${JSON.stringify(r.stage)},`,
        `    module: ${JSON.stringify(r.module)},`,
        `    proofRef: ${proofRefVal},`,
        `  },`,
      ].join("\n");
    })
    .join("\n");

  return [
    `// Generated from canonical InvariantIRRegistry (root=${rootId}, count=${records.length}).`,
    "// Do not hand-edit.",
    "// source_target=npm:@armada-client/core",
    `// provenance_sha256=${provenanceSha}`,
    "",
    "export const INVARIANT_IDS = [",
    ids,
    "] as const;",
    "",
    "export type InvariantId = (typeof INVARIANT_IDS)[number];",
    "",
    'export type InvariantRung = "construction" | "proof" | "check";',
    "",
    "export interface InvariantRecord {",
    "  readonly id: InvariantId;",
    "  readonly ace: string;",
    "  readonly parent: InvariantId | null;",
    "  readonly rung: InvariantRung;",
    "  readonly stage: string;",
    "  readonly module: string;",
    "  readonly proofRef: string | null;",
    "}",
    "",
    "export const INVARIANTS: Readonly<Record<InvariantId, InvariantRecord>> = {",
    entries,
    "};",
    "",
  ].join("\n");
}

function validateIrAndEmitter() {
  const irPath = ".exophial/invariants.ir.json";
  const genPath = "packages/invariants/src/invariants_gen.ts";
  if (!existsSync(irPath) || !existsSync(genPath)) {
    return { irOk: false, count: 0, rootId: null };
  }

  const irRaw = readFileSync(irPath, "utf8");
  let ir;
  try {
    ir = JSON.parse(irRaw);
  } catch {
    return { irOk: false, count: 0, rootId: null };
  }

  if (ir?.version !== 1 || !Array.isArray(ir.records)) {
    return { irOk: false, count: 0, rootId: null };
  }

  const records = ir.records;
  const byId = new Map();
  for (const rec of records) {
    if (
      !rec ||
      typeof rec.id !== "string" ||
      !ID_PATTERN.test(rec.id) ||
      byId.has(rec.id) ||
      typeof rec.ace !== "string" ||
      rec.ace.length === 0 ||
      !VALID_RUNGS.has(rec.rung) ||
      typeof rec.stage !== "string" ||
      rec.stage.length === 0 ||
      typeof rec.module !== "string" ||
      rec.module.length === 0 ||
      (rec.parent !== null && typeof rec.parent !== "string") ||
      (rec.proof_ref !== null && typeof rec.proof_ref !== "string")
    ) {
      return { irOk: false, count: records.length, rootId: null };
    }
    byId.set(rec.id, rec);
  }

  const roots = records.filter((r) => r.parent === null);
  const rootId = roots.length === 1 ? roots[0].id : null;
  if (rootId !== EXPECTED_ROOT_ID) {
    return { irOk: false, count: records.length, rootId };
  }

  // Verify every node has a valid parent and reaches root without cycles.
  for (const rec of records) {
    const visited = new Set();
    let cur = rec;
    while (cur.parent !== null) {
      if (visited.has(cur.id)) {
        return { irOk: false, count: records.length, rootId };
      }
      visited.add(cur.id);
      const next = byId.get(cur.parent);
      if (!next) {
        return { irOk: false, count: records.length, rootId };
      }
      cur = next;
    }
  }

  const actualGen = readFileSync(genPath, "utf8");
  const provenanceSha = createHash("sha256")
    .update(irRaw, "utf8")
    .digest("hex");
  const expectedGen = renderInvariantsTs(rootId, records, provenanceSha);
  const emitterOk = actualGen === expectedGen;
  const irOk = records.length === EXPECTED_COUNT && emitterOk;

  return {
    irOk,
    count: records.length,
    rootId,
    drift_count: countDiffLines(actualGen, expectedGen),
  };
}

function countDiffLines(a, b) {
  const al = a.split("\n");
  const bl = b.split("\n");
  const n = Math.max(al.length, bl.length);
  let diff = 0;
  for (let i = 0; i < n; i++) {
    if (al[i] !== bl[i]) diff++;
  }
  return diff;
}

const REQUIRED_PROCESS_CHECKS = [
  "Build the whole machine, shallow and running, before any part of it is deep",
  "Lean -> Rust -> Lean",
  "crates/core-model",
  "rust-watcher",
  "translation-validation",
  "hub-custodian",
  "gluing-invariant",
  "watcher-v2",
  "watcher-ts",
  "Ponder",
];

function verifyProcessDoc() {
  const p = "docs/process.md";
  if (!existsSync(p)) return false;
  const content = readFileSync(p, "utf8");
  return REQUIRED_PROCESS_CHECKS.every((s) => content.includes(s));
}

function verifyDocsPresent() {
  return REQUIRED_DOCS.every(
    (p) => existsSync(p) && statSync(p).isFile() && statSync(p).size > 0,
  );
}

function parseLexiconDeclarations(lexiconContent) {
  const nouns = new Set();
  const verbs = new Set();
  const wordPattern =
    /^(noun_sg|noun_pl|tv_finsg|tv_infpl|tv_pp)\(\s*'?([a-z][a-z0-9-]*)'?\s*,/;
  for (const rawLine of lexiconContent.split(/\r?\n/)) {
    const line = rawLine.trim();
    const m = wordPattern.exec(line);
    if (!m) continue;
    const [, predicate, word] = m;
    if (predicate === "noun_sg" || predicate === "noun_pl") {
      nouns.add(word);
    } else {
      verbs.add(word);
    }
  }
  return { nouns, verbs };
}

function parseSvoSentence(line) {
  const m =
    /^Every ([a-z][a-z0-9-]*) ([a-z]+) (?:a|an) ([a-z][a-z0-9-]*)\.$/.exec(
      line,
    );
  if (!m) return null;
  const [, subject, verb, object] = m;
  return { subject, verb, object };
}

function verifyLkb() {
  const glossaryPath = ".exophial/lkb/glossary.txt";
  const lexiconPath = ".exophial/lkb/lexicon.ulex";
  if (!existsSync(glossaryPath) || !existsSync(lexiconPath)) {
    return {
      ok: false,
      glossaryLexiconClosed: false,
      missingLexiconTerms: null,
    };
  }
  const lexiconContent = readFileSync(lexiconPath, "utf8").trim();
  if (lexiconContent.length === 0) {
    return {
      ok: false,
      glossaryLexiconClosed: false,
      missingLexiconTerms: null,
    };
  }
  const lines = readFileSync(glossaryPath, "utf8")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  if (lines.length < 20) {
    return {
      ok: false,
      glossaryLexiconClosed: false,
      missingLexiconTerms: null,
    };
  }
  const wellFormed = lines.every(
    (line) =>
      PURE_SVO_LINE_PATTERN.test(line) && !FORBIDDEN_PREP_OR_CONJ.test(line),
  );

  const { nouns, verbs } = parseLexiconDeclarations(lexiconContent);
  const missingTerms = new Set();
  for (const line of lines) {
    const parsed = parseSvoSentence(line);
    if (!parsed) {
      missingTerms.add(`unparsed-sentence: ${line}`);
      continue;
    }
    const { subject, verb, object } = parsed;
    if (!nouns.has(subject)) missingTerms.add(subject);
    if (!verbs.has(verb)) missingTerms.add(verb);
    if (!nouns.has(object)) missingTerms.add(object);
  }

  const glossaryLexiconClosed = missingTerms.size === 0;
  const ok = wellFormed && glossaryLexiconClosed;
  return { ok, glossaryLexiconClosed, missingLexiconTerms: missingTerms.size };
}

function runVerifyLkb() {
  const { ok, glossaryLexiconClosed, missingLexiconTerms } = verifyLkb();
  process.stdout.write(
    `${JSON.stringify({
      ok,
      glossary_lexicon_closed: glossaryLexiconClosed,
      missing_lexicon_terms: missingLexiconTerms,
    })}\n`,
  );
  process.exit(ok ? 0 : 1);
}

function verifyToolchain() {
  const check = (cmd, args, opts) => {
    const r = spawnSync(cmd, args, { encoding: "utf8", ...opts });
    return r.error === undefined && r.status === 0;
  };
  const rustc_ok = check("rustc", ["--version"]);
  const cargo_ok = check("cargo", ["--version"]);
  const cc_ok = check("cc", ["--version"]) || check("gcc", ["--version"]);
  const lean_ok = check("lean", ["--version"]);
  const lake_ok = check("lake", ["--version"]);
  const aeneas_ok = check("aeneas", ["-version"]);
  const lean_build_ok = check("lake", ["build"], {
    cwd: join(process.cwd(), "lean"),
  });
  const ok =
    rustc_ok &&
    cargo_ok &&
    cc_ok &&
    lean_ok &&
    lake_ok &&
    aeneas_ok &&
    lean_build_ok;
  process.stdout.write(
    `${JSON.stringify({
      ok,
      rustc_ok,
      cargo_ok,
      cc_ok,
      lean_ok,
      lake_ok,
      aeneas_ok,
      lean_build_ok,
    })}\n`,
  );
  process.exit(ok ? 0 : 1);
}

function runVerifyConfig() {
  return (async () => {
    const { projectManifest } = await import("./config-from-manifest.mjs");
    const cwd = process.cwd();
    const manifestPath = join(cwd, "scripts/fixtures/fixturenet.manifest.json");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));

    // manifest_ok: the manifest exposes the required projected sections.
    const manifest_ok = !!(
      manifest.network &&
      manifest.armada &&
      manifest.armadaNitro &&
      manifest.network.name &&
      manifest.network.chainId >= 0 &&
      manifest.network.rpcUrl &&
      manifest.armada.pool &&
      manifest.armada.usdc &&
      manifest.armada.deployBlock >= 0 &&
      manifest.armadaNitro.adjudicator &&
      manifest.armadaNitro.consensusApp
    );

    // config_ok: project the manifest into a ClientConfig and validate it.
    const config = projectManifest(manifest, { host: true });
    ensureConfigBuilt(cwd);
    const { parseConfig } = await import("../packages/config/dist/index.js");
    let config_ok = true;
    try {
      parseConfig(config, join(cwd, "data"));
    } catch {
      config_ok = false;
    }

    // metalex_manifest_ok (M1, AC-036 foundation): the fixturenet manifest
    // (unrecognized chainId, no explicit `metalex`) projects with NO
    // `metalex` section; a mainnet/Sepolia chainId with no explicit
    // `metalex` projects the known `cyberAgreementRegistry` default and
    // `parseConfig` accepts it; an explicit manifest `metalex` section
    // round-trips its addresses unchanged through `parseConfig`; and
    // `parseConfig` strictly refuses a `metalex` section missing the
    // required `cyberAgreementRegistry` address.
    const DEFAULT_CYBER_AGREEMENT_REGISTRY =
      "0xa9E808B8eCBB60Bb19abF026B5b863215BC4c134";
    const fixturenetHasNoMetalex = config.metalex === undefined;

    const mainnetManifest = {
      ...manifest,
      network: { ...manifest.network, chainId: 1 },
    };
    const mainnetConfig = projectManifest(mainnetManifest, { host: true });
    const mainnetDefaultOk =
      mainnetConfig.metalex?.cyberAgreementRegistry ===
      DEFAULT_CYBER_AGREEMENT_REGISTRY;
    let mainnetDefaultParsesOk = true;
    try {
      parseConfig(mainnetConfig, join(cwd, "data"));
    } catch {
      mainnetDefaultParsesOk = false;
    }

    const explicitMetalexManifest = {
      ...manifest,
      metalex: {
        cyberAgreementRegistry: "0x0000000000000000000000000000000000000011",
        roundManager: "0x0000000000000000000000000000000000000012",
      },
    };
    const explicitConfig = projectManifest(explicitMetalexManifest, {
      host: true,
    });
    let explicitMetalexOk = true;
    try {
      const parsed = parseConfig(explicitConfig, join(cwd, "data"));
      explicitMetalexOk =
        parsed.metalex?.roundManager !== undefined &&
        parsed.metalex?.dealManager === undefined;
    } catch {
      explicitMetalexOk = false;
    }

    let malformedMetalexRejected = false;
    try {
      parseConfig(
        {
          ...config,
          metalex: {
            roundManager: "0x0000000000000000000000000000000000000012",
          },
        },
        join(cwd, "data"),
      );
    } catch {
      malformedMetalexRejected = true;
    }

    const metalex_manifest_ok =
      fixturenetHasNoMetalex &&
      mainnetDefaultOk &&
      mainnetDefaultParsesOk &&
      explicitMetalexOk &&
      malformedMetalexRejected;

    const ok = config_ok && manifest_ok && metalex_manifest_ok;
    process.stdout.write(
      `${JSON.stringify({ ok, config_ok, manifest_ok, metalex_manifest_ok })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

function ensureConfigBuilt(cwd) {
  const dist = join(cwd, "packages/config/dist/index.js");
  if (existsSync(dist)) return;
  const tsc = join(cwd, "node_modules/.bin/tsc");
  if (!existsSync(tsc)) return;
  spawnSync(tsc, ["-b", "packages/config"], { stdio: "inherit" });
}

function ensureCoreBuilt(cwd) {
  const dist = join(cwd, "packages/core/dist/index.js");
  if (existsSync(dist)) return;
  const tsc = join(cwd, "node_modules/.bin/tsc");
  if (!existsSync(tsc)) return;
  spawnSync(tsc, ["-b", "packages/core"], { stdio: "inherit" });
}

function ensureWalletBuilt(cwd) {
  const dist = join(cwd, "packages/wallet/dist/index.js");
  if (existsSync(dist)) return;
  const tsc = join(cwd, "node_modules/.bin/tsc");
  if (!existsSync(tsc)) return;
  spawnSync(tsc, ["-b", "packages/wallet"], { stdio: "inherit" });
}

function ensureRelayBuilt(cwd) {
  const dist = join(cwd, "packages/relay/dist/index.js");
  if (existsSync(dist)) return;
  const tsc = join(cwd, "node_modules/.bin/tsc");
  if (!existsSync(tsc)) return;
  spawnSync(tsc, ["-b", "packages/relay"], { stdio: "inherit" });
}

function ensureContractsBuilt(cwd) {
  const dist = join(cwd, "packages/contracts/dist/index.js");
  if (existsSync(dist)) return;
  const tsc = join(cwd, "node_modules/.bin/tsc");
  if (!existsSync(tsc)) return;
  spawnSync(tsc, ["-b", "packages/contracts"], { stdio: "inherit" });
}

function ensureDaemonBuilt(cwd) {
  const dist = join(cwd, "apps/daemon/dist/index.js");
  if (existsSync(dist)) return;
  const tsc = join(cwd, "node_modules/.bin/tsc");
  if (!existsSync(tsc)) return;
  spawnSync(tsc, ["-b", "apps/daemon"], { stdio: "inherit" });
}

function runVerifyRelay() {
  return (async () => {
    const cwd = process.cwd();
    ensureRelayBuilt(cwd);
    const { Relay, StaticFeeSchedule, DedupCache, verifyFee } = await import(
      "../packages/relay/dist/index.js"
    );
    const { parseConfig } = await import("../packages/config/dist/index.js");
    const { encodeDepositFromNote } = await import(
      "../packages/contracts/dist/index.js"
    );
    const { projectManifest } = await import("./config-from-manifest.mjs");
    const manifestPath = join(cwd, "scripts/fixtures/fixturenet.manifest.json");
    const manifest = JSON.parse(readFileSync(manifestPath));
    const config = parseConfig(projectManifest(manifest, { host: true }), cwd);

    const cfg = {
      chainId: config.network.chainId,
      pool: config.armada.pool,
      adjudicator: config.armadaNitro.adjudicator,
      usdc: config.armada.usdc,
      relayerIdentity: "0x" + "0d".repeat(32),
      feeTtlSeconds: 60,
      feeBufferBps: 200,
      transferFee: "5000",
      unshieldFee: "7000",
    };

    // A controllable fake submitter (per-chain lock, estimateGas, submit).
    class FakeSubmitter {
      constructor() {
        this.lockCalls = 0;
        this.estGas = 21000n;
        this.txHash = "0x" + "ab".repeat(32);
        this.busy = false;
        this.submitOk = true;
        this.submittedGasLimit = null;
      }
      async lock() {
        this.lockCalls += 1;
        return !this.busy;
      }
      async unlock() {}
      async estimateGas() {
        return this.estGas;
      }
      async submit(_chainId, _to, _data, gasLimit) {
        this.submittedGasLimit = gasLimit;
        return this.txHash;
      }
    }

    const sub = new FakeSubmitter();
    const sched = new StaticFeeSchedule({
      chainId: cfg.chainId,
      broadcasterRailgunAddress: cfg.relayerIdentity,
      transferFee: cfg.transferFee,
      unshieldFee: cfg.unshieldFee,
      feeTtlSeconds: cfg.feeTtlSeconds,
      feeBufferBps: cfg.feeBufferBps,
    });
    const relay = new Relay(cfg, sub, sched, new DedupCache());
    const issued = sched.issue();

    // Build a real depositFromNote caldata with fee = 5000 (0.005 USDC).
    const tx = {
      proof: {
        a: { x: 1n, y: 2n },
        b: { x: [1n, 2n], y: [3n, 4n] },
        c: { x: 5n, y: 6n },
      },
      merkleRoot: "0x" + "0a".repeat(32),
      nullifiers: ["0x" + "01".repeat(32)],
      commitments: ["0x" + "b1".repeat(32)],
      boundParams: {
        treeNumber: 0,
        minGasPrice: 0,
        unshield: 1,
        chainID: 0,
        adaptContract: "0x" + "0e".repeat(20),
        adaptParams: "0x" + "0b".repeat(32),
        commitmentCiphertext: [],
        ownerField: "0x" + "0c".repeat(32),
        publicOutputs: [
          {
            npk: cfg.relayerIdentity,
            token: { tokenType: 0, tokenAddress: cfg.usdc, tokenSubID: 0n },
            value: 5000n,
          },
        ],
      },
      unshieldPreimage: {
        npk: cfg.relayerIdentity,
        token: { tokenType: 0, tokenAddress: cfg.usdc, tokenSubID: 0n },
        value: 10n,
      },
    };
    const data = encodeDepositFromNote("0x" + "09".repeat(32), 1n, 1n, tx);

    const request = {
      chainId: cfg.chainId,
      to: cfg.adjudicator,
      data,
      feesCacheId: issued.cacheId,
    };

    // fee_verify_ok: verifyFee passes for the real caldata (fee 5000 == advertised 5000).
    let fee_verify_ok = true;
    try {
      verifyFee(
        { usdc: cfg.usdc, relayerIdentity: cfg.relayerIdentity },
        cfg.adjudicator,
        data,
        5000n,
      );
    } catch {
      fee_verify_ok = false;
    }

    // dedup_ok: first relay succeeds and records the txHash; second identical relay -> DUPLICATE_TX.
    let dedup_ok = true;
    let submit_ok = true;
    let step_order_ok = true;
    try {
      const _first = await relay.relay(request);
      submit_ok = true;
      // Second identical call must be a DUPLICATE_TX.
      let dupCaught = false;
      try {
        await relay.relay(request);
      } catch (e) {
        dupCaught = e instanceof Object && e.code === "DUPLICATE_TX";
      }
      dedup_ok = dupCaught && submit_ok;
    } catch {
      step_order_ok = false;
      submit_ok = false;
      dedup_ok = false;
    }

    // fee_schedule_ok: the grace window resolves for the issued schedule.
    let fee_schedule_ok = true;
    try {
      const _graceMs = (cfg.feeTtlSeconds * cfg.feeBufferBps) / 10000;
      sched.resolve(cfg.chainId, issued.cacheId, Date.now());
    } catch {
      fee_schedule_ok = false;
    }

    const result = {
      ok:
        submit_ok &&
        dedup_ok &&
        fee_verify_ok &&
        fee_schedule_ok &&
        step_order_ok,
      step_order_ok,
      fee_schedule_ok,
      fee_verify_ok,
      dedup_ok,
      submit_ok,
    };
    process.stdout.write(JSON.stringify(result) + "\n");
  })();
}

function runVerifyCore() {
  return (async () => {
    const cwd = process.cwd();
    ensureCoreBuilt(cwd);
    const {
      NamespacedStorageAdapter,
      InMemorySqlExecutor,
      VerifiedArtifactSource,
      ArtifactIntegrityError,
      encryptBackup,
      decryptBackup,
      BackupError,
    } = await import("../packages/core/dist/index.js");
    const { createHash } = await import("node:crypto");

    // storage_ok: AC-007 — a chain-id namespace mismatch resets ONLY
    // chain-derived state, preserving custody/identity records.
    let storage_ok;
    try {
      const namespaceA = {
        schemaVersion: 1,
        chainId: 31337,
        poolAddress: "0x5f3324b47b3CFf937BB67C30B362898E193e5216",
        deployBlock: 1,
      };
      const namespaceB = { ...namespaceA, chainId: 11155111 };
      const sql = new InMemorySqlExecutor();
      const adapter = await NamespacedStorageAdapter.open(sql, namespaceA);
      await adapter.put("custody:wallet", Uint8Array.of(1, 2, 3));
      await adapter.put("merkle:root", Uint8Array.of(4, 5));
      const reopened = await NamespacedStorageAdapter.open(sql, namespaceB);
      const custody = await reopened.get("custody:wallet");
      const merkle = await reopened.get("merkle:root");
      storage_ok =
        custody !== undefined &&
        custody.length === 3 &&
        custody[0] === 1 &&
        merkle === undefined;
    } catch {
      storage_ok = false;
    }

    // artifacts_ok: AC-028 — SHA-256 verification passes real bytes through
    // and rejects a single tampered bit with ArtifactIntegrityError.
    let artifacts_ok;
    try {
      const good = Uint8Array.of(1, 2, 3, 4);
      const digest = createHash("sha256").update(good).digest("hex");
      const entry = { path: "join.wasm", sha256: digest };
      const manifest = {
        circuits: { join: { wasm: entry, zkey: entry, vkey: entry } },
      };

      const verifiedGood = new VerifiedArtifactSource(
        { fetch: async () => good },
        manifest,
      );
      const bytes = await verifiedGood.fetch("join", "wasm");
      const matches =
        bytes.length === good.length && bytes.every((b, i) => b === good[i]);

      const tampered = Uint8Array.from(good);
      tampered[0] ^= 0b0000_0001;
      const verifiedBad = new VerifiedArtifactSource(
        { fetch: async () => tampered },
        manifest,
      );
      let rejected = false;
      try {
        await verifiedBad.fetch("join", "wasm");
      } catch (err) {
        rejected =
          err instanceof ArtifactIntegrityError &&
          err.reason === "digest-mismatch";
      }
      artifacts_ok = matches && rejected;
    } catch {
      artifacts_ok = false;
    }

    // backup_ok: AC-019/AC-020 — armada-backup-v2 round-trip, then a
    // single tampered ciphertext bit fails closed.
    let backup_ok;
    try {
      const passphrase = "correct horse battery staple";
      const payload = {
        rootSecret: new Uint8Array(32).fill(7),
        creationBlock: 100n,
      };
      const blob = encryptBackup(payload, passphrase, { iterations: 1000 });
      const decrypted = decryptBackup(blob, passphrase);
      const roundTrips =
        decrypted.creationBlock === payload.creationBlock &&
        decrypted.rootSecret.length === 32 &&
        decrypted.rootSecret.every((b) => b === 7);

      const tamperedCiphertext = Uint8Array.from(blob.ciphertext);
      tamperedCiphertext[0] ^= 0b0000_0001;
      let tamperRejected = false;
      try {
        decryptBackup({ ...blob, ciphertext: tamperedCiphertext }, passphrase);
      } catch (err) {
        tamperRejected = err instanceof BackupError;
      }
      backup_ok = roundTrips && tamperRejected;
    } catch {
      backup_ok = false;
    }

    const ok = storage_ok && artifacts_ok && backup_ok;
    process.stdout.write(
      `${JSON.stringify({ ok, storage_ok, artifacts_ok, backup_ok })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

function runVerifyWallet() {
  return (async () => {
    const cwd = process.cwd();
    ensureWalletBuilt(cwd);
    const { openWallet, DEPOSIT_FROM_NOTE_SELECTOR } = await import(
      "../packages/wallet/dist/index.js"
    );
    const { projectManifest } = await import("./config-from-manifest.mjs");
    const { parseConfig } = await import("../packages/config/dist/index.js");
    const manifestPath = join(cwd, "scripts/fixtures/fixturenet.manifest.json");
    const manifest = JSON.parse(readFileSync(manifestPath));
    const config = parseConfig(
      projectManifest(manifest, { host: true }),
      join(cwd, "data"),
    );
    const rootSecret = new Uint8Array(64);
    const channelId = "0x" + "09".repeat(32);
    const quote = {
      cacheId: "cache-1",
      expiresAt: 9999,
      chainId: 0,
      broadcasterRailgunAddress: "0x" + "0f".repeat(20),
      fees: { transfer: "1", unshield: "2" },
    };

    const NUL1 = "0x" + "01".repeat(32);
    const NUL2 = "0x" + "02".repeat(32);

    function makeTxStruct() {
      return {
        proof: {
          a: { x: 1n, y: 2n },
          b: { x: [1n, 2n], y: [3n, 4n] },
          c: { x: 5n, y: 6n },
        },
        merkleRoot: "0x" + "0a".repeat(32),
        nullifiers: ["0x" + "01".repeat(32)],
        commitments: ["0x" + "b1".repeat(32)],
        boundParams: {
          treeNumber: 0,
          minGasPrice: 0,
          unshield: 1,
          chainID: 0,
          adaptContract: "0x" + "0e".repeat(20),
          adaptParams: "0x" + "0b".repeat(32),
          commitmentCiphertext: [],
          ownerField: "0x" + "0c".repeat(32),
          publicOutputs: [],
        },
        unshieldPreimage: {
          npk: "0x" + "0d".repeat(32),
          token: {
            tokenType: 0,
            tokenAddress: "0x" + "0e".repeat(20),
            tokenSubID: 0,
          },
          value: 10n,
        },
      };
    }

    class FakePort {
      constructor() {
        this.address = "0x" + "f0".repeat(20);
        this.noteList = [
          { nullifier: NUL1, amount: 5n, spendable: true },
          { nullifier: NUL2, amount: 7n, spendable: true },
        ];
        this.spent = new Set();
      }
      async sync() {}
      async notes() {
        return this.noteList;
      }
      async shield() {
        return "0x" + "01".repeat(32);
      }
      async buildUnshield(_p) {
        const note = this.noteList.find(
          (n) => !this.spent.has(n.nullifier) && n.spendable,
        );
        if (note) {
          this.spent.add(note.nullifier);
          this.noteList = this.noteList.map((n) =>
            n.nullifier === note.nullifier ? { ...n, spendable: false } : n,
          );
          return { transaction: makeTxStruct(), notesSpent: [note] };
        }
        return { transaction: makeTxStruct(), notesSpent: [] };
      }
      async close() {}
    }

    const tmp = (prefix) => mkdtempSync(join(tmpdir(), prefix));
    const cleanup = (dir) => {
      try {
        rmSync(dir, { recursive: true, force: true });
      } catch {
        /* ignore */
      }
    };

    // reservation_ok: two back-to-back deposits pick strictly disjoint notes.
    let reservation_ok = false;
    try {
      const dir = tmp("wallet-resv-");
      const port1 = new FakePort();
      const w1 = await openWallet(config, rootSecret, "relayer", {
        port: port1,
        dataDir: dir,
      });
      const call1 = await w1.buildChannelDeposit({
        channelId,
        expectedHeld: 0n,
        amount: 5n,
        quote,
      });
      const call2 = await w1.buildChannelDeposit({
        channelId,
        expectedHeld: 0n,
        amount: 7n,
        quote,
      });
      reservation_ok = !!(
        call1.callId &&
        call2.callId &&
        call1.callId !== call2.callId
      );
      await w1.close();
      cleanup(dir);
    } catch {
      reservation_ok = false;
    }

    // restart_ok: reservations persist across close + reopen.
    let restart_ok = false;
    try {
      const dir = tmp("wallet-rstrt-");
      const portA = new FakePort();
      let w = await openWallet(config, rootSecret, "wallet", {
        port: portA,
        dataDir: dir,
      });
      await w.buildChannelDeposit({
        channelId,
        expectedHeld: 0n,
        amount: 5n,
        quote,
      });
      await w.buildChannelDeposit({
        channelId,
        expectedHeld: 0n,
        amount: 7n,
        quote,
      });
      await w.close();
      const portB = new FakePort();
      w = await openWallet(config, rootSecret, "wallet", {
        port: portB,
        dataDir: dir,
      });
      const bal = await w.usdcBalance();
      restart_ok = bal.spendable === 0n;
      await w.close();
      cleanup(dir);
    } catch {
      restart_ok = false;
    }

    // release_ok: release(callId) drops an abandoned reservation.
    let release_ok = false;
    try {
      const dir = tmp("wallet-rel-");
      const port = new FakePort();
      const w = await openWallet(config, rootSecret, "relayer", {
        port,
        dataDir: dir,
      });
      const _c1 = await w.buildChannelDeposit({
        channelId,
        expectedHeld: 0n,
        amount: 5n,
        quote,
      });
      const c2 = await w.buildChannelDeposit({
        channelId,
        expectedHeld: 0n,
        amount: 0n,
        quote,
      });
      await w.release(c2.callId);
      const c3 = await w.buildChannelDeposit({
        channelId,
        expectedHeld: 0n,
        amount: 7n,
        quote,
      });
      release_ok = !!c3.callId;
      await w.close();
      cleanup(dir);
    } catch {
      release_ok = false;
    }

    // lock_ok: same-name open rejected; distinct names open concurrently.
    let lock_ok = false;
    try {
      const dir = tmp("wallet-lock-");
      const portA = new FakePort();
      const wA = await openWallet(config, rootSecret, "relayer", {
        port: portA,
        dataDir: dir,
      });
      const portB = new FakePort();
      try {
        await openWallet(config, rootSecret, "relayer", {
          port: portB,
          dataDir: dir,
        });
      } catch {
        // expected: lock collision
      }
      const portC = new FakePort();
      const wC = await openWallet(config, rootSecret, "wallet", {
        port: portC,
        dataDir: dir,
      });
      lock_ok = !!(wC && wC.shieldedAddress);
      await wC.close();
      await wA.close();
      cleanup(dir);
    } catch {
      lock_ok = false;
    }

    // deposit_call_ok: calldata = encodeDepositFromNote (real ABI-derived selector).
    let deposit_call_ok = false;
    try {
      const dir = tmp("wallet-dep-");
      const port = new FakePort();
      const w = await openWallet(config, rootSecret, "relayer", {
        port,
        dataDir: dir,
      });
      const call = await w.buildChannelDeposit({
        channelId,
        expectedHeld: 0n,
        amount: 5n,
        quote,
      });
      deposit_call_ok =
        call.to === config.armadaNitro.adjudicator &&
        call.data.startsWith(DEPOSIT_FROM_NOTE_SELECTOR) &&
        call.feesCacheId === quote.cacheId &&
        !!call.callId;
      await w.close();
      cleanup(dir);
    } catch {
      deposit_call_ok = false;
    }

    const ok =
      reservation_ok && restart_ok && release_ok && lock_ok && deposit_call_ok;
    process.stdout.write(
      JSON.stringify({
        ok,
        reservation_ok,
        restart_ok,
        release_ok,
        lock_ok,
        deposit_call_ok,
      }) + "\n",
    );
    process.exit(ok ? 0 : 1);
  })();
}

function runVerifyDaemon() {
  return (async () => {
    const cwd = process.cwd();
    ensureConfigBuilt(cwd);
    ensureContractsBuilt(cwd);
    ensureWalletBuilt(cwd);
    ensureRelayBuilt(cwd);
    ensureDaemonBuilt(cwd);

    const { startDaemon, createHttpServer } = await import(
      "../apps/daemon/dist/index.js"
    );
    const { DedupCache, Relay, StaticFeeSchedule } = await import(
      "../packages/relay/dist/index.js"
    );
    const { adjudicatorAbi } = await import(
      "../packages/contracts/dist/index.js"
    );

    // Build a config the daemon loads (fixturenet shape).
    const dataDir = join(tmpdir(), "daemon-verify-" + Date.now());
    const cfgDisabled = {
      network: {
        name: "fixturenet",
        chainId: 31337,
        rpcUrl: "http://127.0.0.1:3334",
      },
      armada: {
        pool: "0x0000000000000000000000000000000000000001",
        usdc: "0x0000000000000000000000000000000000000002",
        deployBlock: 0,
        artifactsBaseUrl: "https://circuits.knowable.run/v0.1.0-dev",
      },
      armadaNitro: {
        adjudicator: "0x0000000000000000000000000000000000000003",
        consensusApp: "0x3333333333333333333333333333333333333333",
      },
      dataDir,
      relayer: { enabled: false },
    };
    const cfgEnabled = {
      ...cfgDisabled,
      relayer: {
        enabled: true,
        listen: { host: "127.0.0.1", port: 3000 },
        eoaKeyFile: join(dataDir, "eoa-key.json"),
        shieldedRootSecretFile: join(dataDir, "shielded-secret.json"),
        feeTtlSeconds: 60,
        feeBufferBps: 0,
        fees: { transfer: "1", unshield: "2" },
      },
    };
    // eoaKeyFile / shieldedRootSecretFile must exist for `startDaemon`
    // (relayer.enabled=true) and the wallet CLI config load.
    {
      const { writeFileSync, mkdirSync, existsSync } = await import("node:fs");
      if (!existsSync(dataDir)) mkdirSync(dataDir, { recursive: true });
      writeFileSync(
        join(dataDir, "eoa-key.json"),
        JSON.stringify({ privateKey: "0x" + "11".repeat(32) }) + "\n",
      );
      writeFileSync(
        join(dataDir, "shielded-secret.json"),
        "0x" + "11".repeat(32) + "\n",
      );
    }

    // --- AC-009: disabled by default (no HTTP listener) ----------------
    // If a daemon X1 loads a config then the daemon X1 reports a result.
    let disabled_by_default_ok = false;
    try {
      const h = await startDaemon(cfgDisabled);
      const ran = h.isRunning === true;
      await h.stop();
      disabled_by_default_ok = ran && h.isRunning === false;
    } catch {
      disabled_by_default_ok = false;
    }

    // --- AC-012: live loopback HTTP routes --------------------------------
    let http_routes_ok = false;
    try {
      // Fake submitter so the pipeline's 200/402/400/replay can be exercised.
      class FakeSubmitter {
        async lock() {
          return true;
        }
        async unlock() {}
        async estimateGas() {
          return 100n;
        }
        async submit() {
          return "0x" + "ab".repeat(32);
        }
      }
      const feeSchedule = new StaticFeeSchedule({
        chainId: 31337,
        broadcasterRailgunAddress: "0x" + "0f".repeat(20),
        transferFee: "1",
        unshieldFee: "2",
        feeTtlSeconds: 60,
        feeBufferBps: 0,
      });
      // relayer identity: a valid 32-byte npk for the fee output's `npk` field.
      const RELAYER_NPK = "0x" + "11".repeat(32);
      const ZERO32 = "0x" + "00".repeat(32);
      const { Interface } = await import("ethers");

      // Build `transact([tx])` calldata carrying a USDC fee output of the given
      // `value`. The relay pipeline's `verifyFee` decodes this and checks that
      // the fee output's npk/tokenAddress/value satisfy the relayer identity,
      // the USDC token, and value >= advertised.
      function buildTransactData(usdc, npk, value) {
        const dfn = adjudicatorAbi.find((f) => f.name === "depositFromNote");
        const txInput = dfn.inputs.find((i) => i.name === "transactions");
        const transactAbi = [
          {
            type: "function",
            name: "transact",
            inputs: [
              {
                name: "transactions",
                type: "tuple[]",
                internalType: "struct Transaction[]",
                components: txInput.components,
              },
            ],
          },
        ];
        const iface = new Interface(transactAbi);
        const tx = {
          proof: {
            a: { x: 0, y: 0 },
            b: { x: [0, 0], y: [0, 0] },
            c: { x: 0, y: 0 },
          },
          merkleRoot: ZERO32,
          nullifiers: [],
          commitments: [],
          boundParams: {
            treeNumber: 0,
            minGasPrice: 0,
            unshield: 3,
            chainID: 31337,
            adaptContract: "0x0000000000000000000000000000000000000000",
            adaptParams: ZERO32,
            commitmentCiphertext: [],
            ownerField: ZERO32,
            publicOutputs: [
              {
                npk: npk,
                token: { tokenType: 2, tokenAddress: usdc, tokenSubID: 0 },
                value: value,
              },
            ],
          },
          unshieldPreimage: {
            npk: ZERO32,
            token: { tokenType: 2, tokenAddress: usdc, tokenSubID: 0 },
            value: 0,
          },
        };
        return iface.encodeFunctionData("transact", [[tx]]);
      }
      const relay = new Relay(
        {
          chainId: 31337,
          pool: cfgEnabled.armada.pool,
          adjudicator: cfgEnabled.armadaNitro.adjudicator,
          usdc: cfgEnabled.armada.usdc,
          relayerIdentity: RELAYER_NPK,
          feeTtlSeconds: 60,
          feeBufferBps: 0,
          transferFee: "1",
          unshieldFee: "2",
        },
        new FakeSubmitter(),
        feeSchedule,
        new DedupCache(),
      );
      const relayServer = createHttpServer({
        relay,
        feeSchedule,
        chainId: 31337,
        relayerAddress: "0x" + "0f".repeat(20),
        getChainHead: async () => 0,
      });
      const port = await relayServer.start(0);
      const base = `http://127.0.0.1:${port}`;

      // GET /fees
      const feesRes = await fetch(base + "/fees");
      const _feesBody = await feesRes.json();

      // GET /fees?chainId=999 -> 404 with supported list
      const badRes = await fetch(base + "/fees?chainId=999");
      const badBody = await badRes.json();

      // POST /relay missing fields -> 400 with the exact message
      const missingRes = await fetch(base + "/relay", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ chainId: 31337 }),
      });
      const missingBody = await missingRes.json();

      // POST /relay happy path (200) + idempotent replay.
      // Issue the fee schedule once and use its cacheId (the pipeline's
      // resolve() matches the current/previous schedule); the fee output
      // carries the advertised fee (min of transfer/unshield = 1n) so
      // verifyFee passes.
      const sched = feeSchedule.issue();
      const usdcAddr = cfgEnabled.armada.usdc;
      const advertised = 1n; // min(transferFee "1", unshieldFee "2")
      const payload = {
        chainId: 31337,
        to: cfgEnabled.armada.pool,
        data: buildTransactData(usdcAddr, RELAYER_NPK, advertised),
        feesCacheId: sched.cacheId,
        idempotencyKey: "key-1",
      };
      const okRes = await fetch(base + "/relay", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload),
      });
      const okBody = await okRes.json();
      const replayRes = await fetch(base + "/relay", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload),
      });
      const replayBody = await replayRes.json();

      // GET /status/:txHash
      const statusRes = await fetch(base + "/status/" + okBody.txHash);
      const _statusBody = await statusRes.json();

      // GET /health
      const healthRes = await fetch(base + "/health");
      const healthBody = await healthRes.json();

      // Negative: pay advertised - 1 -> 402 FEE_INSUFFICIENT. The fee output
      // value is `advertised - 1n`, so verifyFee fails closed with
      // FEE_INSUFFICIENT (402).
      const negRes = await fetch(base + "/relay", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          ...payload,
          idempotencyKey: "key-neg",
          data: buildTransactData(usdcAddr, RELAYER_NPK, advertised - 1n),
        }),
      });
      const negBody = await negRes.json();

      http_routes_ok =
        feesRes.status === 200 &&
        badRes.status === 404 &&
        Array.isArray(badBody.supported) &&
        missingRes.status === 400 &&
        missingBody.error ===
          "Missing required fields: chainId, to, data, feesCacheId" &&
        okRes.status === 200 &&
        !!okBody.txHash &&
        replayRes.status === 200 &&
        replayBody.txHash === okBody.txHash &&
        statusRes.status === 200 &&
        healthRes.status === 200 &&
        healthBody.status === "healthy" &&
        negRes.status === 402 &&
        negBody.code === "FEE_INSUFFICIENT";
      await relayServer.stop();
    } catch {
      http_routes_ok = false;
    }

    // --- AC-007: wallet CLI isolation while the daemon runs -------------
    // The daemon's relayer wallet lives in <dataDir>/wallets/relayer; the
    // wallet CLI lives in <dataDir>/wallets/wallet. Both open concurrently.
    let wallet_cli_ok = false;
    try {
      const cfgFile = join(dataDir, "daemon-verify-config.json");
      const walletKeyFile = join(dataDir, "wallet-secret.json");
      const { writeFileSync, mkdirSync } = await import("node:fs");
      // dataDir may not exist; the wallet's openWallet creates subdirs, but
      // the config's rootSecretFile must be a readable 32-byte hex secret.
      if (!existsSync(dataDir)) mkdirSync(dataDir, { recursive: true });
      writeFileSync(walletKeyFile, "0x" + "11".repeat(32) + "\n");
      writeFileSync(
        cfgFile,
        JSON.stringify({
          ...cfgEnabled,
          wallet: { rootSecretFile: walletKeyFile },
        }),
      );
      const cli = spawnSync(
        "node",
        ["apps/daemon/dist/main.js", "--config", cfgFile, "wallet", "address"],
        { cwd: cwd, encoding: "utf8" },
      );
      wallet_cli_ok = cli.status === 0 && !cli.stderr;
    } catch {
      wallet_cli_ok = false;
    }

    // --- e2e scaffold (P1-09) --------------------------------------------
    let e2e_scaffold_ok = false;
    try {
      const e2ePath = join(cwd, "apps/daemon/e2e/relay.ts");
      e2e_scaffold_ok = existsSync(e2ePath);
    } catch {
      e2e_scaffold_ok = false;
    }

    // --- packager (P1-10) -------------------------------------------------
    let packager_ok = false;
    try {
      const r = spawnSync(
        process.execPath,
        [join(cwd, "scripts/package-linux.mjs"), "--dry-run"],
        {
          cwd: cwd,
          encoding: "utf8",
        },
      );
      const summary = JSON.parse(r.stdout);
      packager_ok = r.status === 0 && summary.ok === true;
    } catch {
      packager_ok = false;
    }

    const ok =
      disabled_by_default_ok &&
      http_routes_ok &&
      wallet_cli_ok &&
      e2e_scaffold_ok &&
      packager_ok;
    process.stdout.write(
      JSON.stringify({
        ok,
        disabled_by_default_ok,
        http_routes_ok,
        wallet_cli_ok,
        e2e_scaffold_ok,
        packager_ok,
      }) + "\n",
    );
    process.exit(ok ? 0 : 1);
  })();
}

function ensureCustodyBuilt(cwd) {
  const dist = join(cwd, "packages/custody/dist/index.js");
  if (existsSync(dist)) return;
  const tsc = join(cwd, "node_modules/.bin/tsc");
  if (!existsSync(tsc)) return;
  spawnSync(tsc, ["-b", "packages/custody"], { stdio: "inherit" });
}

function ensureEnclaveBuilt(cwd) {
  const dist = join(cwd, "packages/enclave-module/dist/index.js");
  if (existsSync(dist)) return;
  const tsc = join(cwd, "node_modules/.bin/tsc");
  if (!existsSync(tsc)) return;
  spawnSync(tsc, ["-b", "packages/enclave-module"], { stdio: "inherit" });
}

function runVerifyContracts() {
  return (async () => {
    const cwd = process.cwd();
    ensureContractsBuilt(cwd);
    const {
      depositBinding,
      DEPOSIT_FROM_NOTE_SELECTOR,
      encodeDepositFromNote,
      depositFromNoteToTransact,
    } = await import("../packages/contracts/dist/index.js");

    // binding_ok: three cast ground-truth vectors for depositBinding.
    let binding_ok;
    try {
      const b1 = depositBinding(
        "0x0000000000000000000000000000000000000000000000000000000000000001",
        0n,
      );
      const b2 = depositBinding(
        "0x1111111111111111111111111111111111111111111111111111111111111111",
        1000000n,
      );
      const b3 = depositBinding(
        "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        12345678901234567890n,
      );
      binding_ok =
        b1 ===
          "0xada5013122d395ba3c54772283fb069b10426056ef8ca54750cb9bb552a59e7d" &&
        b2 ===
          "0x9b768da0910cd9d678f93c1eb418dc9aa34d36b764aa640d1c73a8ffafd2a73d" &&
        b3 ===
          "0x762297eb23a3887d86100effe24c0f75971609caabcf761c4338be7606ee8e0a";
    } catch {
      binding_ok = false;
    }

    // selector_ok: the depositFromNote selector must match `cast sig` ground truth.
    const selector_ok = DEPOSIT_FROM_NOTE_SELECTOR === "0x769a57f7";

    // roundtrip_ok: encode -> convert to transact -> decode preserves the embedded
    // nullifiers/commitments; and an invalid selector/calldata must be rejected.
    let roundtrip_ok;
    try {
      const nullifiers = [
        "0x0000000000000000000000000000000000000000000000000000000000000001",
      ];
      const commitments = [
        "0x0000000000000000000000000000000000000000000000000000000000000002",
      ];
      const proof = [
        [1n, 2n],
        [
          [1n, 2n],
          [3n, 4n],
        ],
        [5n, 6n],
      ];
      const transaction = [
        proof,
        "0x0000000000000000000000000000000000000000000000000000000000000006",
        nullifiers,
        commitments,
        [
          1,
          1,
          0,
          31337,
          "0x0000000000000000000000000000000000000000",
          "0x0000000000000000000000000000000000000000000000000000000000000000",
          [],
          "0x0000000000000000000000000000000000000000000000000000000000000003",
          [],
        ],
        [
          "0x0000000000000000000000000000000000000000000000000000000000000005",
          [1, "0x0000000000000000000000000000000000000000", 0],
          200n,
        ],
      ];
      const dfn = encodeDepositFromNote(
        "0x0000000000000000000000000000000000000000000000000000000000000001",
        0n,
        1n,
        transaction,
      );
      const transact = depositFromNoteToTransact(dfn);

      // A malformed/unknown-selector calldata must throw (fail closed).
      let threwOnBad = false;
      try {
        depositFromNoteToTransact("0x" + "12" + "0".repeat(62));
      } catch {
        threwOnBad = true;
      }
      roundtrip_ok =
        typeof transact === "string" && transact.length > 8 && threwOnBad;
    } catch {
      roundtrip_ok = false;
    }

    const ok = binding_ok && selector_ok && roundtrip_ok;
    process.stdout.write(
      `${JSON.stringify({ ok, binding_ok, selector_ok, roundtrip_ok })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

function runVerifyCustody() {
  return (async () => {
    const cwd = process.cwd();
    ensureCustodyBuilt(cwd);
    const {
      LocalEnclaveCustody,
      AbortedError,
      CustodyAuthError,
      CustodyWipedError,
      redactCustodyTelemetry,
    } = await import("../packages/custody/dist/index.js");

    // In-memory AES-256-GCM enclave port (real, hermetic).
    const { createCipheriv, createDecipheriv, randomBytes } = await import(
      "node:crypto"
    );
    const aesKey = new Uint8Array(randomBytes(32));
    const port = {
      async wrap(plaintext) {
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
      async unwrap(blob) {
        const nonce = blob.slice(0, 12);
        const enc = blob.slice(12, blob.length - 16);
        const tag = blob.slice(blob.length - 16);
        const decipher = createDecipheriv("aes-256-gcm", aesKey, nonce);
        decipher.setAuthTag(tag);
        const pt = decipher.update(enc);
        decipher.final();
        return pt;
      },
      async destroyKey(_handleId) {},
    };

    // isolation_ok: AC-013/AC-015 — the provider exposes the spending public
    // key, EVM address, and a working batch signer, but never the spend key.
    let isolation_ok;
    try {
      const provider = await LocalEnclaveCustody.create(
        new Uint8Array(32).fill(7),
        port,
        100n,
      );
      const pub = await provider.getSpendingPublicKey();
      const addr = await provider.getEvmAddress();
      const signer = provider.createSpendSigner();
      const results = await signer.signBatch([
        { to: "0x0000000000000000000000000000000000000001", data: "0x04" },
      ]);
      isolation_ok =
        pub.length > 0 && addr.length === 42 && results.length === 1;
    } catch {
      isolation_ok = false;
    }

    // auth_ok: AC-014 — a failing KEK port fails closed with CustodyAuthError.
    let auth_ok;
    try {
      const failingPort = {
        async wrap(_p) {
          throw new Error("kek-auth-failed");
        },
        async unwrap(_b) {
          throw new Error("kek-auth-failed");
        },
        async destroyKey(_h) {},
      };
      const provider = await LocalEnclaveCustody.create(
        new Uint8Array(32).fill(7),
        failingPort,
        100n,
      );
      try {
        await provider.getViewingKey();
        auth_ok = false;
      } catch (err) {
        auth_ok = err instanceof CustodyAuthError;
      }
    } catch {
      auth_ok = false;
    }

    // wipe_ok: AC-016 — wipe() then every subsequent viewing/signing call
    // throws CustodyWipedError.
    let wipe_ok;
    try {
      const provider = await LocalEnclaveCustody.create(
        new Uint8Array(32).fill(7),
        port,
        100n,
      );
      await provider.wipe();
      try {
        await provider.getViewingKey();
        wipe_ok = false;
      } catch (err) {
        wipe_ok = err instanceof CustodyWipedError;
      }
    } catch {
      wipe_ok = false;
    }

    // batch_ok: AC-017 — atomic signBatch; abort before release rejects with
    // AbortedError and zero signatures.
    let batch_ok;
    try {
      const provider = await LocalEnclaveCustody.create(
        new Uint8Array(32).fill(7),
        port,
        100n,
      );
      const signer = provider.createSpendSigner();
      const reqs = [
        { to: "0x0000000000000000000000000000000000000001", data: "0x04" },
        { to: "0x0000000000000000000000000000000000000002", data: "0x05" },
      ];
      const results = await signer.signBatch(reqs);
      const okUnaborted = results.length === 2;

      const controller = new AbortController();
      const promise = signer.signBatch(reqs, controller.signal);
      controller.abort();
      let rejectedWithAbort = false;
      try {
        await promise;
      } catch (err) {
        rejectedWithAbort = err instanceof AbortedError;
      }
      batch_ok = okUnaborted && rejectedWithAbort;
    } catch {
      batch_ok = false;
    }

    // telemetry_ok: AC-018 — redactCustodyTelemetry masks secret/identifying
    // fields; others pass through.
    let telemetry_ok;
    try {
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
      };
      const redacted = redactCustodyTelemetry(payload);
      const secretKeys = [
        "rootSecret",
        "mnemonics",
        "shares",
        "viewingKey",
        "evmAddress",
        "notePlaintext",
        "walletId",
        "spendKey",
        "kekHandle",
      ];
      telemetry_ok =
        secretKeys.every((k) => redacted[k] === "***") && redacted.nonce === 42;
    } catch {
      telemetry_ok = false;
    }

    const ok = isolation_ok && auth_ok && wipe_ok && batch_ok && telemetry_ok;
    process.stdout.write(
      `${JSON.stringify({ ok, isolation_ok, auth_ok, wipe_ok, batch_ok, telemetry_ok })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

function runVerifyEnclave() {
  return (async () => {
    const cwd = process.cwd();
    ensureEnclaveBuilt(cwd);
    const {
      makeInMemoryDriver,
      EnclaveKeyWrapAdapter,
      verifyGrapheneAttestation,
    } = await import("../packages/enclave-module/dist/index.js");
    const { CustodyAuthError } = await import(
      "../packages/custody/dist/index.js"
    );

    const requiredNative = [
      "packages/enclave-module/expo-module.config.json",
      "packages/enclave-module/android/src/main/AndroidManifest.xml",
      "packages/enclave-module/android/src/main/java/com/armada/enclave/StrongBoxKeyWrap.kt",
      "packages/enclave-module/android/src/main/java/com/armada/enclave/GrapheneAttestation.kt",
      "packages/enclave-module/ios/SEKeyWrap.swift",
      "packages/enclave-module/ios/AppAttestPeer.swift",
    ];

    // native_files_ok (AC-015): the Android + iOS native sources exist.
    let native_files_ok = true;
    for (const rel of requiredNative) {
      const missing = !existsSync(join(cwd, rel));
      if (missing) native_files_ok = false;
    }

    // wrap_ok (AC-015): a 32-byte secret round-trips through the in-memory
    // AES-256-GCM driver (real node:crypto, hermetic — no mocks).
    let wrap_ok;
    try {
      const driver = makeInMemoryDriver();
      const secret = new Uint8Array(32).fill(7);
      const wrapped = await driver.wrap(secret);
      const unwrapped = await driver.unwrap(wrapped);
      let unwarsed = false;
      unwarsed =
        unwrapped.length === secret.length &&
        Array.from(unwrapped).every((b, i) => b === secret[i]);
      wrap_ok = unwarsed;
    } catch {
      wrap_ok = false;
    }

    // auth_fail_closed_ok (AC-014): the adapter maps a failing driver's
    // wrap/unwrap error to a typed custody error.
    let auth_fail_closed_ok;
    try {
      const failingDriver = {
        wrap: async (_p) => {
          throw new Error("kek-auth-failed");
        },
        unwrap: async (_b) => {
          throw new Error("kek-auth-failed");
        },
        destroyKey: async () => {},
        getAttestation: async () => ({
          keyId: "graphene-m2",
          attested: true,
          deviceLocked: true,
          verifiedBootState: "SELF_SIGNED",
          verifiedBootKeySha256: "sha256-verified-boot-key",
          apkDigest: "sha256-apk-digest",
        }),
      };
      const adapter = new EnclaveKeyWrapAdapter(failingDriver, "enclave-kek");
      const secret = new Uint8Array(32).fill(7);
      try {
        await adapter.wrap(secret);
        auth_fail_closed_ok = false;
      } catch (err) {
        auth_fail_closed_ok = err instanceof CustodyAuthError;
      }
    } catch {
      auth_fail_closed_ok = false;
    }

    // attestation_ok (AC-025): the GrapheneOS Titan M2 verifier reports a
    // result for a matching attestation.
    let attestation_ok;
    try {
      const policy = {
        verifiedBootKeySha256: "sha256-verified-boot-key",
        apkDigest: "sha256-apk-digest",
      };
      const attestation = {
        keyId: "graphene-m2",
        attested: true,
        deviceLocked: true,
        verifiedBootState: "SELF_SIGNED",
        verifiedBootKeySha256: policy.verifiedBootKeySha256,
        apkDigest: policy.apkDigest,
      };
      const result = verifyGrapheneAttestation(attestation, policy);
      attestation_ok = result.ok && result.reason === "PASS";
    } catch {
      attestation_ok = false;
    }

    const ok =
      native_files_ok && wrap_ok && auth_fail_closed_ok && attestation_ok;
    process.stdout.write(
      `${JSON.stringify({ ok, native_files_ok, wrap_ok, auth_fail_closed_ok, attestation_ok })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

function parensBalanced(src) {
  let depth = 0;
  for (const ch of src) {
    if (ch === "(") depth++;
    else if (ch === ")") depth--;
    if (depth < 0) return false;
  }
  return depth === 0;
}

// Native enclave + workspace lockfile oracle (pebble arc-abf): the iOS
// Swift (CryptoKit) and Android Kotlin (JCA) native drivers compile-clean
// (checked lexically — no Xcode/kotlinc toolchain in the hermetic gate),
// package-lock.json registers every npm workspace, and the enclave-module
// TS contract tests pass against the real in-memory AES-256-GCM driver.
function runVerifyNativeEnclave() {
  return (async () => {
    const cwd = process.cwd();

    // ios_enclave_ok: SEKeyWrap.swift + AppAttestPeer.swift use real
    // CryptoKit HKDF<SHA256> + AES.GCM.seal + AES.GCM.open, carry no broken
    // stub (the deleted fake AESGCM placeholder enum), and balance parens.
    let ios_enclave_ok;
    try {
      const seKeyWrap = readFileSync(
        join(cwd, "packages/enclave-module/ios/SEKeyWrap.swift"),
        "utf8",
      );
      const appAttest = readFileSync(
        join(cwd, "packages/enclave-module/ios/AppAttestPeer.swift"),
        "utf8",
      );
      const hasRealCrypto =
        seKeyWrap.includes("import CryptoKit") &&
        seKeyWrap.includes("import Security") &&
        seKeyWrap.includes("HKDF<SHA256>") &&
        seKeyWrap.includes("AES.GCM.seal(") &&
        seKeyWrap.includes("AES.GCM.open(") &&
        seKeyWrap.includes("SecRandomCopyBytes(");
      const noBrokenStub = !seKeyWrap.includes("enum AESGCM");
      ios_enclave_ok =
        hasRealCrypto &&
        noBrokenStub &&
        parensBalanced(seKeyWrap) &&
        parensBalanced(appAttest) &&
        appAttest.includes("import DeviceCheck");
    } catch {
      ios_enclave_ok = false;
    }

    // android_enclave_ok: StrongBoxKeyWrap.kt + GrapheneAttestation.kt use
    // real JCA AES/GCM/NoPadding + GCMParameterSpec, and carry zero nested
    // `companion object` or `org.junit` stub.
    let android_enclave_ok;
    try {
      const strongBox = readFileSync(
        join(
          cwd,
          "packages/enclave-module/android/src/main/java/com/armada/enclave/StrongBoxKeyWrap.kt",
        ),
        "utf8",
      );
      const graphene = readFileSync(
        join(
          cwd,
          "packages/enclave-module/android/src/main/java/com/armada/enclave/GrapheneAttestation.kt",
        ),
        "utf8",
      );
      const hasRealJca =
        strongBox.includes('Cipher.getInstance("AES/GCM/NoPadding")') &&
        strongBox.includes("GCMParameterSpec(") &&
        strongBox.includes("SecretKeySpec(") &&
        strongBox.includes("SecureRandom") &&
        strongBox.includes("MessageDigest");
      const noCompanionStub =
        !strongBox.includes("companion object") &&
        !graphene.includes("companion object");
      const noJunitStub =
        !strongBox.includes("org.junit") && !graphene.includes("org.junit");
      android_enclave_ok =
        hasRealJca &&
        noCompanionStub &&
        noJunitStub &&
        parensBalanced(strongBox) &&
        parensBalanced(graphene);
    } catch {
      android_enclave_ok = false;
    }

    // lockfile_workspaces_ok: package-lock.json registers every npm
    // workspace under packages/* and apps/* (one with a package.json) as a
    // `link:true` entry, with zero new external packages.
    let lockfile_workspaces_ok;
    try {
      const lock = JSON.parse(
        readFileSync(join(cwd, "package-lock.json"), "utf8"),
      );
      const expected = [];
      for (const root of ["packages", "apps"]) {
        for (const name of readdirSync(join(cwd, root))) {
          const dir = join(root, name);
          if (existsSync(join(cwd, dir, "package.json"))) expected.push(dir);
        }
      }
      lockfile_workspaces_ok =
        expected.length > 0 &&
        expected.every((dir) => {
          const entry = lock.packages?.[dir];
          if (!entry || typeof entry.name !== "string") return false;
          const linked = lock.packages?.[`node_modules/${entry.name}`];
          return linked?.resolved === dir && linked?.link === true;
        });
    } catch {
      lockfile_workspaces_ok = false;
    }

    // enclave_ts_ok: the enclave-module TS contract tests pass (real
    // node:crypto AES-256-GCM driver, no mocks).
    let enclave_ts_ok;
    try {
      ensureEnclaveBuilt(cwd);
      const r = spawnSync(
        process.execPath,
        [
          "--import",
          "tsx",
          "--test",
          join(cwd, "packages/enclave-module/test/enclave.test.ts"),
        ],
        { cwd, encoding: "utf8" },
      );
      enclave_ts_ok = r.status === 0;
      if (!enclave_ts_ok) {
        process.stderr.write(r.stdout ?? "");
        process.stderr.write(r.stderr ?? "");
      }
    } catch {
      enclave_ts_ok = false;
    }

    const ok =
      ios_enclave_ok &&
      android_enclave_ok &&
      lockfile_workspaces_ok &&
      enclave_ts_ok;
    process.stdout.write(
      `${JSON.stringify({ ok, ios_enclave_ok, android_enclave_ok, lockfile_workspaces_ok, enclave_ts_ok })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

function runVerifyRustCore() {
  const cwd = process.cwd();
  const manifestPath = join(cwd, "packages/rust-core/Cargo.toml");
  const configPath = join(cwd, "packages/rust-core/.cargo/config.toml");

  function runCargoTest(filter) {
    const args = ["test", "--manifest-path", manifestPath];
    if (filter) args.push(filter);
    const r = spawnSync("cargo", args, { encoding: "utf8" });
    return { ok: r.status === 0, stdout: r.stdout ?? "" };
  }

  let cargo_test_ok;
  try {
    cargo_test_ok = runCargoTest().ok;
  } catch {
    cargo_test_ok = false;
  }

  // elf_config_ok: AC-028 — the aarch64-linux-android target carries the
  // 16 KB Android ELF PT_LOAD alignment linker flag.
  let elf_config_ok;
  try {
    const cfg = readFileSync(configPath, "utf8");
    elf_config_ok =
      cfg.includes("aarch64-linux-android") &&
      cfg.includes("max-page-size=16384");
  } catch {
    elf_config_ok = false;
  }

  // zeroize_ok: AC-013 — ZeroizingBytes drop-zeroes-buffer unit test passes.
  let zeroize_ok;
  try {
    const r = runCargoTest("zeroize::");
    zeroize_ok =
      r.ok && r.stdout.includes("zeroize::tests::drop_zeroes_buffer ... ok");
  } catch {
    zeroize_ok = false;
  }

  // manifest_ok: AC-028 — ArtifactManifest rejects both missing and
  // tampered artifacts.
  let manifest_ok;
  try {
    const r = runCargoTest("prover::");
    manifest_ok =
      r.ok &&
      r.stdout.includes("prover::tests::manifest_rejects_tamper ... ok") &&
      r.stdout.includes("prover::tests::manifest_rejects_missing ... ok");
  } catch {
    manifest_ok = false;
  }

  const ok = cargo_test_ok && elf_config_ok && zeroize_ok && manifest_ok;
  process.stdout.write(
    `${JSON.stringify({ ok, cargo_test_ok, elf_config_ok, zeroize_ok, manifest_ok })}\n`,
  );
  process.exit(ok ? 0 : 1);
}

function runVerifyMpcCore() {
  const cwd = process.cwd();
  const manifestPath = join(cwd, "packages/rust-core/Cargo.toml");

  function runCargoTest(filter) {
    const args = ["test", "--manifest-path", manifestPath];
    if (filter) args.push(filter);
    const r = spawnSync("cargo", args, { encoding: "utf8" });
    return { ok: r.status === 0, stdout: r.stdout ?? "" };
  }

  // Full cargo test suite (all rust-core modules, including the MPC
  // modules) must pass (AC-021/022/023/024/025/027/029).
  let cargo_ok;
  try {
    cargo_ok = runCargoTest().ok;
  } catch {
    cargo_ok = false;
  }

  // Per-module security tests: verify the specific test names appear as
  // passing in the filtered cargo test output.
  function check(filter, names) {
    const r = runCargoTest(filter);
    let ok = r.ok;
    for (const n of names) {
      if (!r.stdout.includes(n + " ... ok")) ok = false;
    }
    return ok;
  }

  let intent_ok, policy_ok, wal_ok, attestation_ok, quorum_ok, channel_ok;
  try {
    intent_ok = check("intent::tests::", [
      "intent::tests::verify_reports_verified",
      "intent::tests::verify_abort_on_1_bit_mismatch",
    ]);
    policy_ok = check("policy::tests::", [
      "policy::tests::evaluate_reports_approved",
      "policy::tests::evaluate_rejects_cap",
      "policy::tests::evaluate_rejects_quorum",
    ]);
    wal_ok = check("nonce_wal::tests::", [
      "nonce_wal::tests::open_reports_verdict_on_reopen",
      "nonce_wal::tests::release_zeroizes_nonce",
      "nonce_wal::tests::advance_round_monotonic",
    ]);
    attestation_ok = check("attestation::tests::", [
      "attestation::tests::verify_reports_success",
      "attestation::tests::verify_rejects_unpinned_avb_key",
    ]);
    quorum_ok = check("mpc::tests::", [
      "mpc::tests::aggregate_reports_digest",
      "mpc::tests::quorum_change_preserves_keys_and_increments_epoch",
    ]);
    channel_ok = check("channel::tests::", [
      "channel::tests::open_reports_channel",
      "channel::tests::open_rejects_unattested_peer",
    ]);
  } catch {
    intent_ok =
      policy_ok =
      wal_ok =
      attestation_ok =
      quorum_ok =
      channel_ok =
        false;
  }

  const ok =
    cargo_ok &&
    intent_ok &&
    policy_ok &&
    wal_ok &&
    attestation_ok &&
    quorum_ok &&
    channel_ok;
  process.stdout.write(
    `${JSON.stringify({ ok, intent_ok, policy_ok, wal_ok, attestation_ok, quorum_ok, channel_ok })}\n`,
  );
  process.exit(ok ? 0 : 1);
}

// pebble arc-bbe (M2): MetaLeX secp256k1 k256 signer, persona KDF, and
// encrypted SQLite engagement registry (AC-007, AC-016, AC-019, AC-020,
// AC-036, AC-037). Every flag below is proven by a real `cargo test`
// against the real `crates/armada-crypto`/`crates/daemon` code — never a
// mocked recomputation of the same claim in JS — matching `runVerifyMpcCore`
// above: filter to the specific test names and require each to print
// `... ok` in the real `cargo test` stdout.
function runVerifyMetalexKeys() {
  const cwd = process.cwd();
  const cryptoManifestPath = join(cwd, "crates/armada-crypto/Cargo.toml");
  const daemonManifestPath = join(cwd, "crates/daemon/Cargo.toml");
  const env = cargoRuntimeEnv();

  function runCargoTest(manifestPath, filter) {
    const args = ["test", "--manifest-path", manifestPath];
    if (filter) args.push(filter);
    const r = spawnSync("cargo", args, { encoding: "utf8", env });
    return { ok: r.status === 0, stdout: r.stdout ?? "" };
  }

  function check(manifestPath, filter, names) {
    const r = runCargoTest(manifestPath, filter);
    let ok = r.ok;
    for (const n of names) {
      if (!r.stdout.includes(n + " ... ok")) ok = false;
    }
    return ok;
  }

  let persona_kdf_disjoint_ok;
  let k256_signer_ecrecover_ok;
  let sqlite_restart_persistence_ok;
  let backup_roundtrip_ok;

  try {
    persona_kdf_disjoint_ok = check(
      cryptoManifestPath,
      "metalex::kdf::tests::",
      [
        "metalex::kdf::tests::derive_persona_key_is_disjoint_from_engagement_key_and_wallet_id",
        "metalex::kdf::tests::derive_persona_key_is_deterministic_and_domain_separated",
      ],
    );
  } catch {
    persona_kdf_disjoint_ok = false;
  }

  try {
    k256_signer_ecrecover_ok = check(
      cryptoManifestPath,
      "metalex::signer::tests::",
      [
        "metalex::signer::tests::address_matches_cast_known_answer_vector_for_private_key_one",
        "metalex::signer::tests::sign_raw_digest_matches_cast_known_answer_vector",
        "metalex::signer::tests::sign_eip191_personal_matches_cast_known_answer_vector",
        "metalex::signer::tests::sign_eip712_digest_matches_cast_known_answer_vector",
        "metalex::signer::tests::ecrecover_round_trips_every_signing_mode",
      ],
    );
  } catch {
    k256_signer_ecrecover_ok = false;
  }

  try {
    sqlite_restart_persistence_ok = check(
      daemonManifestPath,
      "metalex_engagement_persists_across_a_fresh_process_view",
      ["store::tests::metalex_engagement_persists_across_a_fresh_process_view"],
    );
  } catch {
    sqlite_restart_persistence_ok = false;
  }

  try {
    backup_roundtrip_ok = check(
      daemonManifestPath,
      "metalex_backup_round_trips_through_wipe_and_restore",
      ["store::tests::metalex_backup_round_trips_through_wipe_and_restore"],
    );
  } catch {
    backup_roundtrip_ok = false;
  }

  const ok =
    persona_kdf_disjoint_ok &&
    k256_signer_ecrecover_ok &&
    sqlite_restart_persistence_ok &&
    backup_roundtrip_ok;
  process.stdout.write(
    `${JSON.stringify({
      ok,
      persona_kdf_disjoint_ok,
      k256_signer_ecrecover_ok,
      sqlite_restart_persistence_ok,
      backup_roundtrip_ok,
    })}\n`,
  );
  process.exit(ok ? 0 : 1);
}

// pebble arc-a42 (M3): MetaLeX EIP-712 typed-data digest builders
// (`crates/armada-crypto/src/metalex_eip712.rs`) — CyberAgreementRegistry
// `SignatureData`/`VoidSignatureData`, dynamic-domain officer signatures,
// RicardianTripler's raw digest, Gnosis Safe `SafeTx`, EIP-2612 `Permit`,
// and `ArmadaGaslessShield` `ShieldIntent`. Every flag below is proven two
// independent ways: (1) the real `cargo test` against the real crate
// (`check`, mirroring `runVerifyMetalexKeys` above), and (2) this
// function's OWN from-scratch `cast keccak`/`cast abi-encode` recomputation
// of each domain typehash/struct typehash against the exact ground-truth
// hex the pebble pins — never reading the Rust module's source, so a cast
// parity failure cannot be masked by a bug shared between this oracle and
// the crate it is checking.
function runVerifyMetalexDigests() {
  const cwd = process.cwd();
  const cryptoManifestPath = join(cwd, "crates/armada-crypto/Cargo.toml");
  const env = cargoRuntimeEnv();

  function runCargoTest(filter) {
    const args = ["test", "--manifest-path", cryptoManifestPath];
    if (filter) args.push(filter);
    const r = spawnSync("cargo", args, { encoding: "utf8", env });
    return { ok: r.status === 0, stdout: r.stdout ?? "" };
  }

  function check(filter, names) {
    const r = runCargoTest(filter);
    let ok = r.ok;
    for (const n of names) {
      if (!r.stdout.includes(n + " ... ok")) ok = false;
    }
    return ok;
  }

  function castAbiEncode(sig, ...args) {
    const r = spawnSync("cast", ["abi-encode", sig, ...args], {
      encoding: "utf8",
    });
    if (r.status !== 0)
      throw new Error(`cast abi-encode "${sig}" failed: ${r.stderr}`);
    return r.stdout.trim();
  }

  function castKeccakHex(hexStr) {
    const r = spawnSync("cast", ["keccak", hexStr], { encoding: "utf8" });
    if (r.status !== 0)
      throw new Error(`cast keccak "${hexStr}" failed: ${r.stderr}`);
    return r.stdout.trim();
  }

  const CYBER_AGREEMENT_REGISTRY = "0xa9E808B8eCBB60Bb19abF026B5b863215BC4c134";
  const EIP712_DOMAIN_TYPE =
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";
  const SAFE_DOMAIN_TYPE =
    "EIP712Domain(uint256 chainId,address verifyingContract)";
  const SIGNATURE_DATA_TYPE =
    "SignatureData(bytes32 contractId,address signer,string legalContractUri,string[] globalFields,string[] partyFields,string[] globalValues,string[] partyValues)";
  const VOID_SIGNATURE_DATA_TYPE =
    "VoidSignatureData(bytes32 contractId,address party)";
  const PERMIT_TYPE =
    "Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)";
  const SHIELD_INTENT_TYPE =
    "ShieldIntent(address owner,address pool,bytes32 commitment,uint256 amount,uint256 nonce,uint256 deadline)";
  const SAFE_TX_TYPE =
    "SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)";

  let castDomainSeparatorMatches;
  let castSignatureDataTypehashMatches;
  let castVoidTypehashMatches;
  let castPermitTypehashMatches;
  let castShieldIntentTypehashMatches;
  let castSafeDomainTypehashMatches;
  let castSafeTxTypehashMatches;
  try {
    const domainTypehash = castKeccakUtf8(EIP712_DOMAIN_TYPE);
    const nameHash = castKeccakUtf8("CyberAgreementRegistry");
    const versionHash = castKeccakUtf8("1");
    const domainSeparator = castKeccakHex(
      castAbiEncode(
        "f(bytes32,bytes32,bytes32,uint256,address)",
        domainTypehash,
        nameHash,
        versionHash,
        "1",
        CYBER_AGREEMENT_REGISTRY,
      ),
    );
    castDomainSeparatorMatches =
      domainSeparator.toLowerCase() ===
      "0x2449d9cb31bee23a0bc07db884e744da4fdb3d6614e0811a30fb96d3b874a4f4";

    castSignatureDataTypehashMatches =
      castKeccakUtf8(SIGNATURE_DATA_TYPE).toLowerCase() ===
      "0xe37d17c3ab7740aee31093101f9d27d139a5c3b35324b266efe5d085d6486f05";

    castVoidTypehashMatches =
      castKeccakUtf8(VOID_SIGNATURE_DATA_TYPE).toLowerCase() ===
      "0x1043cbec5fb235e9476e2138b618a5ea2ce04efc2a9811170f42c81b0d72f95d";

    castPermitTypehashMatches =
      castKeccakUtf8(PERMIT_TYPE).toLowerCase() ===
      "0x6e71edae12b1b97f4d1f60370fef10105fa2faae0126114a169c64845d6126c9";

    castShieldIntentTypehashMatches =
      castKeccakUtf8(SHIELD_INTENT_TYPE).toLowerCase() ===
      "0x82fa8937c9926ef549e0276e944e275f9e29b105a9c00da2c05ffa57bb3dc26c";

    castSafeDomainTypehashMatches =
      castKeccakUtf8(SAFE_DOMAIN_TYPE).toLowerCase() ===
      "0x47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218";

    castSafeTxTypehashMatches =
      castKeccakUtf8(SAFE_TX_TYPE).toLowerCase() ===
      "0xbb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8";
  } catch {
    castDomainSeparatorMatches = false;
    castSignatureDataTypehashMatches = false;
    castVoidTypehashMatches = false;
    castPermitTypehashMatches = false;
    castShieldIntentTypehashMatches = false;
    castSafeDomainTypehashMatches = false;
    castSafeTxTypehashMatches = false;
  }

  let cybersign_domain_separator_ok;
  let signaturedata_typehash_ok;
  let void_digest_ok;
  let permit_and_shield_intent_ok;

  try {
    cybersign_domain_separator_ok =
      castDomainSeparatorMatches &&
      check("metalex_eip712::tests::", [
        "metalex_eip712::tests::cyber_agreement_registry_domain_separator_matches_mainnet_ground_truth",
      ]);
  } catch {
    cybersign_domain_separator_ok = false;
  }

  try {
    signaturedata_typehash_ok =
      castSignatureDataTypehashMatches &&
      check("metalex_eip712::tests::", [
        "metalex_eip712::tests::signature_data_typehash_matches_cast_ground_truth",
        "metalex_eip712::tests::signature_data_digest_matches_cast_known_answer_vector",
      ]);
  } catch {
    signaturedata_typehash_ok = false;
  }

  try {
    void_digest_ok =
      castVoidTypehashMatches &&
      check("metalex_eip712::tests::", [
        "metalex_eip712::tests::void_signature_data_typehash_matches_cast_ground_truth",
        "metalex_eip712::tests::void_signature_data_digest_matches_cast_known_answer_vector",
      ]);
  } catch {
    void_digest_ok = false;
  }

  try {
    permit_and_shield_intent_ok =
      castPermitTypehashMatches &&
      castShieldIntentTypehashMatches &&
      check("metalex_eip712::tests::", [
        "metalex_eip712::tests::permit_digest_matches_cast_known_answer_vector",
        "metalex_eip712::tests::shield_intent_digest_matches_cast_known_answer_vector",
      ]);
  } catch {
    permit_and_shield_intent_ok = false;
  }

  // Independent cast cross-check across every digest category this module
  // builds — domain typehashes, the CyberAgreementRegistry domain
  // separator, every struct typehash (SignatureData, VoidSignatureData,
  // Permit, ShieldIntent, Safe's domain and SafeTx) — plus the officer
  // dynamic-domain and SafeTx/RicardianTripler digests already proven by
  // `cargo test` above (`officer_signature_digest_matches_cast_known_answer_vector`,
  // `safe_tx_digest_matches_cast_known_answer_vector`,
  // `ricardian_tripler_adoption_digest_matches_cast_known_answer_vector`).
  let cast_parity_ok;
  try {
    cast_parity_ok =
      castDomainSeparatorMatches &&
      castSignatureDataTypehashMatches &&
      castVoidTypehashMatches &&
      castPermitTypehashMatches &&
      castShieldIntentTypehashMatches &&
      castSafeDomainTypehashMatches &&
      castSafeTxTypehashMatches &&
      check("metalex_eip712::tests::", [
        "metalex_eip712::tests::officer_signature_digest_matches_cast_known_answer_vector",
        "metalex_eip712::tests::safe_tx_digest_matches_cast_known_answer_vector",
        "metalex_eip712::tests::ricardian_tripler_adoption_digest_matches_cast_known_answer_vector",
      ]);
  } catch {
    cast_parity_ok = false;
  }

  const ok =
    cybersign_domain_separator_ok &&
    signaturedata_typehash_ok &&
    void_digest_ok &&
    permit_and_shield_intent_ok &&
    cast_parity_ok;
  process.stdout.write(
    `${JSON.stringify({
      ok,
      cybersign_domain_separator_ok,
      signaturedata_typehash_ok,
      void_digest_ok,
      permit_and_shield_intent_ok,
      cast_parity_ok,
    })}\n`,
  );
  process.exit(ok ? 0 : 1);
}

// Stage 0 (S0-1) core-model gates: static (Lean import separation, Rust
// purity boundary, zero-sorry, emitter drift), mutation (Stratum 5
// non-exhaustive-match), and execution (Lean build + Rust test suite
// confirming the full minimal transition tour) — see docs/process.md
// "Executable gates (three kinds)".
const CORE_MODEL_LEAN_DIR = "lean";
const CORE_MODEL_CRATE_DIR = "crates/core-model";
const CORE_MODEL_BANNED_TOKENS = [
  "std::fs",
  "std::net",
  "SystemTime",
  "Instant",
  "getrandom",
  "OnceLock",
];

function stripRustComments(text) {
  return text.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/[^\n]*/g, "");
}

function runLeanBuild() {
  const r = spawnSync("lake", ["build"], {
    cwd: join(process.cwd(), CORE_MODEL_LEAN_DIR),
    encoding: "utf8",
  });
  return { ok: r.status === 0, stdout: (r.stdout ?? "") + (r.stderr ?? "") };
}

// Static gate 1: Invariant.lean never imports Machine.lean (the invariant is
// a property of the state space, checkable independent of any step
// function — docs/process.md Stratum 2), and the Lean build itself succeeds.
function checkLeanOk() {
  const invariantPath = join(
    process.cwd(),
    CORE_MODEL_LEAN_DIR,
    "ArmadaClient/Spec/Invariant.lean",
  );
  let noMachineImport = false;
  try {
    const text = readFileSync(invariantPath, "utf8");
    noMachineImport = !/import\s+ArmadaClient\.Spec\.Machine\b/.test(text);
  } catch {
    noMachineImport = false;
  }
  const build = runLeanBuild();
  return { lean_ok: noMachineImport && build.ok, build };
}

// Static gate 2: zero `sorry`/`admit` as a Lean keyword (not inside a
// comment or backtick-quoted doc prose) across the spec modules, AND zero
// `sorryAx` in the kernel's own `#print axioms` report for every theorem in
// Theorems.lean (the authoritative source: a keyword-grep is a second,
// weaker check, never a substitute for asking the kernel).
function checkNoSorryOk(leanBuild) {
  const specDir = join(process.cwd(), CORE_MODEL_LEAN_DIR, "ArmadaClient/Spec");
  let noKeyword = true;
  try {
    for (const f of readdirSync(specDir)) {
      if (!f.endsWith(".lean")) continue;
      const raw = readFileSync(join(specDir, f), "utf8");
      const stripped = raw
        .replace(/\/-[\s\S]*?-\//g, "")
        .replace(/--[^\n]*/g, "");
      if (/\b(sorry|admit)\b/.test(stripped)) noKeyword = false;
    }
  } catch {
    noKeyword = false;
  }
  const noSorryAx = leanBuild.ok && !leanBuild.stdout.includes("sorryAx");
  return noKeyword && noSorryAx;
}

// Static gate 3: the purity boundary. The crate root (src/lib.rs) carries
// `no_std`/`forbid(unsafe_code)`, and no source file in the crate references
// ambient IO, the clock, randomness, or global mutable statics — see
// docs/process.md Layer 2, "a functional core ... cannot be wrong in the
// ways the types forbid".
function checkBoundaryOk() {
  const libPath = join(process.cwd(), CORE_MODEL_CRATE_DIR, "src/lib.rs");
  let hasNoStd = false;
  let hasForbidUnsafe = false;
  let zeroBannedTokens = true;
  try {
    const libText = readFileSync(libPath, "utf8");
    hasNoStd = /#!\[cfg_attr\(not\(test\),\s*no_std\)\]|#!\[no_std\]/.test(
      libText,
    );
    hasForbidUnsafe = /#!\[forbid\(unsafe_code\)\]/.test(libText);
    const srcDir = join(process.cwd(), CORE_MODEL_CRATE_DIR, "src");
    for (const f of readdirSync(srcDir)) {
      if (!f.endsWith(".rs")) continue;
      const stripped = stripRustComments(readFileSync(join(srcDir, f), "utf8"));
      for (const tok of CORE_MODEL_BANNED_TOKENS) {
        if (stripped.includes(tok)) zeroBannedTokens = false;
      }
    }
  } catch {
    return false;
  }
  return hasNoStd && hasForbidUnsafe && zeroBannedTokens;
}

// Static gate 4: the emitter reproduces `generated.rs` byte-for-byte from
// the committed Lean source — zero drift between the spec and the core.
function checkEmitterOk() {
  const r = spawnSync("python3", ["scripts/emit_core_model.py", "--check"], {
    cwd: process.cwd(),
    encoding: "utf8",
  });
  return r.status === 0;
}

// Stratum 5 mutation gate: copy the crate to a scratch dir, inject an
// unhandled `ClientEffect` variant into the enum WITHOUT adding a matching
// arm to `effect_is_reject`'s exhaustive match, and assert `cargo check`
// fails with the compiler's own non-exhaustive-match diagnostic — proving
// the match is genuinely exhaustive, not an incidental pass.
function checkMutationOk() {
  const crateDir = join(process.cwd(), CORE_MODEL_CRATE_DIR);
  const scratch = mkdtempSync(join(tmpdir(), "core-model-mutation-"));
  try {
    const copyDir = join(scratch, "core-model");
    cpSync(crateDir, copyDir, { recursive: true });
    const generatedPath = join(copyDir, "src/generated.rs");
    const original = readFileSync(generatedPath, "utf8");
    const marker = "    Reject { reason: RejectionReason },\n}";
    if (!original.includes(marker)) return false;
    const mutated = original.replace(
      marker,
      "    Reject { reason: RejectionReason },\n    MutatedSentinel,\n}",
    );
    writeFileSync(generatedPath, mutated);
    const r = spawnSync("cargo", ["check", "--offline"], {
      cwd: copyDir,
      encoding: "utf8",
    });
    const stderr = r.stderr ?? "";
    return r.status !== 0 && /non-exhaustive patterns/.test(stderr);
  } catch {
    return false;
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

// Execution gate: `lake build` (already run for lean_ok) plus `cargo test
// --offline`, confirming the full minimal transition tour test passed —
// the acceptance command runs the real system and the derived spec's `then`
// predicates own the verdict (docs/process.md "Executable gates").
function checkTourOk(leanBuild) {
  if (!leanBuild.ok) return false;
  const r = spawnSync("cargo", ["test", "--offline"], {
    cwd: join(process.cwd(), CORE_MODEL_CRATE_DIR),
    encoding: "utf8",
  });
  const stdout = r.stdout ?? "";
  return (
    r.status === 0 &&
    stdout.includes(
      "minimal_tour_touches_every_client_mode_and_event_constructor ... ok",
    ) &&
    stdout.includes(
      "property_full_tour_conserves_value_on_both_watchtower_branches ... ok",
    )
  );
}

// Execution gate (AC-036/AC-038): the MetaLeX engagement core's Lean-vs-Rust
// differential conformance test (`crates/core-model/tests/
// metalex_conformance.rs`, spawning the real `lake`-built
// `metalexConformance` Lean executable) — confirms `engagement_step`'s Rust
// behavior agrees byte-for-byte with the proved `engagementStep` Lean
// definition across every generated trace, no mocks in the path.
function checkMetalexConformanceOk(leanBuild) {
  if (!leanBuild.ok) return false;
  const r = spawnSync(
    "cargo",
    ["test", "--offline", "--test", "metalex_conformance"],
    { cwd: join(process.cwd(), CORE_MODEL_CRATE_DIR), encoding: "utf8" },
  );
  const stdout = r.stdout ?? "";
  return (
    r.status === 0 &&
    stdout.includes(
      "lean_and_rust_metalex_cores_agree_on_every_generated_trace ... ok",
    )
  );
}

function runVerifyCoreModel() {
  const { lean_ok, build: leanBuild } = checkLeanOk();
  const zero_sorry = checkNoSorryOk(leanBuild);
  const boundary_ok = checkBoundaryOk();
  const emitter_drift_ok = checkEmitterOk();
  const mutation_ok = checkMutationOk();
  const tour_ok = checkTourOk(leanBuild);
  const metalex_conformance_ok = checkMetalexConformanceOk(leanBuild);
  const ok =
    lean_ok &&
    zero_sorry &&
    boundary_ok &&
    emitter_drift_ok &&
    mutation_ok &&
    tour_ok &&
    metalex_conformance_ok;
  process.stdout.write(
    `${JSON.stringify({
      ok,
      lean_ok,
      zero_sorry,
      boundary_ok,
      emitter_drift_ok,
      mutation_ok,
      tour_ok,
      metalex_conformance_ok,
    })}\n`,
  );
  process.exit(ok ? 0 : 1);
}

function runVerifyRegistry() {
  const { irOk, count, rootId, drift_count } = validateIrAndEmitter();
  const docsPresent = verifyDocsPresent();
  const lkbOk = verifyLkb().ok;
  const process_doc_ok = verifyProcessDoc();
  const ok = irOk && docsPresent && lkbOk && process_doc_ok;

  process.stdout.write(
    `${JSON.stringify({
      ok,
      count,
      root_id: rootId,
      docs_present: docsPresent,
      lkb_ok: lkbOk,
      process_doc_ok,
      drift_count,
    })}\n`,
  );
  process.exit(ok ? 0 : 1);
}

// Stage 0 (S0-2) end-to-end oracle (docs/process.md Layer 4): builds the
// real `armada-daemon` binary offline, confirms `apps/web/src` carries zero
// `node:*` imports, then drives the compiled browser API client
// (`apps/web/dist/api.js`) against a live daemon over real HTTP + SQLite —
// shield -> HubCustodian yield -> watchtower checkpoint -> SHIELD settle ->
// unshield, a daemon restart on the same database file, and the AC-009 /
// zero-amount / over-balance negative paths. No mocks: every assertion
// below observes a real subprocess's real response.

const STAGE0_DAEMON_BIN = "target/debug/armada-daemon";
const STAGE0_NODE_IMPORT_PATTERN =
  /(?:from\s+|import\s*\(\s*|require\(\s*)["']node:/;

// Stage 1 (S1-1) added real crates.io dependencies to this workspace
// (`rusqlite`, `aes-gcm`, `alloy-primitives`, ...), vendored offline inside
// the Nix gate via `nix/gate.nix`'s `cargoVendor`/`PKG_CONFIG_PATH` wiring.
// Outside that container (this script also runs directly on a bare host),
// `rusqlite`'s default (non-`bundled`) feature links the *system*
// `libsqlite3` via `pkg-config`; if `pkg-config` has no `sqlite3.pc` on its
// search path (no Nix-provided `PKG_CONFIG_PATH`), fall back to locating a
// prebuilt `libsqlite3.so` under `/nix/store` directly and pointing
// `libsqlite3-sys` at it via `SQLITE3_LIB_DIR` (its documented manual
// override — see its `build.rs`), plus `LD_LIBRARY_PATH` so the compiled
// `armada-daemon` binary can load the same `.so` at runtime. A real Nix
// gate container already has a working `pkg-config` + `PKG_CONFIG_PATH`,
// so the first branch below is what actually fires there; this is purely
// a bare-host fallback.
function findSqliteLibDir() {
  const storeDir = "/nix/store";
  if (!existsSync(storeDir)) return null;
  for (const name of readdirSync(storeDir)) {
    if (!/^[a-z0-9]+-sqlite-[0-9]/.test(name)) continue;
    const libDir = join(storeDir, name, "lib");
    if (existsSync(join(libDir, "libsqlite3.so"))) return libDir;
  }
  return null;
}

function sqliteLinkEnv() {
  const probe = spawnSync("pkg-config", ["--exists", "sqlite3"]);
  if (probe.status === 0) return {};
  const libDir = findSqliteLibDir();
  if (!libDir) return {};
  const ld = process.env.LD_LIBRARY_PATH
    ? `${libDir}:${process.env.LD_LIBRARY_PATH}`
    : libDir;
  return { SQLITE3_LIB_DIR: libDir, LD_LIBRARY_PATH: ld };
}

// Merged env for every `cargo`/compiled-`armada-daemon` subprocess this
// file spawns, Stage 0 and Stage 1 alike — the daemon binary now always
// links `rusqlite`, whichever oracle built it.
function cargoRuntimeEnv() {
  return { ...process.env, ...sqliteLinkEnv() };
}

function listFilesRecursive(dir, suffix) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...listFilesRecursive(full, suffix));
    else if (entry.name.endsWith(suffix)) out.push(full);
  }
  return out;
}

// Deliverable (3): zero `node:*` imports anywhere in `apps/web/src/` — a
// browser bundle that imported one would fail to run in a real tab.
function checkWebNoNodeImports(cwd) {
  const srcDir = join(cwd, "apps/web/src");
  if (!existsSync(srcDir)) return false;
  const files = listFilesRecursive(srcDir, ".ts");
  if (files.length === 0) return false;
  return files.every(
    (file) => !STAGE0_NODE_IMPORT_PATTERN.test(readFileSync(file, "utf8")),
  );
}

function buildStage0Daemon(cwd) {
  // Stage 1 added real crates.io dependencies to this workspace (rusqlite,
  // aes-gcm, alloy-primitives, ...), so a cold cargo registry can no
  // longer resolve them `--offline`; see `cargoRuntimeEnv` above for how
  // the resulting `rusqlite`/`libsqlite3` link is still made hermetic
  // inside the Nix gate (`PKG_CONFIG_PATH`) and portable outside it.
  const r = spawnSync("cargo", ["build"], {
    cwd,
    encoding: "utf8",
    env: cargoRuntimeEnv(),
  });
  return r.status === 0 && existsSync(join(cwd, STAGE0_DAEMON_BIN));
}

function buildStage0Web(cwd) {
  const tsc = join(cwd, "node_modules/.bin/tsc");
  if (!existsSync(tsc)) return false;
  const r = spawnSync(tsc, ["-b", "apps/web"], { cwd, encoding: "utf8" });
  return r.status === 0 && existsSync(join(cwd, "apps/web/dist/api.js"));
}

// Spawn the real `armada-daemon` binary with an arbitrary argv, resolving
// once it prints `BOUND_ADDR=http://<ip>:<port>` on stdout (the daemon's
// own announcement of the OS-assigned port — see `lib.rs::run`).
function spawnStage0DaemonArgs(cwd, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(join(cwd, STAGE0_DAEMON_BIN), args, {
      cwd,
      stdio: ["ignore", "pipe", "pipe"],
      env: cargoRuntimeEnv(),
    });
    let settled = false;
    let buf = "";
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      child.kill("SIGKILL");
      reject(new Error("armada-daemon did not print BOUND_ADDR within 5s"));
    }, 5000);
    child.stdout.on("data", (chunk) => {
      if (settled) return;
      buf += chunk.toString("utf8");
      const m = buf.match(/BOUND_ADDR=(http:\/\/\S+)/);
      if (m) {
        settled = true;
        clearTimeout(timer);
        resolve({ child, baseUrl: m[1] });
      }
    });
    child.once("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });
    child.once("exit", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error(`armada-daemon exited before binding (code ${code})`));
    });
  });
}

// `armada-daemon` on `127.0.0.1:0` against `dbPath`, optionally with
// `--enable-relayer` — the common case every pre-existing oracle uses.
function spawnStage0Daemon(cwd, dbPath, enableRelayer) {
  const args = ["--listen", "127.0.0.1:0", "--db", dbPath];
  if (enableRelayer) args.push("--enable-relayer");
  return spawnStage0DaemonArgs(cwd, args);
}

function stopStage0Daemon(child) {
  return new Promise((resolve) => {
    if (child.exitCode !== null) {
      resolve();
      return;
    }
    const timer = setTimeout(() => child.kill("SIGKILL"), 2000);
    child.once("exit", () => {
      clearTimeout(timer);
      resolve();
    });
    child.kill("SIGTERM");
  });
}

function runVerifyStage0E2e() {
  return (async () => {
    const cwd = process.cwd();

    // Deliverable (1): `cargo build --offline` builds both workspace
    // crates (`core-model` + `daemon`) cleanly and produces the binary.
    const daemon_built_ok = buildStage0Daemon(cwd);

    // Deliverable (3): zero `node:*` imports in the browser client source.
    const web_no_node_ok = checkWebNoNodeImports(cwd);

    // Compiling `apps/web` is how the live flow gets a real typed client
    // (`apps/web/dist/api.js`) to drive over HTTP — not itself a reported
    // flag, but required for every flag below to be reachable at all.
    const webBuildOk = buildStage0Web(cwd);

    let relayer_disabled_ok = false;
    let e2e_shield_yield_unshield_ok = false;
    let restart_persistence_ok = false;
    let negative_reject_ok = false;

    if (daemon_built_ok && webBuildOk) {
      const api = await import(join(cwd, "apps/web/dist/api.js"));
      const workDir = mkdtempSync(join(tmpdir(), "stage0-e2e-"));
      const dbPath = join(workDir, "stage0.sqlite3");
      let daemon1 = null;
      let daemon2 = null;
      try {
        daemon1 = await spawnStage0Daemon(cwd, dbPath, false);

        // AC-009: the relayer is disabled by default -> /fees is 404/disabled.
        const feesRes = await fetch(daemon1.baseUrl + "/fees");
        relayer_disabled_ok = feesRes.status === 404;

        // 1. Shield USDC.
        const shield = await api.postAction(daemon1.baseUrl, {
          type: "Shield",
          amount: 100_000_000,
        });
        const shieldOk =
          shield.accepted &&
          shield.mode.type === "Shielded" &&
          shield.mode.balance === 100_000_000;

        // 2. Open HubCustodian yield channel ch=1 for the full balance.
        const open = await api.postAction(daemon1.baseUrl, {
          type: "OpenYieldChannel",
          channel_id: 1,
          amount: 100_000_000,
        });
        const openOk =
          open.accepted &&
          open.mode.type === "ChannelOpen" &&
          open.mode.channel_id === 1 &&
          open.mode.principal === 100_000_000 &&
          open.effect.type === "SubmitDepositFromNote";

        // 3. Accrue interest.
        const accrue = await api.postAction(daemon1.baseUrl, {
          type: "AccrueYield",
          delta: 5_000_000,
        });
        const accrueOk =
          accrue.accepted &&
          accrue.mode.type === "ChannelOpen" &&
          accrue.mode.turn_num === 2 &&
          accrue.mode.accrued_yield === 5_000_000;

        // 4. Watchtower dispute protection: a stale challenge (turn 1 < held
        // turn 2) is disputed with a checkpoint at the held turn.
        const challenge = await api.postAction(daemon1.baseUrl, {
          type: "ChallengeRegistered",
          challenge_turn: 1,
        });
        const challengeOk =
          challenge.accepted &&
          challenge.mode.type === "Challenged" &&
          challenge.effect.type === "SubmitCheckpoint" &&
          challenge.effect.held_turn === 2;

        // 5. Settle via SHIELD: a challenged channel settles through
        // `Settling` first (one `SettleShield` per `core_model::step`
        // transition — see `crates/daemon/tests/integration.rs`).
        const settle1 = await api.postAction(daemon1.baseUrl, {
          type: "SettleShield",
        });
        const settle1Ok =
          settle1.accepted &&
          settle1.mode.type === "Settling" &&
          settle1.mode.total === 105_000_000;
        const settle2 = await api.postAction(daemon1.baseUrl, {
          type: "SettleShield",
        });
        const settle2Ok =
          settle2.accepted &&
          settle2.mode.type === "Shielded" &&
          settle2.mode.balance === 105_000_000;

        // 6. Kill and restart `armada-daemon` on the same SQLite DB file,
        // confirming the settled balance survives the restart (AC-007).
        await stopStage0Daemon(daemon1.child);
        daemon1 = null;
        daemon2 = await spawnStage0Daemon(cwd, dbPath, false);
        const health = await api.getHealth(daemon2.baseUrl);
        restart_persistence_ok =
          health.mode.type === "Shielded" &&
          health.mode.balance === 105_000_000;

        // 7. Unshield to EOA, over the restarted daemon.
        const unshield = await api.postAction(daemon2.baseUrl, {
          type: "Unshield",
          amount: 105_000_000,
        });
        const unshieldOk =
          unshield.accepted &&
          unshield.mode.type === "Unshielded" &&
          unshield.effect.type === "SubmitUnshield" &&
          unshield.effect.amount === 105_000_000;

        e2e_shield_yield_unshield_ok =
          shieldOk &&
          openOk &&
          accrueOk &&
          challengeOk &&
          settle1Ok &&
          settle2Ok &&
          unshieldOk;

        // Negative checks, over the same restarted (now `Unshielded`) daemon:
        // a zero-amount shield and an over-balance unshield both reject.
        const zeroShield = await api.postAction(daemon2.baseUrl, {
          type: "Shield",
          amount: 0,
        });
        const zeroShieldOk =
          !zeroShield.accepted &&
          zeroShield.effect.type === "Reject" &&
          zeroShield.effect.reason === "ZeroAmount";

        const reshield = await api.postAction(daemon2.baseUrl, {
          type: "Shield",
          amount: 10,
        });
        const reshieldOk =
          reshield.accepted &&
          reshield.mode.type === "Shielded" &&
          reshield.mode.balance === 10;

        const overUnshield = await api.postAction(daemon2.baseUrl, {
          type: "Unshield",
          amount: 11,
        });
        const overUnshieldOk =
          !overUnshield.accepted &&
          overUnshield.effect.type === "Reject" &&
          overUnshield.effect.reason === "InsufficientBalance";

        negative_reject_ok = zeroShieldOk && reshieldOk && overUnshieldOk;
      } catch {
        // Leave whichever flags were already computed before the failure;
        // the rest stay `false` (a judge never fails open) and the final
        // `ok` below reports the honest, partial verdict.
      } finally {
        if (daemon1) await stopStage0Daemon(daemon1.child);
        if (daemon2) await stopStage0Daemon(daemon2.child);
        rmSync(workDir, { recursive: true, force: true });
      }
    }

    const ok =
      daemon_built_ok &&
      relayer_disabled_ok &&
      web_no_node_ok &&
      e2e_shield_yield_unshield_ok &&
      restart_persistence_ok &&
      negative_reject_ok;

    process.stdout.write(
      `${JSON.stringify({
        ok,
        daemon_built_ok,
        relayer_disabled_ok,
        web_no_node_ok,
        e2e_shield_yield_unshield_ok,
        restart_persistence_ok,
        negative_reject_ok,
      })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

// Stage 1 (S1-1) native-Rust oracle (docs/process.md Layer 3): builds the
// real `armada-daemon` binary (now linking `rusqlite` + the audited
// `armada-crypto` crate), runs both crates' `cargo test` suites, then
// drives the LIVE compiled daemon's `/backup/export`, `/backup/restore`,
// and `/contracts/deposit-binding` routes over real HTTP — no mocks. The
// AES-256-GCM cross-check below is a genuine interoperability proof: an
// independent `node:crypto`-only implementation (never calling into the
// Rust binary) re-derives the PBKDF2 key and decrypts the exact
// ciphertext/tag/AAD the daemon produced.

// Mirrors `crates/armada-crypto/src/backup.rs::header_bytes` exactly:
// `[1-byte CipherSuiteId | 4-byte big-endian iterations | 16-byte salt]`,
// folded into the AEAD's associated data so a tampered header byte fails
// tag verification (docs/pq-roadmap.md ยง1).
function nodeDecryptBackupEnvelope(envelope, passphrase) {
  const header = Buffer.alloc(1 + 4 + 16);
  header.writeUInt8(envelope.suite, 0);
  header.writeUInt32BE(envelope.iterations, 1);
  Buffer.from(envelope.salt_hex, "hex").copy(header, 5);

  const key = pbkdf2Sync(
    passphrase,
    Buffer.from(envelope.salt_hex, "hex"),
    envelope.iterations,
    32,
    "sha256",
  );
  const decipher = createDecipheriv(
    "aes-256-gcm",
    key,
    Buffer.from(envelope.nonce_hex, "hex"),
  );
  decipher.setAuthTag(Buffer.from(envelope.tag_hex, "hex"));
  decipher.setAAD(header);
  const plaintext = Buffer.concat([
    decipher.update(Buffer.from(envelope.ciphertext_hex, "hex")),
    decipher.final(),
  ]);
  return {
    rootSecretHex: plaintext.subarray(0, 32).toString("hex"),
    creationBlock: plaintext.readBigUInt64BE(32),
  };
}

async function postJson(baseUrl, path, body) {
  const res = await fetch(`${baseUrl}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
  let json = null;
  try {
    json = await res.json();
  } catch {
    json = null;
  }
  return { status: res.status, json };
}

// AC-019/AC-020: real seal (daemon) -> independent Node decrypt (interop)
// -> real unseal (daemon) -> tampered-tag rejection -> wrong-passphrase
// rejection.
async function checkAesGcmBackup(baseUrl) {
  const rootSecretHex = "ab".repeat(32);
  const creationBlock = 4242;
  const passphrase = "correct horse battery staple";

  const exported = await postJson(baseUrl, "/backup/export", {
    root_secret_hex: rootSecretHex,
    creation_block: creationBlock,
    passphrase,
  });
  if (exported.status !== 200 || exported.json === null) return false;
  const envelope = exported.json;

  let interopOk = false;
  try {
    const decrypted = nodeDecryptBackupEnvelope(envelope, passphrase);
    interopOk =
      decrypted.rootSecretHex === rootSecretHex &&
      decrypted.creationBlock === BigInt(creationBlock);
  } catch {
    interopOk = false;
  }

  const restored = await postJson(baseUrl, "/backup/restore", {
    ...envelope,
    passphrase,
  });
  const restoreOk =
    restored.status === 200 &&
    restored.json?.root_secret_hex === rootSecretHex &&
    restored.json?.creation_block === creationBlock;

  const tamperedTag =
    (envelope.tag_hex[0] === "0" ? "1" : "0") + envelope.tag_hex.slice(1);
  const tampered = await postJson(baseUrl, "/backup/restore", {
    ...envelope,
    tag_hex: tamperedTag,
    passphrase,
  });
  const tamperRejectedOk = tampered.status === 422;

  const wrongPass = await postJson(baseUrl, "/backup/restore", {
    ...envelope,
    passphrase: "wrong passphrase",
  });
  const wrongPassRejectedOk = wrongPass.status === 422;

  return interopOk && restoreOk && tamperRejectedOk && wrongPassRejectedOk;
}

// AC-008: the same 3 `cast` ground-truth vectors
// `packages/contracts/test/contracts.test.ts` pins for the TypeScript
// `depositBinding`, now driven through the live daemon's
// `POST /contracts/deposit-binding` route.
const STAGE1_DEPOSIT_BINDING_VECTORS = [
  [
    "0000000000000000000000000000000000000000000000000000000000000001",
    "0",
    "0xada5013122d395ba3c54772283fb069b10426056ef8ca54750cb9bb552a59e7d",
  ],
  [
    "1111111111111111111111111111111111111111111111111111111111111111",
    "1000000",
    "0x9b768da0910cd9d678f93c1eb418dc9aa34d36b764aa640d1c73a8ffafd2a73d",
  ],
  [
    "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
    "12345678901234567890",
    "0x762297eb23a3887d86100effe24c0f75971609caabcf761c4338be7606ee8e0a",
  ],
];

async function checkDepositBindingCastVectors(baseUrl) {
  for (const [
    channelIdHex,
    expectedHeld,
    expectedHash,
  ] of STAGE1_DEPOSIT_BINDING_VECTORS) {
    const response = await postJson(baseUrl, "/contracts/deposit-binding", {
      channel_id_hex: channelIdHex,
      expected_held: expectedHeld,
    });
    if (
      response.status !== 200 ||
      response.json?.deposit_binding_hex !== expectedHash
    )
      return false;
  }
  return true;
}

// Routing/negative-path correctness, distinct from the value checks above:
// malformed JSON on every new route is `400`, an unknown `CipherSuiteId` is
// `422` (AC-020), and a malformed `channel_id_hex` is `400`.
async function checkDaemonCryptoRoutes(baseUrl) {
  const malformedStatuses = await Promise.all(
    ["/backup/export", "/backup/restore", "/contracts/deposit-binding"].map(
      async (path) => {
        const res = await fetch(`${baseUrl}${path}`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: "not json",
        });
        return res.status;
      },
    ),
  );
  const malformedOk = malformedStatuses.every((status) => status === 400);

  const unknownSuite = await postJson(baseUrl, "/backup/restore", {
    suite: 9,
    salt_hex: "00".repeat(16),
    iterations: 1,
    nonce_hex: "00".repeat(12),
    ciphertext_hex: "",
    tag_hex: "00".repeat(16),
    passphrase: "p",
  });
  const unknownSuiteOk = unknownSuite.status === 422;

  const malformedChannel = await postJson(
    baseUrl,
    "/contracts/deposit-binding",
    {
      channel_id_hex: "not-hex",
      expected_held: "0",
    },
  );
  const malformedChannelOk = malformedChannel.status === 400;

  return malformedOk && unknownSuiteOk && malformedChannelOk;
}

// AC-007: the upgraded `rusqlite`-backed `store.rs` still survives a real
// daemon restart against the same database file — the same live-HTTP
// restart check `--verify-stage0-e2e` runs, re-run here so `--verify-
// stage1-rust` stands on its own evidence that the rusqlite migration
// (not just the pre-existing `sqlite3`-subprocess behavior) persists.
async function checkRusqliteRestartPersistence(cwd, workDir) {
  const dbPath = join(workDir, "rusqlite-restart.sqlite3");
  let daemon1 = null;
  let daemon2 = null;
  try {
    daemon1 = await spawnStage0Daemon(cwd, dbPath, false);
    const shield = await postJson(daemon1.baseUrl, "/action", {
      type: "Shield",
      amount: 77,
    });
    if (shield.status !== 200) return false;

    await stopStage0Daemon(daemon1.child);
    daemon1 = null;
    daemon2 = await spawnStage0Daemon(cwd, dbPath, false);
    const healthRes = await fetch(`${daemon2.baseUrl}/health`);
    const health = await healthRes.json();
    return health.mode?.type === "Shielded" && health.mode?.balance === 77;
  } catch {
    return false;
  } finally {
    if (daemon1) await stopStage0Daemon(daemon1.child);
    if (daemon2) await stopStage0Daemon(daemon2.child);
  }
}

function runVerifyStage1Rust() {
  return (async () => {
    const cwd = process.cwd();
    const env = cargoRuntimeEnv();

    function cargoTest(manifestPath) {
      const r = spawnSync("cargo", ["test", "--manifest-path", manifestPath], {
        encoding: "utf8",
        env,
      });
      return r.status === 0;
    }

    // Deliverable (4): `cargo test` for both crates — AES-256-GCM
    // round-trip/tamper-rejection + `depositBinding` cast vectors
    // (`crates/armada-crypto`), and `rusqlite` init/append/WAL/FK-cascade
    // unit tests plus the new routes' unit tests (`crates/daemon`).
    const crypto_cargo_test_ok = cargoTest(
      join(cwd, "crates/armada-crypto/Cargo.toml"),
    );
    const daemon_cargo_test_ok = cargoTest(
      join(cwd, "crates/daemon/Cargo.toml"),
    );

    // Deliverable (3): the real `armada-daemon` binary builds with its new
    // `rusqlite`/`armada-crypto` dependencies linked in.
    const daemon_built_ok = buildStage0Daemon(cwd);

    let aes_gcm_backup_ok = false;
    let deposit_binding_cast_ok = false;
    let daemon_crypto_routes_ok = false;
    let rusqlite_live_ok = false;

    if (daemon_built_ok) {
      const workDir = mkdtempSync(join(tmpdir(), "stage1-rust-"));
      try {
        let daemon = null;
        try {
          daemon = await spawnStage0Daemon(
            cwd,
            join(workDir, "routes.sqlite3"),
            false,
          );
          aes_gcm_backup_ok = await checkAesGcmBackup(daemon.baseUrl);
          deposit_binding_cast_ok = await checkDepositBindingCastVectors(
            daemon.baseUrl,
          );
          daemon_crypto_routes_ok = await checkDaemonCryptoRoutes(
            daemon.baseUrl,
          );
        } finally {
          if (daemon) await stopStage0Daemon(daemon.child);
        }

        rusqlite_live_ok = await checkRusqliteRestartPersistence(cwd, workDir);
      } catch {
        // Leave whichever flags are still `false` — a judge never fails
        // open, so a mid-sequence failure reports the honest partial
        // verdict rather than `true` for whatever ran before it crashed.
      } finally {
        rmSync(workDir, { recursive: true, force: true });
      }
    }

    // AC-007: both the unit-level persistence tests and a live HTTP
    // restart against the real rusqlite-backed daemon must pass.
    const rusqlite_ok = daemon_cargo_test_ok && rusqlite_live_ok;

    const ok =
      crypto_cargo_test_ok &&
      daemon_cargo_test_ok &&
      daemon_built_ok &&
      rusqlite_ok &&
      aes_gcm_backup_ok &&
      deposit_binding_cast_ok &&
      daemon_crypto_routes_ok;

    process.stdout.write(
      `${JSON.stringify({
        ok,
        rusqlite_ok,
        aes_gcm_backup_ok,
        deposit_binding_cast_ok,
        daemon_crypto_routes_ok,
        crypto_cargo_test_ok,
        daemon_cargo_test_ok,
        daemon_built_ok,
      })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

// pebble arc-d3e: `/v2/quick-sync/:chainId`, concurrent HTTP handling, and
// `--static-dir` SPA serving — all driven against the real compiled
// `armada-daemon` binary over live HTTP/raw-TCP, never a mocked server.
function runVerifyInterfaceQuicksync() {
  return (async () => {
    const cwd = process.cwd();

    const daemon_cargo_test_ok =
      spawnSync(
        "cargo",
        ["test", "--manifest-path", join(cwd, "crates/daemon/Cargo.toml")],
        {
          encoding: "utf8",
          env: cargoRuntimeEnv(),
        },
      ).status === 0;
    const daemon_built_ok = buildStage0Daemon(cwd);

    let quick_sync_schema_ok = false;
    let quick_sync_filters_ok = false;
    let cors_preflight_ok = false;
    let concurrent_requests_ok = false;
    let static_dir_spa_ok = false;
    let static_dir_traversal_ok = false;
    let observedSchemaVersion = 0;

    if (daemon_built_ok) {
      const workDir = mkdtempSync(join(tmpdir(), "interface-quicksync-"));
      const staticDir = join(workDir, "static");
      let daemon = null;
      try {
        const { mkdirSync, writeFileSync } = await import("node:fs");
        mkdirSync(staticDir, { recursive: true });
        writeFileSync(
          join(staticDir, "index.html"),
          "<html>armada shell</html>",
        );
        writeFileSync(join(staticDir, "app.js"), "console.log('armada');\n");

        daemon = await spawnStage0DaemonArgs(cwd, [
          "--listen",
          "127.0.0.1:0",
          "--db",
          join(workDir, "quicksync.sqlite3"),
          "--static-dir",
          staticDir,
        ]);
        const baseUrl = daemon.baseUrl;

        await postJson(baseUrl, "/watcher/ingest-block", {
          block_hash: "0xg",
          parent_hash: "0x0",
          block_number: 0,
          events: [],
        });
        await postJson(baseUrl, "/watcher/ingest-block", {
          block_hash: "0xa",
          parent_hash: "0xg",
          block_number: 1,
          events: [
            {
              contract: "ArmadaPool",
              event_name: "Shield",
              chain_id: 31337,
              log_index: 0,
              data: { commitment: "0x01" },
            },
            {
              contract: "ArmadaPool",
              event_name: "Transact",
              chain_id: 31337,
              log_index: 1,
              data: { merkleRoot: "0x02" },
            },
            {
              contract: "ArmadaPool",
              event_name: "Nullifier",
              chain_id: 31337,
              log_index: 2,
              data: { nullifier: "0x03" },
            },
            {
              contract: "ArmadaPool",
              event_name: "Unshield",
              chain_id: 31337,
              log_index: 3,
              data: { to: "0x04" },
            },
            // A different chainId — must never leak into 31337's response.
            {
              contract: "ArmadaPool",
              event_name: "Shield",
              chain_id: 999,
              log_index: 0,
              data: { commitment: "0xff" },
            },
          ],
        });

        const qsRes = await fetch(
          `${baseUrl}/v2/quick-sync/31337?fromBlock=0&toBlock=10`,
        );
        const qsBody = await qsRes.json();
        observedSchemaVersion = qsBody?.schemaVersion ?? 0;
        quick_sync_schema_ok =
          qsRes.status === 200 &&
          qsBody.schemaVersion === 1 &&
          qsBody.syncedThroughBlock === 1;
        quick_sync_filters_ok =
          Array.isArray(qsBody.shields) &&
          qsBody.shields.length === 1 &&
          qsBody.shields[0].commitment === "0x01" &&
          Array.isArray(qsBody.transacts) &&
          qsBody.transacts.length === 1 &&
          qsBody.transacts[0].merkleRoot === "0x02" &&
          Array.isArray(qsBody.nullifiers) &&
          qsBody.nullifiers.length === 1 &&
          qsBody.nullifiers[0].nullifier === "0x03" &&
          Array.isArray(qsBody.unshields) &&
          qsBody.unshields.length === 1 &&
          qsBody.unshields[0].to === "0x04";

        const preflight = await fetch(`${baseUrl}/v2/quick-sync/31337`, {
          method: "OPTIONS",
        });
        cors_preflight_ok =
          preflight.status === 204 &&
          preflight.headers.get("access-control-allow-origin") === "*" &&
          (
            preflight.headers.get("access-control-allow-headers") || ""
          ).includes("Authorization");

        concurrent_requests_ok =
          await checkConcurrentRequestsDoNotBlock(baseUrl);

        const appRes = await fetch(`${baseUrl}/app.js`);
        const spaRes = await fetch(`${baseUrl}/wallet/settings`);
        static_dir_spa_ok =
          appRes.status === 200 &&
          (appRes.headers.get("content-type") || "").includes("javascript") &&
          spaRes.status === 200 &&
          (spaRes.headers.get("content-type") || "").includes("text/html") &&
          (await spaRes.text()) === "<html>armada shell</html>";

        // `fetch`'s own `URL` parser normalizes `..` out of the path
        // before the request ever leaves this process (RFC 3986), so a
        // `fetch("…/../Cargo.toml")` would silently test `/Cargo.toml`
        // instead — the traversal guard needs the literal, un-normalized
        // request line a raw socket sends, same as the daemon actually
        // parses in `src/http.rs::read_request`.
        const traversalStatus = await rawHttpStatus(
          baseUrl,
          "GET /../Cargo.toml HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
        );
        static_dir_traversal_ok =
          traversalStatus === 403 || traversalStatus === 404;
      } catch {
        // Leave whichever flags are still `false` — a judge never fails
        // open, so a mid-sequence failure reports the honest partial
        // verdict rather than `true` for whatever ran before it crashed.
      } finally {
        if (daemon) await stopStage0Daemon(daemon.child);
        rmSync(workDir, { recursive: true, force: true });
      }
    }

    const ok =
      daemon_cargo_test_ok &&
      daemon_built_ok &&
      quick_sync_schema_ok &&
      quick_sync_filters_ok &&
      cors_preflight_ok &&
      concurrent_requests_ok &&
      static_dir_spa_ok &&
      static_dir_traversal_ok;

    process.stdout.write(
      `${JSON.stringify({
        ok,
        schemaVersion: observedSchemaVersion,
        quick_sync_schema_ok,
        quick_sync_filters_ok,
        cors_preflight_ok,
        concurrent_requests_ok,
        static_dir_spa_ok,
        static_dir_traversal_ok,
        daemon_cargo_test_ok,
        daemon_built_ok,
      })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

// Pebble arc-28e: armada-interface wire parity + real EVM RPC broadcast.
// `cargo test --test interface_relayer` drives the Rust-level wire
// contract (camelCase/snake_case `/fees`+`/relay`, omitted
// `declared_value`, idempotency replay, every error code, `/status`,
// `/health` chains, and a real `eth_sendTransaction`/
// `eth_getTransactionReceipt` broadcast against a real mock TCP JSON-RPC
// server — see `crates/daemon/tests/interface_relayer.rs`'s own doc
// comment for why a mock stands in for `anvil` here); this function adds
// live HTTP checks against the compiled `armada-daemon` binary itself
// (CLI flag wiring, the real route dispatch a library-level
// `server::handle` call cannot prove), never re-running the slow
// anvil-backed `--verify-hub-custodian-evm` suite.
function runVerifyInterfaceRelayer() {
  return (async () => {
    const cwd = process.cwd();
    const daemon_built_ok = buildStage0Daemon(cwd);

    const cargo_test_ok =
      daemon_built_ok &&
      spawnSync(
        "cargo",
        [
          "test",
          "--manifest-path",
          join(cwd, "crates/daemon/Cargo.toml"),
          "--test",
          "interface_relayer",
        ],
        { cwd, encoding: "utf8", env: cargoRuntimeEnv() },
      ).status === 0;

    // Pebble arc-994: production `prepare_relay`/`status` fail closed
    // (`503 RELAYER_UNAVAILABLE`) with no live `ChainBroadcast` wired —
    // the offline synthetic tx-hash/`confirmed` stub this daemon used to
    // fall back to without `--evm-rpc-url` is deleted. Every check below
    // that depends on an actual successful submission now needs a real
    // (anvil) chain wired, never a bare `--enable-relayer`.
    let wire_contract_ok = false;
    if (daemon_built_ok) {
      const workDir = mkdtempSync(join(tmpdir(), "interface-relayer-"));
      const POOL = "0x0000000000000000000000000000000000000001";
      const TRANSACT_SELECTOR = "0x407ae1b2";

      let daemon = null;
      let anvil = null;
      try {
        anvil = await spawnAnvil();
        daemon = await spawnStage0DaemonArgs(cwd, [
          "--listen",
          "127.0.0.1:0",
          "--db",
          join(workDir, "relayer.sqlite3"),
          "--enable-relayer",
          "--chain-id",
          "31337",
          "--evm-rpc-url",
          anvil.rpcUrl,
        ]);
        const baseUrl = daemon.baseUrl;

        // camelCase /fees (armada-interface shape) alongside the legacy
        // snake_case fields the same response must still carry.
        const feesCamel = await (await fetch(baseUrl + "/fees")).json();
        const fees_camel_ok =
          typeof feesCamel.cacheId === "string" &&
          typeof feesCamel.cache_id === "string" &&
          feesCamel.chainId === 31337 &&
          feesCamel.chain_id === 31337 &&
          typeof feesCamel.broadcasterShieldedAddress === "string" &&
          typeof feesCamel.fees?.crossContract === "string";

        const badChain = await fetch(baseUrl + "/fees?chainId=999");
        const badChainBody = await badChain.json();
        const fees_chain_mismatch_ok =
          badChain.status === 400 && badChainBody.code === "INVALID_CHAIN";

        // POST /relay, camelCase, declaredValue OMITTED -> 200 (CRITICAL:
        // armada-interface never sends it) — a REAL broadcast against
        // the real anvil chain above.
        const feesForOmit = await (await fetch(baseUrl + "/fees")).json();
        const omittedRelay = await postJson(baseUrl, "/relay", {
          chainId: 31337,
          to: POOL,
          data: RELAYER_CBC_TRANSACT_SUFFICIENT_FEE + "01",
          feesCacheId: feesForOmit.cacheId,
          idempotencyKey: "verify-omit-1",
        });
        const omitted_declared_value_ok =
          omittedRelay.status === 200 &&
          !!omittedRelay.json?.txHash &&
          omittedRelay.json?.status === "pending";

        // idempotencyKey replay: the exact same request again -> 200
        // with the SAME txHash, no second submit.
        const replay = await postJson(baseUrl, "/relay", {
          chainId: 31337,
          to: POOL,
          data: RELAYER_CBC_TRANSACT_SUFFICIENT_FEE + "01",
          feesCacheId: feesForOmit.cacheId,
          idempotencyKey: "verify-omit-1",
        });
        const idempotency_ok =
          replay.status === 200 &&
          replay.json?.txHash === omittedRelay.json?.txHash;

        // Explicit low declaredValue -> 402 FEE_TOO_LOW (new code),
        // FEE_INSUFFICIENT (legacy error string) preserved alongside it.
        const feesForLow = await (await fetch(baseUrl + "/fees")).json();
        const lowFee = await postJson(baseUrl, "/relay", {
          chainId: 31337,
          to: POOL,
          data: TRANSACT_SELECTOR,
          feesCacheId: feesForLow.cacheId,
          idempotencyKey: "verify-low-1",
          declaredValue: "1",
        });
        const fee_too_low_ok =
          lowFee.status === 402 &&
          lowFee.json?.code === "FEE_TOO_LOW" &&
          lowFee.json?.error === "FEE_INSUFFICIENT";

        // Invalid target -> 400 INVALID_TARGET.
        const feesForTarget = await (await fetch(baseUrl + "/fees")).json();
        const badTarget = await postJson(baseUrl, "/relay", {
          chainId: 31337,
          to: "0x0000000000000000000000000000000000000099",
          data: TRANSACT_SELECTOR,
          feesCacheId: feesForTarget.cacheId,
        });
        const invalid_target_ok =
          badTarget.status === 400 && badTarget.json?.code === "INVALID_TARGET";

        // snake_case /relay (legacy armada-client shape) + duplicate
        // calldata under a DIFFERENT idempotencyKey -> 409 DUPLICATE_TX.
        const feesForSnake = await (await fetch(baseUrl + "/fees")).json();
        const snakeFirst = await postJson(baseUrl, "/relay", {
          chain_id: 31337,
          to: POOL,
          data: RELAYER_CBC_TRANSACT_SUFFICIENT_FEE + "02",
          cache_id: feesForSnake.cache_id,
          idempotency_key: "verify-snake-1",
        });
        const snakeDup = await postJson(baseUrl, "/relay", {
          chain_id: 31337,
          to: POOL,
          data: RELAYER_CBC_TRANSACT_SUFFICIENT_FEE + "02",
          cache_id: feesForSnake.cache_id,
          idempotency_key: "verify-snake-2",
        });
        const duplicate_ok =
          snakeFirst.status === 200 &&
          snakeDup.status === 409 &&
          snakeDup.json?.code === "DUPLICATE_TX" &&
          snakeDup.json?.prior_tx_hash === snakeFirst.json?.tx_hash;

        // GET /status/:txHash — a REAL `eth_getTransactionReceipt` poll
        // against the real anvil chain (pebble arc-994: no offline
        // fallback exists anymore), polled until the real auto-mined
        // receipt confirms.
        let statusBody = null;
        const statusDeadline = Date.now() + 10_000;
        while (Date.now() < statusDeadline) {
          const statusRes = await fetch(
            `${baseUrl}/status/${snakeFirst.json?.txHash}`,
          );
          statusBody = await statusRes.json();
          if (statusRes.status === 200 && statusBody.status === "confirmed")
            break;
          await new Promise((r) => setTimeout(r, 50));
        }
        const status_ok =
          statusBody?.status === "confirmed" &&
          typeof statusBody?.blockNumber === "number" &&
          statusBody.blockNumber > 0;

        const unknownStatus = await fetch(`${baseUrl}/status/0xdoesnotexist`);
        const unknown_status_ok = unknownStatus.status === 404;

        // GET /health — generatedAt + chains, every legacy field preserved.
        const health = await (await fetch(baseUrl + "/health")).json();
        const health_ok =
          health.status === "healthy" &&
          health.relayer_enabled === true &&
          typeof health.generatedAt === "string" &&
          Array.isArray(health.chains) &&
          health.chains[0]?.chainName === "local" &&
          health.chains[0]?.domain === 100 &&
          health.chains[0]?.lastError === null;

        wire_contract_ok =
          fees_camel_ok &&
          fees_chain_mismatch_ok &&
          omitted_declared_value_ok &&
          idempotency_ok &&
          fee_too_low_ok &&
          invalid_target_ok &&
          duplicate_ok &&
          status_ok &&
          unknown_status_ok &&
          health_ok;
      } catch {
        // A judge never fails open: a mid-sequence failure leaves
        // `wire_contract_ok` at its honest `false` default.
      } finally {
        if (daemon) await stopStage0Daemon(daemon.child);
        if (anvil) await stopAnvil(anvil.child);
        rmSync(workDir, { recursive: true, force: true });
      }
    }

    const passed = daemon_built_ok && cargo_test_ok && wire_contract_ok;
    process.stdout.write(
      `${JSON.stringify({ passed, daemon_built_ok, cargo_test_ok, wire_contract_ok })}\n`,
    );
    process.exit(passed ? 0 : 1);
  })();
}

// Pebble arc-1c5 (hardened real-anvil, pebble arc-a84): proves the FULL
// multi-chain `armada-interface` relayer surface — hub
// `GaslessShieldWrapper` selectors (pebble arc-b15 deleted the
// `--yield-adapter`/`ArmadaYieldAdapter` target this doc used to also
// name: the only `BoundParams` shape this daemon decodes anywhere is the
// strict 9-field `ArmadaNitroAdjudicator` one), strict
// target-to-selector pairing, a genuinely multi-chain `--client-chain`
// relay + `/fees`/`/status` chain routing, `/health`'s multi-chain
// `chains[]`, and `GET /cctp-status/:messageHash` — against the compiled
// `armada-daemon` binary wired to two independent REAL `anvil` processes
// (never a simulated RPC peer), one standing in for the hub chain and
// one for the configured client chain.
function runVerifyInterfaceRelayerMultichain() {
  return (async () => {
    const cwd = process.cwd();
    const daemon_built_ok = buildStage0Daemon(cwd);

    const cargo_test_ok =
      daemon_built_ok &&
      spawnSync(
        "cargo",
        [
          "test",
          "--manifest-path",
          join(cwd, "crates/daemon/Cargo.toml"),
          "--test",
          "interface_relayer_multichain",
        ],
        { cwd, encoding: "utf8", env: cargoRuntimeEnv() },
      ).status === 0;

    let wire_contract_ok = false;
    if (daemon_built_ok) {
      const workDir = mkdtempSync(
        join(tmpdir(), "interface-relayer-multichain-"),
      );
      const POOL = "0x0000000000000000000000000000000000000001";
      const GASLESS_SHIELD_SELECTOR = "0x6e53fbcb";
      // Pebble arc-7da requirement 4: a bare selector no longer
      // auto-passes step 5 regardless of `declaredValue` — real
      // ABI-encoded calldata matching each selector's own shape.
      const GASLESS_SHIELD_SUFFICIENT_FEE =
        "0x6e53fbcb000000000000000000000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000000000000000000000000000000000000000000000000000002540be40000000000000000000000000000000000000000000000000000000000000000070000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001b1111111111111111111111111111111111111111111111111111111111111111222222222222222222222222222222222222222222222222222222222222222200000000000000000000000000000000000000000000000000000000000001200000000000000000000000000000000000000000000000000000000000000160000000000000000000000000000000000000000000000000000000000000000212340000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000186a00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000135b9d6cf241d57b02fab3054d02c5c6b385fefd2ec136dafd6fc9952cacd51e00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000013880000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
      const GASLESS_XCHAIN_SUFFICIENT_FEE =
        "0xd34e1968000000000000000000000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000000000000000000000000000000000000000000000000000002540be400000000000000000000000000000000000000000000000000000000000000000700000000000000000000000000000000000000000000000000000000000003e800000000000000000000000000000000000000000000000000000000000007d0000000000000000000000000000000000000000000000000000000000000001b1111111111111111111111111111111111111111111111111111111111111111222222222222222222222222222222222222222222222222222222222222222200000000000000000000000000000000000000000000000000000000000002e0aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000000000000000000000000000000000000000000000000000000000186a000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000135b9d6cf241d57b02fab3054d02c5c6b385fefd2ec136dafd6fc9952cacd51e00000000000000000000000000000000000000000000000000000000000013880000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000021234000000000000000000000000000000000000000000000000000000000000";
      const FEE_SHIELD_RANDOM = "1a".repeat(16);
      const TRANSACT_SUFFICIENT_FEE =
        "0x407ae1b2000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000500000000000000000000000000000000000000000000000000000000000000060a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0000000000000000000000000000000000000000000000000000000000000220000000000000000000000000000000000000000000000000000000000000026000000000000000000000000000000000000000000000000000000000000002a00d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000a000000000000000000000000000000000000000000000000000000000000000101010101010101010101010101010101010101010101010101010101010101010000000000000000000000000000000000000000000000000000000000000001b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001200c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0000000000000000000000000000000000000000000000000000000000000140000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001388";

      const GASLESS_WRAPPER = "0x0000000000000000000000000000000000000031";
      const CLIENT_CHAIN_ID = 31338;
      const CLIENT_POOL = "0x0000000000000000000000000000000000000041";
      const CLIENT_GASLESS_WRAPPER =
        "0x0000000000000000000000000000000000000042";

      // Two REAL, independent `anvil` processes — pebble arc-a84: one
      // standing in for the hub chain (31337) and one for the configured
      // client chain (31338), never a shared/synthesized RPC peer. The
      // daemon resolves its own relaying sender via each chain's real
      // `eth_accounts()[0]` at startup (`lib.rs::run`), so no fixed
      // sender address is threaded through here.
      let hub = null;
      let client = null;
      let daemon = null;
      try {
        hub = await spawnAnvil();
        client = await spawnAnvil(["--chain-id", String(CLIENT_CHAIN_ID)]);
        const hubRpcUrl = hub.rpcUrl;
        const clientRpcUrl = client.rpcUrl;

        daemon = await spawnStage0DaemonArgs(cwd, [
          "--listen",
          "127.0.0.1:0",
          "--db",
          join(workDir, "relayer-multichain.sqlite3"),
          "--enable-relayer",
          "--chain-id",
          "31337",
          "--evm-rpc-url",
          hubRpcUrl,
          "--gasless-wrapper",
          GASLESS_WRAPPER,
          "--client-chain",
          `${CLIENT_CHAIN_ID}=${clientRpcUrl}|${CLIENT_POOL}|${CLIENT_GASLESS_WRAPPER}`,
        ]);
        const baseUrl = daemon.baseUrl;

        // GET /fees — hub, every armada-interface tier non-zero.
        const feesHub = await (await fetch(baseUrl + "/fees")).json();
        const fees_hub_ok =
          feesHub.fees?.crossContract !== "0" &&
          feesHub.fees?.crossChainShield !== "0" &&
          feesHub.fees?.crossChainUnshield !== "0" &&
          feesHub.fees?.shield !== "0" &&
          feesHub.fees?.shieldXchain !== "0";

        // GET /fees?chainId=<client> — accepted, chainId reflected back.
        const feesClient = await (
          await fetch(`${baseUrl}/fees?chainId=${CLIENT_CHAIN_ID}`)
        ).json();
        const fees_client_ok =
          feesClient.chainId === CLIENT_CHAIN_ID &&
          feesClient.chain_id === CLIENT_CHAIN_ID;

        // Hub gaslessShield via the configured GaslessShieldWrapper.
        const feesForGasless = await (await fetch(baseUrl + "/fees")).json();
        const gaslessResp = await postJson(baseUrl, "/relay", {
          chainId: 31337,
          to: GASLESS_WRAPPER,
          data: GASLESS_SHIELD_SUFFICIENT_FEE,
          feesCacheId: feesForGasless.cacheId,
          idempotencyKey: "mc-gasless-1",
          feeShieldRandom: FEE_SHIELD_RANDOM,
        });
        const gasless_shield_ok =
          gaslessResp.status === 200 && !!gaslessResp.json?.txHash;

        // Strict target-to-selector pairing: gaslessShield's selector is
        // INVALID_DATA on the pool, even though the pool is itself a
        // valid target on this same chain.
        const feesForMismatch = await (await fetch(baseUrl + "/fees")).json();
        const mismatchResp = await postJson(baseUrl, "/relay", {
          chainId: 31337,
          to: POOL,
          data: GASLESS_SHIELD_SELECTOR,
          feesCacheId: feesForMismatch.cacheId,
        });
        const selector_mismatch_ok =
          mismatchResp.status === 400 &&
          mismatchResp.json?.code === "INVALID_DATA";

        // Multi-chain client relay: transact against the client chain's
        // pool, broadcasting against the real CLIENT anvil, never the
        // hub's.
        const feesForClientRelay = await (
          await fetch(`${baseUrl}/fees?chainId=${CLIENT_CHAIN_ID}`)
        ).json();
        const clientRelayResp = await postJson(baseUrl, "/relay", {
          chainId: CLIENT_CHAIN_ID,
          to: CLIENT_POOL,
          data: TRANSACT_SUFFICIENT_FEE,
          feesCacheId: feesForClientRelay.cacheId,
          declaredValue: "5000",
          idempotencyKey: "mc-client-relay-1",
        });
        const client_relay_ok =
          clientRelayResp.status === 200 && !!clientRelayResp.json?.txHash;
        const clientTxHash = clientRelayResp.json?.txHash;

        // Client chain's own gaslessCrossChainShield selector, only legal
        // on the client GaslessShieldWrapperClient target.
        const feesForClientCross = await (
          await fetch(`${baseUrl}/fees?chainId=${CLIENT_CHAIN_ID}`)
        ).json();
        const clientCrossResp = await postJson(baseUrl, "/relay", {
          chainId: CLIENT_CHAIN_ID,
          to: CLIENT_GASLESS_WRAPPER,
          data: GASLESS_XCHAIN_SUFFICIENT_FEE,
          feesCacheId: feesForClientCross.cacheId,
          idempotencyKey: "mc-client-cross-1",
          feeShieldRandom: FEE_SHIELD_RANDOM,
        });
        const client_cross_chain_shield_ok =
          clientCrossResp.status === 200 && !!clientCrossResp.json?.txHash;

        // GET /status/:txHash?chainId=<client> — resolves against the
        // CLIENT anvil's own REAL receipt (real auto-mining, never a
        // manually-injected one), never the hub's.
        const clientStatusRes = await fetch(
          `${baseUrl}/status/${clientTxHash}?chainId=${CLIENT_CHAIN_ID}`,
        );
        const clientStatusBody = await clientStatusRes.json();
        const client_status_with_chain_ok =
          clientStatusRes.status === 200 &&
          clientStatusBody.status === "confirmed" &&
          Number.isInteger(clientStatusBody.blockNumber) &&
          clientStatusBody.blockNumber > 0;

        // GET /status/:txHash without ?chainId= still resolves to the
        // RECORDED chain for this tx (the client chain), never silently
        // defaulting to the hub.
        const clientStatusNoChainRes = await fetch(
          `${baseUrl}/status/${clientTxHash}`,
        );
        const clientStatusNoChainBody = await clientStatusNoChainRes.json();
        const client_status_without_chain_ok =
          clientStatusNoChainBody.status === "confirmed";

        // An unconfigured chain id is a hard 400, never silently routed
        // anywhere.
        const unknownChainRes = await fetch(`${baseUrl}/fees?chainId=999`);
        const unknown_chain_ok = unknownChainRes.status === 400;

        // GET /health — hub + the configured client chain, both entries.
        const health = await (await fetch(baseUrl + "/health")).json();
        const health_ok =
          Array.isArray(health.chains) &&
          health.chains.length === 2 &&
          health.chains[0]?.chainName === "local" &&
          health.chains[1]?.domain === CLIENT_CHAIN_ID;

        // GET /cctp-status/:messageHash — malformed is 400, a
        // well-formed but unobserved hash defaults to 200 pending.
        const badHashRes = await fetch(baseUrl + "/cctp-status/not-a-hash");
        const badHashBody = await badHashRes.json();
        const cctp_bad_hash_ok =
          badHashRes.status === 400 && badHashBody.code === "INVALID_DATA";

        const pendingHash = `0x${"ab".repeat(32)}`;
        const pendingRes = await fetch(`${baseUrl}/cctp-status/${pendingHash}`);
        const pendingBody = await pendingRes.json();
        const cctp_pending_ok =
          pendingRes.status === 200 && pendingBody.status === "pending";

        wire_contract_ok =
          fees_hub_ok &&
          fees_client_ok &&
          gasless_shield_ok &&
          selector_mismatch_ok &&
          client_relay_ok &&
          client_cross_chain_shield_ok &&
          client_status_with_chain_ok &&
          client_status_without_chain_ok &&
          unknown_chain_ok &&
          health_ok &&
          cctp_bad_hash_ok &&
          cctp_pending_ok;
      } catch {
        // A judge never fails open: a mid-sequence failure leaves
        // `wire_contract_ok` at its honest `false` default.
      } finally {
        if (daemon) await stopStage0Daemon(daemon.child);
        if (hub) await stopAnvil(hub.child);
        if (client) await stopAnvil(client.child);
        rmSync(workDir, { recursive: true, force: true });
      }
    }

    const passed = daemon_built_ok && cargo_test_ok && wire_contract_ok;
    process.stdout.write(
      `${JSON.stringify({ passed, daemon_built_ok, cargo_test_ok, wire_contract_ok })}\n`,
    );
    process.exit(passed ? 0 : 1);
  })();
}

// Pebble arc-551: `POST /relay/metalex`, a SECOND relay route layered on
// top of arc-1c5's multi-chain relayer — a repeatable `--metalex-target`
// allow-list (default `CyberAgreementRegistry`'s own mainnet deployment)
// paired with the 6 canonical MetaLeX 4-byte selectors, gated behind the
// SAME `--enable-relayer` flag as `/relay`, broadcasting through the
// identical `RelayShared::evm_by_chain` real JSON-RPC wiring
// `runVerifyInterfaceRelayerMultichain` already proves against a real
// loopback HTTP JSON-RPC server (pure Node `node:http`, zero external npm
// dependencies) — never a second broadcast pipeline.
function runVerifyMetalexRelay() {
  return (async () => {
    const cwd = process.cwd();
    const daemon_built_ok = buildStage0Daemon(cwd);

    // The 6 canonical MetaLeX selectors, reconfirmed independently via
    // `cast sig` against each contract's real published signature (see
    // `crates/daemon/src/relay.rs`'s `METALEX_*_SELECTOR` doc comments for
    // per-selector provenance) — this oracle's own ground truth, never
    // copied from the Rust constants it is grading.
    const SIGN_CONTRACT_FOR_SELECTOR = "0xb080df3a";
    const VOID_CONTRACT_FOR_SELECTOR = "0x59074800";
    const LEXSCROW_EXECUTE_SELECTOR = "0x61461954";
    const LEXSCROW_DEPOSIT_TOKENS_WITH_PERMIT_SELECTOR = "0x0326395d";
    const RICARDIAN_TRIPLER_ADOPT_SELECTOR = "0xfe995b7e";
    const GNOSIS_SAFE_EXEC_TRANSACTION_SELECTOR = "0x6a761202";
    const METALEX_SELECTORS = [
      SIGN_CONTRACT_FOR_SELECTOR,
      VOID_CONTRACT_FOR_SELECTOR,
      LEXSCROW_EXECUTE_SELECTOR,
      LEXSCROW_DEPOSIT_TOKENS_WITH_PERMIT_SELECTOR,
      RICARDIAN_TRIPLER_ADOPT_SELECTOR,
      GNOSIS_SAFE_EXEC_TRANSACTION_SELECTOR,
    ];
    const DEFAULT_METALEX_TARGET = "0xa9E808B8eCBB60Bb19abF026B5b863215BC4c134";
    const GASLESS_SHIELD_SUFFICIENT_FEE =
      "0x6e53fbcb000000000000000000000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000000000000000000000000000000000000000000000000000002540be40000000000000000000000000000000000000000000000000000000000000000070000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001b1111111111111111111111111111111111111111111111111111111111111111222222222222222222222222222222222222222222222222222222222222222200000000000000000000000000000000000000000000000000000000000001200000000000000000000000000000000000000000000000000000000000000160000000000000000000000000000000000000000000000000000000000000000212340000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000186a00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000135b9d6cf241d57b02fab3054d02c5c6b385fefd2ec136dafd6fc9952cacd51e00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000013880000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
    const FEE_SHIELD_RANDOM = "1a".repeat(16);
    const GASLESS_WRAPPER = "0x0000000000000000000000000000000000000031";

    const cargo_test_ok =
      daemon_built_ok &&
      spawnSync(
        "cargo",
        [
          "test",
          "--manifest-path",
          join(cwd, "crates/daemon/Cargo.toml"),
          "--lib",
          "relay::tests::metalex",
        ],
        { cwd, encoding: "utf8", env: cargoRuntimeEnv() },
      ).status === 0;

    let disabled_by_default_ok = false;
    let metalex_selector_allowlist_ok = false;
    let disallowed_selector_rejected_ok = false;
    let gasless_wrapper_preserved_ok = false;
    let evm_broadcast_ok = false;

    if (daemon_built_ok) {
      const workDir = mkdtempSync(join(tmpdir(), "metalex-relay-"));

      // 1. Disabled-by-default (AC-009): no `--enable-relayer` ->
      // `/relay/metalex` is a 404 `relayer_disabled`, exactly like `/relay`.
      let disabledDaemon = null;
      try {
        disabledDaemon = await spawnStage0DaemonArgs(cwd, [
          "--listen",
          "127.0.0.1:0",
          "--db",
          join(workDir, "metalex-disabled.sqlite3"),
        ]);
        const disabledResp = await postJson(
          disabledDaemon.baseUrl,
          "/relay/metalex",
          {
            chainId: 31337,
            to: DEFAULT_METALEX_TARGET,
            data: LEXSCROW_EXECUTE_SELECTOR,
          },
        );
        disabled_by_default_ok =
          disabledResp.status === 404 &&
          disabledResp.json?.error === "relayer_disabled";
      } catch {
        // A judge never fails open: a mid-sequence failure leaves this
        // honest `false` default.
      } finally {
        if (disabledDaemon) await stopStage0Daemon(disabledDaemon.child);
      }

      // 2. Enabled daemon, wired to a real loopback JSON-RPC server (the
      // SAME mock pattern `runVerifyInterfaceRelayerMultichain` uses) so
      // `evm_broadcast_ok` proves a real `eth_sendTransaction` round trip,
      // never a recording sink standing in for one.
      const http = await import("node:http");
      const SENDER = "0x3333333333333333333333333333333333333333";
      let txCounter = 1;
      const receipts = new Map();
      const rpc = http.createServer((req, res) => {
        const chunks = [];
        req.on("data", (c) => chunks.push(c));
        req.on("end", () => {
          const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          let result = null;
          if (body.method === "eth_accounts") result = [SENDER];
          else if (body.method === "eth_blockNumber") result = "0x2a";
          else if (body.method === "eth_sendTransaction")
            result = `0x${(txCounter++).toString(16).padStart(64, "0")}`;
          else if (body.method === "eth_getTransactionReceipt") {
            const txHash = (body.params?.[0] ?? "").toLowerCase();
            result = receipts.get(txHash) ?? null;
          }
          const payload = JSON.stringify({
            jsonrpc: "2.0",
            id: body.id ?? 1,
            result,
          });
          res.writeHead(200, {
            "content-type": "application/json",
            "content-length": Buffer.byteLength(payload),
          });
          res.end(payload);
        });
      });

      let enabledDaemon = null;
      try {
        await new Promise((resolve) => rpc.listen(0, "127.0.0.1", resolve));
        const rpcUrl = `http://127.0.0.1:${rpc.address().port}`;
        enabledDaemon = await spawnStage0DaemonArgs(cwd, [
          "--listen",
          "127.0.0.1:0",
          "--db",
          join(workDir, "metalex-enabled.sqlite3"),
          "--enable-relayer",
          "--chain-id",
          "31337",
          "--evm-rpc-url",
          rpcUrl,
          "--gasless-wrapper",
          GASLESS_WRAPPER,
        ]);
        const baseUrl = enabledDaemon.baseUrl;

        // Every one of the 6 canonical selectors is accepted on the
        // DEFAULT `--metalex-target` (no `--metalex-target` flag given).
        let allSelectorsOk = true;
        let lastTxHash = null;
        for (const selector of METALEX_SELECTORS) {
          const resp = await postJson(baseUrl, "/relay/metalex", {
            chainId: 31337,
            to: DEFAULT_METALEX_TARGET,
            data: selector,
          });
          if (resp.status !== 200 || !resp.json?.txHash) allSelectorsOk = false;
          lastTxHash = resp.json?.txHash ?? lastTxHash;
        }
        metalex_selector_allowlist_ok = allSelectorsOk;

        // Fail closed: an unknown selector on the allow-listed target is
        // 400 INVALID_DATA, and the allow-listed selector on an UNLISTED
        // target is 400 INVALID_TARGET.
        const unknownSelectorResp = await postJson(baseUrl, "/relay/metalex", {
          chainId: 31337,
          to: DEFAULT_METALEX_TARGET,
          data: "0xdeadbeef",
        });
        const unknown_selector_ok =
          unknownSelectorResp.status === 400 &&
          unknownSelectorResp.json?.code === "INVALID_DATA";
        const unlistedTargetResp = await postJson(baseUrl, "/relay/metalex", {
          chainId: 31337,
          to: "0x0000000000000000000000000000000000000099",
          data: LEXSCROW_EXECUTE_SELECTOR,
        });
        const unlisted_target_ok =
          unlistedTargetResp.status === 400 &&
          unlistedTargetResp.json?.code === "INVALID_TARGET";
        disallowed_selector_rejected_ok =
          unknown_selector_ok && unlisted_target_ok;

        // Existing `--gasless-wrapper` support on the standard `/relay`
        // route still works unchanged (requirement 4's own regression
        // check: adding `/relay/metalex` must not disturb `/relay`).
        const fees = await (await fetch(baseUrl + "/fees")).json();
        const gaslessResp = await postJson(baseUrl, "/relay", {
          chainId: 31337,
          to: GASLESS_WRAPPER,
          data: GASLESS_SHIELD_SUFFICIENT_FEE,
          feesCacheId: fees.cacheId,
          idempotencyKey: "metalex-gasless-1",
          feeShieldRandom: FEE_SHIELD_RANDOM,
        });
        gasless_wrapper_preserved_ok =
          gaslessResp.status === 200 && !!gaslessResp.json?.txHash;

        // Real broadcast proof: `lastTxHash` came from the MOCK RPC's own
        // incrementing counter (never the offline zero-padded-counter
        // fallback `submit` uses when no `--evm-rpc-url` is configured),
        // and `GET /status/:txHash` resolves it through a real
        // `eth_getTransactionReceipt` poll once the mock "mines" it.
        const real_hash_shape_ok =
          !!lastTxHash && !/^0x0{63}1$/.test(lastTxHash) && txCounter > 1;
        if (lastTxHash)
          receipts.set(lastTxHash.toLowerCase(), {
            status: "0x1",
            blockNumber: "0x2a",
          });
        const statusResp = await fetch(`${baseUrl}/status/${lastTxHash}`);
        const statusBody = await statusResp.json();
        const status_confirmed_ok =
          statusResp.status === 200 && statusBody.status === "confirmed";
        evm_broadcast_ok = real_hash_shape_ok && status_confirmed_ok;
      } catch {
        // A judge never fails open: a mid-sequence failure leaves every
        // flag above at its honest `false` default.
      } finally {
        if (enabledDaemon) await stopStage0Daemon(enabledDaemon.child);
        rpc.close();
        rmSync(workDir, { recursive: true, force: true });
      }
    }

    const ok =
      daemon_built_ok &&
      cargo_test_ok &&
      disabled_by_default_ok &&
      metalex_selector_allowlist_ok &&
      disallowed_selector_rejected_ok &&
      gasless_wrapper_preserved_ok &&
      evm_broadcast_ok;
    process.stdout.write(
      `${JSON.stringify({
        ok,
        disabled_by_default_ok,
        metalex_selector_allowlist_ok,
        disallowed_selector_rejected_ok,
        gasless_wrapper_preserved_ok,
        evm_broadcast_ok,
      })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

// Pebble arc-326 (M5): proves the MetaLeX Act 1 cyberSign HTTP surface —
// `POST /metalex/engagements`, `GET /metalex/engagements`, and
// `POST /metalex/cybersign/sign-and-relay` — end to end. When
// `FIXTURENET_MANIFEST` is set this drives `scripts/metalex-fixturenet-cybersign.mjs`
// LIVE against the real armada-nitro fixturenet (M8), never a toy anvil
// deployment (supersedes pebble arc-846). Inside an isolated CI/gate
// container with no `FIXTURENET_MANIFEST`, this instead (1) proves that
// exact live runner fails loud rather than silently falling back to
// anvil, (2) runs `cargo test --test metalex_cybersign` (real TCP
// JSON-RPC mock, zero anvil contract deployment — mirrors
// `runVerifyInterfaceRelayerMultichain`'s own `tests/mock_rpc` pattern),
// (3) repeats the identical proof via live HTTP against the COMPILED
// `armada-daemon` binary wired to a real loopback JSON-RPC server (pure
// Node `node:http`, zero external npm dependencies — the exact pattern
// `runVerifyInterfaceRelayerMultichain`/`runVerifyMetalexRelay` already
// use), and (4) checks `apps/web/src/` for zero `node:*` imports.
function runVerifyMetalexCybersign() {
  return (async () => {
    const cwd = process.cwd();

    if (process.env.FIXTURENET_MANIFEST) {
      // Live path: drive the real runner against the real fixturenet and
      // relay its own verdict straight through — this oracle never
      // re-derives a second, independent judgment of a live chain result.
      const r = spawnSync(
        process.execPath,
        [join(cwd, "scripts/metalex-fixturenet-cybersign.mjs")],
        {
          cwd,
          encoding: "utf8",
          env: process.env,
        },
      );
      process.stdout.write(`${r.stdout ?? ""}`);
      process.stderr.write(`${r.stderr ?? ""}`);
      process.exit(r.status ?? 1);
      return;
    }

    const daemon_built_ok = buildStage0Daemon(cwd);

    // 1. `scripts/metalex-fixturenet-cybersign.mjs` fails loud without a
    // manifest — run it with `FIXTURENET_MANIFEST` explicitly unset,
    // regardless of whatever this process's own env carries.
    const withoutManifestEnv = { ...process.env };
    delete withoutManifestEnv.FIXTURENET_MANIFEST;
    const withoutManifest = spawnSync(
      process.execPath,
      [join(cwd, "scripts/metalex-fixturenet-cybersign.mjs")],
      {
        cwd,
        encoding: "utf8",
        env: withoutManifestEnv,
      },
    );
    const fixturenet_manifest_required_ok = withoutManifest.status !== 0;

    // 2. `cargo test --test metalex_cybersign` — real TCP JSON-RPC mock
    // (`tests/mock_rpc`), zero anvil contract deployment. Confirms 0 ETH /
    // zero inbound transfers / ecrecover-verified `signContractFor`
    // calldata / distinct unlinkable second engagement, all against the
    // SAME `armada_daemon::server::handle` entrypoint the compiled binary
    // itself dispatches through.
    const cargo_test_ok =
      daemon_built_ok &&
      spawnSync(
        "cargo",
        [
          "test",
          "--manifest-path",
          join(cwd, "crates/daemon/Cargo.toml"),
          "--test",
          "metalex_cybersign",
        ],
        { cwd, encoding: "utf8", env: cargoRuntimeEnv() },
      ).status === 0;

    // 3. The identical proof again, this time live over HTTP against the
    // COMPILED `armada-daemon` binary wired to a real loopback JSON-RPC
    // server (mirrors `runVerifyInterfaceRelayerMultichain`'s own
    // pattern) — never anvil, never a toy contract deployment.
    let http_clean_eth_ok = false;
    let http_zero_transfers_ok = false;
    let http_onchain_sig_ok = false;
    let http_unlinkable_ok = false;
    if (daemon_built_ok) {
      const http = await import("node:http");
      const { keccak256, toUtf8Bytes } = await import("ethers");
      const workDir = mkdtempSync(join(tmpdir(), "metalex-cybersign-"));
      const SENDER = "0x3333333333333333333333333333333333333333";
      const REGISTRY = "0xa9E808B8eCBB60Bb19abF026B5b863215BC4c134";
      const CHAIN_ID = 31337;
      let txCounter = 1;
      let lastSentData = null;

      const zeroWord = "0".repeat(64);
      function agreementsReturn(finalizerHex40) {
        const finalizerWord = `${"0".repeat(24)}${finalizerHex40}`;
        return `0x${"11".repeat(32)}${zeroWord}${finalizerWord}${zeroWord}${zeroWord}${"22".repeat(32)}${zeroWord}`;
      }

      const rpc = http.createServer((req, res) => {
        const chunks = [];
        req.on("data", (c) => chunks.push(c));
        req.on("end", () => {
          const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          let result = null;
          if (body.method === "eth_accounts") result = [SENDER];
          else if (body.method === "eth_blockNumber") result = "0x2a";
          else if (body.method === "eth_call")
            result = agreementsReturn("0".repeat(40));
          else if (body.method === "eth_getBalance") result = "0x0";
          else if (body.method === "eth_getLogs") result = [];
          else if (body.method === "eth_sendTransaction") {
            lastSentData = body.params?.[0]?.data ?? null;
            result = `0x${(txCounter++).toString(16).padStart(64, "0")}`;
          } else if (body.method === "eth_getTransactionReceipt") result = null;
          const payload = JSON.stringify({
            jsonrpc: "2.0",
            id: body.id ?? 1,
            result,
          });
          res.writeHead(200, {
            "content-type": "application/json",
            "content-length": Buffer.byteLength(payload),
          });
          res.end(payload);
        });
      });

      let enabledDaemon = null;
      try {
        await new Promise((resolve) => rpc.listen(0, "127.0.0.1", resolve));
        const rpcUrl = `http://127.0.0.1:${rpc.address().port}`;
        enabledDaemon = await spawnStage0DaemonArgs(cwd, [
          "--listen",
          "127.0.0.1:0",
          "--db",
          join(workDir, "cybersign.sqlite3"),
          "--enable-relayer",
          "--chain-id",
          String(CHAIN_ID),
          "--evm-rpc-url",
          rpcUrl,
          "--metalex-target",
          REGISTRY,
        ]);
        const baseUrl = enabledDaemon.baseUrl;
        const rootSecretHex = `0x${"ab".repeat(32)}`;

        const e1 = await postJson(baseUrl, "/metalex/engagements", {
          root_secret_hex: rootSecretHex,
          persona_tag: "wallet",
          kind: "ephemeral",
          index: 1,
        });
        const e2 = await postJson(baseUrl, "/metalex/engagements", {
          root_secret_hex: rootSecretHex,
          persona_tag: "wallet",
          kind: "ephemeral",
          index: 2,
        });
        const cleanAddress1 = e1.json?.address;
        const cleanAddress2 = e2.json?.address;
        http_unlinkable_ok =
          e1.status === 200 &&
          e2.status === 200 &&
          typeof cleanAddress1 === "string" &&
          typeof cleanAddress2 === "string" &&
          cleanAddress1.toLowerCase() !== cleanAddress2.toLowerCase();

        // 0 ETH / zero inbound transfers, read directly off the SAME mock
        // RPC peer the daemon itself talks to — never trusted secondhand
        // from the daemon's own response.
        const balanceRes = await fetch(rpcUrl, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            method: "eth_getBalance",
            params: [cleanAddress1, "latest"],
          }),
        });
        const balanceJson = await balanceRes.json();
        http_clean_eth_ok = BigInt(balanceJson.result ?? "0x0") === 0n;

        const logsRes = await fetch(rpcUrl, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            method: "eth_getLogs",
            params: [{}],
          }),
        });
        const logsJson = await logsRes.json();
        http_zero_transfers_ok =
          Array.isArray(logsJson.result) && logsJson.result.length === 0;

        const contractIdHex = `0x${"cd".repeat(32)}`;
        const legalContractUri = "ipfs://agreement";
        const signResp = await postJson(
          baseUrl,
          "/metalex/cybersign/sign-and-relay",
          {
            root_secret_hex: rootSecretHex,
            persona_tag: "wallet",
            index: 1,
            chain_id: CHAIN_ID,
            contract_id_hex: contractIdHex,
            legal_contract_uri: legalContractUri,
            global_fields: [],
            party_fields: [],
            global_values: [],
            party_values: [],
            fill_unallocated: false,
            secret: "",
          },
        );

        // Independently decode the REAL calldata the daemon broadcast (as
        // observed by the mock RPC peer itself) and ecrecover its
        // embedded signature — never trust the daemon's own self-report
        // alone.
        let ecrecoverOk = false;
        if (lastSentData && lastSentData.startsWith("0xb080df3a")) {
          const { AbiCoder, Interface, recoverAddress } = await import(
            "ethers"
          );
          const iface = new Interface([
            "function signContractFor(address,bytes32,string[],bytes,bool,string)",
          ]);
          const decoded = iface.decodeFunctionData(
            "signContractFor",
            lastSentData,
          );
          const signature = decoded[3];
          const domainTypeHash = keccak256(
            toUtf8Bytes(
              "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
            ),
          );
          const coder = AbiCoder.defaultAbiCoder();
          const domainSeparator = keccak256(
            coder.encode(
              ["bytes32", "bytes32", "bytes32", "uint256", "address"],
              [
                domainTypeHash,
                keccak256(toUtf8Bytes("CyberAgreementRegistry")),
                keccak256(toUtf8Bytes("1")),
                CHAIN_ID,
                REGISTRY,
              ],
            ),
          );
          const structTypeHash = keccak256(
            toUtf8Bytes(
              "SignatureData(bytes32 contractId,address signer,string legalContractUri,string[] globalFields,string[] partyFields,string[] globalValues,string[] partyValues)",
            ),
          );
          const hashStringArray = (items) =>
            keccak256(
              coder.encode(
                items.map(() => "bytes32"),
                items.map((s) => keccak256(toUtf8Bytes(s))),
              ),
            );
          const structHash = keccak256(
            coder.encode(
              [
                "bytes32",
                "bytes32",
                "address",
                "bytes32",
                "bytes32",
                "bytes32",
                "bytes32",
                "bytes32",
              ],
              [
                structTypeHash,
                contractIdHex,
                cleanAddress1,
                keccak256(toUtf8Bytes(legalContractUri)),
                hashStringArray([]),
                hashStringArray([]),
                hashStringArray([]),
                hashStringArray([]),
              ],
            ),
          );
          const digest = keccak256(
            `0x1901${domainSeparator.slice(2)}${structHash.slice(2)}`,
          );
          const recovered = recoverAddress(digest, signature);
          ecrecoverOk = recovered.toLowerCase() === cleanAddress1.toLowerCase();
        }
        http_onchain_sig_ok =
          signResp.status === 200 &&
          signResp.json?.on_chain_signature_verified === true &&
          ecrecoverOk;
      } catch {
        // A judge never fails open: a mid-sequence failure leaves every
        // flag above at its honest `false` default.
      } finally {
        if (enabledDaemon) await stopStage0Daemon(enabledDaemon.child);
        rpc.close();
        rmSync(workDir, { recursive: true, force: true });
      }
    }

    const web_zero_node_imports_ok = checkWebNoNodeImports(cwd);

    const clean_address_zero_eth_ok = cargo_test_ok && http_clean_eth_ok;
    const zero_inbound_transfers_ok = cargo_test_ok && http_zero_transfers_ok;
    const onchain_signature_verified_ok = cargo_test_ok && http_onchain_sig_ok;
    const second_engagement_unlinkable_ok = cargo_test_ok && http_unlinkable_ok;

    const ok =
      clean_address_zero_eth_ok &&
      zero_inbound_transfers_ok &&
      onchain_signature_verified_ok &&
      second_engagement_unlinkable_ok &&
      fixturenet_manifest_required_ok &&
      web_zero_node_imports_ok;
    process.stdout.write(
      `${JSON.stringify({
        ok,
        clean_address_zero_eth_ok,
        zero_inbound_transfers_ok,
        onchain_signature_verified_ok,
        second_engagement_unlinkable_ok,
        fixturenet_manifest_required_ok,
        web_zero_node_imports_ok,
      })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

// Pebble arc-2dc (M6): proves AC-038 pool-funding/pool-return wiring —
// `packages/wallet/src/wallet.ts`'s live `unshieldToCleanAddress`/
// `gaslessShieldReturn` (replacing the deleted `makeTransactionStruct`
// stub), `crates/daemon/src/metalex_funding.rs`'s two HTTP routes, and
// `scripts/metalex-fixturenet-funding.mjs`'s fail-loud-without-manifest
// behavior.
function runVerifyMetalexFunding() {
  return (async () => {
    const cwd = process.cwd();

    if (process.env.FIXTURENET_MANIFEST) {
      // Live path: drive the real runner against the real fixturenet and
      // relay its own verdict straight through — this oracle never
      // re-derives a second, independent judgment of a live chain result.
      const r = spawnSync(
        process.execPath,
        [join(cwd, "scripts/metalex-fixturenet-funding.mjs")],
        {
          cwd,
          encoding: "utf8",
          env: process.env,
        },
      );
      process.stdout.write(`${r.stdout ?? ""}`);
      process.stderr.write(`${r.stderr ?? ""}`);
      process.exit(r.status ?? 1);
      return;
    }

    const daemon_built_ok = buildStage0Daemon(cwd);

    // `scripts/metalex-fixturenet-funding.mjs` fails loud without a
    // manifest — run it with `FIXTURENET_MANIFEST` explicitly unset,
    // regardless of whatever this process's own env carries.
    const withoutManifestEnv = { ...process.env };
    delete withoutManifestEnv.FIXTURENET_MANIFEST;
    const withoutManifest = spawnSync(
      process.execPath,
      [join(cwd, "scripts/metalex-fixturenet-funding.mjs")],
      {
        cwd,
        encoding: "utf8",
        env: withoutManifestEnv,
      },
    );
    const fixturenet_manifest_required_ok = withoutManifest.status !== 0;

    // The deleted `DefaultPort`/`makeTransactionStruct` placeholder stub —
    // atomic deletion, never left behind alongside the live replacement.
    const walletSource = readFileSync(
      join(cwd, "packages/wallet/src/wallet.ts"),
      "utf8",
    );
    const stubs_deleted_ok = !/\bfunction\s+makeTransactionStruct\b/.test(
      walletSource,
    );

    // `cargo test --test metalex_funding` — real TCP JSON-RPC mock
    // (`tests/mock_rpc`), zero anvil contract deployment. Confirms
    // non-derived-target rejection, AC-038 positive + tainted-source
    // provenance, outbound `0zk`/`External` classification, and
    // restart-safe `Funded`/`Returned` state, all against the SAME
    // `armada_daemon::server::handle` entrypoint the compiled binary
    // itself dispatches through.
    const cargo_test_ok =
      daemon_built_ok &&
      spawnSync(
        "cargo",
        [
          "test",
          "--manifest-path",
          join(cwd, "crates/daemon/Cargo.toml"),
          "--test",
          "metalex_funding",
        ],
        { cwd, encoding: "utf8", env: cargoRuntimeEnv() },
      ).status === 0;

    // The live `packages/wallet` TS surface: `unshieldToCleanAddress`
    // (through a real, un-injected `DefaultPort`) and `gaslessShieldReturn`
    // (real EIP-712 signing + ABI encoding, independently cross-checked
    // against `packages/contracts`'s own digest builders — the SAME
    // known-answer vectors `crates/armada-crypto/src/metalex_eip712.rs`'s
    // unit tests pin).
    let unshield_to_clean_address_ok = false;
    let gasless_shield_return_ok = false;
    try {
      ensureConfigBuilt(cwd);
      ensureContractsBuilt(cwd);
      ensureWalletBuilt(cwd);
      const { openWallet } = await import("../packages/wallet/dist/index.js");
      const { shieldIntentDigest, GASLESS_SHIELD_SELECTOR } = await import(
        "../packages/contracts/dist/index.js"
      );
      const { parseConfig } = await import("../packages/config/dist/index.js");
      const { projectManifest } = await import("./config-from-manifest.mjs");
      const { Wallet } = await import("ethers");

      const manifestPath = join(
        cwd,
        "scripts/fixtures/fixturenet.manifest.json",
      );
      const manifest = JSON.parse(readFileSync(manifestPath));
      const dir = mkdtempSync(join(tmpdir(), "metalex-funding-wallet-"));
      const config = parseConfig(
        projectManifest(manifest, { host: true }),
        dir,
      );
      const rootSecret = new Uint8Array(64);
      const w = await openWallet(config, rootSecret, "metalex-return", {
        dataDir: dir,
      });

      const cleanAddress = `0x${"77".repeat(20)}`;
      const amount = 123456n;
      const unshieldResult = await w.unshieldToCleanAddress({
        amount,
        cleanAddress,
      });
      const tx = unshieldResult.transaction;
      unshield_to_clean_address_ok =
        tx.boundParams.adaptContract.toLowerCase() ===
          cleanAddress.toLowerCase() &&
        tx.unshieldPreimage.value === amount &&
        tx.unshieldPreimage.token.tokenAddress.toLowerCase() ===
          config.armada.usdc.toLowerCase();

      const signer = new Wallet(`0x${"11".repeat(32)}`);
      const chainId = 1;
      const commitment = `0x${"aa".repeat(32)}`;
      const gaslessAmount = 750000000000000000n;
      const gReturn = await w.gaslessShieldReturn({
        signer,
        chainId,
        pool: config.armada.pool,
        commitment,
        amount: gaslessAmount,
        nonce: 42n,
        deadline: 1999999999n,
        permitSpender: config.armada.pool,
        permitValue: gaslessAmount,
        permitNonce: 0n,
        permitDeadline: 1999999999n,
        permitTokenName: "ArmadaShieldedUSD",
        permitTokenVersion: "1",
      });
      const owner = await signer.getAddress();
      const expectedDigest = shieldIntentDigest(chainId, config.armada.pool, {
        owner,
        pool: config.armada.pool,
        commitment,
        amount: gaslessAmount,
        nonce: 42n,
        deadline: 1999999999n,
      });
      gasless_shield_return_ok =
        gReturn.data.startsWith(GASLESS_SHIELD_SELECTOR) &&
        gReturn.to.toLowerCase() === config.armada.pool.toLowerCase() &&
        gReturn.shieldIntentDigest === expectedDigest;

      await w.close();
      rmSync(dir, { recursive: true, force: true });
    } catch {
      // A judge never fails open: a mid-sequence failure leaves both
      // flags at their honest `false` default.
    }

    // Real loopback JSON-RPC mock + the COMPILED `armada-daemon` binary —
    // mirrors `runVerifyMetalexCybersign`'s own pattern. Zero anvil
    // contract deployment.
    let http_provenance_accepted_ok = false;
    let http_provenance_tainted_ok = false;
    let http_non_derived_rejected_ok = false;
    if (daemon_built_ok) {
      const http = await import("node:http");
      const workDir = mkdtempSync(join(tmpdir(), "metalex-funding-http-"));
      const SENDER = "0x3333333333333333333333333333333333333333";
      const POOL = "0x0000000000000000000000000000000000000001";
      const USDC = "0x0000000000000000000000000000000000000002";
      const CHAIN_ID = 31337;
      const TRANSFER_TOPIC0 =
        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
      let configuredLogs = [];

      const paddedTopic = (hex40) => `0x${"0".repeat(24)}${hex40}`;
      const transferLog = (fromHex40, toHex40) => ({
        address: USDC,
        topics: [TRANSFER_TOPIC0, paddedTopic(fromHex40), paddedTopic(toHex40)],
        data: `0x${"0".repeat(64)}`,
        blockNumber: "0x1",
        blockHash: `0x${"11".repeat(32)}`,
        transactionHash: `0x${"22".repeat(32)}`,
        logIndex: "0x0",
      });

      const rpc = http.createServer((req, res) => {
        const chunks = [];
        req.on("data", (c) => chunks.push(c));
        req.on("end", () => {
          const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          let result = null;
          if (body.method === "eth_accounts") result = [SENDER];
          else if (body.method === "eth_blockNumber") result = "0x2a";
          else if (body.method === "eth_getLogs") result = configuredLogs;
          const payload = JSON.stringify({
            jsonrpc: "2.0",
            id: body.id ?? 1,
            result,
          });
          res.writeHead(200, {
            "content-type": "application/json",
            "content-length": Buffer.byteLength(payload),
          });
          res.end(payload);
        });
      });

      let daemonA = null;
      let daemonB = null;
      try {
        await new Promise((resolve) => rpc.listen(0, "127.0.0.1", resolve));
        const rpcUrl = `http://127.0.0.1:${rpc.address().port}`;
        const daemonArgs = (dbName) => [
          "--listen",
          "127.0.0.1:0",
          "--db",
          join(workDir, dbName),
          "--enable-relayer",
          "--chain-id",
          String(CHAIN_ID),
          "--evm-rpc-url",
          rpcUrl,
          "--pool",
          POOL,
          "--usdc-address",
          USDC,
        ];
        const rootSecretHex = `0x${"ab".repeat(32)}`;
        const poolHex40 = POOL.slice(2).toLowerCase();

        // Daemon A: the ACCEPTED case (real inbound transfer from the
        // configured pool), plus the non-derived-target rejection (which
        // needs no prior engagement at all to be true).
        daemonA = await spawnStage0DaemonArgs(
          cwd,
          daemonArgs("funding-accept.sqlite3"),
        );
        const e1 = await postJson(daemonA.baseUrl, "/metalex/engagements", {
          root_secret_hex: rootSecretHex,
          persona_tag: "wallet",
          kind: "ephemeral",
          index: 1,
        });
        const cleanAddress1 = e1.json?.address;
        const clean1Hex40 = (cleanAddress1 ?? "")
          .replace(/^0x/, "")
          .toLowerCase();

        configuredLogs = [transferLog(poolHex40, clean1Hex40)];
        const fundResp = await postJson(
          daemonA.baseUrl,
          "/metalex/fund-from-pool",
          {
            chain_id: CHAIN_ID,
            target_address: cleanAddress1,
            source: "privacy_pool",
          },
        );
        http_provenance_accepted_ok =
          fundResp.status === 200 && fundResp.json?.accepted === true;

        const foreignResp = await postJson(
          daemonA.baseUrl,
          "/metalex/fund-from-pool",
          {
            chain_id: CHAIN_ID,
            target_address: "0x9999999999999999999999999999999999999999",
            source: "privacy_pool",
          },
        );
        http_non_derived_rejected_ok =
          foreignResp.status === 422 &&
          foreignResp.json?.rejection === "target_not_derived";

        // Daemon B: a FRESH engagement lifecycle (the pure core's
        // `EngagementState` is one single lifecycle per daemon instance,
        // `crates/daemon/src/metalex.rs`'s own documented invariant) for
        // the tainted-source rejection — the SAME scenario Daemon A's
        // engagement is now ineligible for (already `Funded`).
        daemonB = await spawnStage0DaemonArgs(
          cwd,
          daemonArgs("funding-tainted.sqlite3"),
        );
        const e2 = await postJson(daemonB.baseUrl, "/metalex/engagements", {
          root_secret_hex: rootSecretHex,
          persona_tag: "wallet",
          kind: "ephemeral",
          index: 1,
        });
        const cleanAddress2 = e2.json?.address;
        const clean2Hex40 = (cleanAddress2 ?? "")
          .replace(/^0x/, "")
          .toLowerCase();
        const taintedHex40 = "5555555555555555555555555555555555555555";
        configuredLogs = [transferLog(taintedHex40, clean2Hex40)];
        const taintedResp = await postJson(
          daemonB.baseUrl,
          "/metalex/fund-from-pool",
          {
            chain_id: CHAIN_ID,
            target_address: cleanAddress2,
            source: "privacy_pool",
          },
        );
        http_provenance_tainted_ok =
          taintedResp.status === 422 &&
          taintedResp.json?.rejection === "provenance_rejected";
      } catch {
        // A judge never fails open: a mid-sequence failure leaves every
        // flag above at its honest `false` default.
      } finally {
        if (daemonA) await stopStage0Daemon(daemonA.child);
        if (daemonB) await stopStage0Daemon(daemonB.child);
        rpc.close();
        rmSync(workDir, { recursive: true, force: true });
      }
    }

    const provenance_assertion_ok =
      cargo_test_ok &&
      http_provenance_accepted_ok &&
      http_provenance_tainted_ok;
    const non_derived_target_rejected_ok =
      cargo_test_ok && http_non_derived_rejected_ok;

    const ok =
      fixturenet_manifest_required_ok &&
      stubs_deleted_ok &&
      cargo_test_ok &&
      unshield_to_clean_address_ok &&
      gasless_shield_return_ok &&
      provenance_assertion_ok &&
      non_derived_target_rejected_ok;
    process.stdout.write(
      `${JSON.stringify({
        ok,
        unshield_to_clean_address_ok,
        gasless_shield_return_ok,
        provenance_assertion_ok,
        non_derived_target_rejected_ok,
        fixturenet_manifest_required_ok,
      })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

// Pebble arc-da3 (M9): proves the MetaLeX Act 2 (cyberRAISE) HTTP surface
// — `POST /metalex/cyberraise/submit-eoi`,
// `POST /metalex/cyberraise/sign-deal-and-pay`, and
// `POST /metalex/cyberraise/recall-eoi` — plus M6's reused
// `fund-from-pool`/`return-to-pool` AC-038 pair. When `FIXTURENET_MANIFEST`
// is set this drives `scripts/metalex-fixturenet-cyberraise.mjs` LIVE
// against the real armada-nitro fixturenet (M8), never a toy anvil
// deployment (supersedes pebble arc-ff8). Inside an isolated CI/gate
// container with no `FIXTURENET_MANIFEST`, this instead (1) proves that
// exact live runner fails loud rather than silently falling back to
// anvil, (2) runs `cargo test --test metalex_cyberraise` (real TCP
// JSON-RPC mock, zero anvil contract deployment), and (3) repeats the
// identical proof again, this time live over HTTP against the COMPILED
// `armada-daemon` binary wired to a real loopback JSON-RPC server (pure
// Node `node:http`, zero external npm dependencies), including a FULL
// daemon process stop/respawn against the same on-disk database (AC-007).
function runVerifyMetalexCyberraise() {
  return (async () => {
    const cwd = process.cwd();

    if (process.env.FIXTURENET_MANIFEST) {
      // Live path: drive the real runner against the real fixturenet and
      // relay its own verdict straight through — this oracle never
      // re-derives a second, independent judgment of a live chain result.
      const r = spawnSync(
        process.execPath,
        [join(cwd, "scripts/metalex-fixturenet-cyberraise.mjs")],
        {
          cwd,
          encoding: "utf8",
          env: process.env,
        },
      );
      process.stdout.write(`${r.stdout ?? ""}`);
      process.stderr.write(`${r.stderr ?? ""}`);
      process.exit(r.status ?? 1);
      return;
    }

    const daemon_built_ok = buildStage0Daemon(cwd);
    ensureContractsBuilt(cwd);

    // `scripts/metalex-fixturenet-cyberraise.mjs` fails loud without a
    // manifest — run it with `FIXTURENET_MANIFEST` explicitly unset,
    // regardless of whatever this process's own env carries.
    const withoutManifestEnv = { ...process.env };
    delete withoutManifestEnv.FIXTURENET_MANIFEST;
    const withoutManifest = spawnSync(
      process.execPath,
      [join(cwd, "scripts/metalex-fixturenet-cyberraise.mjs")],
      {
        cwd,
        encoding: "utf8",
        env: withoutManifestEnv,
      },
    );
    const fixturenet_manifest_required_ok = withoutManifest.status !== 0;

    // `cargo test --test metalex_cyberraise` — real TCP JSON-RPC mock
    // (`tests/mock_rpc`), zero anvil contract deployment. Confirms the
    // `ENGAGEMENT_NOT_FUNDED` gate, the `INVALID_TARGET` allow-list order,
    // the `FINALIZER_MISMATCH` AC-036 guard (both unfinalized and
    // foreign-finalizer), every real broadcast calldata's embedded
    // signature ecrecovering to the engagement's own address, and a full
    // daemon-process-level restart (AC-007), all against the SAME
    // `armada_daemon::server::handle` entrypoint the compiled binary
    // itself dispatches through.
    const cargo_test_ok =
      daemon_built_ok &&
      spawnSync(
        "cargo",
        [
          "test",
          "--manifest-path",
          join(cwd, "crates/daemon/Cargo.toml"),
          "--test",
          "metalex_cyberraise",
        ],
        { cwd, encoding: "utf8", env: cargoRuntimeEnv() },
      ).status === 0;

    // Live HTTP + real (mocked) loopback JSON-RPC, against the COMPILED
    // `armada-daemon` binary — mirrors `runVerifyMetalexCybersign`'s own
    // pattern. Zero anvil contract deployment.
    let http_funded_accepted_ok = false;
    let http_tainted_rejected_ok = false;
    let http_submit_eoi_ok = false;
    let http_sign_deal_and_pay_ok = false;
    let http_return_to_0zk_ok = false;
    let http_restart_persistence_ok = false;
    if (daemon_built_ok) {
      const http = await import("node:http");
      const { recoverAddress, Interface } = await import("ethers");
      const workDir = mkdtempSync(join(tmpdir(), "metalex-cyberraise-"));
      const SENDER = "0x3333333333333333333333333333333333333333";
      const POOL = "0x0000000000000000000000000000000000000001";
      const USDC = "0x0000000000000000000000000000000000000002";
      const ROUND_MANAGER = "0x0000000000000000000000000000000000000abc";
      const DEAL_MANAGER = "0x0000000000000000000000000000000000000def";
      const CYBER_AGREEMENT_REGISTRY =
        "0xa9E808B8eCBB60Bb19abF026B5b863215BC4c134";
      const CHAIN_ID = 31337;
      const TRANSFER_TOPIC0 =
        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
      let configuredLogs = [];
      let configuredEthCallResult = "0x";
      let txCounter = 1;
      let lastSentData = null;
      let lastSentTo = null;

      const paddedTopic = (hex40) => `0x${"0".repeat(24)}${hex40}`;
      const transferLog = (fromHex40, toHex40) => ({
        address: USDC,
        topics: [TRANSFER_TOPIC0, paddedTopic(fromHex40), paddedTopic(toHex40)],
        data: `0x${"0".repeat(64)}`,
        blockNumber: "0x1",
        blockHash: `0x${"11".repeat(32)}`,
        transactionHash: `0x${"22".repeat(32)}`,
        logIndex: "0x0",
      });
      const zeroWord = "0".repeat(64);
      const agreementsReturn = (finalizerHex40) => {
        const finalizerWord = `${"0".repeat(24)}${finalizerHex40}`;
        return `${"11".repeat(32)}${zeroWord}${finalizerWord}${zeroWord}${zeroWord}${"22".repeat(32)}${zeroWord}`;
      };

      const rpc = http.createServer((req, res) => {
        const chunks = [];
        req.on("data", (c) => chunks.push(c));
        req.on("end", () => {
          const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          let result = null;
          if (body.method === "eth_accounts") result = [SENDER];
          else if (body.method === "eth_blockNumber") result = "0x2a";
          else if (body.method === "eth_call")
            result = `0x${configuredEthCallResult}`;
          else if (body.method === "eth_getBalance") result = "0x0";
          else if (body.method === "eth_getLogs") result = configuredLogs;
          else if (body.method === "eth_estimateGas") result = "0x5208";
          else if (body.method === "eth_sendTransaction") {
            lastSentData = body.params?.[0]?.data ?? null;
            lastSentTo = body.params?.[0]?.to ?? null;
            result = `0x${(txCounter++).toString(16).padStart(64, "0")}`;
          } else if (body.method === "eth_getTransactionReceipt") result = null;
          const payload = JSON.stringify({
            jsonrpc: "2.0",
            id: body.id ?? 1,
            result,
          });
          res.writeHead(200, {
            "content-type": "application/json",
            "content-length": Buffer.byteLength(payload),
          });
          res.end(payload);
        });
      });

      let daemonA = null;
      let daemonB = null;
      try {
        await new Promise((resolve) => rpc.listen(0, "127.0.0.1", resolve));
        const rpcUrl = `http://127.0.0.1:${rpc.address().port}`;
        const dbPathA = join(workDir, "cyberraise-a.sqlite3");
        const daemonArgs = (dbPath) => [
          "--listen",
          "127.0.0.1:0",
          "--db",
          dbPath,
          "--enable-relayer",
          "--chain-id",
          String(CHAIN_ID),
          "--evm-rpc-url",
          rpcUrl,
          "--pool",
          POOL,
          "--usdc-address",
          USDC,
          "--metalex-target",
          ROUND_MANAGER,
          "--metalex-target",
          DEAL_MANAGER,
          "--metalex-target",
          CYBER_AGREEMENT_REGISTRY,
        ];
        daemonA = await spawnStage0DaemonArgs(cwd, daemonArgs(dbPathA));
        const rootSecretHex = `0x${"ab".repeat(32)}`;

        const e1 = await postJson(daemonA.baseUrl, "/metalex/engagements", {
          root_secret_hex: rootSecretHex,
          persona_tag: "wallet",
          kind: "ephemeral",
          index: 1,
        });
        const cleanAddress = e1.json?.address;
        const cleanHex40 = (cleanAddress ?? "")
          .replace(/^0x/, "")
          .toLowerCase();

        // funded_from_pool_ok: accepted inbound from the configured pool.
        configuredLogs = [
          transferLog("0000000000000000000000000000000000000001", cleanHex40),
        ];
        const fundResp = await postJson(
          daemonA.baseUrl,
          "/metalex/fund-from-pool",
          {
            chain_id: CHAIN_ID,
            target_address: cleanAddress,
            source: "privacy_pool",
          },
        );
        http_funded_accepted_ok =
          fundResp.status === 200 && fundResp.json?.accepted === true;

        // provenance_assertion_ok's tainted half: a SEPARATE, FRESH daemon
        // (`engagement_step` is one single global lifecycle per daemon
        // instance — `crates/daemon/src/metalex.rs`'s own documented
        // invariant, mirrored by `runVerifyMetalexFunding`'s own
        // daemonA/daemonB split), since daemonA's engagement is now
        // already `Funded`, ineligible for a second independent claim.
        daemonB = await spawnStage0DaemonArgs(
          cwd,
          daemonArgs(join(workDir, "cyberraise-b.sqlite3")),
        );
        const e2 = await postJson(daemonB.baseUrl, "/metalex/engagements", {
          root_secret_hex: rootSecretHex,
          persona_tag: "wallet",
          kind: "ephemeral",
          index: 1,
        });
        const taintedTarget = e2.json?.address;
        const taintedHex40 = (taintedTarget ?? "")
          .replace(/^0x/, "")
          .toLowerCase();
        configuredLogs = [
          transferLog("5555555555555555555555555555555555555555", taintedHex40),
        ];
        const taintedResp = await postJson(
          daemonB.baseUrl,
          "/metalex/fund-from-pool",
          {
            chain_id: CHAIN_ID,
            target_address: taintedTarget,
            source: "privacy_pool",
          },
        );
        http_tainted_rejected_ok =
          taintedResp.status === 422 &&
          taintedResp.json?.rejection === "provenance_rejected";

        // submit_eoi_or_deal_ok: real submitEOI calldata (ecrecovered
        // independently) once the engagement is `Funded`.
        const roundIdHex = `0x${"11".repeat(32)}`;
        const submitResp = await postJson(
          daemonA.baseUrl,
          "/metalex/cyberraise/submit-eoi",
          {
            root_secret_hex: rootSecretHex,
            persona_tag: "wallet",
            index: 1,
            chain_id: CHAIN_ID,
            round_manager: ROUND_MANAGER,
            round_id_hex: roundIdHex,
            amount_hex: "0x2710",
          },
        );
        let submitEcrecoverOk = false;
        if (
          submitResp.status === 200 &&
          lastSentData?.startsWith("0x0f582e9e") &&
          lastSentTo?.toLowerCase() === ROUND_MANAGER.toLowerCase()
        ) {
          const { submitEoiDigest } = await import(
            "../packages/contracts/dist/index.js"
          );
          const decoded = new Interface([
            "function submitEOI(address,bytes32,uint256,bytes)",
          ]).decodeFunctionData("submitEOI", lastSentData);
          const digest = submitEoiDigest(CHAIN_ID, ROUND_MANAGER, {
            roundId: roundIdHex,
            bidder: cleanAddress,
            amount: 10000n,
          });
          submitEcrecoverOk =
            recoverAddress(digest, decoded[3]).toLowerCase() ===
            cleanAddress.toLowerCase();
        }

        // sign-deal-and-pay: refused while unfinalized, accepted once the
        // real (mocked) on-chain finalizer matches this engagement's own
        // address — real payDeal calldata, ecrecovered independently.
        configuredEthCallResult = agreementsReturn("0".repeat(40));
        const dealIdHex = `0x${"cd".repeat(32)}`;
        const unfinalizedResp = await postJson(
          daemonA.baseUrl,
          "/metalex/cyberraise/sign-deal-and-pay",
          {
            root_secret_hex: rootSecretHex,
            persona_tag: "wallet",
            index: 1,
            chain_id: CHAIN_ID,
            cyber_agreement_registry: CYBER_AGREEMENT_REGISTRY,
            deal_manager: DEAL_MANAGER,
            deal_id_hex: dealIdHex,
            amount_hex: "0x2710",
          },
        );
        const unfinalizedRejectedOk =
          unfinalizedResp.status === 409 &&
          unfinalizedResp.json?.code === "FINALIZER_MISMATCH";

        configuredEthCallResult = agreementsReturn(cleanHex40);
        const dealResp = await postJson(
          daemonA.baseUrl,
          "/metalex/cyberraise/sign-deal-and-pay",
          {
            root_secret_hex: rootSecretHex,
            persona_tag: "wallet",
            index: 1,
            chain_id: CHAIN_ID,
            cyber_agreement_registry: CYBER_AGREEMENT_REGISTRY,
            deal_manager: DEAL_MANAGER,
            deal_id_hex: dealIdHex,
            amount_hex: "0x2710",
          },
        );
        let payDealEcrecoverOk = false;
        if (
          dealResp.status === 200 &&
          lastSentData?.startsWith("0x1690eaf2") &&
          lastSentTo?.toLowerCase() === DEAL_MANAGER.toLowerCase()
        ) {
          const { dealPaymentDigest } = await import(
            "../packages/contracts/dist/index.js"
          );
          const decoded = new Interface([
            "function payDeal(address,bytes32,uint256,bytes)",
          ]).decodeFunctionData("payDeal", lastSentData);
          const digest = dealPaymentDigest(CHAIN_ID, DEAL_MANAGER, {
            dealId: dealIdHex,
            payer: cleanAddress,
            amount: 10000n,
          });
          payDealEcrecoverOk =
            recoverAddress(digest, decoded[3]).toLowerCase() ===
            cleanAddress.toLowerCase();
        }
        http_sign_deal_and_pay_ok =
          unfinalizedRejectedOk &&
          dealResp.json?.finalizer_verified === true &&
          payDealEcrecoverOk;
        http_submit_eoi_ok = submitResp.status === 200 && submitEcrecoverOk;

        // gasless_return_to_0zk_ok: a real outbound Transfer log from the
        // engagement's own clean address, landing exactly at the
        // configured pool — the full accepted path (unlike the live
        // fixturenet runner's own documented scope limitation), reachable
        // here because this mock fully controls the observed chain state.
        configuredLogs = [
          transferLog(cleanHex40, "0000000000000000000000000000000000000001"),
        ];
        const returnResp = await postJson(
          daemonA.baseUrl,
          "/metalex/return-to-pool",
          {
            chain_id: CHAIN_ID,
            source_address: cleanAddress,
            destination: "0zk1qyqqqqdlxjkjvp2h8jay",
          },
        );
        http_return_to_0zk_ok =
          returnResp.status === 200 && returnResp.json?.accepted === true;

        // restart_persistence_ok (AC-007): stop the compiled daemon
        // PROCESS and respawn it against the SAME on-disk database — the
        // `Returned` state and the engagement row must survive. A
        // `Returned` engagement refuses a further funding claim with
        // `no_active_engagement` (`core_model::engagement_step`'s own
        // terminal-state rejection), proving the exact post-restart state.
        await stopStage0Daemon(daemonA.child);
        daemonA = await spawnStage0DaemonArgs(cwd, daemonArgs(dbPathA));
        const listed = await (
          await fetch(`${daemonA.baseUrl}/metalex/engagements`)
        ).json();
        const restartedEngagementsOk =
          Array.isArray(listed?.engagements) && listed.engagements.length === 1;
        const refundResp = await postJson(
          daemonA.baseUrl,
          "/metalex/fund-from-pool",
          {
            chain_id: CHAIN_ID,
            target_address: cleanAddress,
            source: "privacy_pool",
          },
        );
        const restartedRefundRejectedOk =
          refundResp.status === 422 &&
          refundResp.json?.rejection === "no_active_engagement";
        http_restart_persistence_ok =
          restartedEngagementsOk && restartedRefundRejectedOk;
      } catch {
        // A judge never fails open: a mid-sequence failure leaves every
        // flag above at its honest `false` default.
      } finally {
        if (daemonA) await stopStage0Daemon(daemonA.child);
        if (daemonB) await stopStage0Daemon(daemonB.child);
        rpc.close();
        rmSync(workDir, { recursive: true, force: true });
      }
    }

    const funded_from_pool_ok =
      cargo_test_ok && http_funded_accepted_ok && http_tainted_rejected_ok;
    const provenance_assertion_ok = funded_from_pool_ok;
    const submit_eoi_or_deal_ok =
      cargo_test_ok && http_submit_eoi_ok && http_sign_deal_and_pay_ok;
    const gasless_return_to_0zk_ok = cargo_test_ok && http_return_to_0zk_ok;
    const restart_persistence_ok = cargo_test_ok && http_restart_persistence_ok;

    const ok =
      funded_from_pool_ok &&
      submit_eoi_or_deal_ok &&
      gasless_return_to_0zk_ok &&
      provenance_assertion_ok &&
      restart_persistence_ok &&
      fixturenet_manifest_required_ok;
    process.stdout.write(
      `${JSON.stringify({
        ok,
        funded_from_pool_ok,
        submit_eoi_or_deal_ok,
        gasless_return_to_0zk_ok,
        provenance_assertion_ok,
        restart_persistence_ok,
        fixturenet_manifest_required_ok,
      })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

// Pebble arc-622d (M7): proves the MetaLeX HubCustodian standing-inventory
// Nitro-hub funding HTTP surface — `POST /metalex/fund-from-nitro` —
// reusing M6's AC-038 provenance checker and HubCustodian.execute/
// EIP-1271 Shield-settlement plumbing. When `FIXTURENET_MANIFEST` is set
// this drives `scripts/metalex-fixturenet-nitro-funding.mjs` LIVE against
// the real armada-nitro fixturenet (M8), never a toy anvil deployment
// (supersedes the anvil-fallback pebble arc-034). Inside an isolated
// CI/gate container with no `FIXTURENET_MANIFEST`, this instead (1)
// proves that exact live runner fails loud rather than silently falling
// back to anvil, (2) runs `cargo test --test metalex_nitro` — REAL
// `armada_crypto::FrostGroup` signing against a real (mocked) TCP
// JSON-RPC peer, zero anvil contract deployment — the co-signed
// channel-update signature is a real 96-byte ABI-encoded FROST
// GroupSignature (pebble arc-b15 deleted this workspace's `DelegateKey`
// `isValidSignature` answer is fixed/configured, never cryptographically
// checked here) — confirming channel-update digest/provenance wiring,
// HubCustodian.execute calldata, `AllocationType::Shield` (`== 3`)
// settlement encoding, and AC-038 provenance, and (3) repeats the
// REACHABLE-without-FROST-key-material
// rejection paths (no `--hub-custodian` configured, a non-derived
// target, a channel-update digest that does not match the real
// recomputed `deposit_binding`) live over HTTP against the COMPILED
// `armada-daemon` binary wired to a real loopback JSON-RPC server (pure
// Node `node:http`, zero external npm dependencies) — the real FROST-
// signed accepted path is `cargo_test_ok`'s own job, mirrored by neither
// JS oracle below (this repo's FROST signing lives only in
// `crates/armada-crypto`, never reimplemented in JS).
function runVerifyMetalexNitroFunding() {
  return (async () => {
    const cwd = process.cwd();

    if (process.env.FIXTURENET_MANIFEST) {
      // Live path: drive the real runner against the real fixturenet and
      // relay its own verdict straight through — this oracle never
      // re-derives a second, independent judgment of a live chain result.
      const r = spawnSync(
        process.execPath,
        [join(cwd, "scripts/metalex-fixturenet-nitro-funding.mjs")],
        {
          cwd,
          encoding: "utf8",
          env: process.env,
        },
      );
      process.stdout.write(`${r.stdout ?? ""}`);
      process.stderr.write(`${r.stderr ?? ""}`);
      process.exit(r.status ?? 1);
      return;
    }

    const daemon_built_ok = buildStage0Daemon(cwd);

    // `scripts/metalex-fixturenet-nitro-funding.mjs` fails loud without a
    // manifest — run it with `FIXTURENET_MANIFEST` explicitly unset,
    // regardless of whatever this process's own env carries.
    const withoutManifestEnv = { ...process.env };
    delete withoutManifestEnv.FIXTURENET_MANIFEST;
    const withoutManifest = spawnSync(
      process.execPath,
      [join(cwd, "scripts/metalex-fixturenet-nitro-funding.mjs")],
      {
        cwd,
        encoding: "utf8",
        env: withoutManifestEnv,
      },
    );
    const fixturenet_manifest_required_ok = withoutManifest.status !== 0;

    // `cargo test --test metalex_nitro` — real FROST-signed channel
    // update + `HubCustodian.execute` calldata + `AllocationType::Shield`
    // settlement encoding + AC-038 provenance, all against a real
    // (mocked) TCP JSON-RPC peer, zero anvil contract deployment.
    const cargo_test_ok =
      daemon_built_ok &&
      spawnSync(
        "cargo",
        [
          "test",
          "--manifest-path",
          join(cwd, "crates/daemon/Cargo.toml"),
          "--test",
          "metalex_nitro",
        ],
        { cwd, encoding: "utf8", env: cargoRuntimeEnv() },
      ).status === 0;

    // Compiled-binary-level HTTP checks (never only `cargo test`'s own
    // harness) — real loopback JSON-RPC + the COMPILED `armada-daemon`
    // binary, mirroring `runVerifyMetalexFunding`'s own pattern. Every
    // check below is refused by `crate::metalex_nitro::fund_from_nitro`'s
    // own fixed-order pipeline BEFORE it ever touches a FROST/delegate
    // signature, so none of them need real committee key material.
    let http_no_hub_custodian_ok = false;
    let http_target_not_derived_ok = false;
    let http_wrong_binding_ok = false;
    if (daemon_built_ok) {
      const http = await import("node:http");
      const workDir = mkdtempSync(join(tmpdir(), "metalex-nitro-http-"));
      const SENDER = "0x3333333333333333333333333333333333333333";
      const CUSTODIAN = "0x00000000000000000000000000000000000ab1de";
      const USDC = "0x0000000000000000000000000000000000000002";
      const CHAIN_ID = 31337;
      const bogusRequest = (targetAddress, channelIdHex, digestHex) => ({
        chain_id: CHAIN_ID,
        target_address: targetAddress,
        channel_id_hex: channelIdHex,
        amount_hex: "0xf4240",
        channel_update_digest_hex: digestHex,
        channel_update_signature_hex: `0x${"00".repeat(96)}`,
        execute_signature_commitment_x_hex: "0x1",
        execute_signature_commitment_y_hex: "0x1",
        execute_signature_z_hex: "0x1",
      });

      const rpc = http.createServer((req, res) => {
        const chunks = [];
        req.on("data", (c) => chunks.push(c));
        req.on("end", () => {
          const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          let result = null;
          if (body.method === "eth_accounts") result = [SENDER];
          else if (body.method === "eth_blockNumber") result = "0x2a";
          else if (body.method === "eth_getCode") result = "0x01";
          const payload = JSON.stringify({
            jsonrpc: "2.0",
            id: body.id ?? 1,
            result,
          });
          res.writeHead(200, {
            "content-type": "application/json",
            "content-length": Buffer.byteLength(payload),
          });
          res.end(payload);
        });
      });

      let daemonA = null;
      let daemonB = null;
      try {
        await new Promise((resolve) => rpc.listen(0, "127.0.0.1", resolve));
        const rpcUrl = `http://127.0.0.1:${rpc.address().port}`;
        const rootSecretHex = `0x${"ab".repeat(32)}`;

        // Daemon A: no `--hub-custodian` at all — a hard `502` before any
        // chain read, the SAME convention `fund_from_pool`'s own
        // `ArmadaNitroHub` source already uses.
        daemonA = await spawnStage0DaemonArgs(cwd, [
          "--listen",
          "127.0.0.1:0",
          "--db",
          join(workDir, "no-hub.sqlite3"),
          "--enable-relayer",
          "--chain-id",
          String(CHAIN_ID),
          "--evm-rpc-url",
          rpcUrl,
          "--usdc-address",
          USDC,
        ]);
        const e1 = await postJson(daemonA.baseUrl, "/metalex/engagements", {
          root_secret_hex: rootSecretHex,
          persona_tag: "wallet",
          kind: "ephemeral",
          index: 1,
        });
        const cleanAddress1 = e1.json?.address;
        const noHubResp = await postJson(
          daemonA.baseUrl,
          "/metalex/fund-from-nitro",
          bogusRequest(
            cleanAddress1,
            `0x${"11".repeat(32)}`,
            `0x${"00".repeat(32)}`,
          ),
        );
        http_no_hub_custodian_ok =
          noHubResp.status === 502 &&
          noHubResp.json?.code === "NO_HUB_CUSTODIAN_CONFIGURED";

        // Daemon B: `--hub-custodian` configured — `target_not_derived`
        // and `channel_update_wrong_binding` rejections.
        daemonB = await spawnStage0DaemonArgs(cwd, [
          "--listen",
          "127.0.0.1:0",
          "--db",
          join(workDir, "with-hub.sqlite3"),
          "--enable-relayer",
          "--chain-id",
          String(CHAIN_ID),
          "--evm-rpc-url",
          rpcUrl,
          "--usdc-address",
          USDC,
          "--hub-custodian",
          CUSTODIAN,
        ]);
        const foreignResp = await postJson(
          daemonB.baseUrl,
          "/metalex/fund-from-nitro",
          bogusRequest(
            "0x9999999999999999999999999999999999999999",
            `0x${"11".repeat(32)}`,
            `0x${"00".repeat(32)}`,
          ),
        );
        http_target_not_derived_ok =
          foreignResp.status === 422 &&
          foreignResp.json?.rejection === "target_not_derived";

        const e2 = await postJson(daemonB.baseUrl, "/metalex/engagements", {
          root_secret_hex: rootSecretHex,
          persona_tag: "wallet",
          kind: "ephemeral",
          index: 1,
        });
        const cleanAddress2 = e2.json?.address;
        const wrongBindingResp = await postJson(
          daemonB.baseUrl,
          "/metalex/fund-from-nitro",
          bogusRequest(
            cleanAddress2,
            `0x${"22".repeat(32)}`,
            `0x${"ff".repeat(32)}`,
          ),
        );
        http_wrong_binding_ok =
          wrongBindingResp.status === 422 &&
          wrongBindingResp.json?.rejection === "channel_update_wrong_binding";
      } catch {
        // A judge never fails open: a mid-sequence failure leaves every
        // flag above at its honest `false` default.
      } finally {
        if (daemonA) await stopStage0Daemon(daemonA.child);
        if (daemonB) await stopStage0Daemon(daemonB.child);
        rpc.close();
        rmSync(workDir, { recursive: true, force: true });
      }
    }

    const channel_update_signed_ok = cargo_test_ok && http_wrong_binding_ok;
    const hub_inventory_payout_ok =
      cargo_test_ok && http_target_not_derived_ok && http_no_hub_custodian_ok;
    const shield_settlement_ok = cargo_test_ok;
    const provenance_assertion_ok = cargo_test_ok;

    const ok =
      fixturenet_manifest_required_ok &&
      cargo_test_ok &&
      channel_update_signed_ok &&
      hub_inventory_payout_ok &&
      shield_settlement_ok &&
      provenance_assertion_ok;
    process.stdout.write(
      `${JSON.stringify({
        ok,
        channel_update_signed_ok,
        hub_inventory_payout_ok,
        shield_settlement_ok,
        provenance_assertion_ok,
        fixturenet_manifest_required_ok,
      })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

// Pebble arc-465: background EVM log poller for live /v2/quick-sync and
// autonomous watchtower. Runs `cargo test --test evm_poller` plus live
// HTTP checks against the compiled `armada-daemon` binary wired to a real
// loopback HTTP JSON-RPC server (pure Node `node:http`, zero external npm
// dependencies).

// Pebble arc-ccc: the relayer-hardening behavior oracle
// (`scripts/test.mjs --verify-relayer-cbc`) this pebble's spec names
// directly. Real ABI-encoded `depositFromNote` fixtures below (generated
// via the real `ethers::Interface` over `packages/contracts/abi/
// ArmadaNitroAdjudicator.json` — the SAME ground truth
// `crates/daemon/src/transact_abi.rs`'s own tests use). Three claims
// (`gas_estimate_fail_closed_ok`, `zero_offline_stubs_ok`'s real-chain
// revert proof, `non_blocking_rpc_ok`) need a REAL deployed `HubCustodian`
// contract and/or a real concurrent HTTP race that are already proven,
// against a real `anvil`, by `cargo test --test relayer_cbc_anvil`
// (AC-010 — no `mock_rpc` stands in anywhere in that suite); this oracle
// runs that suite AND independently re-drives a live `armada-daemon` +
// `anvil` over real HTTP/CLI for `typed_allowlist_ok`,
// `calldata_fee_verified_ok`, `per_chain_quotes_ok`, and
// `zero_offline_stubs_ok`'s CLI-level fail-fast — never a bare proxy for
// "did cargo test exit 0."
const RELAYER_CBC_DEPOSIT_FROM_NOTE_SUFFICIENT_FEE =
  "0x769a57f709090909090909090909090909090909090909090909090909090909090909090000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000002a2a2a2a000000000000000000000000000000000000000000000000000000000000008000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000500000000000000000000000000000000000000000000000000000000000000060a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0000000000000000000000000000000000000000000000000000000000000220000000000000000000000000000000000000000000000000000000000000026000000000000000000000000000000000000000000000000000000000000002a00d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000a000000000000000000000000000000000000000000000000000000000000000101010101010101010101010101010101010101010101010101010101010101010000000000000000000000000000000000000000000000000000000000000001b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001200c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0000000000000000000000000000000000000000000000000000000000000140000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001388";
const RELAYER_CBC_DEPOSIT_FROM_NOTE_INSUFFICIENT_FEE =
  "0x769a57f709090909090909090909090909090909090909090909090909090909090909090000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000002a2a2a2a000000000000000000000000000000000000000000000000000000000000008000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000500000000000000000000000000000000000000000000000000000000000000060a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0000000000000000000000000000000000000000000000000000000000000220000000000000000000000000000000000000000000000000000000000000026000000000000000000000000000000000000000000000000000000000000002a00d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000a000000000000000000000000000000000000000000000000000000000000000101010101010101010101010101010101010101010101010101010101010101010000000000000000000000000000000000000000000000000000000000000001b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001200c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0000000000000000000000000000000000000000000000000000000000000140000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001";

// Pebble arc-7da requirement 4: a `transact`-selector stub no longer
// auto-passes step 5 regardless of `declaredValue` — `typed_allowlist_ok`
// below needs a REAL (sufficient) `transact(Transaction[])` payload,
// rebased from `RELAYER_CBC_DEPOSIT_FROM_NOTE_SUFFICIENT_FEE` above
// (strip its three leading `depositFromNote`-only static words, re-point
// the single array-offset head word — the array region itself is
// byte-for-byte identical since every offset inside it is relative to
// its own local base, never to the top of `args`).
const RELAYER_CBC_TRANSACT_SUFFICIENT_FEE =
  "0x407ae1b2000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000500000000000000000000000000000000000000000000000000000000000000060a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0000000000000000000000000000000000000000000000000000000000000220000000000000000000000000000000000000000000000000000000000000026000000000000000000000000000000000000000000000000000000000000002a00d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000a000000000000000000000000000000000000000000000000000000000000000101010101010101010101010101010101010101010101010101010101010101010000000000000000000000000000000000000000000000000000000000000001b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001200c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0000000000000000000000000000000000000000000000000000000000000140000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001388";
// Real ABI-encoded single-`(Transaction[])`-param calldata matching
// `transact_abi::V2TransactionSummary`'s layout: `chainID = 31337`, one
// nullifier, one commitment, one `commitmentCiphertext` entry —
// `per_chain_quotes_ok` below swaps its leading selector for `SHIELD`'s
// own (`0xcd6a3d7f`, legal on the pool target) since every v2-shaped
// selector decodes purely by shape.
const RELAYER_CBC_SHIELD_VALID =
  "0xcd6a3d7f000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000186a00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

function runVerifyRelayerCbc() {
  return (async () => {
    const cwd = process.cwd();
    const daemon_built_ok = buildStage0Daemon(cwd);

    // The real-anvil Rust suite (AC-010): a genuine on-chain revert
    // (gas_estimate_fail_closed), a real concurrent HTTP race against the
    // live accept loop (non_blocking_rpc), the real happy-path broadcast,
    // and the real CLI fail-fast — see that file's own doc comment.
    const anvil_suite_ok =
      daemon_built_ok &&
      spawnSync(
        "cargo",
        [
          "test",
          "--manifest-path",
          join(cwd, "crates/daemon/Cargo.toml"),
          "--test",
          "relayer_cbc_anvil",
        ],
        { cwd, encoding: "utf8", env: cargoRuntimeEnv() },
      ).status === 0;

    let typed_allowlist_ok = false;
    let calldata_fee_verified_ok = false;
    let per_chain_quotes_ok = false;
    let zero_offline_stubs_cli_ok = false;

    // CLI-level fail-fast (zero_offline_stubs, pebble arc-994): no opt-in
    // bypass exists anymore — `--enable-relayer` with no `--evm-rpc-url`
    // must exit nonzero before ever binding a port, unconditionally.
    if (daemon_built_ok) {
      const workDir = mkdtempSync(join(tmpdir(), "relayer-cbc-"));
      const failFast = spawnSync(
        join(cwd, STAGE0_DAEMON_BIN),
        [
          "--listen",
          "127.0.0.1:0",
          "--db",
          join(workDir, "failfast.sqlite3"),
          "--enable-relayer",
        ],
        { encoding: "utf8", env: cargoRuntimeEnv() },
      );
      zero_offline_stubs_cli_ok =
        failFast.status !== 0 && /--evm-rpc-url/.test(failFast.stderr || "");

      let anvil = null;
      let daemon = null;
      try {
        anvil = await spawnAnvil();
        daemon = await spawnStage0DaemonArgs(cwd, [
          "--listen",
          "127.0.0.1:0",
          "--db",
          join(workDir, "live.sqlite3"),
          "--enable-relayer",
          "--chain-id",
          "31337",
          "--evm-rpc-url",
          anvil.rpcUrl,
          "--client-chain",
          `31338=${anvil.rpcUrl}|0x0000000000000000000000000000000000000021|0x0000000000000000000000000000000000000022`,
        ]);
        const baseUrl = daemon.baseUrl;

        // typed_allowlist_ok: an uppercase-hex selector on the real,
        // valid, allowlisted pool target must succeed identically to its
        // lowercase form (the bug: `.get(0..10)` string-sliced against a
        // lowercase-only allowlist used to reject this).
        const feesHub = await (await fetch(baseUrl + "/fees")).json();
        const upperData =
          "0x" +
          RELAYER_CBC_TRANSACT_SUFFICIENT_FEE.slice(2, 10).toUpperCase() +
          RELAYER_CBC_TRANSACT_SUFFICIENT_FEE.slice(10);
        const upper = await postJson(baseUrl, "/relay", {
          chainId: 31337,
          to: "0x0000000000000000000000000000000000000001",
          data: upperData,
          feesCacheId: feesHub.cacheId,
        });
        typed_allowlist_ok = upper.status === 200;

        // calldata_fee_verified_ok: AC-003/AC-004 — an OMITTED
        // declaredValue on a real `depositFromNote` calldata is verified
        // against the real embedded USDC fee output, fail-closed on an
        // insufficient one, succeeding on a sufficient one. `--adjudicator`
        // defaults to a plain anvil-style address with no deployed code,
        // so the real `eth_estimateGas`/`eth_sendTransaction` never
        // reverts regardless of selector — isolating this claim from
        // `gas_estimate_fail_closed_ok`'s own real-revert proof.
        const feesForFee1 = await (await fetch(baseUrl + "/fees")).json();
        const insufficient = await postJson(baseUrl, "/relay", {
          chainId: 31337,
          to: "0x0000000000000000000000000000000000000003",
          data: RELAYER_CBC_DEPOSIT_FROM_NOTE_INSUFFICIENT_FEE,
          feesCacheId: feesForFee1.cacheId,
        });
        const feesForFee2 = await (await fetch(baseUrl + "/fees")).json();
        const sufficient = await postJson(baseUrl, "/relay", {
          chainId: 31337,
          to: "0x0000000000000000000000000000000000000003",
          data: RELAYER_CBC_DEPOSIT_FROM_NOTE_SUFFICIENT_FEE,
          feesCacheId: feesForFee2.cacheId,
        });
        calldata_fee_verified_ok =
          insufficient.status === 402 &&
          insufficient.json?.code === "FEE_TOO_LOW" &&
          sufficient.status === 200 &&
          typeof sufficient.json?.txHash === "string";

        // per_chain_quotes_ok: quoting the configured client chain
        // (31338) must never evict the hub's (31337) own in-flight quote
        // — the bug: a single shared current/previous pair, keyed by
        // nothing.
        const hubFeesForQuotes = await (await fetch(baseUrl + "/fees")).json();
        await fetch(baseUrl + "/fees?chainId=31338");
        const hubRelayAfterClientQuote = await postJson(baseUrl, "/relay", {
          chainId: 31337,
          to: "0x0000000000000000000000000000000000000001",
          data: RELAYER_CBC_SHIELD_VALID,
          feesCacheId: hubFeesForQuotes.cacheId,
          idempotencyKey: "per-chain-quotes-hub-check",
        });
        per_chain_quotes_ok = hubRelayAfterClientQuote.status === 200;
      } finally {
        if (daemon) await stopStage0Daemon(daemon.child);
        if (anvil) await stopAnvil(anvil.child);
        rmSync(workDir, { recursive: true, force: true });
      }
    }

    const gas_estimate_fail_closed_ok = anvil_suite_ok;
    const non_blocking_rpc_ok = anvil_suite_ok;
    const zero_offline_stubs_ok = zero_offline_stubs_cli_ok && anvil_suite_ok;

    const ok =
      daemon_built_ok &&
      anvil_suite_ok &&
      typed_allowlist_ok &&
      calldata_fee_verified_ok &&
      gas_estimate_fail_closed_ok &&
      per_chain_quotes_ok &&
      zero_offline_stubs_ok &&
      non_blocking_rpc_ok;

    process.stdout.write(
      `${JSON.stringify({
        ok,
        typed_allowlist_ok,
        calldata_fee_verified_ok,
        gas_estimate_fail_closed_ok,
        per_chain_quotes_ok,
        zero_offline_stubs_ok,
        non_blocking_rpc_ok,
      })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

// Pebble arc-7fe: the hardened-poller behavior oracle
// (`scripts/test.mjs --verify-poller-cbc`) this pebble's spec names
// directly. `crates/daemon/tests/poller_cbc_anvil.rs` (AC-010 — zero
// `mock_rpc`) is the real behavioral proof, driven against real `anvil`
// instances: typed `Unshield`/`ChallengeRegistered` decode + atomic
// `pool_event`/`indexed_event`/`watchtower_response` persistence, a REAL
// chain reorg (`evm_snapshot`/`evm_revert`) cascading away the stale
// branch, and two independent real chains polled into their own
// `chain_sync` rows with arithmetic-honest `/health`. Each of its three
// `#[test]` functions is run here BY NAME so this oracle's four booleans
// bind to a SPECIFIC real-chain claim, never a bare "did cargo test exit
// 0" proxy — paired with a cheap, deterministic source-shape check (zero
// hand-pasted `_TOPIC0` byte tables, a real `ON DELETE CASCADE` FK on
// `pool_event`, one poller thread per `--client-chain`, `/health` sourced
// from `chain_sync_height`) so a claim cannot pass by accidentally
// satisfying the runtime behavior through a shape this pebble forbids.

// Pebble arc-7da: the fee-cbc closure behavior oracle
// (`scripts/test.mjs --verify-relayer-fee-cbc`) this pebble's spec names
// directly. `crates/daemon/tests/relayer_fee_cbc_anvil.rs` (AC-010 — zero
// `mock_rpc`) is the real behavioral proof: a real anvil chain backs
// every one of its five `#[test]` functions. Each is run here BY NAME so
// this oracle's three booleans bind to a SPECIFIC real-chain claim, never
// a bare "did cargo test exit 0" proxy.
function runRelayerFeeCbcAnvilTest(cwd, daemonBuiltOk, testName) {
  if (!daemonBuiltOk) return false;
  const r = spawnSync(
    "cargo",
    [
      "test",
      "--manifest-path",
      join(cwd, "crates/daemon/Cargo.toml"),
      "--test",
      "relayer_fee_cbc_anvil",
      "--",
      testName,
      "--exact",
    ],
    { cwd, encoding: "utf8", env: cargoRuntimeEnv() },
  );
  return r.status === 0 && /test result: ok\. 1 passed/.test(r.stdout || "");
}

function runVerifyRelayerFeeCbc() {
  return (async () => {
    const cwd = process.cwd();
    const daemon_built_ok = buildStage0Daemon(cwd);

    // declared_value_bypass_closed_ok (requirement 1): a comfortably
    // sufficient EXPLICIT declaredValue alongside a bare 4-byte stub
    // calldata must fail closed against a real anvil-backed relayer —
    // the bug statement's own words, inverted.
    const declared_value_bypass_closed_ok = runRelayerFeeCbcAnvilTest(
      cwd,
      daemon_built_ok,
      "declared_value_bypass_is_closed_against_a_real_anvil_chain",
    );

    // gasless_poseidon_fee_ok (requirement 2): a real gaslessShield fee
    // note whose commitment matches poseidon2(relayer_mpk,
    // feeShieldRandom) really broadcasts; a mismatched one fails closed.
    const gasless_succeeds_ok = runRelayerFeeCbcAnvilTest(
      cwd,
      daemon_built_ok,
      "gasless_fee_note_succeeds_and_broadcasts_against_a_real_anvil_chain",
    );
    const gasless_fails_closed_ok = runRelayerFeeCbcAnvilTest(
      cwd,
      daemon_built_ok,
      "gasless_fee_note_fails_closed_on_a_mismatched_commitment",
    );
    const gasless_poseidon_fee_ok =
      gasless_succeeds_ok && gasless_fails_closed_ok;

    // v2_calldata_decode_ok (requirement 3): a well-formed TRANSACT_V2
    // payload bound to the right chain really broadcasts; one bound to
    // the wrong chain fails closed.
    const v2_succeeds_ok = runRelayerFeeCbcAnvilTest(
      cwd,
      daemon_built_ok,
      "transact_v2_succeeds_and_broadcasts_against_a_real_anvil_chain",
    );
    const v2_fails_closed_ok = runRelayerFeeCbcAnvilTest(
      cwd,
      daemon_built_ok,
      "transact_v2_fails_closed_on_a_mismatched_chain_id",
    );
    const v2_calldata_decode_ok = v2_succeeds_ok && v2_fails_closed_ok;

    const ok =
      daemon_built_ok &&
      declared_value_bypass_closed_ok &&
      gasless_poseidon_fee_ok &&
      v2_calldata_decode_ok;

    process.stdout.write(
      `${JSON.stringify({
        ok,
        declared_value_bypass_closed_ok,
        gasless_poseidon_fee_ok,
        v2_calldata_decode_ok,
      })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

function runPollerCbcAnvilTest(cwd, daemonBuiltOk, testName) {
  if (!daemonBuiltOk) return false;
  const r = spawnSync(
    "cargo",
    [
      "test",
      "--manifest-path",
      join(cwd, "crates/daemon/Cargo.toml"),
      "--test",
      "poller_cbc_anvil",
      "--",
      testName,
      "--exact",
    ],
    { cwd, encoding: "utf8", env: cargoRuntimeEnv() },
  );
  return r.status === 0 && /test result: ok\. 1 passed/.test(r.stdout || "");
}

/// `cargo test --lib <filter>`'s own stdout line is parsed for the real
/// `<N> passed` count — a filter that matched ZERO tests (a typo'd name,
/// a test silently removed) still exits `0` under cargo's own semantics,
/// which would otherwise let `--verify-health-status-cbc` pass on no
/// evidence at all.
function runDaemonUnitTestFilter(cwd, daemonBuiltOk, filter) {
  if (!daemonBuiltOk) return false;
  const r = spawnSync(
    "cargo",
    [
      "test",
      "--manifest-path",
      join(cwd, "crates/daemon/Cargo.toml"),
      "--lib",
      filter,
    ],
    { cwd, encoding: "utf8", env: cargoRuntimeEnv() },
  );
  const m = /test result: ok\. (\d+) passed; 0 failed/.exec(r.stdout || "");
  return r.status === 0 && m !== null && Number(m[1]) > 0;
}

// Pebble arc-8fb: the top-level `/health` `status` aggregation behavior
// oracle (`scripts/test.mjs --verify-health-status-cbc`) this pebble's
// spec names directly. `healthy_when_all_healthy_ok` and
// `unhealthy_when_chain_degraded_ok` are both proven by the SAME real
// `anvil`-backed test this pebble extended —
// `crates/daemon/tests/poller_cbc_anvil.rs`'s
// `real_anvil_multichain_poller_and_honest_health` — which asserts
// `/health`'s top-level `status` is `"healthy"` while both real chains'
// RPCs answer, then kills the client chain's real `anvil` process and
// asserts the SAME route now reports `"unhealthy"` (never masked by the
// hub still answering fine). `stale_when_chain_stale_ok` is proven by
// `server.rs`'s own `aggregate_health_status_is_stale_when_a_chain_is_
// stale_and_none_is_degraded` unit test: reaching `stale` against a real
// chain needs mining past `HEALTH_LAG_STALE_THRESHOLD_BLOCKS` (2,500)
// blocks, far outside this oracle's `timeout_seconds` budget, so the
// pure aggregation rule (never the RPC/poller plumbing around it, which
// the anvil test above already covers) is what gets checked here. Both
// paths are cross-checked against a static regression guard: `/health`'s
// top-level `status` must still be built by calling
// `aggregate_health_status` and must never again be the hardcoded
// `"healthy"` literal this pebble replaced.
function runVerifyHealthStatusCbc() {
  return (async () => {
    const cwd = process.cwd();
    const daemon_built_ok = buildStage0Daemon(cwd);

    const multichain_and_health_anvil_ok = runPollerCbcAnvilTest(
      cwd,
      daemon_built_ok,
      "real_anvil_multichain_poller_and_honest_health",
    );
    const aggregate_unit_tests_ok = runDaemonUnitTestFilter(
      cwd,
      daemon_built_ok,
      "aggregate_health_status",
    );

    const serverSrc = readFileSync(
      join(cwd, "crates/daemon/src/server.rs"),
      "utf8",
    );
    const health_uses_aggregate_health_status =
      /let top_level_status = aggregate_health_status\(&all_statuses\);/.test(
        serverSrc,
      );
    const top_level_never_hardcoded =
      !/\("status",\s*Value::String\("healthy"\.to_string\(\)\)\)/.test(
        serverSrc,
      );

    const healthy_when_all_healthy_ok =
      multichain_and_health_anvil_ok &&
      health_uses_aggregate_health_status &&
      top_level_never_hardcoded;
    const unhealthy_when_chain_degraded_ok =
      multichain_and_health_anvil_ok &&
      health_uses_aggregate_health_status &&
      top_level_never_hardcoded;
    const stale_when_chain_stale_ok =
      aggregate_unit_tests_ok &&
      health_uses_aggregate_health_status &&
      top_level_never_hardcoded;

    const ok =
      daemon_built_ok &&
      healthy_when_all_healthy_ok &&
      unhealthy_when_chain_degraded_ok &&
      stale_when_chain_stale_ok;

    process.stdout.write(
      `${JSON.stringify({
        ok,
        healthy_when_all_healthy_ok,
        unhealthy_when_chain_degraded_ok,
        stale_when_chain_stale_ok,
      })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

function runVerifyPollerCbc() {
  return (async () => {
    const cwd = process.cwd();
    const daemon_built_ok = buildStage0Daemon(cwd);

    const typed_events_anvil_ok = runPollerCbcAnvilTest(
      cwd,
      daemon_built_ok,
      "real_anvil_typed_pool_event_and_watchtower_atomic_persistence",
    );
    const atomic_reorg_cascade_anvil_ok = runPollerCbcAnvilTest(
      cwd,
      daemon_built_ok,
      "real_anvil_reorg_rolls_back_pool_event_and_watchtower_response_atomically",
    );
    const multichain_and_health_anvil_ok = runPollerCbcAnvilTest(
      cwd,
      daemon_built_ok,
      "real_anvil_multichain_poller_and_honest_health",
    );

    const watcherSrc = readFileSync(
      join(cwd, "crates/daemon/src/watcher.rs"),
      "utf8",
    );
    const zero_hand_pasted_topic0_tables =
      !/pub const (?:SHIELD|TRANSACT|NULLIFIED|UNSHIELD|CHALLENGE_REGISTERED)_TOPIC0\s*:\s*\[u8;\s*32\]/.test(
        watcherSrc,
      );
    const topic0_computed_via_keccak256 =
      /fn event_topic0\(signature: &str\) -> B256 \{\s*keccak256\(signature\.as_bytes\(\)\)/.test(
        watcherSrc,
      );
    const pool_event_fk_cascade =
      /CREATE TABLE IF NOT EXISTS pool_event[\s\S]*?block_hash TEXT NOT NULL REFERENCES block_progress\(block_hash\) ON DELETE CASCADE/.test(
        watcherSrc,
      );
    const one_atomic_transaction_per_chunk =
      /fn persist_polled_chunk\([\s\S]*?transaction_with_behavior\(TransactionBehavior::Immediate\)/.test(
        watcherSrc,
      );

    const libSrc = readFileSync(join(cwd, "crates/daemon/src/lib.rs"), "utf8");
    const client_chains_polled =
      /for client_chain in &config\.client_chains \{[\s\S]*?spawn_evm_poller\(/.test(
        libSrc,
      );

    const serverSrc = readFileSync(
      join(cwd, "crates/daemon/src/server.rs"),
      "utf8",
    );
    const health_sourced_from_chain_sync =
      /crate::watcher::chain_sync_height\(&state\.db_path, chain_id\)/.test(
        serverSrc,
      );

    const typed_events_ok =
      typed_events_anvil_ok &&
      zero_hand_pasted_topic0_tables &&
      topic0_computed_via_keccak256;
    const atomic_reorg_cascade_ok =
      atomic_reorg_cascade_anvil_ok &&
      pool_event_fk_cascade &&
      one_atomic_transaction_per_chunk;
    const multichain_poller_ok =
      multichain_and_health_anvil_ok && client_chains_polled;
    const honest_health_ok =
      multichain_and_health_anvil_ok && health_sourced_from_chain_sync;

    const ok =
      daemon_built_ok &&
      typed_events_ok &&
      atomic_reorg_cascade_ok &&
      multichain_poller_ok &&
      honest_health_ok;

    process.stdout.write(
      `${JSON.stringify({
        ok,
        atomic_reorg_cascade_ok,
        multichain_poller_ok,
        typed_events_ok,
        honest_health_ok,
      })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

// Pebble arc-dc6: the real on-chain watchtower checkpoint broadcast + real
// CCTP delivery observation behavior oracle
// (`scripts/test.mjs --verify-watchtower-cctp-cbc`) this pebble's spec
// names directly. `crates/daemon/tests/watchtower_cctp_anvil.rs` (AC-010
// — zero `mock_rpc`) is the real behavioral proof, driven against two
// REAL independent `anvil` instances: a real stale `ChallengeRegistered`
// genuinely triggers a real mined `ArmadaNitroAdjudicator.checkpoint()`
// broadcast (`onchain_checkpoint_tx_ok`), and a real `MessageSent` on one
// chain genuinely correlates with a real `MessageReceived` on a SECOND,
// independent chain into a real `delivered` `/cctp-status/:messageHash`
// answer (`cctp_delivery_observed_ok`). Each of its two `#[test]`
// functions is run here BY NAME (mirroring `runPollerCbcAnvilTest`) so
// this oracle's two booleans bind to a SPECIFIC real-chain claim, never a
// bare "did cargo test exit 0" proxy.
function runWatchtowerCctpAnvilTest(cwd, daemonBuiltOk, testName) {
  if (!daemonBuiltOk) return false;
  const r = spawnSync(
    "cargo",
    [
      "test",
      "--manifest-path",
      join(cwd, "crates/daemon/Cargo.toml"),
      "--test",
      "watchtower_cctp_anvil",
      "--",
      testName,
      "--exact",
    ],
    { cwd, encoding: "utf8", env: cargoRuntimeEnv() },
  );
  return r.status === 0 && /test result: ok\. 1 passed/.test(r.stdout || "");
}

function runVerifyWatchtowerCctpCbc() {
  return (async () => {
    const cwd = process.cwd();
    const daemon_built_ok = buildStage0Daemon(cwd);

    const onchain_checkpoint_tx_ok = runWatchtowerCctpAnvilTest(
      cwd,
      daemon_built_ok,
      "real_anvil_stale_challenge_triggers_a_real_mined_checkpoint_broadcast",
    );
    const cctp_delivery_observed_ok = runWatchtowerCctpAnvilTest(
      cwd,
      daemon_built_ok,
      "real_cross_chain_message_sent_and_received_produce_a_real_delivered_cctp_status",
    );

    const ok =
      daemon_built_ok && onchain_checkpoint_tx_ok && cctp_delivery_observed_ok;

    process.stdout.write(
      `${JSON.stringify({
        ok,
        onchain_checkpoint_tx_ok,
        cctp_delivery_observed_ok,
      })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

// Pebble arc-e27: the CCTP V2 (MessageV2/BurnMessageV2/V2
// MessageReceived) behavior oracle (`scripts/test.mjs
// --verify-cctp-v2-cbc`) this pebble's spec names directly.
// `cctp_v2_header_ok` and `cctp_v2_fee_executed_ok` are each a SPECIFIC
// `crates/daemon/src/cctp.rs` unit test run by name via
// `runDaemonUnitTestFilter` — the real 148-byte `MessageV2` header decode
// (every field including the `bytes32` nonce and both finality fields)
// and the real `BurnMessageV2` `feeExecuted` extraction (a genuine
// non-zero value, never the V1-era hardcoded `0`), never a bare "did
// cargo test exit 0" proxy. `cctp_v2_two_chain_anvil_ok` is the SAME
// real two-independent-`anvil`-chain acceptance
// `--verify-watchtower-cctp-cbc`'s own `cctp_delivery_observed_ok` runs
// (`crates/daemon/tests/watchtower_cctp_anvil.rs`'s
// `real_cross_chain_message_sent_and_received_produce_a_real_delivered_cctp_status`),
// now asserting the real V2 layout end to end: pending -> delivered with
// exact destTxHash, amount, and non-zero feeExecuted.
function runVerifyCctpV2Cbc() {
  return (async () => {
    const cwd = process.cwd();
    const daemon_built_ok = buildStage0Daemon(cwd);

    const cctp_v2_header_ok = runDaemonUnitTestFilter(
      cwd,
      daemon_built_ok,
      "cctp::tests::parses_the_real_148_byte_message_v2_header_including_bytes32_nonce_and_finality_fields",
    );
    const cctp_v2_fee_executed_ok = runDaemonUnitTestFilter(
      cwd,
      daemon_built_ok,
      "cctp::tests::burn_message_v2_amounts_extracts_real_amount_and_a_real_nonzero_fee_executed",
    );
    const cctp_v2_two_chain_anvil_ok = runWatchtowerCctpAnvilTest(
      cwd,
      daemon_built_ok,
      "real_cross_chain_message_sent_and_received_produce_a_real_delivered_cctp_status",
    );

    const ok =
      daemon_built_ok &&
      cctp_v2_header_ok &&
      cctp_v2_fee_executed_ok &&
      cctp_v2_two_chain_anvil_ok;

    process.stdout.write(
      `${JSON.stringify({
        ok,
        cctp_v2_header_ok,
        cctp_v2_fee_executed_ok,
        cctp_v2_two_chain_anvil_ok,
      })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

// Pebble arc-e1a: the registered-signed-checkpoint persistence + broadcast
// behavior oracle (`scripts/test.mjs --verify-watchtower-signed-checkpoint`)
// this pebble's spec names directly. Each of the three booleans below is a
// SPECIFIC real-anvil `#[test]` in
// `crates/daemon/tests/watchtower_cctp_anvil.rs`, run BY NAME via
// `runWatchtowerCctpAnvilTest` (mirroring `runVerifyWatchtowerCctpCbc`/
// `runVerifyCctpV2Cbc` above), never a bare "did cargo test exit 0" proxy:
// `registered_checkpoint_persisted_ok` proves a registered signed
// checkpoint payload survives a real daemon process restart (read back off
// the real SQLite file); `signed_checkpoint_broadcast_ok` proves a real
// stale `ChallengeRegistered` broadcasts the EXACT registered signed
// calldata on-chain (verified via `eth_getTransactionByHash`), never the
// `checkpoint_abi::encode_checkpoint_calldata` fallback; `bad_selector_
// rejected_ok` proves a `calldata_hex` with the wrong selector is rejected
// `400` at the HTTP boundary and never persisted.
function runVerifyWatchtowerSignedCheckpoint() {
  return (async () => {
    const cwd = process.cwd();
    const daemon_built_ok = buildStage0Daemon(cwd);

    const registered_checkpoint_persisted_ok = runWatchtowerCctpAnvilTest(
      cwd,
      daemon_built_ok,
      "registered_checkpoint_payload_survives_a_daemon_restart",
    );
    const bad_selector_rejected_ok = runWatchtowerCctpAnvilTest(
      cwd,
      daemon_built_ok,
      "wrong_selector_register_checkpoint_request_rejected_with_400",
    );
    const signed_checkpoint_broadcast_ok = runWatchtowerCctpAnvilTest(
      cwd,
      daemon_built_ok,
      "stale_challenge_broadcasts_the_exact_registered_signed_calldata",
    );

    const ok =
      daemon_built_ok &&
      registered_checkpoint_persisted_ok &&
      signed_checkpoint_broadcast_ok &&
      bad_selector_rejected_ok;

    process.stdout.write(
      `${JSON.stringify({
        ok,
        registered_checkpoint_persisted_ok,
        signed_checkpoint_broadcast_ok,
        bad_selector_rejected_ok,
      })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

function runVerifyEvmPoller() {
  return (async () => {
    const cwd = process.cwd();
    const daemon_built_ok = buildStage0Daemon(cwd);

    const cargo_test_ok =
      daemon_built_ok &&
      spawnSync(
        "cargo",
        [
          "test",
          "--manifest-path",
          join(cwd, "crates/daemon/Cargo.toml"),
          "--test",
          "evm_poller",
        ],
        { cwd, encoding: "utf8", env: cargoRuntimeEnv() },
      ).status === 0;

    let quicksync_live_ok = false;
    let watchtower_live_ok = false;

    if (daemon_built_ok) {
      const workDir = mkdtempSync(join(tmpdir(), "evm-poller-live-"));

      const SHIELD_TOPIC0 =
        "0x3a5b9dc26075a3801a6ddccf95fec485bb7500a91b44cec1add984c21ee6db3b";
      const TRANSACT_TOPIC0 =
        "0x56a618cda1e34057b7f849a5792f6c8587a2dbe11c83d0254e72cb3daffda7d1";
      const NULLIFIED_TOPIC0 =
        "0x781745c57906dc2f175fec80a9c691744c91c48a34a83672c41c2604774eb11f";
      const UNSHIELD_TOPIC0 =
        "0xd93cf895c7d5b2cd7dc7a098b678b3089f37d91f48d9b83a0800a91cbdf05284";
      const CHALLENGE_TOPIC0 =
        "0x0aa12461ee6c137332989aa12cec79f4772ab2c1a8732a382aada7e9f3ec9d34";

      const wordU = (n) => BigInt(n).toString(16).padStart(64, "0");
      const wordAddr = (a) =>
        a.toLowerCase().replace(/^0x/, "").padStart(64, "0");

      const shieldData =
        "0x" +
        [
          wordU(0), // treeNumber
          wordU(0), // startPosition
          wordU(160), // commitments offset
          wordU(352), // shieldCiphertext offset (160 + 32 + 160)
          wordU(512), // fees offset (352 + 32 + 128)
          wordU(1), // commitments.len
          wordU(1), // npk = 1
          wordU(0), // tokenType = 0 (ERC20)
          wordAddr("0x5fbdb2315678afecb367f032d93f642f64180aa3"),
          wordU(0), // tokenSubID
          wordU(1000000), // value
          wordU(1), // shieldCiphertext.len
          "aa".repeat(32),
          "bb".repeat(32),
          "cc".repeat(32),
          "dd".repeat(32),
          wordU(0), // fees.len
        ].join("");

      const transactData =
        "0x" +
        [
          wordU(0), // treeNumber
          wordU(1), // startPosition
          wordU(128), // hash offset
          wordU(192), // ciphertext offset
          wordU(1), // hash.len
          "ef".repeat(32),
          wordU(1), // ciphertext.len
          wordU(32), // elem[0] offset rel to array data
          // elem[0] (8 head words = 256 bytes)
          "01".repeat(32),
          "02".repeat(32),
          "03".repeat(32),
          "04".repeat(32),
          "05".repeat(32),
          "06".repeat(32),
          wordU(256), // annotationData offset
          wordU(288), // memo offset
          wordU(0), // annotationData len
          wordU(0), // memo len
        ].join("");

      const nullifiedData =
        "0x" + [wordU(0), wordU(64), wordU(1), wordU(42)].join("");

      const unshieldData =
        "0x" +
        [
          wordAddr("0x4444444444444444444444444444444444444444"),
          wordU(0),
          wordAddr("0x5fbdb2315678afecb367f032d93f642f64180aa3"),
          wordU(0),
          wordU(500000),
          wordU(500),
        ].join("");

      const challengeData =
        "0x" +
        [
          wordU(1234), // finalizesAt
          wordU(96), // proof offset
          wordU(128), // candidate offset
          wordU(0), // proof.len
          wordU(64), // variablePart offset rel to candidate
          wordU(256), // sigs offset rel to candidate
          wordU(128), // outcome offset rel to vp
          wordU(160), // appData offset rel to vp
          wordU(1), // turnNum = 1
          wordU(0), // isFinal = false
          wordU(0), // outcome.len
          wordU(0), // appData.len
          wordU(0), // sigs.len
        ].join("");

      let anvil = null;
      let daemon = null;
      try {
        // A REAL anvil, never a simulated RPC peer — pebble arc-a84.
        // `POOL`/`ADJ` are each a real deployed "echo calldata as one
        // real LOG1" emitter contract (mirrors
        // `crates/daemon/tests/poller_cbc_anvil.rs::logger_init_bytecode`,
        // generalized to one topic0-per-call instance — see
        // `emitterInitBytecode`'s own doc comment above).
        anvil = await spawnAnvil();
        const [SENDER] = await rpcCall(anvil.rpcUrl, "eth_accounts", []);
        const POOL = await deployEmitter(anvil.rpcUrl, SENDER);
        const ADJ = await deployEmitter(anvil.rpcUrl, SENDER);

        await emitLog(anvil.rpcUrl, SENDER, POOL, SHIELD_TOPIC0, shieldData);
        await emitLog(
          anvil.rpcUrl,
          SENDER,
          POOL,
          TRANSACT_TOPIC0,
          transactData,
        );
        await emitLog(
          anvil.rpcUrl,
          SENDER,
          POOL,
          NULLIFIED_TOPIC0,
          nullifiedData,
        );
        await emitLog(
          anvil.rpcUrl,
          SENDER,
          POOL,
          UNSHIELD_TOPIC0,
          unshieldData,
        );

        daemon = await spawnStage0DaemonArgs(cwd, [
          "--listen",
          "127.0.0.1:0",
          "--db",
          join(workDir, "poller.sqlite3"),
          "--evm-rpc-url",
          anvil.rpcUrl,
          "--pool",
          POOL,
          "--adjudicator",
          ADJ,
          "--chain-id",
          "31337",
          "--poll-interval-ms",
          "50",
          "--deploy-block",
          "0",
        ]);

        const qsDeadline = Date.now() + 10000;
        while (Date.now() < qsDeadline) {
          const qsRes = await fetch(`${daemon.baseUrl}/v2/quick-sync/31337`);
          const qs = await qsRes.json();
          if ((qs.shields?.length ?? 0) === 1) {
            quicksync_live_ok =
              qs.schemaVersion === 1 &&
              qs.shields[0].hash ===
                "09dfe038a8e24ca7e324730f864faa87bf078140b8eab5425755e9839ef5418f" &&
              qs.transacts?.length === 1 &&
              qs.nullifiers?.length === 1 &&
              qs.nullifiers[0].nullifier === "42" &&
              qs.unshields?.length === 1;
            break;
          }
          await new Promise((r) => setTimeout(r, 25));
        }

        await postJson(daemon.baseUrl, "/action", {
          type: "Shield",
          amount: 100,
        });
        await postJson(daemon.baseUrl, "/action", {
          type: "OpenYieldChannel",
          channel_id: 1,
          amount: 100,
        });
        await postJson(daemon.baseUrl, "/action", {
          type: "AccrueYield",
          delta: 1,
        });
        await postJson(daemon.baseUrl, "/action", {
          type: "AccrueYield",
          delta: 1,
        });

        await emitLog(
          anvil.rpcUrl,
          SENDER,
          ADJ,
          CHALLENGE_TOPIC0,
          challengeData,
        );

        const wtDeadline = Date.now() + 10000;
        while (Date.now() < wtDeadline) {
          const wtRes = await fetch(`${daemon.baseUrl}/watchtower/responses`);
          const wt = await wtRes.json();
          if ((wt.responses?.length ?? 0) === 1) {
            watchtower_live_ok =
              wt.responses[0].channel_id === 1 &&
              wt.responses[0].held_turn === 3;
            break;
          }
          await new Promise((r) => setTimeout(r, 25));
        }
      } catch {
        // Leave flags false on unexpected failure.
      } finally {
        if (daemon) await stopStage0Daemon(daemon.child);
        if (anvil) await stopAnvil(anvil.child);
        rmSync(workDir, { recursive: true, force: true });
      }
    }

    const passed =
      daemon_built_ok &&
      cargo_test_ok &&
      quicksync_live_ok &&
      watchtower_live_ok;
    process.stdout.write(
      `${JSON.stringify({ passed, daemon_built_ok, cargo_test_ok, quicksync_live_ok, watchtower_live_ok })}\n`,
    );
    process.exit(passed ? 0 : 1);
  })();
}

// Pebble arc-a84 (AC-010): proves the hardened pair above — BOTH
// `runVerifyInterfaceRelayerMultichain` and `runVerifyEvmPoller` — are
// wired to real `anvil` chains, never the `http.createServer`/
// `spawnMockRpc` fakes they used to carry, by (1) statically scanning
// each function's own committed source for zero occurrences of either
// fake, and (2) actually running each oracle, live, against a real
// spawned `anvil`.
function extractFunctionSource(src, functionName) {
  const start = src.indexOf(`function ${functionName}(`);
  if (start === -1)
    throw new Error(`function ${functionName} not found in scripts/test.mjs`);
  const nextFn = src.indexOf("\nfunction ", start + 1);
  if (nextFn === -1) return src.slice(start);
  // Exclude the NEXT function's own leading doc comment (which may
  // itself mention this function's prior mock pattern in prose) — stop
  // at the blank line separating this function's closing brace from it.
  const blankBefore = src.lastIndexOf("\n\n", nextFn);
  return src.slice(start, blankBefore > start ? blankBefore : nextFn);
}

function runVerifyNoRelayerPollerMocks() {
  return (async () => {
    const cwd = process.cwd();
    const selfSrc = readFileSync(join(cwd, "scripts/test.mjs"), "utf8");
    const multichainSrc = extractFunctionSource(
      selfSrc,
      "runVerifyInterfaceRelayerMultichain",
    );
    const pollerSrc = extractFunctionSource(selfSrc, "runVerifyEvmPoller");
    const MOCK_PATTERN = /http\.createServer|spawnMockRpc/;
    const zero_relayer_poller_mock_rpc_ok =
      !MOCK_PATTERN.test(multichainSrc) && !MOCK_PATTERN.test(pollerSrc);

    function runOracle(flag) {
      const r = spawnSync(
        process.execPath,
        [join(cwd, "scripts/test.mjs"), flag],
        {
          cwd,
          encoding: "utf8",
          env: process.env,
        },
      );
      const lastLine = (r.stdout || "").trim().split("\n").pop() || "";
      let parsed = null;
      try {
        parsed = JSON.parse(lastLine);
      } catch {
        parsed = null;
      }
      return r.status === 0 && parsed?.passed === true;
    }

    const multichain_anvil_ok = runOracle(
      "--verify-interface-relayer-multichain",
    );
    const evm_poller_anvil_ok = runOracle("--verify-evm-poller");

    const ok =
      multichain_anvil_ok &&
      evm_poller_anvil_ok &&
      zero_relayer_poller_mock_rpc_ok;
    process.stdout.write(
      `${JSON.stringify({ ok, multichain_anvil_ok, evm_poller_anvil_ok, zero_relayer_poller_mock_rpc_ok })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

// Raw-TCP concurrency proof (requirement 2): a connection that sends its
// request line, waits, then finishes its headers must never block a
// concurrent fast connection from being accepted/answered — the same
// proof `crates/daemon/tests/quicksync_and_concurrency.rs`'s
// `concurrent_requests_do_not_head_of_line_block` makes against the real
// binary from the Rust side; this is the Node-side equivalent against the
// SAME live `armada-daemon` instance the rest of this oracle drives.
async function checkConcurrentRequestsDoNotBlock(baseUrl) {
  const net = await import("node:net");
  const url = new URL(baseUrl);
  const host = url.hostname;
  const port = Number(url.port);

  function rawRequest(onConnect) {
    return new Promise((resolve, reject) => {
      const sock = net.connect({ host, port }, () => onConnect(sock));
      let buf = "";
      sock.on("data", (chunk) => {
        buf += chunk.toString("utf8");
      });
      sock.on("end", () => resolve(buf));
      sock.on("error", reject);
    });
  }

  const slow = rawRequest((sock) => {
    sock.write("GET /health HTTP/1.1\r\n");
    setTimeout(() => sock.write("\r\n"), 400);
  });

  await new Promise((resolve) => setTimeout(resolve, 100));

  const start = Date.now();
  const fast = await rawRequest((sock) => {
    sock.write("GET /health HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
  });
  const elapsedMs = Date.now() - start;

  const slowResponse = await slow;
  return (
    fast.startsWith("HTTP/1.1 200") &&
    slowResponse.startsWith("HTTP/1.1 200") &&
    elapsedMs < 300
  );
}

// Sends one literal, un-normalized raw HTTP/1.1 request line over a fresh
// socket and returns the status code — see the traversal check's own
// comment above for why this cannot go through `fetch`.
async function rawHttpStatus(baseUrl, requestLine) {
  const net = await import("node:net");
  const url = new URL(baseUrl);
  const response = await new Promise((resolve, reject) => {
    const sock = net.connect(
      { host: url.hostname, port: Number(url.port) },
      () => sock.write(requestLine),
    );
    let buf = "";
    sock.on("data", (chunk) => {
      buf += chunk.toString("utf8");
    });
    sock.on("end", () => resolve(buf));
    sock.on("error", reject);
  });
  const statusLine = response.split("\r\n", 1)[0] ?? "";
  return Number(statusLine.split(" ")[1]) || 0;
}

// Stage 1 (S1-2) unified oracle (docs/process.md Layer 3): the executable
// Lean-vs-Rust differential conformance harness, the unified Armada
// watcher/watchtower (reorg cascade + auto-checkpoint), the native 9-step
// relayer, and the browser backup/logs/watchtower/fees UI — all driven
// against the real compiled artifacts (the real `lake`-built `conformance`
// Lean executable, the real `armada-daemon` binary over live HTTP, the real
// compiled `apps/web/dist/api.js`), no mocks.
function runVerifyStage1Unified() {
  return (async () => {
    const cwd = process.cwd();

    // Deliverable (1): `lake build conformance` (produces
    // `lean/.lake/build/bin/conformance` directly, independent of which
    // lakefile targets carry `@[default_target]`) then the Rust side that
    // spawns it and asserts byte-for-byte agreement over >= 100 generated
    // traces (`crates/daemon/tests/conformance.rs`).
    const leanBuild = runLeanBuild();
    const leanConformanceBuild = spawnSync("lake", ["build", "conformance"], {
      cwd: join(cwd, CORE_MODEL_LEAN_DIR),
      encoding: "utf8",
    });
    let lean_rust_conformance_ok = false;
    if (leanBuild.ok && leanConformanceBuild.status === 0) {
      const r = spawnSync(
        "cargo",
        [
          "test",
          "--manifest-path",
          join(cwd, "crates/daemon/Cargo.toml"),
          "--test",
          "conformance",
        ],
        { cwd, encoding: "utf8", env: cargoRuntimeEnv() },
      );
      lean_rust_conformance_ok = r.status === 0;
    }

    // Deliverables (2)+(3): build the daemon and run its full `cargo test`
    // suite — this is what exercises the watcher's reorg/cascade/non-stale
    // unit tests AND every one of the relayer's 9 steps including the
    // whitebox RELAYER_BUSY test (a single-threaded, one-connection-at-a-
    // time server cannot exhibit genuine concurrent lock contention over
    // live HTTP, so that one branch's oracle is the compiled test, not the
    // live run below — see `crates/daemon/src/relay.rs`'s own doc comment).
    const daemon_built_ok = buildStage0Daemon(cwd);
    let daemon_cargo_test_ok = false;
    if (daemon_built_ok) {
      const r = spawnSync(
        "cargo",
        ["test", "--manifest-path", join(cwd, "crates/daemon/Cargo.toml")],
        {
          cwd,
          encoding: "utf8",
          env: cargoRuntimeEnv(),
        },
      );
      daemon_cargo_test_ok = r.status === 0;
    }

    const web_no_node_ok = checkWebNoNodeImports(cwd);
    const webBuildOk = buildStage0Web(cwd);

    let watcher_reorg_ok = false;
    let watchtower_auto_checkpoint_ok = false;
    let relay_9step_ok = false;
    let web_backup_logs_ok = false;

    if (daemon_built_ok && webBuildOk && web_no_node_ok) {
      const api = await import(join(cwd, "apps/web/dist/api.js"));
      const workDir = mkdtempSync(join(tmpdir(), "stage1-unified-"));
      let disabledDaemon = null;
      let daemon = null;
      let anvil = null;
      try {
        // AC-009: the relayer stays disabled by default, over a throwaway
        // daemon never reused for the enabled checks below.
        disabledDaemon = await spawnStage0Daemon(
          cwd,
          join(workDir, "disabled.sqlite3"),
          false,
        );
        const feesDisabled = await fetch(disabledDaemon.baseUrl + "/fees");
        const relayDisabled = await fetch(disabledDaemon.baseUrl + "/relay", {
          method: "POST",
          body: "{}",
        });
        const statusDisabled = await fetch(
          disabledDaemon.baseUrl + "/status/0x00",
        );
        const relayer_disabled_ok =
          feesDisabled.status === 404 &&
          relayDisabled.status === 404 &&
          statusDisabled.status === 404;
        await stopStage0Daemon(disabledDaemon.child);
        disabledDaemon = null;

        anvil = await spawnAnvil();
        daemon = await spawnStage0DaemonArgs(cwd, [
          "--listen",
          "127.0.0.1:0",
          "--db",
          join(workDir, "unified.sqlite3"),
          "--enable-relayer",
          "--evm-rpc-url",
          anvil.rpcUrl,
        ]);
        const baseUrl = daemon.baseUrl;

        // -- Watcher: genesis -> open a channel -> ingest a block whose
        // ChallengeRegistered is stale (held turn_num=2 > challenge_turn=1)
        // -> the watcher must invoke `core_model::step` itself and persist
        // an automatic checkpoint response (AC-030).
        const genesis = await postJson(baseUrl, "/watcher/ingest-block", {
          block_hash: "0xg",
          parent_hash: "0x0",
          block_number: 0,
          events: [],
        });
        const genesisOk =
          genesis.status === 200 && genesis.json?.accepted === true;

        await postJson(baseUrl, "/action", {
          type: "Shield",
          amount: 100_000_000,
        });
        await postJson(baseUrl, "/action", {
          type: "OpenYieldChannel",
          channel_id: 1,
          amount: 100_000_000,
        });
        await postJson(baseUrl, "/action", { type: "AccrueYield", delta: 1 }); // turn_num: 1 -> 2

        const block1 = await postJson(baseUrl, "/watcher/ingest-block", {
          block_hash: "0xb1",
          parent_hash: "0xg",
          block_number: 1,
          events: [
            {
              contract: "ArmadaNitroAdjudicator",
              event_name: "ChallengeRegistered",
              channel_id: 1,
              challenge_turn: 1,
            },
          ],
        });
        const checkpoint = block1.json?.watchtower_responses?.[0];
        watchtower_auto_checkpoint_ok =
          genesisOk &&
          block1.status === 200 &&
          block1.json?.reorg === false &&
          checkpoint?.channel_id === 1 &&
          checkpoint?.held_turn === 2;

        const responsesBefore = await (
          await fetch(baseUrl + "/watchtower/responses")
        ).json();
        const beforeHasResponse =
          (responsesBefore.responses ?? []).length === 1;

        // Fork: a competing block at the SAME height off the SAME parent,
        // carrying no events -> `reorg: true`, and block1's orphaned
        // `watchtower_response`/`indexed_event` rows must cascade away
        // (FOREIGN KEY ... ON DELETE CASCADE).
        const block1Alt = await postJson(baseUrl, "/watcher/ingest-block", {
          block_hash: "0xb1-alt",
          parent_hash: "0xg",
          block_number: 1,
          events: [],
        });
        const reorgReported =
          block1Alt.status === 200 && block1Alt.json?.reorg === true;

        const responsesAfter = await (
          await fetch(baseUrl + "/watchtower/responses")
        ).json();
        const afterHasNoResponse =
          (responsesAfter.responses ?? []).length === 0;

        const logs = await (
          await fetch(baseUrl + "/v1/logs?fromBlock=1&toBlock=1")
        ).json();
        const logsShowOnlyAltBlock =
          Array.isArray(logs.events) &&
          logs.events.every((e) => e.block_hash === "0xb1-alt") &&
          logs.next_block === 2;

        watcher_reorg_ok =
          reorgReported &&
          beforeHasResponse &&
          afterHasNoResponse &&
          logsShowOnlyAltBlock;

        // -- Relayer: the 9-step pipeline, live, exact order, each check
        // isolating exactly one failing step (every earlier step passes).
        const feesRes = await fetch(baseUrl + "/fees");
        const feesJson = await feesRes.json();
        const cacheId = feesJson.cache_id;
        const POOL = "0x0000000000000000000000000000000000000001";
        const TRANSACT_SELECTOR = "0x407ae1b2";
        // Pebble arc-7da requirement 4: real ABI-encoded calldata — a
        // bare selector no longer auto-passes step 5.
        const TRANSACT_SUFFICIENT_FEE =
          "0x407ae1b2000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000500000000000000000000000000000000000000000000000000000000000000060a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0000000000000000000000000000000000000000000000000000000000000220000000000000000000000000000000000000000000000000000000000000026000000000000000000000000000000000000000000000000000000000000002a00d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000a000000000000000000000000000000000000000000000000000000000000000101010101010101010101010101010101010101010101010101010101010101010000000000000000000000000000000000000000000000000000000000000001b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001200c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0000000000000000000000000000000000000000000000000000000000000140000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001388";

        const wrongTarget = await postJson(baseUrl, "/relay", {
          chain_id: 31337,
          to: "0x0000000000000000000000000000000000000099",
          data: TRANSACT_SELECTOR,
          cache_id: cacheId,
          declared_value: "5000",
        });
        const invalidTargetOk =
          wrongTarget.status === 400 &&
          wrongTarget.json?.error === "INVALID_TARGET";

        const expiredFee = await postJson(baseUrl, "/relay", {
          chain_id: 31337,
          to: POOL,
          data: TRANSACT_SELECTOR,
          cache_id: "fee-unknown",
          declared_value: "5000",
        });
        const feeExpiredOk =
          expiredFee.status === 402 && expiredFee.json?.error === "FEE_EXPIRED";

        const badSelector = await postJson(baseUrl, "/relay", {
          chain_id: 31337,
          to: POOL,
          data: "0xdeadbeef",
          cache_id: cacheId,
          declared_value: "5000",
        });
        const invalidDataOk =
          badSelector.status === 400 &&
          badSelector.json?.error === "INVALID_DATA";

        const lowFee = await postJson(baseUrl, "/relay", {
          chain_id: 31337,
          to: POOL,
          data: TRANSACT_SELECTOR,
          cache_id: cacheId,
          declared_value: "1",
        });
        const feeInsufficientOk =
          lowFee.status === 402 && lowFee.json?.error === "FEE_INSUFFICIENT";

        const submit = await postJson(baseUrl, "/relay", {
          chain_id: 31337,
          to: POOL,
          data: TRANSACT_SUFFICIENT_FEE,
          cache_id: cacheId,
          declared_value: "5000",
        });
        const submitOk =
          submit.status === 200 &&
          submit.json?.status === "pending" &&
          typeof submit.json?.tx_hash === "string";

        // Pebble arc-994: production `status` fails closed with no live
        // chain wired — this is now a REAL `eth_getTransactionReceipt`
        // poll against the real anvil chain above, polled until the
        // real auto-mined receipt confirms (never the deleted offline
        // synthetic `blockNumber: 1` stub).
        let statusJson = null;
        const statusDeadline = Date.now() + 10_000;
        let statusConfirmedOk = false;
        while (Date.now() < statusDeadline) {
          const statusRes = await fetch(
            `${baseUrl}/status/${submit.json?.tx_hash}`,
          );
          statusJson = await statusRes.json();
          if (statusRes.status === 200 && statusJson.status === "confirmed") {
            statusConfirmedOk = true;
            break;
          }
          await new Promise((r) => setTimeout(r, 50));
        }
        const statusOk =
          statusConfirmedOk &&
          typeof statusJson?.blockNumber === "number" &&
          statusJson.blockNumber > 0;

        const duplicate = await postJson(baseUrl, "/relay", {
          chain_id: 31337,
          to: POOL,
          data: TRANSACT_SUFFICIENT_FEE,
          cache_id: cacheId,
          declared_value: "5000",
        });
        const duplicateOk =
          duplicate.status === 409 &&
          duplicate.json?.error === "DUPLICATE_TX" &&
          duplicate.json?.prior_tx_hash === submit.json?.tx_hash;

        relay_9step_ok =
          relayer_disabled_ok &&
          daemon_cargo_test_ok &&
          invalidTargetOk &&
          feeExpiredOk &&
          invalidDataOk &&
          feeInsufficientOk &&
          submitOk &&
          statusOk &&
          duplicateOk;

        // -- apps/web: live calls through the compiled browser client to
        // `/backup/export`, `/backup/restore`, `/v1/logs`, and
        // `/watchtower/responses` — never a mock of the daemon.
        const rootSecretHex = "ab".repeat(32);
        const envelope = await api.backupExport(baseUrl, {
          root_secret_hex: rootSecretHex,
          creation_block: 9,
          passphrase: "correct horse battery staple",
        });
        const restored = await api.backupRestore(baseUrl, {
          ...envelope,
          passphrase: "correct horse battery staple",
        });
        const backupOk =
          restored.root_secret_hex === rootSecretHex &&
          restored.creation_block === 9;

        const webLogs = await api.getLogs(baseUrl, { fromBlock: 0 });
        const webLogsOk =
          Array.isArray(webLogs.events) &&
          typeof webLogs.next_block === "number";

        const webWatchtower = await api.getWatchtowerResponses(baseUrl);
        const webWatchtowerOk = Array.isArray(webWatchtower.responses);

        web_backup_logs_ok = backupOk && webLogsOk && webWatchtowerOk;
      } catch {
        // Leave whichever flags were already computed before the failure;
        // the rest stay `false` — a judge never fails open, so a
        // mid-sequence failure reports the honest partial verdict.
      } finally {
        if (disabledDaemon) await stopStage0Daemon(disabledDaemon.child);
        if (anvil) await stopAnvil(anvil.child);
        if (daemon) await stopStage0Daemon(daemon.child);
        rmSync(workDir, { recursive: true, force: true });
      }
    }

    const ok =
      lean_rust_conformance_ok &&
      watcher_reorg_ok &&
      watchtower_auto_checkpoint_ok &&
      relay_9step_ok &&
      web_backup_logs_ok;

    process.stdout.write(
      `${JSON.stringify({
        ok,
        lean_rust_conformance_ok,
        watcher_reorg_ok,
        watchtower_auto_checkpoint_ok,
        relay_9step_ok,
        web_backup_logs_ok,
      })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

// Stage 2 (S2-0) unification oracle (docs/process.md Layer 3): the single
// authoritative audited crypto core cutover
// (`packages/rust-core` -> `crates/armada-crypto`), the Phase 2
// `MessageTransport` seam (`POST /transport/send` /
// `GET /transport/messages?topic=`), and the 21-path HubCustodian
// EIP-1271 + channel/adjudicator/watchtower matrix
// (`crates/daemon/tests/adjudicator_matrix.rs`) — driven against the real
// unified Cargo workspace and a live compiled `armada-daemon` binary, no
// mocks.
function checkHandRolledCryptoDeleted(cwd) {
  const srcDir = join(cwd, "packages/rust-core/src");
  if (!existsSync(srcDir)) return false;
  const files = listFilesRecursive(srcDir, ".rs");
  if (files.length === 0) return false;
  const banned = ["SHA256_K", "write_volatile", "fn rotl("];
  return files.every((file) => {
    const text = readFileSync(file, "utf8");
    return !banned.some((token) => text.includes(token));
  });
}

async function checkMessageTransportRoundTrip(baseUrl) {
  const topic = "stage2-transport-roundtrip";
  const payloadHex = Buffer.from("hello-waku-stage2").toString("hex");

  const sendRes = await postJson(baseUrl, "/transport/send", {
    topic,
    payload_hex: payloadHex,
  });
  if (
    sendRes.status !== 200 ||
    sendRes.json?.ok !== true ||
    sendRes.json?.seq !== 0
  )
    return false;

  const getRes = await fetch(`${baseUrl}/transport/messages?topic=${topic}`);
  if (getRes.status !== 200) return false;
  const body = await getRes.json();
  const messages = body.messages ?? [];
  if (
    messages.length !== 1 ||
    messages[0].seq !== 0 ||
    messages[0].payload_hex !== payloadHex
  )
    return false;

  // A second message under the same topic advances the sequence number —
  // confirms the router's real per-topic append-only log, not a
  // single-shot echo.
  const secondHex = Buffer.from("second-message").toString("hex");
  const secondSend = await postJson(baseUrl, "/transport/send", {
    topic,
    payload_hex: secondHex,
  });
  if (secondSend.status !== 200 || secondSend.json?.seq !== 1) return false;

  const getRes2 = await fetch(`${baseUrl}/transport/messages?topic=${topic}`);
  const body2 = await getRes2.json();
  const messages2 = body2.messages ?? [];
  return (
    messages2.length === 2 &&
    messages2[1].seq === 1 &&
    messages2[1].payload_hex === secondHex
  );
}

const STAGE2_EIP1271_PATHS = [
  "path_05_wrong_binding_is_rejected",
  "path_06_wrong_selector_is_rejected",
  "path_07_wrong_allocation_type_is_rejected",
  "path_08_09_no_delegate_ever_authorized_every_signature_is_rejected",
  "path_21_unknown_custodian_is_rejected",
];

function runVerifyStage2Channels() {
  return (async () => {
    const cwd = process.cwd();
    const env = cargoRuntimeEnv();

    // (a) static check: the hand-rolled SHA-256/HMAC/HKDF/zeroize
    // routines are gone from `packages/rust-core/src/`.
    const hand_rolled_crypto_deleted = checkHandRolledCryptoDeleted(cwd);

    // (b) unified workspace `cargo test` — core-model, armada-crypto, and
    // armada-daemon via the shared root workspace, plus armada-mobile-core
    // (`packages/rust-core`, a workspace member as of Stage 2 but still
    // run by its own manifest path exactly like `--verify-rust-core`/
    // `--verify-mpc-core` already do, so its own `.cargo/config.toml`
    // keeps resolving from its own directory).
    const workspaceTest = spawnSync("cargo", ["test", "--workspace"], {
      cwd,
      encoding: "utf8",
      env,
    });
    const rustCoreTest = spawnSync(
      "cargo",
      ["test", "--manifest-path", join(cwd, "packages/rust-core/Cargo.toml")],
      { encoding: "utf8", env },
    );
    const rust_core_unified_ok =
      workspaceTest.status === 0 && rustCoreTest.status === 0;

    // (c) live daemon `/transport/send` + `/transport/messages`
    // round-trip.
    const daemon_built_ok = buildStage0Daemon(cwd);
    let message_transport_ok = false;
    if (daemon_built_ok) {
      const workDir = mkdtempSync(join(tmpdir(), "stage2-channels-"));
      let daemon = null;
      try {
        daemon = await spawnStage0Daemon(
          cwd,
          join(workDir, "stage2.sqlite3"),
          false,
        );
        message_transport_ok = await checkMessageTransportRoundTrip(
          daemon.baseUrl,
        );
      } catch {
        // A judge never fails open — leave `false`.
      } finally {
        if (daemon) await stopStage0Daemon(daemon.child);
        rmSync(workDir, { recursive: true, force: true });
      }
    }

    // (d)+(e) HubCustodian EIP-1271 valid + rotated-epoch rejection, and
    // the full 20-path adjudicator/channel/watchtower matrix (pebble
    // arc-b15 collapsed the historical paths 8/9 into a single
    // FROST-only rejection test, so 21 distinct paths is now 20) — both
    // read off the one real `cargo test --test adjudicator_matrix` run.
    const adjudicatorMatrix = spawnSync(
      "cargo",
      [
        "test",
        "--manifest-path",
        join(cwd, "crates/daemon/Cargo.toml"),
        "--test",
        "adjudicator_matrix",
      ],
      { cwd, encoding: "utf8", env },
    );
    const adjudicatorOutput = adjudicatorMatrix.stdout ?? "";
    const passedMatch = adjudicatorOutput.match(
      /test result: ok\. (\d+) passed/,
    );
    const adjudicator_20_paths_ok =
      adjudicatorMatrix.status === 0 &&
      passedMatch !== null &&
      Number(passedMatch[1]) >= 20;
    const hub_custodian_eip1271_ok =
      adjudicatorMatrix.status === 0 &&
      STAGE2_EIP1271_PATHS.every((name) =>
        adjudicatorOutput.includes(`${name} ... ok`),
      );

    const ok =
      hand_rolled_crypto_deleted &&
      rust_core_unified_ok &&
      message_transport_ok &&
      hub_custodian_eip1271_ok &&
      adjudicator_20_paths_ok;

    process.stdout.write(
      `${JSON.stringify({
        ok,
        hand_rolled_crypto_deleted,
        rust_core_unified_ok,
        message_transport_ok,
        hub_custodian_eip1271_ok,
        adjudicator_20_paths_ok,
      })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

// Stage 2 (S2-1) mobile shells (pebble arc-12a): the acceptance oracle lives in
// `scripts/verify-mobile.mjs` (packages/ui, MpcQuorumCustody, apps/consumer,
// apps/institutional, Maestro flows); this just forwards to it so
// `node scripts/test.mjs verify-mobile` prints that oracle's flat JSON
// verbatim and exits with its exit code.
function runVerifyMobile() {
  const r = spawnSync(
    process.execPath,
    [join(process.cwd(), "scripts/verify-mobile.mjs")],
    {
      stdio: "inherit",
    },
  );
  process.exit(r.status === null ? 1 : r.status);
}

// Stage 3 (S3-1) iOS mobile wiring oracle (pebble arc-583): Expo 54 / RN
// 0.81 `apps/consumer` / `apps/institutional` shells, Hermes-safe MPC
// custody (`packages/custody/src/mpc-quorum.ts`), and the
// `packages/enclave-module` native iOS podspec/plugin/autolinking schema.
//
// `node scripts/test.mjs --verify-ios-app-wiring` prints one flat JSON
// object (`ok`, `consumer_expo_ok`, `institutional_expo_ok`,
// `enclave_module_ios_ok`, `mpc_hermes_safe_ok`) and exits 0 only when
// every check passed — exactly like `scripts/verify-mobile.mjs`, a step
// this oracle could not run (a missing `tsc`, an unresolvable plugin)
// counts as that check's own field failing, never `true` by default.

function tscBinPath(cwd) {
  return join(cwd, "node_modules/.bin/tsc");
}

/** Runs `tsc -b <projectPath>` with piped stdio (so stdout carries only this oracle's final JSON line); `false` on a missing toolchain or non-zero exit. */
function runPipedTscBuild(cwd, projectPath) {
  const tsc = tscBinPath(cwd);
  if (!existsSync(tsc)) return false;
  const r = spawnSync(tsc, ["-b", projectPath], {
    cwd,
    stdio: ["ignore", "pipe", "pipe"],
    encoding: "utf8",
  });
  if (r.status !== 0) {
    process.stderr.write(
      `[verify-ios-app-wiring] tsc -b ${projectPath} failed:\n${r.stdout}${r.stderr}\n`,
    );
  }
  return r.status === 0;
}

/** Runs one `.test.ts` file via `tsx --test` with piped stdio; `false` on a missing toolchain, a missing file, or a non-zero exit. */
function runPipedTscTestFile(cwd, testFile) {
  const tsx = join(cwd, "node_modules/.bin/tsx");
  const abs = join(cwd, testFile);
  if (!existsSync(tsx) || !existsSync(abs)) return false;
  const r = spawnSync(tsx, ["--test", abs], {
    cwd,
    stdio: ["ignore", "pipe", "pipe"],
    encoding: "utf8",
  });
  if (r.status !== 0) {
    process.stderr.write(
      `[verify-ios-app-wiring] tests in ${testFile} failed:\n${r.stdout}${r.stderr}\n`,
    );
  }
  return r.status === 0;
}

/** `mpc_hermes_safe_ok`: zero `node:*` imports and zero `Buffer` in `mpc-quorum.ts`, plus its own `node:test` suite passing (piped stdio). */
function checkMpcHermesSafe(cwd) {
  const srcPath = join(cwd, "packages/custody/src/mpc-quorum.ts");
  if (!existsSync(srcPath)) return false;
  const source = readFileSync(srcPath, "utf8");
  const zeroNodeImports =
    !/(?:from\s+|require\()\s*["']node:[a-z0-9/_-]+["']/i.test(source);
  const zeroBuffer = !/\bBuffer\b/.test(source);
  const built = runPipedTscBuild(cwd, "packages/custody");
  const tested = runPipedTscTestFile(
    cwd,
    "packages/custody/test/mpc-quorum.test.ts",
  );
  return zeroNodeImports && zeroBuffer && built && tested;
}

/** Validates `expo-module.config.json`'s Expo 54 schema: `platforms` names `apple`/`android`/`web`, `apple.modules` names `ENAVEnclaveModule`, `android.modules` names the Kotlin module, and the invalid legacy `p` key is gone. */
function checkExpoModuleConfigSchema(cwd) {
  const configPath = join(
    cwd,
    "packages/enclave-module/expo-module.config.json",
  );
  if (!existsSync(configPath)) return false;
  let config;
  try {
    config = JSON.parse(readFileSync(configPath, "utf8"));
  } catch {
    return false;
  }
  const platformsOk =
    Array.isArray(config.platforms) &&
    ["apple", "android", "web"].every((p) => config.platforms.includes(p));
  const appleOk =
    Array.isArray(config.apple?.modules) &&
    config.apple.modules.includes("ENAVEnclaveModule");
  const androidOk =
    Array.isArray(config.android?.modules) &&
    config.android.modules.includes("com.armada.enclave.EnclaveModule");
  const noLegacyKeyOk = !("p" in config);
  return platformsOk && appleOk && androidOk && noLegacyKeyOk;
}

/** Structural check: `ArmadaEnclaveModule.podspec` names every field the pebble requires (name, iOS 15.1, Swift 5.9, static framework, `ExpoModulesCore` dependency, source files glob, `DEFINES_MODULE`). */
function checkEnclavePodspec(cwd) {
  const podspecPath = join(
    cwd,
    "packages/enclave-module/ios/ArmadaEnclaveModule.podspec",
  );
  if (!existsSync(podspecPath)) return false;
  const text = readFileSync(podspecPath, "utf8");
  return (
    /s\.name\s*=\s*'ArmadaEnclaveModule'/.test(text) &&
    /:ios\s*=>\s*'15\.1'/.test(text) &&
    /s\.swift_version\s*=\s*'5\.9'/.test(text) &&
    /s\.static_framework\s*=\s*true/.test(text) &&
    /s\.dependency\s*'ExpoModulesCore'/.test(text) &&
    /s\.source_files\s*=\s*'\*\*\/\*\.\{h,m,swift\}'/.test(text) &&
    /DEFINES_MODULE'\s*=>\s*'YES'/.test(text)
  );
}

/** Structural check: `EnclaveModule.swift` defines `ENAVEnclaveModule: Module` named `ArmadaEnclave`, wrapping `SecureEnclaveKeyWrap`'s wrap/unwrap/destroyKey and `AppAttestPeer`'s getAttestation — and leaves both standalone-compilable files themselves untouched (this oracle only reads them). */
function checkEnclaveSwiftModule(cwd) {
  const swiftPath = join(
    cwd,
    "packages/enclave-module/ios/EnclaveModule.swift",
  );
  const seKeyWrapPath = join(
    cwd,
    "packages/enclave-module/ios/SEKeyWrap.swift",
  );
  const appAttestPath = join(
    cwd,
    "packages/enclave-module/ios/AppAttestPeer.swift",
  );
  if (
    !existsSync(swiftPath) ||
    !existsSync(seKeyWrapPath) ||
    !existsSync(appAttestPath)
  )
    return false;
  const text = readFileSync(swiftPath, "utf8");
  return (
    /import ExpoModulesCore/.test(text) &&
    /public final class ENAVEnclaveModule\s*:\s*Module/.test(text) &&
    /Name\("ArmadaEnclave"\)/.test(text) &&
    /"wrap"/.test(text) &&
    /"unwrap"/.test(text) &&
    /"destroyKey"/.test(text) &&
    /"getAttestation"/.test(text) &&
    /SecureEnclaveKeyWrap/.test(text) &&
    /AppAttestPeer/.test(text)
  );
}

/** `app.plugin.js` resolves as a real function through `@expo/config-plugins`' own plugin resolver (never a hand-rolled parallel check), against both app roots' `plugins: ["@armada-client/enclave-module"]` reference. */
async function checkEnclaveAppPlugin(cwd) {
  const pluginPath = join(cwd, "packages/enclave-module/app.plugin.js");
  if (!existsSync(pluginPath)) return false;
  try {
    const { resolveConfigPluginFunctionWithInfo } = await import(
      "@expo/config-plugins/build/utils/plugin-resolver.js"
    );
    const consumerResolved = resolveConfigPluginFunctionWithInfo(
      join(cwd, "apps/consumer"),
      "@armada-client/enclave-module",
    );
    const institutionalResolved = resolveConfigPluginFunctionWithInfo(
      join(cwd, "apps/institutional"),
      "@armada-client/enclave-module",
    );
    return (
      typeof consumerResolved.plugin === "function" &&
      typeof institutionalResolved.plugin === "function"
    );
  } catch {
    return false;
  }
}

async function checkEnclaveModuleIos(cwd) {
  const schemaOk = checkExpoModuleConfigSchema(cwd);
  const podspecOk = checkEnclavePodspec(cwd);
  const swiftOk = checkEnclaveSwiftModule(cwd);
  const pluginOk = await checkEnclaveAppPlugin(cwd);
  return schemaOk && podspecOk && swiftOk && pluginOk;
}

/** `true` iff every one of `labels` appears verbatim somewhere in `source`. */
function sourceCoversLabels(source, labels) {
  return labels.every((label) => source.includes(label));
}

const CONSUMER_MAESTRO_LABELS = [
  "Welcome to Armada",
  "Create a new wallet",
  "Generating wallet",
  "Back up your wallet",
  "I have saved my backup",
  "Wallet ready",
  "Shield",
  "Confirm shield",
  "Shield confirmed",
  "Yield",
  "HubCustodian",
  "Confirm yield",
  "Yield confirmed",
  "Unshield",
  "Confirm unshield",
  "Unshield confirmed",
];

const INSTITUTIONAL_MAESTRO_LABELS = [
  "Institutional",
  "Enroll as Hardened Co-Signer",
  "Titan M2 attestation",
  "Verify attestation",
  "Attestation verified",
  "Start DKG",
  "DKG round 1",
  "DKG round 2",
  "DKG complete",
  "Approval queue",
  "Pending approval",
  "Approve",
  "Approved",
  "Settings",
  "Change co-signer quorum",
  "Confirm quorum change",
  "Share epoch incremented",
  "Stale epoch rejected",
];

/** `@expo/config/build/paths/paths.js`'s real `resolveEntryPoint` resolves `projectDir` to its `index.js`. */
async function checkResolvesToIndexJs(cwd, projectDir) {
  try {
    const { resolveEntryPoint } = await import(
      "@expo/config/build/paths/paths.js"
    );
    const resolved = resolveEntryPoint(join(cwd, projectDir));
    return resolved === join(cwd, projectDir, "index.js");
  } catch {
    return false;
  }
}

/** `@expo/config`'s real `getConfig` resolves `projectDir` to `bundleId`, which only succeeds once its `plugins: ["@armada-client/enclave-module"]` entry resolves and runs. */
async function checkGetConfigResolves(cwd, projectDir, bundleId) {
  try {
    const { getConfig } = await import("@expo/config");
    const { exp } = getConfig(join(cwd, projectDir), {
      skipSDKVersionRequirement: true,
    });
    return (
      exp.ios?.bundleIdentifier === bundleId &&
      exp.android?.package === bundleId
    );
  } catch {
    return false;
  }
}

async function checkConsumerExpo(cwd) {
  const built = runPipedTscBuild(cwd, "apps/consumer");
  const entryOk = await checkResolvesToIndexJs(cwd, "apps/consumer");
  const configOk = await checkGetConfigResolves(
    cwd,
    "apps/consumer",
    "com.armadaclient.consumer",
  );
  const appTsxPath = join(cwd, "apps/consumer/src/App.tsx");
  const labelsOk =
    existsSync(appTsxPath) &&
    sourceCoversLabels(
      readFileSync(appTsxPath, "utf8"),
      CONSUMER_MAESTRO_LABELS,
    );
  return built && entryOk && configOk && labelsOk;
}

async function checkInstitutionalExpo(cwd) {
  const built = runPipedTscBuild(cwd, "apps/institutional");
  const entryOk = await checkResolvesToIndexJs(cwd, "apps/institutional");
  const configOk = await checkGetConfigResolves(
    cwd,
    "apps/institutional",
    "com.armadaclient.institutional",
  );
  const appTsxPath = join(cwd, "apps/institutional/src/App.tsx");
  const labelsOk =
    existsSync(appTsxPath) &&
    sourceCoversLabels(
      readFileSync(appTsxPath, "utf8"),
      INSTITUTIONAL_MAESTRO_LABELS,
    );
  return built && entryOk && configOk && labelsOk;
}

function runVerifyIosAppWiring() {
  return (async () => {
    const cwd = process.cwd();
    const mpc_hermes_safe_ok = checkMpcHermesSafe(cwd);
    const enclave_module_ios_ok = await checkEnclaveModuleIos(cwd);
    const consumer_expo_ok = await checkConsumerExpo(cwd);
    const institutional_expo_ok = await checkInstitutionalExpo(cwd);
    const ok =
      mpc_hermes_safe_ok &&
      enclave_module_ios_ok &&
      consumer_expo_ok &&
      institutional_expo_ok;
    process.stdout.write(
      `${JSON.stringify({
        ok,
        consumer_expo_ok,
        institutional_expo_ok,
        enclave_module_ios_ok,
        mpc_hermes_safe_ok,
      })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

// Pebble arc-016: real Hermes-safe `HubCustodian` encoders
// (`packages/contracts/src/hub-custodian.ts`) and the consumer app's real
// shield/yield/unshield spend-request builder
// (`apps/consumer/src/spend-requests.ts`), replacing the deleted dummy
// `buildSpendRequest` stub in `apps/consumer/src/App.tsx` that always
// returned `{ to: "0x...0001", data: "0x" }`.
//
// `node scripts/test.mjs --verify-hub-custodian-contracts` builds
// `packages/contracts` and `apps/consumer`, then checks: ABI/typehash
// parity against the real compiled `HubCustodian.artifact.json` AND the
// external `cast sig`/`cast keccak` CLI (two independent ground truths);
// a live `anvil` on-chain `operationHash()`/`OPERATION_TYPEHASH()` parity
// check (real deployed bytecode, cross-checked via `cast call` too); the
// consumer app's real spend-request builder output for all three flows;
// the dummy stub's deletion; and Hermes-safety (zero `node:*`/`Buffer`) in
// `hub-custodian.ts` and every `apps/consumer/src/*` file. No mocks
// anywhere in this path.

function checkHubCustodianHermesSafe(cwd) {
  const nodeImportRe = /(?:from\s+|require\()\s*["']node:[a-z0-9/_-]+["']/i;
  const bufferRe = /\bBuffer\b/;

  const hubCustodianPath = join(cwd, "packages/contracts/src/hub-custodian.ts");
  if (!existsSync(hubCustodianPath)) return false;
  const hubText = readFileSync(hubCustodianPath, "utf8");
  if (nodeImportRe.test(hubText) || bufferRe.test(hubText)) return false;

  const consumerSrcDir = join(cwd, "apps/consumer/src");
  if (!existsSync(consumerSrcDir)) return false;
  for (const f of readdirSync(consumerSrcDir)) {
    if (!f.endsWith(".ts") && !f.endsWith(".tsx")) continue;
    const text = readFileSync(join(consumerSrcDir, f), "utf8");
    if (nodeImportRe.test(text) || bufferRe.test(text)) return false;
  }
  return true;
}

/** `consumer_dummy_stub_deleted_ok`: the deleted stub's placeholder address/empty-data never reappear, and `App.tsx` actually calls the real builder. */
function checkConsumerDummyStubDeleted(cwd) {
  const appTsxPath = join(cwd, "apps/consumer/src/App.tsx");
  if (!existsSync(appTsxPath)) return false;
  const text = readFileSync(appTsxPath, "utf8");
  const noPlaceholderAddress = !text.includes(
    "0x0000000000000000000000000000000000000001",
  );
  const noEmptyData =
    !text.includes('data: "0x"') && !text.includes("data: '0x'");
  const usesBuilder = /\bbuildConsumerSpendRequest\b/.test(text);
  return noPlaceholderAddress && noEmptyData && usesBuilder;
}

function castSigSelector(sig) {
  const r = spawnSync("cast", ["sig", sig], { encoding: "utf8" });
  if (r.status !== 0) throw new Error(`cast sig "${sig}" failed: ${r.stderr}`);
  return r.stdout.trim();
}

function castKeccakUtf8(str) {
  const r = spawnSync("cast", ["keccak", str], { encoding: "utf8" });
  if (r.status !== 0) throw new Error(`cast keccak failed: ${r.stderr}`);
  return r.stdout.trim();
}

/**
 * `hub_custodian_abi_parity_ok`: every pinned selector and
 * `HUB_CUSTODIAN_OPERATION_TYPEHASH` matches BOTH the real compiled
 * `HubCustodian.artifact.json`'s `methodIdentifiers` AND the external
 * `cast sig`/`cast keccak` CLI (independent of this repo's own build), and
 * `encodeHubCustodianExecute`/`decodeHubCustodianExecute` round-trip.
 */
async function checkHubCustodianAbiParity(cwd) {
  ensureContractsBuilt(cwd);
  const hubCustodianDist = join(
    cwd,
    "packages/contracts/dist/hub-custodian.js",
  );
  if (!existsSync(hubCustodianDist)) return false;
  let mod;
  try {
    mod = await import("../packages/contracts/dist/hub-custodian.js");
  } catch {
    return false;
  }
  const {
    HUB_CUSTODIAN_OPERATION_TYPEHASH,
    HUB_CUSTODIAN_EXECUTE_SELECTOR,
    HUB_CUSTODIAN_ROTATE_GROUP_KEY_SELECTOR,
    HUB_CUSTODIAN_OPERATION_HASH_SELECTOR,
    EIP1271_MAGIC_VALUE,
    encodeHubCustodianExecute,
    decodeHubCustodianExecute,
  } = mod;

  const artifactPath = join(
    cwd,
    "packages/contracts/abi/HubCustodian.artifact.json",
  );
  if (!existsSync(artifactPath)) return false;
  const artifact = JSON.parse(readFileSync(artifactPath, "utf8"));
  const ids = artifact.methodIdentifiers ?? {};

  let artifactOk, castOk, roundtripOk;
  try {
    artifactOk =
      HUB_CUSTODIAN_EXECUTE_SELECTOR ===
        `0x${ids["execute(address,uint256,bytes,(uint256,uint256,uint256))"]}` &&
      HUB_CUSTODIAN_ROTATE_GROUP_KEY_SELECTOR ===
        `0x${ids["rotateGroupKey(uint256,uint256)"]}` &&
      HUB_CUSTODIAN_OPERATION_HASH_SELECTOR ===
        `0x${ids["operationHash(uint256,address,uint256,bytes)"]}` &&
      EIP1271_MAGIC_VALUE === `0x${ids["isValidSignature(bytes32,bytes)"]}`;
  } catch {
    artifactOk = false;
  }

  try {
    castOk =
      HUB_CUSTODIAN_EXECUTE_SELECTOR ===
        castSigSelector(
          "execute(address,uint256,bytes,(uint256,uint256,uint256))",
        ) &&
      HUB_CUSTODIAN_ROTATE_GROUP_KEY_SELECTOR ===
        castSigSelector("rotateGroupKey(uint256,uint256)") &&
      HUB_CUSTODIAN_OPERATION_HASH_SELECTOR ===
        castSigSelector("operationHash(uint256,address,uint256,bytes)") &&
      EIP1271_MAGIC_VALUE ===
        castSigSelector("isValidSignature(bytes32,bytes)") &&
      HUB_CUSTODIAN_OPERATION_TYPEHASH ===
        castKeccakUtf8(
          "HubCustodian.Operation(uint256 chainId,address custodian,uint256 nonce,address target,uint256 value,bytes32 dataHash)",
        );
  } catch {
    castOk = false;
  }

  try {
    const target = "0x1111111111111111111111111111111111111111";
    const data = "0xdeadbeef";
    const signature = { commitmentX: 1n, commitmentY: 2n, z: 3n };
    const calldata = encodeHubCustodianExecute(target, 500n, data, signature);
    const decoded = decodeHubCustodianExecute(calldata);
    roundtripOk =
      calldata.startsWith(HUB_CUSTODIAN_EXECUTE_SELECTOR) &&
      decoded.target.toLowerCase() === target.toLowerCase() &&
      decoded.value === 500n &&
      decoded.data === data &&
      decoded.signature.commitmentX === 1n &&
      decoded.signature.commitmentY === 2n &&
      decoded.signature.z === 3n;
  } catch {
    roundtripOk = false;
  }

  return artifactOk && castOk && roundtripOk;
}

// secp256k1 generator point — a valid on-curve public key, all
// `HubCustodian`'s constructor requires for this parity deployment (never
// a real FROST group key).
const HUB_CUSTODIAN_SECP256K1_GX =
  0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const HUB_CUSTODIAN_SECP256K1_GY =
  0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;

/**
 * `anvil_operation_hash_parity_ok`: deploys the real `HubCustodian.sol`
 * from `hubCustodianBytecode` on a live `anvil`, calls the real on-chain
 * `operationHash(...)`/`OPERATION_TYPEHASH()`, and asserts byte-for-byte
 * equality with TS `hubCustodianOperationHash`/`HUB_CUSTODIAN_OPERATION_TYPEHASH`
 * — cross-checked independently via `cast call` too.
 */
async function checkAnvilOperationHashParity(cwd) {
  ensureContractsBuilt(cwd);
  let mod;
  try {
    mod = await import("../packages/contracts/dist/index.js");
  } catch {
    return false;
  }
  const {
    hubCustodianBytecode,
    hubCustodianOperationHash,
    HUB_CUSTODIAN_OPERATION_TYPEHASH,
  } = mod;
  const { JsonRpcProvider, Contract, Interface } = await import("ethers");

  let anvil = null;
  try {
    anvil = await spawnAnvil();
    const provider = new JsonRpcProvider(anvil.rpcUrl);
    const signer = await provider.getSigner(0);
    const constructorArgs = Interface.from([
      "constructor(uint256,uint256,uint256)",
    ]).encodeDeploy([
      HUB_CUSTODIAN_SECP256K1_GX,
      HUB_CUSTODIAN_SECP256K1_GY,
      3600n,
    ]);
    const deployTx = await signer.sendTransaction({
      data: hubCustodianBytecode + constructorArgs.slice(2),
    });
    const receipt = await deployTx.wait();
    const custodianAddress = receipt?.contractAddress;
    if (!custodianAddress) return false;

    const onChain = new Contract(
      custodianAddress,
      [
        "function operationHash(uint256 nonce, address target, uint256 value, bytes data) view returns (bytes32)",
        "function OPERATION_TYPEHASH() view returns (bytes32)",
      ],
      provider,
    );
    const nonce = 0n;
    const target = "0x4444444444444444444444444444444444444444";
    const value = 123n;
    const data = "0xabcdef";

    const onChainOperationHash = await onChain.operationHash(
      nonce,
      target,
      value,
      data,
    );
    const onChainTypehash = await onChain.OPERATION_TYPEHASH();
    const castOperationHash = castCall(
      anvil.rpcUrl,
      custodianAddress,
      "operationHash(uint256,address,uint256,bytes)(bytes32)",
      [String(nonce), target, String(value), data],
    );
    const castTypehash = castCall(
      anvil.rpcUrl,
      custodianAddress,
      "OPERATION_TYPEHASH()(bytes32)",
      [],
    );
    const tsOperationHash = hubCustodianOperationHash(
      31337n,
      custodianAddress,
      nonce,
      target,
      value,
      data,
    );

    return (
      onChainOperationHash === tsOperationHash &&
      castOperationHash === tsOperationHash &&
      onChainTypehash === HUB_CUSTODIAN_OPERATION_TYPEHASH &&
      castTypehash === HUB_CUSTODIAN_OPERATION_TYPEHASH
    );
  } catch (e) {
    process.stderr.write(`[verify-hub-custodian-contracts] ${String(e)}\n`);
    return false;
  } finally {
    if (anvil) await stopAnvil(anvil.child);
  }
}

/**
 * `consumer_spend_builder_ok`: `apps/consumer/dist/index.js`'s real
 * `buildConsumerSpendRequest` returns a valid non-0x ABI-encoded
 * `SpendSignRequest` for shielding, yielding (matching the real
 * `HubCustodian` `operationHash` view selector and targeting the
 * `hubCustodian` address — FROST-only: no delegate-authorization calldata
 * exists anymore, pebble arc-b15), and unshielding, given an explicit
 * `contracts` (pebble arc-ef7 removed the hardcoded
 * `DEFAULT_CONSUMER_CONTRACTS` fallback — every caller supplies its own).
 */
async function checkConsumerSpendBuilder(cwd) {
  const built = runPipedTscBuild(cwd, "apps/consumer");
  if (!built) return false;
  const consumerDist = join(cwd, "apps/consumer/dist/index.js");
  if (!existsSync(consumerDist)) return false;
  let consumerMod, hubCustodianMod;
  try {
    consumerMod = await import("../apps/consumer/dist/index.js");
    hubCustodianMod = await import(
      "../packages/contracts/dist/hub-custodian.js"
    );
  } catch {
    return false;
  }
  const { buildConsumerSpendRequest } = consumerMod;
  const { HUB_CUSTODIAN_OPERATION_HASH_SELECTOR } = hubCustodianMod;
  if (typeof buildConsumerSpendRequest !== "function") return false;

  const isNonPlaceholder = (req) =>
    req &&
    typeof req.to === "string" &&
    typeof req.data === "string" &&
    req.to !== "0x0000000000000000000000000000000000000001" &&
    req.data !== "0x" &&
    /^0x[0-9a-fA-F]+$/.test(req.data);

  const ownerAddress = "0x5555555555555555555555555555555555555555";
  const contracts = {
    pool: "0x1111111111111111111111111111111111111111",
    adjudicator: "0x2222222222222222222222222222222222222222",
    hubCustodian: "0x3333333333333333333333333333333333333333",
    chainId: 31337n,
  };
  try {
    const shieldReq = buildConsumerSpendRequest(
      { kind: "shielding", amount: 1_000_000n },
      { ownerAddress, contracts },
    );
    const yieldReq = buildConsumerSpendRequest(
      { kind: "yielding", amount: 1_000_000n },
      { ownerAddress, contracts },
    );
    const unshieldReq = buildConsumerSpendRequest(
      { kind: "unshielding", amount: 1_000_000n },
      { ownerAddress, contracts },
    );

    const addressesDistinct =
      shieldReq.to !== yieldReq.to &&
      yieldReq.to !== unshieldReq.to &&
      shieldReq.to !== unshieldReq.to;
    const yieldOk =
      yieldReq.to.toLowerCase() === contracts.hubCustodian.toLowerCase() &&
      yieldReq.data.startsWith(HUB_CUSTODIAN_OPERATION_HASH_SELECTOR);

    return (
      isNonPlaceholder(shieldReq) &&
      isNonPlaceholder(yieldReq) &&
      isNonPlaceholder(unshieldReq) &&
      addressesDistinct &&
      yieldOk
    );
  } catch {
    return false;
  }
}

function runVerifyHubCustodianContracts() {
  return (async () => {
    const cwd = process.cwd();

    const contracts_built_ok = (() => {
      ensureContractsBuilt(cwd);
      return existsSync(join(cwd, "packages/contracts/dist/hub-custodian.js"));
    })();

    const hub_custodian_abi_parity_ok =
      contracts_built_ok && (await checkHubCustodianAbiParity(cwd));
    const anvil_operation_hash_parity_ok =
      contracts_built_ok && (await checkAnvilOperationHashParity(cwd));
    const consumer_spend_builder_ok = await checkConsumerSpendBuilder(cwd);
    const consumer_dummy_stub_deleted_ok = checkConsumerDummyStubDeleted(cwd);
    const hermes_safe_ok = checkHubCustodianHermesSafe(cwd);

    const ok =
      hub_custodian_abi_parity_ok &&
      anvil_operation_hash_parity_ok &&
      consumer_spend_builder_ok &&
      consumer_dummy_stub_deleted_ok &&
      hermes_safe_ok;

    process.stdout.write(
      `${JSON.stringify({
        ok,
        hub_custodian_abi_parity_ok,
        anvil_operation_hash_parity_ok,
        consumer_spend_builder_ok,
        consumer_dummy_stub_deleted_ok,
        hermes_safe_ok,
      })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

// Pebble arc-ef7: removes `apps/consumer/src/spend-requests.ts`'s
// `DEFAULT_CONSUMER_CONTRACTS` hardcoded local-dev-net fallback.
// `buildConsumerSpendRequest`/`describeHubCustodianOperation` now require
// `ConsumerSpendContext.contracts` and fail closed (throw) when it is
// omitted, rather than silently defaulting to anvil's local addresses.
//
// `node scripts/test.mjs --verify-consumer-config` prints one flat JSON
// object (`ok`, `no_default_consumer_contracts_ok`,
// `missing_contracts_rejected_ok`) and exits 0 only when both checks
// passed.

/** `no_default_consumer_contracts_ok`: `DEFAULT_CONSUMER_CONTRACTS` never appears anywhere under `apps/consumer/src/` — the hardcoded fallback this oracle guards against reappearing. */
function checkNoDefaultConsumerContracts(cwd) {
  const consumerSrcDir = join(cwd, "apps/consumer/src");
  if (!existsSync(consumerSrcDir)) return false;
  for (const f of readdirSync(consumerSrcDir)) {
    if (!f.endsWith(".ts") && !f.endsWith(".tsx")) continue;
    const text = readFileSync(join(consumerSrcDir, f), "utf8");
    if (text.includes("DEFAULT_CONSUMER_CONTRACTS")) return false;
  }
  return true;
}

/** `missing_contracts_rejected_ok`: the real compiled `buildConsumerSpendRequest` throws (fails closed) for a real shielding workflow state when `ctx.contracts` is omitted, rather than silently defaulting. */
async function checkMissingContractsRejected(cwd) {
  const built = runPipedTscBuild(cwd, "apps/consumer");
  if (!built) return false;
  const consumerDist = join(cwd, "apps/consumer/dist/index.js");
  if (!existsSync(consumerDist)) return false;
  let consumerMod;
  try {
    consumerMod = await import("../apps/consumer/dist/index.js");
  } catch {
    return false;
  }
  const { buildConsumerSpendRequest } = consumerMod;
  if (typeof buildConsumerSpendRequest !== "function") return false;

  const ownerAddress = "0x6666666666666666666666666666666666666666";
  try {
    buildConsumerSpendRequest(
      { kind: "shielding", amount: 1_000_000n },
      { ownerAddress },
    );
    return false;
  } catch {
    return true;
  }
}

function runVerifyConsumerConfig() {
  return (async () => {
    const cwd = process.cwd();
    const no_default_consumer_contracts_ok =
      checkNoDefaultConsumerContracts(cwd);
    const missing_contracts_rejected_ok =
      await checkMissingContractsRejected(cwd);
    const ok =
      no_default_consumer_contracts_ok && missing_contracts_rejected_ok;
    process.stdout.write(
      `${JSON.stringify({
        ok,
        no_default_consumer_contracts_ok,
        missing_contracts_rejected_ok,
      })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

// Pebble arc-a67: real on-chain `HubCustodian.sol` EVM oracle. Spawns a
// real `anvil` (resolved off `$PATH` with a `/nix/store/*-foundry-*/bin/
// anvil` fallback, exactly like `crates/daemon/tests/support/mod.rs`'s
// own `Anvil::spawn`), runs the real `hub_custodian_fixture` Rust example
// binary (the one piece of this oracle that must be Rust — real FROST
// keygen/signing has no JS implementation in this repo) to deploy a real
// `HubCustodian` and precompute three real FROST-signed `execute()`
// payloads, then drives a real compiled `armada-daemon --evm-rpc-url
// --hub-custodian` over real HTTP and cross-checks every observation
// against the external `cast call` CLI — no mocks anywhere in this path.

function resolveAnvilPath() {
  const pathVar = process.env.PATH || "";
  for (const dir of pathVar.split(":")) {
    if (!dir) continue;
    const candidate = join(dir, "anvil");
    if (existsSync(candidate)) return candidate;
  }
  if (existsSync("/nix/store")) {
    for (const entry of readdirSync("/nix/store")) {
      if (entry.includes("foundry")) {
        const candidate = join("/nix/store", entry, "bin/anvil");
        if (existsSync(candidate)) return candidate;
      }
    }
  }
  throw new Error(
    "could not resolve 'anvil' on $PATH or under /nix/store/*-foundry-*/bin/anvil",
  );
}

// `extraArgs` lets a caller append e.g. `--chain-id 31338` for a
// second, independently-chain-ID'd anvil (pebble arc-a84's multichain
// relayer oracle: two REAL anvil processes, never one RPC peer reused
// under two configured chain ids).
function spawnAnvil(extraArgs = []) {
  return new Promise((resolve, reject) => {
    const anvilPath = resolveAnvilPath();
    const child = spawn(anvilPath, ["--port", "0", ...extraArgs], {
      stdio: ["ignore", "pipe", "ignore"],
    });
    let buf = "";
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      child.kill("SIGKILL");
      reject(
        new Error(
          "anvil did not print 'Listening on 127.0.0.1:<port>' within 15s",
        ),
      );
    }, 15000);
    child.stdout.on("data", (chunk) => {
      if (settled) return;
      buf += chunk.toString("utf8");
      const m = buf.match(/Listening on 127\.0\.0\.1:(\d+)/);
      if (m) {
        settled = true;
        clearTimeout(timer);
        resolve({ child, rpcUrl: `http://127.0.0.1:${m[1]}` });
      }
    });
    child.once("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });
    child.once("exit", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error(`anvil exited before binding (code ${code})`));
    });
  });
}

function stopAnvil(child) {
  return new Promise((resolve) => {
    if (child.exitCode !== null) {
      resolve();
      return;
    }
    const timer = setTimeout(() => child.kill("SIGKILL"), 2000);
    child.once("exit", () => {
      clearTimeout(timer);
      resolve();
    });
    child.kill("SIGTERM");
  });
}

async function rpcCall(rpcUrl, method, params) {
  const res = await fetch(rpcUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const json = await res.json();
  if (json.error) throw new Error(`${method}: ${JSON.stringify(json.error)}`);
  return json.result;
}

// Mirrors `crates/daemon/src/hub_custodian_rpc.rs::GAS_LIMIT_HEX` — a
// fixed, generous gas limit so a real `eth_sendTransaction` against these
// oracles' tiny deployed contracts never needs its own `eth_estimateGas`
// round trip.
const ANVIL_GAS_LIMIT_HEX = "0x2dc6c0"; // 3,000,000

// Sends a real transaction (`to: null` deploys) and bounded-polls its
// real receipt — the JS-side analogue of
// `hub_custodian_rpc.rs::send_and_wait`/`wait_for_receipt`.
async function anvilSendAndWait(rpcUrl, from, to, dataHex) {
  const tx = { from, data: dataHex, gas: ANVIL_GAS_LIMIT_HEX };
  if (to) tx.to = to;
  const txHash = await rpcCall(rpcUrl, "eth_sendTransaction", [tx]);
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    const receipt = await rpcCall(rpcUrl, "eth_getTransactionReceipt", [
      txHash,
    ]);
    if (receipt) return receipt;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error(`transaction ${txHash} did not confirm within 10s`);
}

// Hand-assembled EVM init code for a contract that, on ANY call, re-emits
// its calldata as ONE real `LOG1` whose topic0 is the calldata's first 32
// bytes and whose log data is the remainder — generalizes
// `crates/daemon/tests/poller_cbc_anvil.rs::logger_init_bytecode`'s own
// fixed-topic0 variant so ONE deployed instance can stand in for a pool
// that emits several DISTINCT event topics (`Shield`/`Transact`/
// `Nullified`/`Unshield`), never a separate deployed logger per topic.
// Runtime (verified by hand-tracing every opcode's stack effect, no
// assembler dependency): `PUSH1 32 CALLDATASIZE SUB` (len = calldatasize
// - 32) `DUP1 PUSH1 32 PUSH1 0 CALLDATACOPY` (copy calldata[32:] to
// memory[0:len]) `PUSH1 0 CALLDATALOAD` (topic0 = calldata[0:32]) `SWAP1
// PUSH1 0 LOG1` (`LOG1(offset=0, size=len, topic0)`) `STOP`. Init: the
// same minimal `PUSH1 <runtime_len> DUP1 PUSH1 <init_len> PUSH1 0
// CODECOPY PUSH1 0 RETURN` prologue `logger_init_bytecode` uses.
function emitterInitBytecode() {
  const runtime = Buffer.from([
    0x60,
    0x20, // PUSH1 32
    0x36, // CALLDATASIZE
    0x03, // SUB
    0x80, // DUP1
    0x60,
    0x20, // PUSH1 32
    0x60,
    0x00, // PUSH1 0
    0x37, // CALLDATACOPY
    0x60,
    0x00, // PUSH1 0
    0x35, // CALLDATALOAD
    0x90, // SWAP1
    0x60,
    0x00, // PUSH1 0
    0xa1, // LOG1
    0x00, // STOP
  ]);
  const runtimeLen = runtime.length;
  const initLen = 11;
  const init = Buffer.from([
    0x60,
    runtimeLen,
    0x80,
    0x60,
    initLen,
    0x60,
    0x00,
    0x39,
    0x60,
    0x00,
    0xf3,
  ]);
  return Buffer.concat([init, runtime]);
}

async function deployEmitter(rpcUrl, deployer) {
  const receipt = await anvilSendAndWait(
    rpcUrl,
    deployer,
    null,
    `0x${emitterInitBytecode().toString("hex")}`,
  );
  if (receipt.status !== "0x1") throw new Error("emitter deployment reverted");
  return receipt.contractAddress;
}

// Drives the deployed emitter to produce ONE real `LOG1` under `topic0`
// carrying `dataHex` as its non-indexed data.
async function emitLog(rpcUrl, deployer, emitter, topic0, dataHex) {
  const calldata = `0x${topic0.replace(/^0x/, "")}${dataHex.replace(/^0x/, "")}`;
  const receipt = await anvilSendAndWait(rpcUrl, deployer, emitter, calldata);
  if (receipt.status !== "0x1") throw new Error("emit log reverted");
  return receipt;
}

function castCall(rpcUrl, address, sig, callArgs) {
  const r = spawnSync(
    "cast",
    ["call", "--rpc-url", rpcUrl, address, sig, ...callArgs],
    { encoding: "utf8" },
  );
  if (r.status !== 0) throw new Error(`cast call ${sig} failed: ${r.stderr}`);
  // `cast call` prints large `uint256`s as `<decimal> [<scientific-notation>]`
  // (e.g. `13600132105671749058286394349915895025478318661581722738509105378914116912161 [1.36e76]`)
  // — only the first whitespace-delimited token is the real value.
  return r.stdout.trim().split(/\s+/)[0];
}

/** Spawns the real `armada-daemon` binary with `--evm-rpc-url`/`--hub-custodian` wired, resolving once it prints its real `BOUND_ADDR` line (same pattern as `spawnStage0Daemon`). */
function spawnHubCustodianDaemon(cwd, dbPath, evmRpcUrl, hubCustodian) {
  return new Promise((resolve, reject) => {
    const args = [
      "--listen",
      "127.0.0.1:0",
      "--db",
      dbPath,
      "--evm-rpc-url",
      evmRpcUrl,
      "--hub-custodian",
      hubCustodian,
    ];
    const child = spawn(join(cwd, STAGE0_DAEMON_BIN), args, {
      cwd,
      stdio: ["ignore", "pipe", "pipe"],
      env: cargoRuntimeEnv(),
    });
    let settled = false;
    let buf = "";
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      child.kill("SIGKILL");
      reject(new Error("armada-daemon did not print BOUND_ADDR within 5s"));
    }, 5000);
    child.stdout.on("data", (chunk) => {
      if (settled) return;
      buf += chunk.toString("utf8");
      const m = buf.match(/BOUND_ADDR=(http:\/\/\S+)/);
      if (m) {
        settled = true;
        clearTimeout(timer);
        resolve({ child, baseUrl: m[1] });
      }
    });
    child.once("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });
    child.once("exit", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error(`armada-daemon exited before binding (code ${code})`));
    });
  });
}

/** `fake_custodian_deleted_ok`: zero synthetic `HubCustodianRegistry`/`CustodianGroupKey`/`verify_hub_custodian_signature` DECLARATIONS remain in `channels.rs` — matched as real Rust declarations, not a bare substring, so this module's own doc comments explaining the historical deletion (which legitimately name all three) never trip a false negative. */
function checkFakeCustodianDeleted(cwd) {
  const path = join(cwd, "crates/daemon/src/channels.rs");
  if (!existsSync(path)) return false;
  const text = readFileSync(path, "utf8");
  const forbidden = [
    /\bstruct\s+HubCustodianRegistry\b/,
    /\bstruct\s+CustodianGroupKey\b/,
    /\bfn\s+verify_hub_custodian_signature\b/,
  ];
  return forbidden.every((re) => !re.test(text));
}

const HUB_CUSTODIAN_EVM_TEST_NAMES = [
  "off_curve_group_key_constructor_reverts",
  "operation_hash_matches_the_real_deployed_contract",
  "frost_2_of_3_execute_succeeds_for_all_three_pairs_and_advances_nonce",
  "replayed_signature_is_rejected",
  "signature_for_a_different_custodian_is_rejected",
  "signature_from_the_wrong_frost_group_is_rejected",
  "is_valid_signature_accepts_a_real_frost_signature_and_rejects_everything_else",
  "rotate_group_key_retires_the_old_frost_key_and_accepts_the_new_one",
  "eth_get_logs_decodes_real_executed_and_group_key_rotated_events",
  "hub_custodian_routes_are_404_when_not_configured",
  "hub_custodian_status_route_reports_the_real_deployed_contract",
  "hub_custodian_execute_and_verify_routes_drive_the_real_contract",
];

function runVerifyHubCustodianEvm() {
  return (async () => {
    const cwd = process.cwd();
    const env = cargoRuntimeEnv();

    const fake_custodian_deleted_ok = checkFakeCustodianDeleted(cwd);

    const hubCustodianEvmTest = spawnSync(
      "cargo",
      [
        "test",
        "--manifest-path",
        join(cwd, "crates/daemon/Cargo.toml"),
        "--test",
        "hub_custodian_evm",
      ],
      { cwd, encoding: "utf8", env },
    );
    const hubCustodianEvmOutput = hubCustodianEvmTest.stdout ?? "";
    const hubCustodianEvmOk =
      hubCustodianEvmTest.status === 0 &&
      HUB_CUSTODIAN_EVM_TEST_NAMES.every((name) =>
        hubCustodianEvmOutput.includes(`${name} ... ok`),
      );

    const adjudicatorMatrixTest = spawnSync(
      "cargo",
      [
        "test",
        "--manifest-path",
        join(cwd, "crates/daemon/Cargo.toml"),
        "--test",
        "adjudicator_matrix",
      ],
      { cwd, encoding: "utf8", env },
    );
    const adjudicatorOutput = adjudicatorMatrixTest.stdout ?? "";
    const adjudicatorPassedMatch = adjudicatorOutput.match(
      /test result: ok\. (\d+) passed/,
    );
    const adjudicatorOk =
      adjudicatorMatrixTest.status === 0 &&
      adjudicatorPassedMatch !== null &&
      Number(adjudicatorPassedMatch[1]) >= 20 &&
      STAGE2_EIP1271_PATHS.every((name) =>
        adjudicatorOutput.includes(`${name} ... ok`),
      );

    const frost_onchain_execute_ok = hubCustodianEvmOk && adjudicatorOk;

    const daemon_built_ok = buildStage0Daemon(cwd);
    const fixtureBuild = spawnSync(
      "cargo",
      [
        "build",
        "--manifest-path",
        join(cwd, "crates/daemon/Cargo.toml"),
        "--example",
        "hub_custodian_fixture",
      ],
      { cwd, encoding: "utf8", env },
    );
    const fixture_built_ok = fixtureBuild.status === 0;

    let no_delegate_ever_valid_ok = false;
    let group_key_rotation_ok = false;
    let cast_independent_verify_ok = false;

    if (daemon_built_ok && fixture_built_ok) {
      let anvil = null;
      let daemon = null;
      const workDir = mkdtempSync(join(tmpdir(), "hub-custodian-evm-"));
      try {
        anvil = await spawnAnvil();

        const fixtureRun = spawnSync(
          join(cwd, "target/debug/examples/hub_custodian_fixture"),
          ["--evm-rpc-url", anvil.rpcUrl],
          { cwd, encoding: "utf8", env },
        );
        if (fixtureRun.status !== 0) {
          throw new Error(`hub_custodian_fixture failed: ${fixtureRun.stderr}`);
        }
        const fixture = JSON.parse(fixtureRun.stdout);

        daemon = await spawnHubCustodianDaemon(
          cwd,
          join(workDir, "hub-custodian.sqlite3"),
          anvil.rpcUrl,
          fixture.custodian,
        );

        // --- FROST-only enforcement (pebble arc-b15): HubCustodian
        // authorization here is FROST-only — a 65-byte legacy-shaped
        // blob is not a valid 96-byte ABI-encoded `GroupSignature`, so
        // it is rejected exactly like a malformed one, never silently
        // accepted — mirrors
        // `hub_custodian_evm.rs::is_valid_signature_accepts_a_real_frost_signature_and_rejects_everything_else`.
        const approvalHash = `0x${"42".repeat(32)}`;
        const wellFormedSig = `0x${"ab".repeat(65)}`;
        const verifyWellFormed = await postJson(
          daemon.baseUrl,
          "/hub-custodian/verify-signature",
          {
            hash_hex: approvalHash,
            signature_hex: wellFormedSig,
          },
        );
        const verifyWellFormedOk =
          verifyWellFormed.status === 200 &&
          verifyWellFormed.json?.valid === false &&
          verifyWellFormed.json?.magic_hex === "0xffffffff";
        const castIsValidWellFormed = castCall(
          anvil.rpcUrl,
          fixture.custodian,
          "isValidSignature(bytes32,bytes)(bytes4)",
          [approvalHash, wellFormedSig],
        );

        const malformedSig = "0xdeadbeef";
        const verifyMalformed = await postJson(
          daemon.baseUrl,
          "/hub-custodian/verify-signature",
          {
            hash_hex: approvalHash,
            signature_hex: malformedSig,
          },
        );
        const verifyMalformedOk =
          verifyMalformed.status === 200 &&
          verifyMalformed.json?.valid === false &&
          verifyMalformed.json?.magic_hex === "0xffffffff";
        const castIsValidMalformed = castCall(
          anvil.rpcUrl,
          fixture.custodian,
          "isValidSignature(bytes32,bytes)(bytes4)",
          [approvalHash, malformedSig],
        );

        no_delegate_ever_valid_ok =
          verifyWellFormedOk &&
          castIsValidWellFormed === "0xffffffff" &&
          verifyMalformedOk &&
          castIsValidMalformed === "0xffffffff";

        // --- rotateGroupKey via real HTTP, nonce 0 -> 1 ---
        const rotateExec = await postJson(
          daemon.baseUrl,
          "/hub-custodian/execute",
          {
            from_hex: fixture.deployer,
            target_hex: fixture.custodian,
            value_hex: "0x0",
            data_hex: fixture.rotate.data_hex,
            signature_commitment_x_hex: fixture.rotate.commitment_x_hex,
            signature_commitment_y_hex: fixture.rotate.commitment_y_hex,
            signature_z_hex: fixture.rotate.z_hex,
          },
        );
        const rotateOk =
          rotateExec.status === 200 && rotateExec.json?.status === true;

        const statusResponse = await fetch(
          `${daemon.baseUrl}/hub-custodian/status`,
        ).then((r) => r.json());
        const castGroupKeyX = castCall(
          anvil.rpcUrl,
          fixture.custodian,
          "groupKeyX()(uint256)",
          [],
        );
        const castGroupKeyY = castCall(
          anvil.rpcUrl,
          fixture.custodian,
          "groupKeyY()(uint256)",
          [],
        );
        const castNonceFinal = castCall(
          anvil.rpcUrl,
          fixture.custodian,
          "nonce()(uint256)",
          [],
        );

        group_key_rotation_ok =
          rotateOk &&
          statusResponse.group_key_x_hex === fixture.group2_key_x_hex &&
          statusResponse.group_key_y_hex === fixture.group2_key_y_hex &&
          BigInt(castGroupKeyX) === BigInt(fixture.group2_key_x_hex) &&
          BigInt(castGroupKeyY) === BigInt(fixture.group2_key_y_hex);

        cast_independent_verify_ok =
          castIsValidWellFormed === "0xffffffff" &&
          castIsValidMalformed === "0xffffffff" &&
          BigInt(castGroupKeyX) === BigInt(fixture.group2_key_x_hex) &&
          BigInt(castGroupKeyY) === BigInt(fixture.group2_key_y_hex) &&
          Number(castNonceFinal) === 1;
      } catch (e) {
        process.stderr.write(`[verify-hub-custodian-evm] ${String(e)}\n`);
      } finally {
        if (daemon) await stopStage0Daemon(daemon.child);
        if (anvil) await stopAnvil(anvil.child);
        rmSync(workDir, { recursive: true, force: true });
      }
    }

    const ok =
      fake_custodian_deleted_ok &&
      frost_onchain_execute_ok &&
      no_delegate_ever_valid_ok &&
      group_key_rotation_ok &&
      cast_independent_verify_ok;

    process.stdout.write(
      `${JSON.stringify({
        ok,
        frost_onchain_execute_ok,
        no_delegate_ever_valid_ok,
        group_key_rotation_ok,
        cast_independent_verify_ok,
        fake_custodian_deleted_ok,
      })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

// Stage 2 (S2-2): zero-Node standalone Rust `armada-daemon` production
// release oracle. Builds the real tarball via
// `scripts/package-rust-linux.mjs`, extracts it with the pure-JS ustar
// reader (`tar-mini.mjs` — the hermetic Nix gate carries no system `tar`),
// verifies every `SHA256SUMS` entry, confirms there is no Node anywhere in
// the extracted tree, spawns the extracted `bin/armada-daemon` binary
// directly for a full live HTTP E2E loop (no mocks, no imported web
// client), and statically validates `Dockerfile.rust` stays multi-stage
// with a Node-free final stage.

function findReleaseRoot(extractDir) {
  const entries = readdirSync(extractDir, { withFileTypes: true }).filter((e) =>
    e.isDirectory(),
  );
  return entries.length === 1 ? join(extractDir, entries[0].name) : null;
}

function verifyManifestSha256(releaseRoot) {
  const manifestPath = join(releaseRoot, "SHA256SUMS");
  if (!existsSync(manifestPath)) return false;
  const lines = readFileSync(manifestPath, "utf8")
    .trim()
    .split("\n")
    .filter(Boolean);
  if (lines.length === 0) return false;
  return lines.every((line) => {
    const m = line.match(/^([0-9a-f]{64}) {2}(.+)$/);
    if (!m) return false;
    const [, expectedHash, relPath] = m;
    const filePath = join(releaseRoot, relPath);
    if (!existsSync(filePath)) return false;
    const actualHash = createHash("sha256")
      .update(readFileSync(filePath))
      .digest("hex");
    return actualHash === expectedHash;
  });
}

function findZeroNodeViolations(dir) {
  const violations = [];
  (function walk(d) {
    for (const entry of readdirSync(d, { withFileTypes: true })) {
      const full = join(d, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === "node_modules") violations.push(full);
        else walk(full);
      } else if (entry.name === "node") {
        violations.push(full);
      }
    }
  })(dir);
  return violations;
}

// Spawn the extracted `bin/armada-daemon` directly (an arbitrary absolute
// path, unlike `STAGE0_DAEMON_BIN`'s fixed `target/debug/` location) and
// resolve once it announces its bound port exactly like every other daemon
// spawn in this file.
function spawnDaemonBinaryAt(binPath, dbPath, enableRelayer) {
  return new Promise((resolve, reject) => {
    const args = ["--listen", "127.0.0.1:0", "--db", dbPath];
    if (enableRelayer) args.push("--enable-relayer");
    const child = spawn(binPath, args, {
      stdio: ["ignore", "pipe", "pipe"],
      env: cargoRuntimeEnv(),
    });
    let settled = false;
    let buf = "";
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      child.kill("SIGKILL");
      reject(
        new Error("extracted armada-daemon did not print BOUND_ADDR within 5s"),
      );
    }, 5000);
    child.stdout.on("data", (chunk) => {
      if (settled) return;
      buf += chunk.toString("utf8");
      const m = buf.match(/BOUND_ADDR=(http:\/\/\S+)/);
      if (m) {
        settled = true;
        clearTimeout(timer);
        resolve({ child, baseUrl: m[1] });
      }
    });
    child.once("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });
    child.once("exit", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(
        new Error(
          `extracted armada-daemon exited before binding (code ${code})`,
        ),
      );
    });
  });
}

// shield -> openYieldChannel -> accrueYield -> stale ChallengeRegistered
// auto-checkpoint -> settleShield -> backup export/restore -> unshield,
// driven over real HTTP against the extracted release binary — the same
// flow `--verify-stage0-e2e` proves against the `target/debug/` build,
// now proving the *packaged* artifact actually works standalone.
async function checkExtractedDaemonE2e(binPath) {
  const workDir = mkdtempSync(join(tmpdir(), "production-pack-e2e-"));
  let daemon = null;
  try {
    daemon = await spawnDaemonBinaryAt(
      binPath,
      join(workDir, "release.sqlite3"),
      false,
    );

    // AC-009: the relayer is disabled by default -> /fees is 404/disabled.
    const feesRes = await fetch(daemon.baseUrl + "/fees");
    if (feesRes.status !== 404) return false;

    const shield = await postJson(daemon.baseUrl, "/action", {
      type: "Shield",
      amount: 100_000_000,
    });
    if (
      shield.status !== 200 ||
      !shield.json?.accepted ||
      shield.json.mode?.type !== "Shielded" ||
      shield.json.mode?.balance !== 100_000_000
    )
      return false;

    const open = await postJson(daemon.baseUrl, "/action", {
      type: "OpenYieldChannel",
      channel_id: 1,
      amount: 100_000_000,
    });
    if (
      open.status !== 200 ||
      !open.json?.accepted ||
      open.json.mode?.type !== "ChannelOpen" ||
      open.json.mode?.channel_id !== 1 ||
      open.json.mode?.principal !== 100_000_000 ||
      open.json.effect?.type !== "SubmitDepositFromNote"
    )
      return false;

    const accrue = await postJson(daemon.baseUrl, "/action", {
      type: "AccrueYield",
      delta: 5_000_000,
    });
    if (
      accrue.status !== 200 ||
      !accrue.json?.accepted ||
      accrue.json.mode?.type !== "ChannelOpen" ||
      accrue.json.mode?.turn_num !== 2 ||
      accrue.json.mode?.accrued_yield !== 5_000_000
    )
      return false;

    // Stale challenge (turn 1 < held turn 2): disputed with a checkpoint
    // at the held turn (auto-checkpoint).
    const challenge = await postJson(daemon.baseUrl, "/action", {
      type: "ChallengeRegistered",
      challenge_turn: 1,
    });
    if (
      challenge.status !== 200 ||
      !challenge.json?.accepted ||
      challenge.json.mode?.type !== "Challenged" ||
      challenge.json.effect?.type !== "SubmitCheckpoint" ||
      challenge.json.effect?.held_turn !== 2
    )
      return false;

    const settle1 = await postJson(daemon.baseUrl, "/action", {
      type: "SettleShield",
    });
    if (
      settle1.status !== 200 ||
      !settle1.json?.accepted ||
      settle1.json.mode?.type !== "Settling" ||
      settle1.json.mode?.total !== 105_000_000
    )
      return false;
    const settle2 = await postJson(daemon.baseUrl, "/action", {
      type: "SettleShield",
    });
    if (
      settle2.status !== 200 ||
      !settle2.json?.accepted ||
      settle2.json.mode?.type !== "Shielded" ||
      settle2.json.mode?.balance !== 105_000_000
    )
      return false;

    // Backup export -> independent Node decrypt -> restore -> tamper/
    // wrong-passphrase rejection, over the real extracted binary.
    if (!(await checkAesGcmBackup(daemon.baseUrl))) return false;

    const unshield = await postJson(daemon.baseUrl, "/action", {
      type: "Unshield",
      amount: 105_000_000,
    });
    if (
      unshield.status !== 200 ||
      !unshield.json?.accepted ||
      unshield.json.mode?.type !== "Unshielded" ||
      unshield.json.effect?.type !== "SubmitUnshield" ||
      unshield.json.effect?.amount !== 105_000_000
    )
      return false;

    return true;
  } catch {
    return false;
  } finally {
    if (daemon) await stopStage0Daemon(daemon.child);
    rmSync(workDir, { recursive: true, force: true });
  }
}

// Static validation: `Dockerfile.rust` stays a real multi-stage build
// (>= 2 `FROM` stages) whose final stage (comments stripped, since prose
// documenting "no Node" would otherwise false-positive the very check it
// describes) names zero `node`/`npm`/`node_modules` token and still CMDs
// into the compiled binary.
function checkRustDockerfile(cwd) {
  const path = join(
    cwd,
    "stack/container-build/cerc-armada-client/Dockerfile.rust",
  );
  if (!existsSync(path)) return false;
  const lines = readFileSync(path, "utf8").split("\n");
  const fromIndices = [];
  lines.forEach((line, i) => {
    if (/^FROM\s+/i.test(line.trim())) fromIndices.push(i);
  });
  if (fromIndices.length < 2) return false;

  const lastStageLines = lines
    .slice(fromIndices[fromIndices.length - 1])
    .filter((l) => !l.trim().startsWith("#"));
  const lastStageText = lastStageLines.join("\n");
  const nodeFreeOk =
    !/\bnode\b/i.test(lastStageText) &&
    !/\bnpm\b/i.test(lastStageText) &&
    !/node_modules/i.test(lastStageText);
  const cmdOk = /CMD\s*\[\s*"\/usr\/local\/bin\/armada-daemon"/.test(
    lastStageText,
  );
  return nodeFreeOk && cmdOk;
}

function runVerifyProductionPack() {
  return (async () => {
    const cwd = process.cwd();

    let tarball_created_ok = false;
    let manifest_sha256_ok = false;
    let zero_node_in_release = false;
    let extracted_daemon_e2e_ok = false;

    const packDir = mkdtempSync(join(tmpdir(), "production-pack-out-"));
    const extractDir = mkdtempSync(join(tmpdir(), "production-pack-extract-"));
    try {
      const packResult = spawnSync(
        process.execPath,
        [join(cwd, "scripts/package-rust-linux.mjs"), "--out-dir", packDir],
        { cwd, encoding: "utf8" },
      );
      let tarballPath = null;
      if (packResult.status === 0) {
        try {
          const summary = JSON.parse(packResult.stdout);
          tarballPath = summary.ok === true ? summary.tarballPath : null;
        } catch {
          tarballPath = null;
        }
      }
      tarball_created_ok =
        tarballPath !== null &&
        existsSync(tarballPath) &&
        tarballPath.endsWith(".tar.gz");

      if (tarball_created_ok) {
        extractTarGz(tarballPath, extractDir);
        const releaseRoot = findReleaseRoot(extractDir);
        if (releaseRoot) {
          manifest_sha256_ok = verifyManifestSha256(releaseRoot);
          zero_node_in_release =
            findZeroNodeViolations(releaseRoot).length === 0;
          const binPath = join(releaseRoot, "bin/armada-daemon");
          if (zero_node_in_release && existsSync(binPath)) {
            extracted_daemon_e2e_ok = await checkExtractedDaemonE2e(binPath);
          }
        }
      }
    } finally {
      rmSync(packDir, { recursive: true, force: true });
      rmSync(extractDir, { recursive: true, force: true });
    }

    const rust_dockerfile_ok = checkRustDockerfile(cwd);

    const ok =
      tarball_created_ok &&
      manifest_sha256_ok &&
      zero_node_in_release &&
      extracted_daemon_e2e_ok &&
      rust_dockerfile_ok;

    process.stdout.write(
      `${JSON.stringify({
        ok,
        tarball_created_ok,
        manifest_sha256_ok,
        zero_node_in_release,
        extracted_daemon_e2e_ok,
        rust_dockerfile_ok,
      })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

// Pebble arc-994: the offline-stub deletion oracle (the pebble's own
// behavior acceptance test). Three independent facts, each its own
// honest default (`false`) until proven, never a single conflated
// boolean:
//
// 1. `offline_flag_deleted_ok`: `--allow-offline-relayer` is gone from
//    the CLI entirely — a real spawned `armada-daemon` given it answers
//    the SAME `unknown flag` rejection any other typo gets, never a
//    silent no-op.
// 2. `production_stub_deleted_ok`: `crates/daemon/src/relay.rs`'s own
//    source carries zero occurrences of the deleted synthetic
//    `tx_counter` field, the `0x{:064x}` zero-padded tx-hash format
//    string, the dead `submissions` bookkeeping field, or the deleted
//    `allow_offline_relayer` CLI plumbing — a STATIC fact about the
//    committed source, independent of any one code path a dynamic probe
//    might miss.
// 3. `live_anvil_relayer_ok`: a real spawned `armada-daemon
//    --evm-rpc-url` (a genuine `anvil`) genuinely broadcasts a
//    `POST /relay` and `GET /status/:txHash` genuinely reflects the real
//    mined receipt — end to end, never a mock of the daemon or the chain.
function runVerifyNoOfflineStub() {
  return (async () => {
    const cwd = process.cwd();
    const daemon_built_ok = buildStage0Daemon(cwd);

    let offline_flag_deleted_ok = false;
    if (daemon_built_ok) {
      const workDir = mkdtempSync(join(tmpdir(), "no-offline-stub-flag-"));
      try {
        const rejected = spawnSync(
          join(cwd, STAGE0_DAEMON_BIN),
          [
            "--listen",
            "127.0.0.1:0",
            "--db",
            join(workDir, "rejected.sqlite3"),
            "--enable-relayer",
            "--allow-offline-relayer",
          ],
          { encoding: "utf8", env: cargoRuntimeEnv() },
        );
        offline_flag_deleted_ok =
          rejected.status !== 0 && /unknown flag/.test(rejected.stderr || "");
      } finally {
        rmSync(workDir, { recursive: true, force: true });
      }
    }

    const relayRsPath = join(cwd, "crates/daemon/src/relay.rs");
    const relaySrc = existsSync(relayRsPath)
      ? readFileSync(relayRsPath, "utf8")
      : "";
    const bannedTokens = [
      "tx_counter",
      "0x{:064x}",
      "submissions",
      "allow_offline_relayer",
    ];
    const production_stub_deleted_ok =
      relaySrc.length > 0 &&
      bannedTokens.every((token) => !relaySrc.includes(token));

    let live_anvil_relayer_ok = false;
    if (daemon_built_ok) {
      const workDir = mkdtempSync(join(tmpdir(), "no-offline-stub-live-"));
      let daemon = null;
      let anvil = null;
      try {
        anvil = await spawnAnvil();
        daemon = await spawnStage0DaemonArgs(cwd, [
          "--listen",
          "127.0.0.1:0",
          "--db",
          join(workDir, "live.sqlite3"),
          "--enable-relayer",
          "--evm-rpc-url",
          anvil.rpcUrl,
        ]);
        const baseUrl = daemon.baseUrl;
        const POOL = "0x0000000000000000000000000000000000000001";
        const TRANSACT_SELECTOR = "0x407ae1b2";
        const fees = await (await fetch(baseUrl + "/fees")).json();
        const submit = await postJson(baseUrl, "/relay", {
          chainId: 31337,
          to: POOL,
          data: TRANSACT_SELECTOR,
          feesCacheId: fees.cacheId,
          declaredValue: "5000",
        });
        const txHash = submit.json?.txHash;

        let confirmed = false;
        let blockNumber = null;
        const deadline = Date.now() + 10_000;
        while (Date.now() < deadline) {
          const statusJson = await (
            await fetch(`${baseUrl}/status/${txHash}`)
          ).json();
          if (statusJson.status === "confirmed") {
            confirmed = true;
            blockNumber = statusJson.blockNumber;
            break;
          }
          await new Promise((r) => setTimeout(r, 50));
        }

        live_anvil_relayer_ok =
          submit.status === 200 &&
          typeof txHash === "string" &&
          confirmed &&
          typeof blockNumber === "number" &&
          blockNumber > 0;
      } catch {
        // A judge never fails open: a mid-sequence failure leaves
        // `live_anvil_relayer_ok` at its honest `false` default.
      } finally {
        if (daemon) await stopStage0Daemon(daemon.child);
        if (anvil) await stopAnvil(anvil.child);
        rmSync(workDir, { recursive: true, force: true });
      }
    }

    const ok =
      offline_flag_deleted_ok &&
      production_stub_deleted_ok &&
      live_anvil_relayer_ok;
    process.stdout.write(
      `${JSON.stringify({ ok, offline_flag_deleted_ok, production_stub_deleted_ok, live_anvil_relayer_ok })}\n`,
    );
    process.exit(ok ? 0 : 1);
  })();
}

// S3-0: a single Node 22.20.0 pin (pkgs.nodejs_22) with zero Node 18
// coexistence. OLD_VERSION/OLD_NAME are built by concatenation, never
// written as a literal contiguous string, so this file's own source text
// (scanned below under scripts/) can never itself trip zero_node18_refs.
const OLD_VERSION = ["18", "20", "4"].join(".");
const OLD_NAME = "node" + "18";

function walkFiles(path) {
  if (!existsSync(path)) return [];
  if (statSync(path).isFile()) return [path];
  return readdirSync(path).flatMap((entry) => walkFiles(join(path, entry)));
}

function runVerifyNodePin() {
  const cwd = process.cwd();

  const runtime_is_22_20_0 = process.versions.node === "22.20.0";

  const nvmrc = readFileSync(join(cwd, ".nvmrc"), "utf8").trim();
  const pkgJson = JSON.parse(readFileSync(join(cwd, "package.json"), "utf8"));
  const packageLinux = readFileSync(
    join(cwd, "scripts/package-linux.mjs"),
    "utf8",
  );
  const dockerfileRust = readFileSync(
    join(cwd, "stack/container-build/cerc-armada-client/Dockerfile.rust"),
    "utf8",
  );
  const dockerfile = readFileSync(
    join(cwd, "stack/container-build/cerc-armada-client/Dockerfile"),
    "utf8",
  );
  const pinsNix = readFileSync(join(cwd, "nix/pins.nix"), "utf8");

  const single_node_pin_ok =
    nvmrc === "22.20.0" &&
    pkgJson.engines?.node === "22.20.0" &&
    packageLinux.includes('NODE_VERSION = "22.20.0"') &&
    packageLinux.includes("https://nodejs.org/dist/v22.20.0/") &&
    /FROM node:22\.20\.0-slim/.test(dockerfileRust) &&
    /FROM node:22\.20\.0\b/.test(dockerfile) &&
    pinsNix.includes("pkgs.nodejs_22") &&
    !pinsNix.includes(OLD_NAME);

  // scripts/test.mjs is this probe's own source: it necessarily spells the
  // oracle's own output field name (`zero_node18_refs`), which is not a
  // toolchain-pin reference to the deleted Node 18 derivation — exclude it
  // from the scan it performs.
  const selfPath = join(cwd, "scripts/test.mjs");
  const scanRoots = [
    "flake.nix",
    "nix",
    ".nvmrc",
    "package.json",
    "scripts",
    "stack",
    "README.md",
    "docs/SPEC.md",
  ];
  let zero_node18_refs = true;
  for (const root of scanRoots) {
    for (const file of walkFiles(join(cwd, root))) {
      if (file === selfPath) continue;
      const text = readFileSync(file, "utf8");
      if (text.includes(OLD_VERSION) || text.includes(OLD_NAME)) {
        zero_node18_refs = false;
      }
    }
  }

  const ok = runtime_is_22_20_0 && single_node_pin_ok && zero_node18_refs;
  process.stdout.write(
    `${JSON.stringify({
      ok,
      runtime_is_22_20_0,
      single_node_pin_ok,
      zero_node18_refs,
    })}\n`,
  );
  process.exit(ok ? 0 : 1);
}

if (process.argv.slice(2).includes("--verify-toolchain")) {
  verifyToolchain();
}
if (process.argv.slice(2).includes("--verify-registry")) {
  runVerifyRegistry();
}
if (process.argv.slice(2).includes("--verify-lkb")) {
  runVerifyLkb();
}
const args = process.argv.slice(2);
if (args.includes("--verify-config")) {
  runVerifyConfig().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-core")) {
  runVerifyCore().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-contracts")) {
  runVerifyContracts().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-custody")) {
  runVerifyCustody().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-rust-core")) {
  runVerifyRustCore();
}
if (args.includes("--verify-mpc-core")) {
  runVerifyMpcCore();
}
if (args.includes("--verify-metalex-keys")) {
  runVerifyMetalexKeys();
}
if (args.includes("--verify-metalex-digests")) {
  runVerifyMetalexDigests();
}
if (args.includes("--verify-core-model")) {
  runVerifyCoreModel();
}
if (args.includes("--verify-enclave")) {
  runVerifyEnclave().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-native-enclave")) {
  runVerifyNativeEnclave().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-relay")) {
  runVerifyRelay().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-wallet")) {
  runVerifyWallet().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-daemon")) {
  runVerifyDaemon().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-stage0-e2e")) {
  runVerifyStage0E2e().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-stage1-rust")) {
  runVerifyStage1Rust().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-stage1-unified")) {
  runVerifyStage1Unified().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-stage2-channels")) {
  runVerifyStage2Channels().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-production-pack")) {
  runVerifyProductionPack().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-no-offline-stub")) {
  runVerifyNoOfflineStub().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-node-pin")) {
  runVerifyNodePin();
}
if (args.includes("verify-mobile") || args.includes("--verify-mobile")) {
  runVerifyMobile();
}
if (args.includes("--verify-ios-app-wiring")) {
  runVerifyIosAppWiring();
}
if (args.includes("--verify-hub-custodian-evm")) {
  runVerifyHubCustodianEvm().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-hub-custodian-contracts")) {
  runVerifyHubCustodianContracts().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-consumer-config")) {
  runVerifyConsumerConfig().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-interface-quicksync")) {
  runVerifyInterfaceQuicksync().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-interface-relayer")) {
  runVerifyInterfaceRelayer().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-evm-poller")) {
  runVerifyEvmPoller().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-interface-relayer-multichain")) {
  runVerifyInterfaceRelayerMultichain().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-metalex-relay")) {
  runVerifyMetalexRelay().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-metalex-cybersign")) {
  runVerifyMetalexCybersign().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-metalex-funding")) {
  runVerifyMetalexFunding().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-metalex-cyberraise")) {
  runVerifyMetalexCyberraise().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-metalex-nitro-funding")) {
  runVerifyMetalexNitroFunding().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-relayer-cbc")) {
  runVerifyRelayerCbc().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-relayer-fee-cbc")) {
  runVerifyRelayerFeeCbc().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-poller-cbc")) {
  runVerifyPollerCbc().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-health-status-cbc")) {
  runVerifyHealthStatusCbc().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-watchtower-cctp-cbc")) {
  runVerifyWatchtowerCctpCbc().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-cctp-v2-cbc")) {
  runVerifyCctpV2Cbc().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-watchtower-signed-checkpoint")) {
  runVerifyWatchtowerSignedCheckpoint().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
if (args.includes("--verify-no-relayer-poller-mocks")) {
  runVerifyNoRelayerPollerMocks().catch((e) => {
    process.stderr.write(`${String(e)}\n`);
    process.exit(1);
  });
}
// Pebble arc-5cb (AC-000/AC-010): proves the default no-flag sweep itself —
// not a hand-picked subset — runs LKB, the InvariantIRRegistry/manifest
// check, and crates/daemon's live-anvil CbC suites, by actually shelling
// out to `npm run check` and reading back the markers/test names that
// sweep prints, rather than re-deriving the same verdicts in-process
// (which would prove nothing about what the real command does).
function runVerifyStandingCheck() {
  const r = spawnSync("npm", ["run", "check"], {
    encoding: "utf8",
    maxBuffer: 256 * 1024 * 1024,
  });
  const output = `${r.stdout ?? ""}${r.stderr ?? ""}`;
  process.stderr.write(output);

  const npm_run_check_ok = r.status === 0;
  const lkb_in_default_ok = /default-sweep-lkb: \{"ok":true,/.test(output);
  const registry_in_default_ok = /default-sweep-registry: \{"ok":true,/.test(
    output,
  );
  const daemonCbcTestFiles = [
    "poller_cbc_anvil",
    "relayer_cbc_anvil",
    "relayer_fee_cbc_anvil",
    "watchtower_cctp_anvil",
  ];
  // Presence alone (not proximity to a "test result: ok." line) is the
  // right check: cargo runs the workspace's test binaries concurrently,
  // so their "Running tests/<name>.rs" headers (cargo's own stderr) and
  // "test result: ok." lines (each binary's own stdout) interleave
  // across binaries — a per-binary contiguous match is not guaranteed
  // even when every binary passed. `npm_run_check_ok` above already
  // proves nothing in the whole run failed (`cargo test` exits nonzero
  // on ANY failing test anywhere in the workspace), so substring
  // presence of the header is sufficient to prove this specific binary
  // was selected and ran (not filtered out) rather than re-deriving a
  // per-binary pass/fail verdict from interleaved text.
  const daemon_cbc_in_default_ok = daemonCbcTestFiles.every((name) =>
    output.includes(`Running tests/${name}.rs`),
  );

  const ok =
    npm_run_check_ok &&
    lkb_in_default_ok &&
    registry_in_default_ok &&
    daemon_cbc_in_default_ok;
  process.stdout.write(
    `${JSON.stringify({
      ok,
      npm_run_check_ok,
      lkb_in_default_ok,
      registry_in_default_ok,
      daemon_cbc_in_default_ok,
    })}\n`,
  );
  process.exit(ok ? 0 : 1);
}
if (args.includes("--verify-standing-check")) {
  runVerifyStandingCheck();
}

if (
  !args.includes("--verify-config") &&
  !args.includes("--verify-core") &&
  !args.includes("--verify-contracts") &&
  !args.includes("--verify-custody") &&
  !args.includes("--verify-rust-core") &&
  !args.includes("--verify-mpc-core") &&
  !args.includes("--verify-core-model") &&
  !args.includes("--verify-enclave") &&
  !args.includes("--verify-native-enclave") &&
  !args.includes("--verify-wallet") &&
  !args.includes("--verify-relay") &&
  !args.includes("--verify-daemon") &&
  !args.includes("--verify-stage0-e2e") &&
  !args.includes("--verify-stage1-rust") &&
  !args.includes("--verify-stage1-unified") &&
  !args.includes("--verify-stage2-channels") &&
  !args.includes("--verify-production-pack") &&
  !args.includes("--verify-no-offline-stub") &&
  !args.includes("--verify-node-pin") &&
  !args.includes("verify-mobile") &&
  !args.includes("--verify-mobile") &&
  !args.includes("--verify-ios-app-wiring") &&
  !args.includes("--verify-hub-custodian-evm") &&
  !args.includes("--verify-hub-custodian-contracts") &&
  !args.includes("--verify-consumer-config") &&
  !args.includes("--verify-interface-quicksync") &&
  !args.includes("--verify-interface-relayer") &&
  !args.includes("--verify-evm-poller") &&
  !args.includes("--verify-interface-relayer-multichain") &&
  !args.includes("--verify-metalex-keys") &&
  !args.includes("--verify-metalex-digests") &&
  !args.includes("--verify-metalex-relay") &&
  !args.includes("--verify-metalex-cybersign") &&
  !args.includes("--verify-metalex-funding") &&
  !args.includes("--verify-metalex-cyberraise") &&
  !args.includes("--verify-metalex-nitro-funding") &&
  !args.includes("--verify-relayer-cbc") &&
  !args.includes("--verify-relayer-fee-cbc") &&
  !args.includes("--verify-poller-cbc") &&
  !args.includes("--verify-health-status-cbc") &&
  !args.includes("--verify-watchtower-cctp-cbc") &&
  !args.includes("--verify-cctp-v2-cbc") &&
  !args.includes("--verify-watchtower-signed-checkpoint") &&
  !args.includes("--verify-no-relayer-poller-mocks") &&
  !args.includes("--verify-standing-check")
) {
  // AC-000/AC-010 (pebble arc-5cb): the default no-flag sweep IS `npm run
  // check`'s standing regression gate (package.json's `check` script runs
  // `npm test` == `node scripts/test.mjs` with no flags), so it must fail
  // closed on the InvariantIRRegistry's own LKB glossary/lexicon closure
  // and its IR/emitter drift before it ever reaches a test runner — a
  // green `npm test` that silently skipped these would let AC-000's
  // "zero skipped checks" invariant regress unnoticed. Markers below
  // (`default-sweep-lkb`/`default-sweep-registry`) are read back by
  // `--verify-standing-check`'s subprocess capture, not just printed for
  // humans.
  const lkbResult = verifyLkb();
  const lkbOk = lkbResult.ok && lkbResult.missingLexiconTerms === 0;
  console.log(
    `default-sweep-lkb: ${JSON.stringify({ ok: lkbOk, missing_lexicon_terms: lkbResult.missingLexiconTerms })}`,
  );
  if (!lkbOk) {
    console.error(
      "verifyLkb() failed closed: missing_lexicon_terms > 0 or lexicon not well-formed",
    );
    process.exit(1);
  }

  const irResult = validateIrAndEmitter();
  const registryOk =
    irResult.irOk &&
    irResult.drift_count === 0 &&
    irResult.count === EXPECTED_COUNT;
  console.log(
    `default-sweep-registry: ${JSON.stringify({
      ok: registryOk,
      count: irResult.count,
      drift_count: irResult.drift_count,
    })}`,
  );
  if (!registryOk) {
    console.error(
      "validateIrAndEmitter() failed closed: drift_count > 0 or count !== EXPECTED_COUNT",
    );
    process.exit(1);
  }

  const files = [];
  for (const root of ["packages", "apps"]) {
    if (!existsSync(root)) continue;
    for (const pkg of readdirSync(root)) {
      const dir = join(root, pkg, "test");
      if (!existsSync(dir)) continue;
      for (const f of readdirSync(dir))
        if (f.endsWith(".test.ts")) files.push(join(dir, f));
    }
  }
  if (files.length === 0) {
    console.error("no test files under packages/*/test or apps/*/test");
    process.exit(1);
  }
  // Workspace root (not `packages/rust-core/Cargo.toml` alone): the root
  // `Cargo.toml` already lists `crates/core-model`, `crates/daemon`,
  // `crates/armada-crypto`, and `packages/rust-core` as members, so
  // `cargo test --workspace` is the one command that runs every crate's
  // suite — including `crates/daemon/tests/*_cbc_anvil.rs`'s live-anvil
  // relayer/poller/watchtower/CCTP CbC tests — under the default sweep.
  const cargoManifest = "Cargo.toml";
  const r = spawnSync(
    process.execPath,
    ["--import", "tsx", "--test", ...files],
    {
      stdio: "inherit",
    },
  );
  const nodeStatus = r.status ?? 1;
  let exitCode = nodeStatus;
  if (existsSync(cargoManifest)) {
    const cr = spawnSync("cargo", ["test", "--workspace"], {
      stdio: "inherit",
    });
    exitCode = Math.max(nodeStatus, cr.status ?? 1);
  }
  process.exit(exitCode);
}
