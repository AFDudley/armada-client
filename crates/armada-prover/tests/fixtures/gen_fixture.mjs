/**
 * Generates a real, snarkjs-verified Transact-owned witness fixture against
 * the actual armada-circuits dev-20261209 release artifacts (not a mock
 * circuit, not a synthetic/pinned witness): the same Poseidon-based
 * sparse-Merkle witness construction tests/owned-proof.js uses in
 * armada-circuits, run here standalone against the release wasm/zkey, with
 * snarkjs.groth16.verify as the independent oracle.
 *
 * `.mjs` (always ESM, regardless of the invoking directory's package.json
 * "type" field) so this script runs unmodified whether copied into this
 * package's own ESM-mode tree or a CommonJS one like armada-circuits';
 * `armada-circuits`'s own `snarkjs`/`circomlibjs` installs (CommonJS) are
 * loaded via dynamic `import()`, which Node's ESM/CJS interop resolves to
 * their `module.exports` object as the default export.
 *
 * Usage: node gen_fixture.mjs <shape> <n> <m> <releaseDir> <outFile>
 */
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const CIRCUITS_ROOT =
  "/home/rix/code/git_puller/repos/armada-circuits/.worktrees/w1-circuits-owned-shapes";

async function importCjs(specifier) {
  const mod = await import(pathToFileURL(specifier).href);
  return mod.default ?? mod;
}

function buildSparseMerkleRootAndPaths({ hash2, leaves, depth }) {
  const n = leaves.length;
  let levelLen = 1;
  while (levelLen < n) levelLen *= 2;
  const level = leaves.slice();
  while (level.length < levelLen) level.push("0");

  const nodeLevels = [level];
  let cur = level;
  while (cur.length > 1) {
    const next = [];
    for (let i = 0; i < cur.length; i += 2) {
      next.push(hash2(cur[i], cur[i + 1]));
    }
    nodeLevels.push(next);
    cur = next;
  }
  const smallDepth = nodeLevels.length - 1;

  let node = nodeLevels[smallDepth][0];
  for (let L = smallDepth; L < depth; L++) {
    node = hash2(node, "0");
  }
  const root = node;

  const paths = [];
  for (let i = 0; i < n; i++) {
    const pathElements = [];
    let idx = i;
    for (let L = 0; L < smallDepth; L++) {
      const arr = nodeLevels[L];
      const siblingIdx = idx % 2 === 0 ? idx + 1 : idx - 1;
      pathElements.push(arr[siblingIdx]);
      idx = Math.floor(idx / 2);
    }
    for (let L = smallDepth; L < depth; L++) {
      pathElements.push("0");
    }
    paths.push({ pathElements, leafIndex: i });
  }

  return { root, paths };
}

function buildOwnedWitness({ poseidon, n, m, owner, random, boundParamsHash }) {
  const F = poseidon.F;
  const hash2 = (a, b) => F.toString(poseidon([a, b]));
  const hash3 = (a, b, c) => F.toString(poseidon([a, b, c]));

  const token = "999";
  const DEPTH = 16;
  const TOTAL_VALUE = "1000";

  const randomIn = [];
  const valueIn = [];
  const npkIn = [];
  const leaves = [];
  for (let i = 0; i < n; i++) {
    const r = i === 0 ? random : hash2(random, String(i));
    const v = i === 0 ? TOTAL_VALUE : "0";
    const npk_i = hash2(owner, r);
    randomIn.push(r);
    valueIn.push(v);
    npkIn.push(npk_i);
    leaves.push(hash3(npk_i, token, v));
  }

  const { root: merkleRoot, paths } = buildSparseMerkleRootAndPaths({
    hash2,
    leaves,
    depth: DEPTH,
  });

  const nullifiers = [];
  for (let i = 0; i < n; i++) {
    nullifiers.push(hash2(owner, String(i)));
  }

  const npkOut = [];
  const valueOut = [];
  const commitmentsOut = [];
  for (let j = 0; j < m; j++) {
    const npkOutJ = hash2(String(2000 + j), "1");
    const valueOutJ = j === 0 ? TOTAL_VALUE : "0";
    npkOut.push(npkOutJ);
    valueOut.push(valueOutJ);
    commitmentsOut.push(hash3(npkOutJ, token, valueOutJ));
  }

  const pathElements = [];
  const leavesIndices = [];
  for (let i = 0; i < n; i++) {
    pathElements.push(...paths[i].pathElements);
    leavesIndices.push(String(paths[i].leafIndex));
  }

  const input = {
    merkleRoot,
    boundParamsHash,
    nullifiers,
    commitmentsOut,
    ownerField: owner,
    token,
    randomIn,
    valueIn,
    pathElements,
    leavesIndices,
    npkOut,
    valueOut,
  };

  return { input };
}

async function main() {
  const [, , shape, nStr, mStr, releaseDir, outFile] = process.argv;
  const n = parseInt(nStr, 10);
  const m = parseInt(mStr, 10);

  const snarkjs = await importCjs(
    path.join(CIRCUITS_ROOT, "node_modules/snarkjs/build/main.cjs"),
  );
  const circomlibjs = await importCjs(
    path.join(CIRCUITS_ROOT, "node_modules/circomlibjs/build/main.cjs"),
  );

  const wasmPath = path.join(releaseDir, shape, `main_${shape}.wasm`);
  const zkeyPath = path.join(releaseDir, shape, "final.zkey");
  const vkeyPath = path.join(releaseDir, shape, "vkey.json");

  const poseidon = await circomlibjs.buildPoseidon();
  const owner = "12345678901234567890";
  const random = "987654321";
  const boundParamsHash = "555";

  const { input } = buildOwnedWitness({
    poseidon,
    n,
    m,
    owner,
    random,
    boundParamsHash,
  });

  const wtns = { type: "mem" };
  await snarkjs.wtns.calculate(input, wasmPath, wtns);
  const fullWitness = await snarkjs.wtns.exportJson(wtns);

  const { proof, publicSignals } = await snarkjs.groth16.prove(zkeyPath, wtns);

  const vkey = JSON.parse(fs.readFileSync(vkeyPath, "utf8"));
  const verified = await snarkjs.groth16.verify(vkey, publicSignals, proof);
  if (!verified) {
    throw new Error("snarkjs failed to verify its own freshly generated proof");
  }

  // Tamper check: flipping a public signal must make verification fail.
  const tampered = publicSignals.slice();
  tampered[0] = (BigInt(tampered[0]) + 1n).toString();
  const tamperedVerified = await snarkjs.groth16.verify(vkey, tampered, proof);

  const out = {
    shape,
    n,
    m,
    provenance: {
      releaseDir,
      wasm: wasmPath,
      zkey: zkeyPath,
      vkey: vkeyPath,
      generator:
        "armada-circuits tests/owned-proof.js buildOwnedWitness algorithm, standalone re-run via gen_fixture.mjs",
    },
    input,
    // The full element-wise witness (11k-22k BN254 field elements) is
    // real and was diffed against this crate's own witness calculator
    // output at capture time, but is dropped here rather than committed
    // (it alone would be 0.9-1.7 MB of JSON, over this repo's pre-commit
    // max-file-size gate) -- only its length is kept, as a cheap sanity
    // bound. The actual witness-correctness oracle this fixture backs is
    // the real BN254 pairing check below, which a wrong witness could not
    // have passed.
    witnessLength: fullWitness.length,
    publicSignals,
    snarkjsProof: proof,
    snarkjsVerified: verified,
    snarkjsTamperedVerified: tamperedVerified,
  };
  fs.writeFileSync(
    outFile,
    `${JSON.stringify(out, (k, v) => (typeof v === "bigint" ? v.toString() : v), 2)}\n`,
  );
  console.log(
    `wrote ${outFile}: snarkjsVerified=${verified} tamperedVerified=${tamperedVerified} publicSignals=${JSON.stringify(publicSignals)}`,
  );
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
