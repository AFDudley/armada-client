import * as assert from "node:assert/strict";
import { describe, it } from "node:test";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import {
  AbiCoder,
  Contract,
  Interface,
  JsonRpcProvider,
  keccak256,
} from "ethers";
import {
  SHIELD_ALLOCATION_TYPE,
  DEPOSIT_FROM_NOTE_SELECTOR,
  TRANSACT_SELECTOR,
  depositBinding,
  depositMergeBinding,
  encodeDepositFromNote,
  depositFromNoteToTransact,
  adjudicatorAbi,
  frostExternalBytecode,
  linkHubCustodianBytecode,
  HUB_CUSTODIAN_OPERATION_TYPEHASH,
  HUB_CUSTODIAN_EXECUTE_SELECTOR,
  HUB_CUSTODIAN_ROTATE_GROUP_KEY_SELECTOR,
  HUB_CUSTODIAN_OPERATION_HASH_SELECTOR,
  EIP1271_MAGIC_VALUE,
  hubCustodianOperationHash,
  encodeHubCustodianExecute,
  decodeHubCustodianExecute,
  encodeRotateGroupKey,
  encodeIsValidSignature,
  encodeDepositBinding,
  CYBER_AGREEMENT_REGISTRY_SIGN_CONTRACT_FOR_SELECTOR,
  CYBER_AGREEMENT_REGISTRY_VOID_CONTRACT_FOR_SELECTOR,
  CYBER_AGREEMENT_REGISTRY_AGREEMENTS_SELECTOR,
  encodeSignContractFor,
  encodeVoidContractFor,
  encodeAgreements,
  decodeAgreements,
  SUBMIT_EOI_SELECTOR,
  RECALL_EOI_SELECTOR,
  PAY_DEAL_SELECTOR,
  encodeSubmitEoi,
  encodeRecallEoi,
  encodePayDeal,
  submitEoiDigest,
  recallEoiDigest,
  dealPaymentDigest,
} from "../src/index.js";

// Ground-truth values come from `cast` (Foundry), not from running this code.
// e.g. `cast keccak $(cast abi-encode "f(bytes32,uint256)" <id> <held>)`
// and `cast sig "depositFromNote(bytes32,uint256,uint256,struct Transaction[])"`.

function makeTx() {
  const proof = [
    [1n, 2n], // a: G1Point {x, y}
    [
      [1n, 2n],
      [3n, 4n],
    ], // b: G2Point {x:[x0,x1], y:[y0,y1]}
    [5n, 6n], // c: G1Point
  ];
  const nullifiers = [
    "0x0000000000000000000000000000000000000000000000000000000000000001",
  ];
  const commitments = [
    "0x0000000000000000000000000000000000000000000000000000000000000002",
  ];
  const boundParams = [
    1, // treeNumber
    1, // minGasPrice
    0, // unshield
    31337, // chainID
    "0x0000000000000000000000000000000000000000", // adaptContract
    "0x0000000000000000000000000000000000000000000000000000000000000000", // adaptParams
    [], // commitmentCiphertext
    "0x0000000000000000000000000000000000000000000000000000000000000003", // ownerField
    [], // publicOutputs
  ];
  const unshieldPreimage = [
    "0x0000000000000000000000000000000000000000000000000000000000000005",
    [1, "0x0000000000000000000000000000000000000000", 0],
    200n,
  ];

  const transaction = [
    proof,
    "0x0000000000000000000000000000000000000000000000000000000000000006",
    nullifiers,
    commitments,
    boundParams,
    unshieldPreimage,
  ];
  return { transaction, nullifiers, commitments };
}

describe("contracts", () => {
  it("SHIELD_ALLOCATION_TYPE is 3", () => {
    assert.equal(SHIELD_ALLOCATION_TYPE, 3);
  });

  it("DEPOSIT_FROM_NOTE_SELECTOR matches cast sig", () => {
    assert.equal(DEPOSIT_FROM_NOTE_SELECTOR, "0x8c6bd34b");
  });

  it("TRANSACT_SELECTOR is a 4-byte hex selector", () => {
    assert.match(TRANSACT_SELECTOR, /^0x[0-9a-f]{8}$/);
  });

  it("depositBinding matches cast ground-truth vectors", () => {
    assert.equal(
      depositBinding(
        "0x0000000000000000000000000000000000000000000000000000000000000001",
        0n,
      ),
      "0xada5013122d395ba3c54772283fb069b10426056ef8ca54750cb9bb552a59e7d",
    );
    assert.equal(
      depositBinding(
        "0x1111111111111111111111111111111111111111111111111111111111111111",
        1000000n,
      ),
      "0x9b768da0910cd9d678f93c1eb418dc9aa34d36b764aa640d1c73a8ffafd2a73d",
    );
    assert.equal(
      depositBinding(
        "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        12345678901234567890n,
      ),
      "0x762297eb23a3887d86100effe24c0f75971609caabcf761c4338be7606ee8e0a",
    );
  });

  it("depositFromNoteToTransact round-trip preserves nullifiers/commitments", () => {
    const { transaction, nullifiers, commitments } = makeTx();
    const dfnCalldata = encodeDepositFromNote(
      "0x0000000000000000000000000000000000000000000000000000000000000001",
      0n,
      1n,
      0n,
      transaction,
      [],
    );
    const transactCalldata = depositFromNoteToTransact(dfnCalldata);

    // Decode the transact calldata and verify the embedded Transaction preserved
    // its nullifiers/commitments.
    const txComponents = (
      adjudicatorAbi as readonly {
        name: string;
        inputs: { name: string; components: object[] }[];
      }
    )
      .find((f) => f.name === "depositFromNote")
      .inputs.find((i) => i.name === "transactions").components;
    const transactAbi = [
      {
        type: "function",
        name: "transact",
        inputs: [
          {
            name: "transactions",
            type: "tuple[]",
            internalType: "struct Transaction[]",
            components: txComponents,
          },
        ],
      },
    ];
    const decoded = new Interface(transactAbi).decodeFunctionData(
      "transact",
      transactCalldata,
    );
    const tx0 = decoded[0][0] as readonly unknown[];
    // Positional indices: [2]=nullifiers, [3]=commitments
    assert.deepEqual(Array.from(tx0[2]), nullifiers);
    assert.deepEqual(Array.from(tx0[3]), commitments);
  });

  it("depositMergeBinding matches keccak256(abi.encode(channelId, oldCommitment, depositCommitment))", () => {
    const channelId =
      "0x0000000000000000000000000000000000000000000000000000000000000001";
    const oldCommitment =
      "0x0000000000000000000000000000000000000000000000000000000000000002";
    const depositCommitment =
      "0x0000000000000000000000000000000000000000000000000000000000000003";
    const data = AbiCoder.defaultAbiCoder().encode(
      ["bytes32", "bytes32", "bytes32"],
      [channelId, oldCommitment, depositCommitment],
    );
    assert.equal(
      depositMergeBinding(channelId, oldCommitment, depositCommitment),
      keccak256(data),
    );
  });

  it("rejection of invalid calldata", () => {
    // Wrong selector / malformed calldata must throw.
    const bad = ("0x" + "12" + "0".repeat(62)) as `0x${string}`;
    assert.throws(() => depositFromNoteToTransact(bad));
  });
});

// --- HubCustodian (pebble arc-016): pure encoders + a live anvil parity test ---

interface SpawnedAnvil {
  readonly child: ChildProcess;
  readonly rpcUrl: string;
}

function resolveAnvilPath(): string {
  const pathVar = process.env.PATH || "";
  for (const dir of pathVar.split(":")) {
    if (!dir) continue;
    const candidate = join(dir, "anvil");
    if (existsSync(candidate)) return candidate;
  }
  const nixStore = "/nix/store";
  if (existsSync(nixStore)) {
    for (const entry of readdirSync(nixStore)) {
      if (entry.includes("foundry")) {
        const candidate = join(nixStore, entry, "bin/anvil");
        if (existsSync(candidate)) return candidate;
      }
    }
  }
  throw new Error(
    "could not resolve 'anvil' on $PATH or under /nix/store/*-foundry-*/bin/anvil",
  );
}

function spawnAnvil(): Promise<SpawnedAnvil> {
  const { promise, resolve, reject } = Promise.withResolvers<SpawnedAnvil>();
  const anvilPath = resolveAnvilPath();
  const child = spawn(anvilPath, ["--port", "0"], {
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
  child.stdout?.on("data", (chunk: Buffer) => {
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
  return promise;
}

function stopAnvil(child: ChildProcess): Promise<void> {
  const { promise, resolve } = Promise.withResolvers<void>();
  if (child.exitCode !== null) {
    resolve();
    return promise;
  }
  const timer = setTimeout(() => child.kill("SIGKILL"), 2000);
  child.once("exit", () => {
    clearTimeout(timer);
    resolve();
  });
  child.kill("SIGTERM");
  return promise;
}

function castCall(
  rpcUrl: string,
  address: string,
  sig: string,
  callArgs: readonly string[],
): string {
  const r = spawnSync(
    "cast",
    ["call", "--rpc-url", rpcUrl, address, sig, ...callArgs],
    { encoding: "utf8" },
  );
  if (r.status !== 0) throw new Error(`cast call ${sig} failed: ${r.stderr}`);
  return r.stdout.trim().split(/\s+/)[0];
}

// secp256k1 generator point (a valid on-curve public key) — `HubCustodian`'s
// constructor only requires an on-curve `(groupKeyX_, groupKeyY_)`, never a
// real FROST group key, for this pure parity test.
const SECP256K1_GX =
  0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const SECP256K1_GY =
  0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;

const HUB_CUSTODIAN_ARTIFACT_PATH = join(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "abi",
  "HubCustodian.artifact.json",
);

describe("HubCustodian (pebble arc-016)", () => {
  it("every pinned selector matches the real compiled artifact's methodIdentifiers (abi/HubCustodian.artifact.json)", () => {
    const artifact = JSON.parse(
      readFileSync(HUB_CUSTODIAN_ARTIFACT_PATH, "utf8"),
    ) as {
      methodIdentifiers: Record<string, string>;
    };
    const ids = artifact.methodIdentifiers;
    assert.equal(
      HUB_CUSTODIAN_EXECUTE_SELECTOR,
      `0x${ids["execute(address,uint256,bytes,(uint256,uint256,uint256))"]}`,
    );
    assert.equal(
      HUB_CUSTODIAN_ROTATE_GROUP_KEY_SELECTOR,
      `0x${ids["rotateGroupKey(uint256,uint256)"]}`,
    );
    assert.equal(
      HUB_CUSTODIAN_OPERATION_HASH_SELECTOR,
      `0x${ids["operationHash(uint256,address,uint256,bytes)"]}`,
    );
    assert.equal(
      EIP1271_MAGIC_VALUE,
      `0x${ids["isValidSignature(bytes32,bytes)"]}`,
    );
  });

  it("HUB_CUSTODIAN_OPERATION_TYPEHASH is keccak256 of the Operation EIP-712-style signature", () => {
    assert.equal(
      HUB_CUSTODIAN_OPERATION_TYPEHASH,
      "0x67d6fea9aa6e08ef21a16c07fc62d9091a7edfc87040bbe188db4c4828683e3f",
    );
  });

  it("hubCustodianOperationHash matches the cast/anvil ground-truth vectors pinned in crates/armada-crypto/src/hub_custodian.rs", () => {
    assert.equal(
      hubCustodianOperationHash(
        31337n,
        "0x5FbDB2315678afecb367f032d93F642f64180aa3",
        0n,
        "0x1111111111111111111111111111111111111111",
        0n,
        "0x",
      ),
      "0xef640883f3cedda60771b7fbe6af63af815058f3c0f590752fca982aed2f8f33",
    );
    assert.equal(
      hubCustodianOperationHash(
        31337n,
        "0x5FbDB2315678afecb367f032d93F642f64180aa3",
        5n,
        "0x2222222222222222222222222222222222222222",
        777n,
        "0xdeadbeef1234",
      ),
      "0x7d4023be185f3288fb001b6ccaf0b39b61aabf690123b1ade8c783ec8479973e",
    );
  });

  it("encodeHubCustodianExecute / decodeHubCustodianExecute round-trip, and decoding a malformed selector throws", () => {
    const target = "0x1111111111111111111111111111111111111111" as const;
    const data = "0xdeadbeef" as const;
    const signature = { commitmentX: 1n, commitmentY: 2n, z: 3n };
    const calldata = encodeHubCustodianExecute(target, 500n, data, signature);
    assert.ok(calldata.startsWith(HUB_CUSTODIAN_EXECUTE_SELECTOR));
    const decoded = decodeHubCustodianExecute(calldata);
    assert.equal(decoded.target.toLowerCase(), target.toLowerCase());
    assert.equal(decoded.value, 500n);
    assert.equal(decoded.data, data);
    assert.deepEqual(decoded.signature, signature);

    assert.throws(() =>
      decodeHubCustodianExecute(`0x12${"00".repeat(100)}` as `0x${string}`),
    );
  });

  it("encodeRotateGroupKey / encodeIsValidSignature each start with their real selector", () => {
    assert.ok(
      encodeRotateGroupKey(1n, 2n).startsWith(
        HUB_CUSTODIAN_ROTATE_GROUP_KEY_SELECTOR,
      ),
    );
    assert.ok(
      encodeIsValidSignature(`0x${"11".repeat(32)}`, "0xaa").startsWith(
        EIP1271_MAGIC_VALUE,
      ),
    );
  });

  it("encodeDepositBinding matches the same cast ground-truth vector as ../src/encoders.ts's depositBinding", () => {
    assert.equal(
      encodeDepositBinding(`0x${"0".repeat(63)}1`, 0n),
      depositBinding(`0x${"0".repeat(63)}1`, 0n),
    );
    assert.equal(
      encodeDepositBinding(`0x${"0".repeat(63)}1`, 0n),
      "0xada5013122d395ba3c54772283fb069b10426056ef8ca54750cb9bb552a59e7d",
    );
  });

  it(
    "deploys FROSTExternal, links it into hubCustodianBytecode, deploys the real Charter HubCustodianSol on a live anvil, and matches on-chain operationHash()/OPERATION_TYPEHASH() byte-for-byte",
    { timeout: 60_000 },
    async () => {
      const anvil = await spawnAnvil();
      try {
        const provider = new JsonRpcProvider(anvil.rpcUrl);
        const signer = await provider.getSigner(0);

        const frostDeployTx = await signer.sendTransaction({
          data: frostExternalBytecode,
        });
        const frostReceipt = await frostDeployTx.wait();
        if (!frostReceipt?.contractAddress)
          throw new Error(
            "FROSTExternal deployment did not report a contractAddress",
          );
        const linkedBytecode = linkHubCustodianBytecode(
          frostReceipt.contractAddress as `0x${string}`,
        );

        const constructorArgs = Interface.from([
          "constructor(uint256,uint256)",
        ]).encodeDeploy([SECP256K1_GX, SECP256K1_GY]);
        const deployTx = await signer.sendTransaction({
          data: (linkedBytecode + constructorArgs.slice(2)) as `0x${string}`,
        });
        const receipt = await deployTx.wait();
        if (!receipt?.contractAddress)
          throw new Error(
            "HubCustodian deployment did not report a contractAddress",
          );
        const custodianAddress = receipt.contractAddress;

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
        const data = "0xabcdef" as const;

        const onChainOperationHash = (await onChain.operationHash(
          nonce,
          target,
          value,
          data,
        )) as string;
        const onChainTypehash = (await onChain.OPERATION_TYPEHASH()) as string;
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
          custodianAddress as `0x${string}`,
          nonce,
          target,
          value,
          data,
        );

        assert.equal(onChainOperationHash, tsOperationHash);
        assert.equal(castOperationHash, tsOperationHash);
        assert.equal(onChainTypehash, HUB_CUSTODIAN_OPERATION_TYPEHASH);
        assert.equal(castTypehash, HUB_CUSTODIAN_OPERATION_TYPEHASH);
      } finally {
        await stopAnvil(anvil.child);
      }
    },
  );
});

describe("CyberAgreementRegistry cybersign (pebble arc-326, M5)", () => {
  it("selectors match cast sig ground truth", () => {
    // $ cast sig "signContractFor(address,bytes32,string[],bytes,bool,string)" -> 0xb080df3a
    // $ cast sig "voidContractFor(bytes32,address,bytes)" -> 0x59074800
    // $ cast sig "agreements(bytes32)" -> 0x9e1f68c7
    assert.equal(
      CYBER_AGREEMENT_REGISTRY_SIGN_CONTRACT_FOR_SELECTOR,
      "0xb080df3a",
    );
    assert.equal(
      CYBER_AGREEMENT_REGISTRY_VOID_CONTRACT_FOR_SELECTOR,
      "0x59074800",
    );
    assert.equal(CYBER_AGREEMENT_REGISTRY_AGREEMENTS_SELECTOR, "0x9e1f68c7");
  });

  it("encodeSignContractFor matches the cast calldata ground truth crates/daemon/src/metalex.rs pins", () => {
    // $ cast calldata "signContractFor(address,bytes32,string[],bytes,bool,string)" \
    //     0x1111111111111111111111111111111111111111 \
    //     0x2222222222222222222222222222222222222222222222222222222222222222 \
    //     '["a","bb"]' 0xdeadbeef true "sek"
    const expected =
      "0xb080df3a0000000000000000000000001111111111111111111111111111111111111111222222222222222222222222222222222222222222222222222222222222222200000000000000000000000000000000000000000000000000000000000000c000000000000000000000000000000000000000000000000000000000000001a0000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000001e000000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000040000000000000000000000000000000000000000000000000000000000000008000000000000000000000000000000000000000000000000000000000000000016100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000262620000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004deadbeef00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000373656b0000000000000000000000000000000000000000000000000000000000";
    const calldata = encodeSignContractFor(
      "0x1111111111111111111111111111111111111111",
      "0x2222222222222222222222222222222222222222222222222222222222222222",
      ["a", "bb"],
      "0xdeadbeef",
      true,
      "sek",
    );
    assert.equal(calldata, expected);
  });

  it("encodeVoidContractFor starts with its real selector and round-trips through ethers decode", () => {
    const contractId =
      "0x3333333333333333333333333333333333333333333333333333333333333333";
    const party = "0x4444444444444444444444444444444444444444";
    const signature = "0xbeef";
    const calldata = encodeVoidContractFor(contractId, party, signature);
    assert.ok(
      calldata.startsWith(CYBER_AGREEMENT_REGISTRY_VOID_CONTRACT_FOR_SELECTOR),
    );
    const decoded = new Interface([
      "function voidContractFor(bytes32,address,bytes)",
    ]).decodeFunctionData("voidContractFor", calldata);
    assert.equal(decoded[0], contractId);
    assert.equal((decoded[1] as string).toLowerCase(), party);
    assert.equal(decoded[2], signature);
  });

  it("encodeAgreements / decodeAgreements round-trip a synthetic (cast abi-encode) return value", () => {
    const contractId =
      "0x5555555555555555555555555555555555555555555555555555555555555555";
    const calldata = encodeAgreements(contractId);
    assert.ok(
      calldata.startsWith(CYBER_AGREEMENT_REGISTRY_AGREEMENTS_SELECTOR),
    );

    // $ cast abi-encode "f(bytes32,uint256,address,bool,bool,bytes32,uint256)" \
    //     0xaaaa...aa 3 0x4444444444444444444444444444444444444444 true false 0xbbbb...bb 999
    const returnData = ("0x" +
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" +
      "0000000000000000000000000000000000000000000000000000000000000003" +
      "0000000000000000000000004444444444444444444444444444444444444444" +
      "0000000000000000000000000000000000000000000000000000000000000001" +
      "0000000000000000000000000000000000000000000000000000000000000000" +
      "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" +
      "00000000000000000000000000000000000000000000000000000000000003e7") as `0x${string}`;
    const agreement = decodeAgreements(returnData);
    assert.equal(
      agreement.finalizer.toLowerCase(),
      "0x4444444444444444444444444444444444444444",
    );
    assert.equal(agreement.numSignatures, 3n);
    assert.equal(agreement.finalized, true);
    assert.equal(agreement.voided, false);
    assert.equal(agreement.expiry, 999n);
  });
});

describe("RoundManager/DealManager cyberRAISE Act 2 (pebble arc-da3, M9)", () => {
  it("selectors match crates/daemon/src/metalex_cyberraise.rs::abi's own best-available reconstruction", () => {
    // RoundManager/DealManager are not published in a public repository
    // (unlike CyberAgreementRegistry) — these are independently computed
    // via `ethers.id()` (a completely separate keccak256 implementation
    // from the Rust side), never copied from the Rust constant.
    assert.equal(SUBMIT_EOI_SELECTOR, "0x0f582e9e");
    assert.equal(RECALL_EOI_SELECTOR, "0x961aed83");
    assert.equal(PAY_DEAL_SELECTOR, "0x1690eaf2");
  });

  it("encodeSubmitEoi / encodeRecallEoi / encodePayDeal round-trip through ethers decode", () => {
    const bidder = "0x1111111111111111111111111111111111111111";
    const roundId =
      "0x2222222222222222222222222222222222222222222222222222222222222222";
    const amount = 1_000_000n;
    const signature = "0xdeadbeef";

    const submitCalldata = encodeSubmitEoi(bidder, roundId, amount, signature);
    assert.ok(submitCalldata.startsWith(SUBMIT_EOI_SELECTOR));
    const decodedSubmit = new Interface([
      "function submitEOI(address,bytes32,uint256,bytes)",
    ]).decodeFunctionData("submitEOI", submitCalldata);
    assert.equal((decodedSubmit[0] as string).toLowerCase(), bidder);
    assert.equal(decodedSubmit[1], roundId);
    assert.equal(decodedSubmit[2], amount);
    assert.equal(decodedSubmit[3], signature);

    const recallCalldata = encodeRecallEoi(bidder, roundId, signature);
    assert.ok(recallCalldata.startsWith(RECALL_EOI_SELECTOR));
    const decodedRecall = new Interface([
      "function recallEOI(address,bytes32,bytes)",
    ]).decodeFunctionData("recallEOI", recallCalldata);
    assert.equal((decodedRecall[0] as string).toLowerCase(), bidder);
    assert.equal(decodedRecall[1], roundId);
    assert.equal(decodedRecall[2], signature);

    const dealId =
      "0x3333333333333333333333333333333333333333333333333333333333333333";
    const payCalldata = encodePayDeal(bidder, dealId, amount, signature);
    assert.ok(payCalldata.startsWith(PAY_DEAL_SELECTOR));
    const decodedPay = new Interface([
      "function payDeal(address,bytes32,uint256,bytes)",
    ]).decodeFunctionData("payDeal", payCalldata);
    assert.equal((decodedPay[0] as string).toLowerCase(), bidder);
    assert.equal(decodedPay[1], dealId);
    assert.equal(decodedPay[2], amount);
    assert.equal(decodedPay[3], signature);
  });

  it("submitEoiDigest / recallEoiDigest / dealPaymentDigest match crates/armada-crypto's own known-answer vectors", () => {
    // The EXACT same inputs `metalex_eip712.rs`'s
    // `submit_eoi_digest_matches_independently_computed_known_answer_vector`/
    // `deal_payment_digest_matches_independently_computed_known_answer_vector`
    // unit tests pin — an independent TypeScript implementation
    // (`ethers.TypedDataEncoder`) reproducing the exact Rust hand-built digest.
    const roundManager = "0x0000000000000000000000000000000000000abc";
    const dealManager = "0x0000000000000000000000000000000000000def";
    const bidder = "0x0000000000000000000000000000000000000001";
    const roundId = ("0x" + "11".repeat(32)) as `0x${string}`;
    const dealId = ("0x" + "22".repeat(32)) as `0x${string}`;
    const amount = 1_000_000n;

    assert.equal(
      submitEoiDigest(1, roundManager, { roundId, bidder, amount }),
      "0xc720729572cb16c1fd35d6eb5642e0d6757c0fe3324593710e607f1f55da3ef5",
    );
    assert.equal(
      recallEoiDigest(1, roundManager, { roundId, bidder }),
      "0x6a850c39616230ad4b3d7c4314909d9c34656567f3435a1c9551678adce89f0b",
    );
    assert.equal(
      dealPaymentDigest(1, dealManager, { dealId, payer: bidder, amount }),
      "0x6007e2ea0e1c74df3e6a0214369837ac3f53f2d643b6028058677889e456bb90",
    );
  });
});
