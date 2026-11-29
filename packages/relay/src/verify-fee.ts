import { AbiCoder, Interface, keccak256 } from "ethers";

import {
  DEPOSIT_FROM_NOTE_SELECTOR,
  depositFromNoteToTransact,
  adjudicatorAbi,
} from "../../contracts/dist/index.js";
import { RelayError } from "./errors.js";
import { Addr } from "./types.js";

/**
 * Context `verifyFee` needs: the USDC fee token address and the relayer
 * identity (the broadcaster railgun address / npk the fee output must match).
 */
export interface VerifyFeeContext {
  readonly usdc: Addr;
  readonly relayerIdentity: string;
}

/** The pool `transact(Transaction[])` interface, built from the shared Transaction struct. */
function transactIface(): Interface {
  type AbiInput = { name: string; components?: readonly object[] };
  type AbiFn = { name: string; inputs: AbiInput[] };
  const abi = adjudicatorAbi as readonly AbiFn[];
  const fn = abi.find((f) => f.name === "depositFromNote");
  const comp = fn?.inputs.find((i) => i.name === "transactions")?.components;
  if (comp === undefined) throw new Error("Transaction struct not found");
  const transactAbi = [
    {
      type: "function",
      name: "transact",
      inputs: [
        {
          name: "transactions",
          type: "tuple[]",
          internalType: "struct Transaction[]",
          components: comp,
        },
      ],
    },
  ];
  return new Interface(transactAbi);
}

/**
 * AC-003 / AC-004: verify a fee output for a relay call.
 *
 * Two call shapes are accepted (AC-003):
 *  - pool `transact` calldata: decoded directly.
 *  - adjudicator `depositFromNote` calldata: converted to `transact` calldata
 *    via `depositFromNoteToTransact`, then decoded.
 *
 * The fee output is the `publicOutputs` entry whose token address equals
 * USDC; it must also carry a relayer identity match and value >= advertised.
 * Fails closed with `RelayError('FEE_INSUFFICIENT')` on any mismatch or decode
 * error (AC-004).
 */
export function verifyFee(
  ctx: VerifyFeeContext,
  to: Addr,
  data: Addr,
  advertised: bigint,
): void {
  const selector = data.slice(0, 10) as Addr;

  // AC-003: depositFromNote calldata is converted to transact; transact is
  // decoded directly. Any other selector fails closed.
  let transactData: Addr;
  if (selector === DEPOSIT_FROM_NOTE_SELECTOR) {
    transactData = depositFromNoteToTransact(data);
    } else {
      transactData = data;
    }

  let tx;
  try {
    const [transactions] = transactIface().decodeFunctionData("transact", transactData);
    tx = transactions[0];
  } catch {
    throw new RelayError("FEE_INSUFFICIENT", "malformed calldata (fail closed)");
  }

  const publicOutputs = (tx?.boundParams?.publicOutputs ?? []) as readonly {
    npk: string;
    token: { tokenType: number; tokenAddress: Addr; tokenSubID: bigint };
    value: bigint;
  }[];

  // AC-004: the fee output's token must be USDC, the relayer identity must
  // match, and the value must be >= advertised. Fail closed on any mismatch.
  const feeOut = publicOutputs.find(
    (o) => o.token.tokenAddress.toLowerCase() === ctx.usdc.toLowerCase(),
  );
  if (feeOut === undefined) {
    throw new RelayError("FEE_INSUFFICIENT", "no fee output with USDC token");
  }
  if (feeOut.npk !== ctx.relayerIdentity) {
    throw new RelayError("FEE_INSUFFICIENT", "relayer identity mismatch");
  }
  if (feeOut.value < advertised) {
    throw new RelayError("FEE_INSUFFICIENT", "fee value below advertised");
  }
}

