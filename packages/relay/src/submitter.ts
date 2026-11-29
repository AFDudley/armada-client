import { JsonRpcProvider, Wallet } from "ethers";

import { RelaySubmitter } from "./pipeline.js";
import { Addr } from "./types.js";

export interface EthersSubmitterChain {
  readonly chainId: number;
  readonly rpcUrl: string;
  readonly privateKey: string;
}

/**
 * The production submitter: a per-chain `Wallet` + `JsonRpcProvider` pair,
 * implementing the pipeline's `RelaySubmitter` (per-chain lock, `estimateGas`,
 * `submit`).
 */
export class EthersSubmitter implements RelaySubmitter {
  private readonly wallets = new Map<number, Wallet>();
  private readonly providers = new Map<number, JsonRpcProvider>();
  private readonly locks = new Map<number, boolean>();

  constructor(chains: readonly EthersSubmitterChain[]) {
    for (const c of chains) {
      this.providers.set(c.chainId, new JsonRpcProvider(c.rpcUrl));
      this.wallets.set(c.chainId, new Wallet(c.privateKey, this.providers.get(c.chainId)));
    }
  }

  async lock(chainId: number): Promise<boolean> {
    if (this.locks.get(chainId) === true) return false;
    this.locks.set(chainId, true);
    return true;
  }

  async unlock(chainId: number): Promise<void> {
    this.locks.set(chainId, false);
  }

  async estimateGas(chainId: number, to: Addr, data: Addr): Promise<bigint> {
    const wallet = this.wallets.get(chainId);
    if (wallet === undefined) throw new Error(`no wallet for chain ${chainId}`);
    const gas = await wallet.estimateGas({ to, data });
    return BigInt(gas.toString());
  }

  async submit(
    chainId: number,
    to: Addr,
    data: Addr,
    gasLimit: bigint,
  ): Promise<Addr> {
    const wallet = this.wallets.get(chainId);
    if (wallet === undefined) throw new Error(`no wallet for chain ${chainId}`);
    const result = await wallet.sendTransaction({ to, data, gasLimit: gasLimit });
    return result.hash as Addr;
  }
}
