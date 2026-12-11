//! Thin imperative shell driving real 2-of-3 FROST-signed
//! `HubCustodianSol.execute(...)` calls against the pure Aave v3
//! `StataToken`/`IPool` ABI core (`armada_crypto::aave_vault`): every read
//! here is a real `eth_call` over `crate::hub_custodian_rpc::HubCustodianRpcClient`,
//! every write a real `HubCustodian.execute()` broadcast signed locally by
//! `crate::raw_tx::LocalSigner` (mirrors `crate::executor::Executor::submit_and_wait`'s
//! own "preflight/sign/broadcast/poll" discipline, scoped to the vault's own
//! three plans). `HubVaultClient` holds no secret material itself — the
//! broadcaster's private key lives in the caller-supplied `LocalSigner`, the
//! FROST shares in the caller-supplied `FrostGroup` — so a `HubVaultClient`
//! value is safe to log/clone-by-reference freely.
//!
//! ADR-0017 Invariant I7 (every vault action that can mint/redeem a
//! chain-determined value carries a checked minimum acceptable output) is
//! enforced at the one point each action can observe its real result:
//! `wrap_usdc_to_wausdc`/`redeem_wausdc_to_usdc` read the custodian's own
//! `wa_usdc`/`usdc` balance before and after executing their plan and feed
//! the real delta through `armada_crypto::aave_vault::VaultSlippageBound::
//! check_output` — never the chain's own `previewDeposit`/`previewRedeem`
//! echoed back as if it were the real settled amount.
#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use armada_crypto::aave_vault::{
    self, HubVaultStep, VaultSlippageBound, VaultSlippageError,
};
use armada_crypto::rand_chacha::rand_core::SeedableRng as _;
use armada_crypto::rand_chacha::ChaCha20Rng;
use armada_crypto::{hub_custodian_abi, hub_custodian_operation_hash, random_frost_seed, Address, FrostGroup, B256, U256};

use crate::hub_custodian_rpc::HubCustodianRpcClient;
use crate::raw_tx::LocalSigner;

/// A gas limit generous enough for a `HubCustodian.execute(...)` call
/// wrapping any of this module's Aave v3 plan steps (mirrors
/// `hub_custodian_rpc::GAS_LIMIT_HEX`'s own 3,000,000, restated here as a
/// plain `u64` since `LocalSigner::sign_and_send` takes one directly rather
/// than a hex string).
const HUB_VAULT_GAS_LIMIT: u64 = 3_000_000;

/// Bounded wait for a broadcast `execute()` transaction's real receipt —
/// mirrors `crate::executor::Executor::poll_receipt`'s own 30s budget.
const CONFIRMATION_TIMEOUT: Duration = Duration::from_secs(30);

/// A real 2-of-3 FROST-signed `HubCustodianSol` vault driver for one
/// `(custodian, usdc, wa_usdc, pool)` deployment on one chain.
pub struct HubVaultClient {
    pub rpc: HubCustodianRpcClient,
    pub chain_id: u64,
    pub custodian: Address,
    pub usdc: Address,
    pub wa_usdc: Address,
    pub pool: Address,
}

/// The real, observed outcome of `HubVaultClient::wrap_usdc_to_wausdc`:
/// `shares_minted` is the custodian's own real `wa_usdc` balance delta
/// (never `preview_shares` echoed back), already checked against
/// `max_slippage_bps` by the time this is returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrapReceipt {
    pub tx_hashes: Vec<B256>,
    pub assets_in: U256,
    pub shares_minted: U256,
    pub preview_shares: U256,
}

/// The real, observed outcome of `HubVaultClient::redeem_wausdc_to_usdc`:
/// `assets_redeemed` is the custodian's own real `usdc` balance delta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedeemReceipt {
    pub tx_hashes: Vec<B256>,
    pub shares_in: U256,
    pub assets_redeemed: U256,
    pub preview_assets: U256,
}

impl HubVaultClient {
    /// `waUSDC.previewDeposit(assets)` — the chain's own live quote for how
    /// many shares `assets` of USDC would mint right now.
    pub fn read_preview_deposit(&self, assets: U256) -> Result<U256, String> {
        self.read_wa_usdc_u256(aave_vault::encode_erc4626_preview_deposit(assets), "previewDeposit")
    }

    /// `waUSDC.previewRedeem(shares)` — the chain's own live quote for how
    /// many USDC `shares` would redeem for right now.
    pub fn read_preview_redeem(&self, shares: U256) -> Result<U256, String> {
        self.read_wa_usdc_u256(aave_vault::encode_erc4626_preview_redeem(shares), "previewRedeem")
    }

    /// `waUSDC.convertToAssets(shares)`.
    pub fn read_convert_to_assets(&self, shares: U256) -> Result<U256, String> {
        self.read_wa_usdc_u256(aave_vault::encode_erc4626_convert_to_assets(shares), "convertToAssets")
    }

    /// Real `IERC20.balanceOf(account)` against `token`.
    pub fn read_balance(&self, token: Address, account: Address) -> Result<U256, String> {
        let ret = self
            .rpc
            .eth_call(token, &aave_vault::encode_erc20_balance_of(account))
            .map_err(|e| e.to_string())?;
        aave_vault::decode_u256(&ret).ok_or_else(|| "balanceOf: short return".to_string())
    }

    /// `waUSDC.maxRedeem(custodian)` — the chain's own live cap on how many
    /// shares `custodian` can redeem right now.
    pub fn read_max_redeem(&self) -> Result<U256, String> {
        let ret = self
            .rpc
            .eth_call(self.wa_usdc, &aave_vault::encode_erc4626_max_redeem(self.custodian))
            .map_err(|e| e.to_string())?;
        aave_vault::decode_u256(&ret).ok_or_else(|| "maxRedeem: short return".to_string())
    }

    fn read_wa_usdc_u256(&self, calldata: Vec<u8>, what: &'static str) -> Result<U256, String> {
        let ret = self.rpc.eth_call(self.wa_usdc, &calldata).map_err(|e| e.to_string())?;
        aave_vault::decode_u256(&ret).ok_or_else(|| format!("{what}: short return"))
    }

    /// Executes one `HubVaultStep` as a real, freshly-FROST-signed
    /// `HubCustodian.execute(target, value, calldata, signature)` call:
    /// reads the custodian's own live `nonce()`, signs
    /// `hub_custodian_operation_hash(...)` with a fresh CSPRNG nonce (never
    /// reused across calls), broadcasts via `broadcaster.sign_and_send`, and
    /// polls for a real mined receipt. Fails closed (`Err`, never `Ok`) on
    /// an on-chain revert — a caller never has to separately check a
    /// returned status.
    pub fn execute_frost_step(
        &self,
        broadcaster: &LocalSigner,
        frost_group: &FrostGroup,
        step: &HubVaultStep,
    ) -> Result<B256, String> {
        let nonce = self.rpc.nonce(self.custodian).map_err(|e| e.to_string())?;
        let op_hash = hub_custodian_operation_hash(
            U256::from(self.chain_id),
            self.custodian,
            nonce,
            step.target,
            step.value,
            &step.calldata,
        );
        let mut rng = ChaCha20Rng::from_seed(random_frost_seed());
        let signature = frost_group
            .sign_with_loaded_shares(op_hash, &mut rng)
            .map_err(|e| format!("FROST threshold sign failed: {e}"))?;
        let exec_calldata = hub_custodian_abi::encode_execute(step.target, step.value, &step.calldata, signature);
        let tx_hash = broadcaster
            .sign_and_send(&self.rpc, self.chain_id, self.custodian, &exec_calldata, HUB_VAULT_GAS_LIMIT)?;
        self.wait_for_confirmation(tx_hash)?;
        Ok(tx_hash)
    }

    /// Signs and broadcasts `calldata` to `target` from `self`'s own gas
    /// broadcaster identity (`broadcaster`) — NOT a FROST-signed
    /// `HubCustodian.execute()` call, but a plain external-contract call
    /// the Hub itself originates directly (e.g. ADR-0017 Option 2
    /// self-funding's `ArmadaNitroAdjudicator.depositFromNote()`), then
    /// polls for a real mined receipt via `wait_for_confirmation`. Fails
    /// closed (`Err`, never `Ok`) on an on-chain revert or a poll timeout
    /// — mirrors `execute_frost_step`'s own confirmation discipline minus
    /// the FROST signing step.
    pub fn broadcast_and_wait(
        &self,
        broadcaster: &LocalSigner,
        target: Address,
        calldata: &[u8],
        gas_limit: u64,
    ) -> Result<(B256, u64), String> {
        let tx_hash = broadcaster.sign_and_send(&self.rpc, self.chain_id, target, calldata, gas_limit)?;
        let block_number = self.wait_for_confirmation(tx_hash)?;
        Ok((tx_hash, block_number))
    }

    /// Bounded poll of `HubCustodianRpcClient::get_transaction_receipt_status`
    /// until mined — `Err` on a real on-chain revert (fail closed, I7) or on
    /// the poll exceeding `CONFIRMATION_TIMEOUT` before any receipt appears.
    /// `Ok` carries the real mined `blockNumber`.
    fn wait_for_confirmation(&self, tx_hash: B256) -> Result<u64, String> {
        let deadline = Instant::now() + CONFIRMATION_TIMEOUT;
        loop {
            match self.rpc.get_transaction_receipt_status(tx_hash) {
                Ok(Some(status)) if status.confirmed => return Ok(status.block_number),
                Ok(Some(_)) => return Err(format!("HubCustodian execute() reverted on-chain: tx {tx_hash}")),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        return Err(format!("transaction {tx_hash} did not confirm within {CONFIRMATION_TIMEOUT:?}"));
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => return Err(e.to_string()),
            }
        }
    }

    fn execute_plan(
        &self,
        broadcaster: &LocalSigner,
        frost_group: &FrostGroup,
        steps: &[HubVaultStep],
    ) -> Result<Vec<B256>, String> {
        steps.iter().map(|step| self.execute_frost_step(broadcaster, frost_group, step)).collect()
    }

    fn check_slippage(bound: &VaultSlippageBound, actual: U256) -> Result<(), String> {
        bound.check_output(actual).map_err(|e: VaultSlippageError| e.to_string())
    }

    /// Wraps `assets` of USDC held by `self.custodian` into `wa_usdc`
    /// shares: reads the chain's own live `previewDeposit` quote and
    /// pre-wrap share balance, executes `aave_vault::plan_wrap_usdc_to_wausdc`
    /// step by step via `execute_frost_step`, then reads the real post-wrap
    /// share balance and checks the real delta against `max_slippage_bps`
    /// (ADR-0017 I7) before returning.
    pub fn wrap_usdc_to_wausdc(
        &self,
        broadcaster: &LocalSigner,
        frost_group: &FrostGroup,
        assets: U256,
        max_slippage_bps: u16,
    ) -> Result<WrapReceipt, String> {
        let preview_shares = self.read_preview_deposit(assets)?;
        let before_shares = self.read_balance(self.wa_usdc, self.custodian)?;
        let bound = VaultSlippageBound { expected_output: preview_shares, max_slippage_bps };

        let steps = aave_vault::plan_wrap_usdc_to_wausdc(self.usdc, self.wa_usdc, self.custodian, assets);
        let tx_hashes = self.execute_plan(broadcaster, frost_group, &steps)?;

        let after_shares = self.read_balance(self.wa_usdc, self.custodian)?;
        let shares_minted = after_shares
            .checked_sub(before_shares)
            .ok_or_else(|| "wa_usdc balance decreased across a wrap".to_string())?;
        Self::check_slippage(&bound, shares_minted)?;
        Ok(WrapReceipt { tx_hashes, assets_in: assets, shares_minted, preview_shares })
    }

    /// Redeems `shares` of `wa_usdc` held by `self.custodian` back into
    /// USDC — the symmetric I7 check of `wrap_usdc_to_wausdc`, against the
    /// real pre/post `usdc` balance delta.
    pub fn redeem_wausdc_to_usdc(
        &self,
        broadcaster: &LocalSigner,
        frost_group: &FrostGroup,
        shares: U256,
        max_slippage_bps: u16,
    ) -> Result<RedeemReceipt, String> {
        let preview_assets = self.read_preview_redeem(shares)?;
        let before_usdc = self.read_balance(self.usdc, self.custodian)?;
        let bound = VaultSlippageBound { expected_output: preview_assets, max_slippage_bps };

        let steps = aave_vault::plan_redeem_wausdc_to_usdc(self.wa_usdc, self.custodian, shares);
        let tx_hashes = self.execute_plan(broadcaster, frost_group, &steps)?;

        let after_usdc = self.read_balance(self.usdc, self.custodian)?;
        let assets_redeemed = after_usdc
            .checked_sub(before_usdc)
            .ok_or_else(|| "usdc balance decreased across a redeem".to_string())?;
        Self::check_slippage(&bound, assets_redeemed)?;
        Ok(RedeemReceipt { tx_hashes, shares_in: shares, assets_redeemed, preview_assets })
    }

    /// Approves `self.pool` for exactly `shares` of `self.wa_usdc` and
    /// calls `self.pool` with the caller-supplied `shield_calldata` —
    /// `aave_vault::plan_approve_and_shield_token`, executed step by step
    /// via `execute_frost_step`. No slippage bound: a `PoolSol.shield(...)`
    /// call moves exactly the `shares` its own calldata names, nothing the
    /// chain quotes back.
    pub fn shield_wausdc_from_custodian(
        &self,
        broadcaster: &LocalSigner,
        frost_group: &FrostGroup,
        shares: U256,
        shield_calldata: Vec<u8>,
    ) -> Result<Vec<B256>, String> {
        let steps = aave_vault::plan_approve_and_shield_token(self.wa_usdc, self.pool, shares, shield_calldata);
        self.execute_plan(broadcaster, frost_group, &steps)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    use armada_crypto::hex;
    use core::str::FromStr;

    use crate::http::{read_request, write_response, Response};

    /// A real TCP JSON-RPC server standing in for a chain, answering just
    /// the methods `HubVaultClient`'s read/write flows ever issue —
    /// mirrors `tests/mock_rpc/mod.rs`'s own "real socket, scripted
    /// responses" pattern, kept local to this module since Wave A2's file
    /// ownership excludes adding anything under `crates/daemon/tests/`.
    /// `wa_usdc_balance`/`usdc_balance` are mutated by `set_*` so a test can
    /// script the real pre/post balance delta `wrap_usdc_to_wausdc`/
    /// `redeem_wausdc_to_usdc` check against `VaultSlippageBound`.
    struct MockChainState {
        nonce: u64,
        preview_deposit: U256,
        preview_redeem: U256,
        wa_usdc_balance: U256,
        usdc_balance: U256,
        sent_count: u64,
    }

    struct MockChain {
        base_url: String,
        state: Arc<Mutex<MockChainState>>,
    }

    impl MockChain {
        fn set_wa_usdc_balance(&self, value: U256) {
            self.state.lock().expect("state lock").wa_usdc_balance = value;
        }
        fn set_usdc_balance(&self, value: U256) {
            self.state.lock().expect("state lock").usdc_balance = value;
        }
        fn set_preview_deposit(&self, value: U256) {
            self.state.lock().expect("state lock").preview_deposit = value;
        }
        fn set_preview_redeem(&self, value: U256) {
            self.state.lock().expect("state lock").preview_redeem = value;
        }
    }

    fn word(v: U256) -> String {
        hex::encode(v.to_be_bytes::<32>())
    }

    fn hash_for_count(n: u64) -> String {
        format!("0x{n:064x}")
    }

    /// Spawns the mock chain. `wa_usdc`/`usdc` distinguish which balance an
    /// `eth_call`'s `to` address is asking about; `deposit_selector` is
    /// compared against the calldata to detect the wrap plan's final
    /// `deposit(...)` step completing, at which point the mock "mints" the
    /// configured `mint_on_deposit` shares — and symmetrically
    /// `redeem_selector`/`redeem_yield` for the redeem plan's single step.
    fn spawn_mock_chain(
        wa_usdc: Address,
        usdc: Address,
        mint_on_deposit: U256,
        redeem_yield: U256,
    ) -> MockChain {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock chain listener");
        let addr = listener.local_addr().expect("local_addr");
        let base_url = format!("http://{addr}");

        let state = Arc::new(Mutex::new(MockChainState {
            nonce: 0,
            preview_deposit: U256::ZERO,
            preview_redeem: U256::ZERO,
            wa_usdc_balance: U256::ZERO,
            usdc_balance: U256::ZERO,
            sent_count: 0,
        }));
        let state_for_thread = Arc::clone(&state);

        std::thread::spawn(move || {
            for incoming in listener.incoming() {
                let stream = match incoming {
                    Ok(stream) => stream,
                    Err(_) => continue,
                };
                let request = match read_request(&stream) {
                    Ok(request) => request,
                    Err(_) => continue,
                };
                let body: serde_json::Value = match serde_json::from_slice(&request.body) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let method = body.get("method").and_then(|m| m.as_str()).unwrap_or("");
                let id = body.get("id").cloned().unwrap_or(serde_json::json!(1));
                let params = body.get("params").cloned().unwrap_or(serde_json::json!([]));

                let result = match method {
                    "eth_call" => {
                        let to = params[0].get("to").and_then(|v| v.as_str()).unwrap_or("");
                        let data = params[0].get("data").and_then(|v| v.as_str()).unwrap_or("");
                        let digits = data.strip_prefix("0x").unwrap_or(data);
                        let selector = &digits.get(0..8).unwrap_or("").to_lowercase();
                        let guard = state_for_thread.lock().expect("state lock");
                        if selector == "affed0e0" {
                            // custodian.nonce() — real selector is 0xaffed0e0.
                            let n = guard.nonce;
                            serde_json::json!(format!("0x{}", word(U256::from(n))))
                        } else if selector == "ef8b30f7" {
                            // previewDeposit(uint256)
                            serde_json::json!(format!("0x{}", word(guard.preview_deposit)))
                        } else if selector == "4cdad506" {
                            // previewRedeem(uint256)
                            serde_json::json!(format!("0x{}", word(guard.preview_redeem)))
                        } else if selector == "70a08231" {
                            // balanceOf(address) — distinguish by `to`.
                            let balance = if to.eq_ignore_ascii_case(&wa_usdc.to_string()) {
                                guard.wa_usdc_balance
                            } else if to.eq_ignore_ascii_case(&usdc.to_string()) {
                                guard.usdc_balance
                            } else {
                                U256::ZERO
                            };
                            serde_json::json!(format!("0x{}", word(balance)))
                        } else {
                            serde_json::json!("0x")
                        }
                    }
                    "eth_sendRawTransaction" => {
                        let mut guard = state_for_thread.lock().expect("state lock");
                        guard.sent_count += 1;
                        let n = guard.sent_count;
                        // custodian.nonce() advances by one per real executed
                        // operation, exactly like a real `HubCustodianSol`.
                        guard.nonce += 1;
                        // Step 3 of the wrap plan (approve(0), approve(assets),
                        // deposit) mints; the lone step of the redeem plan pays
                        // out — both plans are driven one at a time in these
                        // tests, so `sent_count` alone disambiguates them.
                        if n == 3 {
                            guard.wa_usdc_balance += mint_on_deposit;
                        } else if n == 1 && redeem_yield != U256::ZERO {
                            guard.usdc_balance += redeem_yield;
                        }
                        serde_json::json!(hash_for_count(n))
                    }
                    "eth_getTransactionReceipt" => {
                        serde_json::json!({ "status": "0x1", "blockNumber": "0x1" })
                    }
                    "eth_getTransactionCount" => {
                        let guard = state_for_thread.lock().expect("state lock");
                        serde_json::json!(format!("0x{:x}", guard.sent_count))
                    }
                    "eth_maxPriorityFeePerGas" => serde_json::json!("0x3b9aca00"),
                    "eth_getBlockByNumber" => serde_json::json!({ "baseFeePerGas": "0x3b9aca00" }),
                    other => serde_json::json!({ "unsupported_method": other }),
                };
                let response_body = serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string();
                let _ = write_response(&stream, &Response::json(200, response_body));
            }
        });

        MockChain { base_url, state }
    }

    fn broadcaster() -> LocalSigner {
        LocalSigner::from_private_key_hex("0x0000000000000000000000000000000000000000000000000000000000000001")
            .expect("valid private key")
    }

    fn frost_group() -> FrostGroup {
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        FrostGroup::keygen_2_of_3(&mut rng).expect("keygen")
    }

    fn addr(hex_str: &str) -> Address {
        Address::from_str(hex_str).expect("valid address")
    }

    fn client_for(mock: &MockChain, wa_usdc: Address, usdc: Address) -> HubVaultClient {
        HubVaultClient {
            rpc: HubCustodianRpcClient::new(&mock.base_url).expect("valid rpc url"),
            chain_id: 31337,
            custodian: addr("0x3333333333333333333333333333333333333333"),
            usdc,
            wa_usdc,
            pool: addr("0x4444444444444444444444444444444444444444"),
        }
    }

    #[test]
    fn read_helpers_decode_the_configured_mock_chain_responses() {
        let wa_usdc = addr("0x2222222222222222222222222222222222222222");
        let usdc = addr("0x1111111111111111111111111111111111111111");
        let mock = spawn_mock_chain(wa_usdc, usdc, U256::ZERO, U256::ZERO);
        mock.set_preview_deposit(U256::from(555u64));
        mock.set_preview_redeem(U256::from(444u64));
        mock.set_wa_usdc_balance(U256::from(10u64));
        mock.set_usdc_balance(U256::from(20u64));

        let client = client_for(&mock, wa_usdc, usdc);
        assert_eq!(client.read_preview_deposit(U256::from(1u64)).expect("preview_deposit"), U256::from(555u64));
        assert_eq!(client.read_preview_redeem(U256::from(1u64)).expect("preview_redeem"), U256::from(444u64));
        assert_eq!(client.read_balance(wa_usdc, client.custodian).expect("wa_usdc balance"), U256::from(10u64));
        assert_eq!(client.read_balance(usdc, client.custodian).expect("usdc balance"), U256::from(20u64));
    }

    #[test]
    fn wrap_usdc_to_wausdc_mints_the_real_balance_delta_and_passes_i7() {
        let wa_usdc = addr("0x2222222222222222222222222222222222222222");
        let usdc = addr("0x1111111111111111111111111111111111111111");
        let mock = spawn_mock_chain(wa_usdc, usdc, U256::from(990u64), U256::ZERO);
        mock.set_preview_deposit(U256::from(1_000u64));

        let client = client_for(&mock, wa_usdc, usdc);
        let receipt = client
            .wrap_usdc_to_wausdc(&broadcaster(), &frost_group(), U256::from(1_000u64), 200)
            .expect("wrap succeeds within 2% slippage tolerance");

        assert_eq!(receipt.tx_hashes.len(), 3);
        assert_eq!(receipt.assets_in, U256::from(1_000u64));
        assert_eq!(receipt.preview_shares, U256::from(1_000u64));
        assert_eq!(receipt.shares_minted, U256::from(990u64));
    }

    #[test]
    fn wrap_usdc_to_wausdc_fails_closed_when_minted_shares_violate_the_slippage_bound() {
        let wa_usdc = addr("0x2222222222222222222222222222222222222222");
        let usdc = addr("0x1111111111111111111111111111111111111111");
        // Only 900 of 1_000 expected shares actually mint (10% slippage),
        // but the caller only tolerates 1% (100 bps).
        let mock = spawn_mock_chain(wa_usdc, usdc, U256::from(900u64), U256::ZERO);
        mock.set_preview_deposit(U256::from(1_000u64));

        let client = client_for(&mock, wa_usdc, usdc);
        let err = client
            .wrap_usdc_to_wausdc(&broadcaster(), &frost_group(), U256::from(1_000u64), 100)
            .expect_err("10% real slippage must fail closed against a 1% tolerance");
        assert!(err.contains("below minimum acceptable"), "unexpected error: {err}");
    }

    #[test]
    fn redeem_wausdc_to_usdc_redeems_the_real_balance_delta_and_passes_i7() {
        let wa_usdc = addr("0x2222222222222222222222222222222222222222");
        let usdc = addr("0x1111111111111111111111111111111111111111");
        let mock = spawn_mock_chain(wa_usdc, usdc, U256::ZERO, U256::from(500u64));
        mock.set_preview_redeem(U256::from(500u64));

        let client = client_for(&mock, wa_usdc, usdc);
        let receipt = client
            .redeem_wausdc_to_usdc(&broadcaster(), &frost_group(), U256::from(500u64), 0)
            .expect("exact-preview redeem passes a zero-tolerance bound");

        assert_eq!(receipt.tx_hashes.len(), 1);
        assert_eq!(receipt.shares_in, U256::from(500u64));
        assert_eq!(receipt.preview_assets, U256::from(500u64));
        assert_eq!(receipt.assets_redeemed, U256::from(500u64));
    }

    #[test]
    fn shield_wausdc_from_custodian_executes_approve_reset_raise_and_the_given_shield_call() {
        let wa_usdc = addr("0x2222222222222222222222222222222222222222");
        let usdc = addr("0x1111111111111111111111111111111111111111");
        let mock = spawn_mock_chain(wa_usdc, usdc, U256::ZERO, U256::ZERO);

        let client = client_for(&mock, wa_usdc, usdc);
        let tx_hashes = client
            .shield_wausdc_from_custodian(&broadcaster(), &frost_group(), U256::from(42u64), vec![0xde, 0xad])
            .expect("shield plan executes");
        assert_eq!(tx_hashes.len(), 3);
    }

    #[test]
    fn broadcast_and_wait_signs_directly_with_the_gas_broadcaster_and_returns_the_real_block_number() {
        let wa_usdc = addr("0x2222222222222222222222222222222222222222");
        let usdc = addr("0x1111111111111111111111111111111111111111");
        let mock = spawn_mock_chain(wa_usdc, usdc, U256::ZERO, U256::ZERO);

        let client = client_for(&mock, wa_usdc, usdc);
        let adjudicator = addr("0x5555555555555555555555555555555555555555");
        let (tx_hash, block_number) = client
            .broadcast_and_wait(&broadcaster(), adjudicator, &[0xde, 0xad, 0xbe, 0xef], 3_000_000)
            .expect("broadcast_and_wait succeeds");
        assert_ne!(tx_hash, B256::ZERO);
        assert_eq!(block_number, 1);
    }

}
