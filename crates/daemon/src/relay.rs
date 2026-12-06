//! Native 9-step relayer (Stage 1, section 2 of the S1-2 wire contract):
//! `GET /fees`, `POST /relay`, `GET /status/:txHash`. Gated behind
//! `AppState.relayer_enabled` exactly like the Stage 0 stub it replaces
//! (AC-009) — the gate itself still lives in `server.rs`, this module only
//! ever runs once the caller has already checked `relayer_enabled`.
//!
//! Pebble arc-28e upgraded this module so a real `armada-interface`
//! frontend (which speaks camelCase and never sends `declaredValue`) can
//! run directly against this daemon as its relayer, while every existing
//! `armada-client` integration (snake_case, explicit `declared_value`)
//! keeps working byte-for-byte: every wire field accepts both spellings
//! (`RelayRequest`'s `#[serde(alias = ...)]`s), and every error response
//! carries BOTH the legacy `error` string existing tests assert on and the
//! new `code` token `armada-interface` branches on.
//!
//! Pebble arc-1c5 widened this further into a genuinely multi-chain
//! relayer: an optional hub `GaslessShieldWrapper`/`ArmadaYieldAdapter`
//! pair of targets (`--gasless-wrapper`/`--yield-adapter`), and any number
//! of configured client chains (`--client-chain`), each with its own pool
//! + `GaslessShieldWrapperClient` target pair and its own real EVM RPC
//! connection. `allowed_selectors` is the single place that resolves
//! "which selectors are legal on this (chainId, target) pair" — every
//! other piece of the pipeline (steps 1/2/4/9, `/fees`, `/health`) reads
//! `RelayConfig`/`RelayShared` through that one function or the
//! `evm_by_chain`/`tx_chain` maps below, never a second copy of the
//! allowlist.
//!
//! Pebble arc-551 added a SECOND route, `POST /relay/metalex`: a
//! repeatable `--metalex-target` allow-list (`RelayConfig::metalex_targets`,
//! default `DEFAULT_METALEX_TARGET` when the flag is never given) paired
//! with ONE fixed set of 6 canonical MetaLeX 4-byte selectors
//! (`METALEX_SELECTORS`) — `metalex_allowed_selectors` is this route's own
//! single allow-list helper, deliberately separate from `allowed_selectors`
//! above (MetaLeX targets never participate in the standard `/relay`
//! route's per-target selector split, and vice versa). `relay_metalex`
//! reuses `submit` (step 9) and therefore `RelayShared::evm_by_chain`/
//! `tx_chain` exactly like `relay` does, so `GET /status/:txHash` resolves
//! a MetaLeX submission exactly like any other.
//!
//! `RelayShared` is a plain field on `AppState`, no `Arc`/`Mutex`: the
//! daemon is still single-threaded/one-connection-at-a-time
//! (`server.rs`'s documented concurrency model), so in-process interior
//! mutability is unnecessary. Fee quotes/dedup/idempotency/submissions are
//! in-memory only — a daemon restart starts the relayer fresh, independent
//! of the persisted `core_model` state in `store.rs`.

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::time::{SystemTime, UNIX_EPOCH};

use armada_crypto::{hex, Address, B256};
use serde::Deserialize;

use crate::http::Response;
use crate::hub_custodian_rpc::HubCustodianRpcClient;

/// Default chain id / target allowlist — `pub(crate)` so `lib.rs::run` can
/// fall back to them when `--chain-id`/`--pool`/`--adjudicator` are
/// absent, and so every embedded unit test below keeps using the exact
/// values it always has (`RelayConfig::default()` is built from these).
pub(crate) const CHAIN_ID: u64 = 31337;
pub(crate) const POOL: &str = "0x0000000000000000000000000000000000000001";
pub(crate) const ADJUDICATOR: &str = "0x0000000000000000000000000000000000000003";
pub(crate) const DEFAULT_BROADCASTER_ADDRESS: &str = "0x000000000000000000000000000000000000000b";
const TRANSACT_SELECTOR: &str = "0x407ae1b2";
/// Upstream `@armada/sdk` (`armada-poc` `origin/main`) 7-field `BoundParams`
/// `PrivacyPool.transact` and `PrivacyPool.atomicCrossChainUnshield` selectors.
const TRANSACT_V2_SELECTOR: &str = "0xd8ae136a";
const ATOMIC_XCHAIN_UNSHIELD_SELECTOR: &str = "0x2bcba06a";
const SHIELD_SELECTOR: &str = "0xcd6a3d7f";
const CROSS_CHAIN_SHIELD_SELECTOR: &str = "0x14c8fff7";
const CROSS_CHAIN_SHIELD_WITH_FEE_SELECTOR: &str = "0xd001da95";
const DEPOSIT_FROM_NOTE_SELECTOR: &str = "0x10a87540";
/// `GaslessShieldWrapper.gaslessShield` (hub) — only legal on
/// `RelayConfig::gasless_wrapper` when configured.
const GASLESS_SHIELD_SELECTOR: &str = "0x6e53fbcb";
/// `ArmadaYieldAdapter.lendAndShield`/`redeemAndShield` (hub) — only legal
/// on `RelayConfig::yield_adapter` when configured (fork + upstream `@armada/sdk`).
const LEND_AND_SHIELD_SELECTOR: &str = "0x11dd9dcf";
const LEND_AND_SHIELD_V2_SELECTOR: &str = "0xf2987ad1";
const REDEEM_AND_SHIELD_SELECTOR: &str = "0x4ad454fa";
const REDEEM_AND_SHIELD_V2_SELECTOR: &str = "0x7e220759";
/// `GaslessShieldWrapperClient.gaslessCrossChainShield` — only legal on a
/// configured `ClientChainConfig::gasless_wrapper_client`.
const GASLESS_CROSS_CHAIN_SHIELD_SELECTOR: &str = "0xd34e1968";
/// Pebble arc-551's 6 canonical MetaLeX 4-byte selectors, each the real
/// Solidity function selector (`keccak256(signature)[0..4]`, confirmed
/// via `cast sig`) of the named function on its real deployed contract:
///
/// - `CyberAgreementRegistry.signContractFor(address,bytes32,string[],bytes,bool,string)`
///   — ground truth: `MetaLex-Tech/cybercorps-contracts` `develop`
///   branch, `src/CyberAgreementRegistry.sol` (the same contract
///   `crates/armada-crypto/src/metalex_eip712.rs` pins its
///   `DOMAIN_SEPARATOR`/`SIGNATUREDATA_TYPEHASH` ground truth against).
const METALEX_SIGN_CONTRACT_FOR_SELECTOR: &str = "0xb080df3a";
/// `CyberAgreementRegistry.voidContractFor(bytes32,address,bytes)` — same
/// source as `METALEX_SIGN_CONTRACT_FOR_SELECTOR`.
const METALEX_VOID_CONTRACT_FOR_SELECTOR: &str = "0x59074800";
/// `LeXscroW.execute()` — ground truth: `MetaLex-Tech/LeXscroW` `main`
/// branch, `src/TokenLexscrow.sol` (identical across every LeXscroW
/// variant, since `execute()` takes no arguments); given verbatim in the
/// pebble statement, reconfirmed here via `cast sig "execute()"`.
const METALEX_LEXSCROW_EXECUTE_SELECTOR: &str = "0x61461954";
/// `LeXscroW.depositTokensWithPermit(address,uint256,uint256,uint8,bytes32,bytes32)`
/// — same source as `METALEX_LEXSCROW_EXECUTE_SELECTOR`.
const METALEX_LEXSCROW_DEPOSIT_TOKENS_WITH_PERMIT_SELECTOR: &str = "0x0326395d";
/// `RicardianTripler.adoptBORGParticipationAgreementWithSignature(bytes,bytes)`.
/// Unlike the other 5 selectors here, MetaLeX's `RicardianTripler`
/// contract is not published in a public repository, so this signature
/// could not be independently confirmed against real deployed source the
/// way the other 5 were — it is computed from the `(details, signature)`
/// shape `crates/armada-crypto/src/metalex_eip712.rs`'s
/// `ricardian_tripler_adoption_digest` doc comment describes (a
/// pre-ABI-encoded `details` blob hashed directly, no EIP-712 struct),
/// which is the best available evidence absent the real source.
const METALEX_RICARDIAN_TRIPLER_ADOPT_SELECTOR: &str = "0xfe995b7e";
/// Gnosis Safe `execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)`
/// — ground truth: `safe-global/safe-contracts` `v1.3.0`; given verbatim
/// in the pebble statement, reconfirmed here via `cast sig`.
const METALEX_GNOSIS_SAFE_EXEC_TRANSACTION_SELECTOR: &str = "0x6a761202";

/// The exact 6 canonical MetaLeX selectors (requirement 3) — every
/// configured `--metalex-target` shares this SAME set. Unlike the
/// standard `/relay` route's `allowed_selectors` (which resolves a
/// DIFFERENT selector set per target), `/relay/metalex` has only one
/// target kind to resolve: "is `to` one of the configured MetaLeX
/// targets," so there is no per-target split to make here.
const METALEX_SELECTORS: &[&str] = &[
    METALEX_SIGN_CONTRACT_FOR_SELECTOR,
    METALEX_VOID_CONTRACT_FOR_SELECTOR,
    METALEX_LEXSCROW_EXECUTE_SELECTOR,
    METALEX_LEXSCROW_DEPOSIT_TOKENS_WITH_PERMIT_SELECTOR,
    METALEX_RICARDIAN_TRIPLER_ADOPT_SELECTOR,
    METALEX_GNOSIS_SAFE_EXEC_TRANSACTION_SELECTOR,
];

/// `CyberAgreementRegistry`'s own mainnet deployment — the SAME address
/// `crates/armada-crypto/src/metalex_eip712.rs` pins its ground truth
/// against. `RelayConfig::metalex_targets`' default when no
/// `--metalex-target` was given (`lib.rs::run`, mirrored by
/// `RelayConfig::default` below for every test construction path).
pub(crate) const DEFAULT_METALEX_TARGET: &str = "0xa9E808B8eCBB60Bb19abF026B5b863215BC4c134";

const TRANSFER_FEE: u64 = 5000;
const UNSHIELD_FEE: u64 = 5000;
const FEE_TTL_MS: i64 = 30_000;
const FEE_BUFFER_BPS: i64 = 500;

fn advertised_fee() -> u64 {
    TRANSFER_FEE.min(UNSHIELD_FEE)
}

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("system clock before UNIX_EPOCH").as_millis() as i64
}

fn hash_data(data: &[u8]) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    data.hash(&mut hasher);
    hasher.finish()
}

/// `YYYY-MM-DDTHH:MM:SSZ` — a pure-`std`, dependency-free UTC ISO-8601
/// formatter (Howard Hinnant's `civil_from_days`:
/// <http://howardhinnant.github.io/date_algorithms.html#civil_from_days>)
/// so `/health`'s `generatedAt`/`lastScanAt` never pull in `chrono`/`time`
/// for a single timestamp string (docs/process.md hermetic-dependency
/// rule — `nix/gate.nix` vendors zero new crates for this pebble).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}

fn format_iso8601_utc(unix_ms: i64) -> String {
    let total_seconds = unix_ms.div_euclid(1000);
    let days = total_seconds.div_euclid(86_400);
    let secs_of_day = total_seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// `/health`'s `generatedAt`/`lastScanAt` — "now," formatted.
pub fn now_iso8601_utc() -> String {
    format_iso8601_utc(now_ms())
}

/// One configured client chain's armada-interface target set (pebble
/// arc-1c5): `--client-chain "<chainId>=<rpcUrl>|<poolAddr>|<gaslessWrapperClientAddr>"`.
/// `rpc_url` is consumed exactly once, by `lib.rs::run`, to build this
/// chain's own `HubCustodianRpcClient` — it rides along on `RelayConfig`
/// (rather than a second, separately-threaded spec type) so there is only
/// ever one typed shape for "a configured client chain," from CLI parse
/// through to the allowlist this module checks against.
#[derive(Clone, Debug)]
pub struct ClientChainConfig {
    pub chain_id: u64,
    pub rpc_url: String,
    pub pool: String,
    pub gasless_wrapper_client: String,
}

/// Daemon-wide relayer wire configuration (pebble arc-28e CLI flags
/// `--chain-id`/`--pool`/`--adjudicator`/`--broadcaster-address`, pebble
/// arc-1c5's `--gasless-wrapper`/`--yield-adapter`/`--client-chain`, pebble
/// arc-551's repeatable `--metalex-target`). `Default` reproduces the
/// historical hardcoded constants exactly (no gasless wrapper, no yield
/// adapter, no client chains, `metalex_targets` defaulted to
/// `DEFAULT_METALEX_TARGET`), so a daemon invoked with none of these
/// flags behaves byte-for-byte like before any of these pebbles.
#[derive(Clone, Debug)]
pub struct RelayConfig {
    pub chain_id: u64,
    pub pool: String,
    pub adjudicator: String,
    pub broadcaster_address: String,
    pub gasless_wrapper: Option<String>,
    pub yield_adapter: Option<String>,
    pub client_chains: Vec<ClientChainConfig>,
    /// Pebble arc-551: repeatable `--metalex-target` allow-list for
    /// `POST /relay/metalex` — never empty once constructed (`Default`
    /// below and `lib.rs::run` both fall back to `[DEFAULT_METALEX_TARGET]`
    /// when no `--metalex-target` was given), so `metalex_allowed_selectors`
    /// never needs to treat "no targets configured" as a THIRD fact
    /// distinct from "target not in the list."
    pub metalex_targets: Vec<String>,
}

impl Default for RelayConfig {
    fn default() -> Self {
        RelayConfig {
            chain_id: CHAIN_ID,
            pool: POOL.to_string(),
            adjudicator: ADJUDICATOR.to_string(),
            broadcaster_address: DEFAULT_BROADCASTER_ADDRESS.to_string(),
            gasless_wrapper: None,
            yield_adapter: None,
            client_chains: Vec::new(),
            metalex_targets: vec![DEFAULT_METALEX_TARGET.to_string()],
        }
    }
}

/// `true` when `chain_id` is either the configured hub chain or one of
/// the configured `--client-chain`s — the single fact step 1 of `relay`,
/// `/fees`, and `/status` all branch on for `400 INVALID_CHAIN`.
fn is_known_chain(config: &RelayConfig, chain_id: u64) -> bool {
    chain_id == config.chain_id || config.client_chains.iter().any(|c| c.chain_id == chain_id)
}

/// Resolves the allowed-selector set for a `(chain_id, target)` pair —
/// `None` when `chain_id` is known but `to_lower` matches none of that
/// chain's configured targets (`400 INVALID_TARGET` at the call site).
/// Callers must check `is_known_chain` first: an entirely unconfigured
/// `chain_id` is a different fact (`400 INVALID_CHAIN`), never folded
/// into this function's `None`.
///
/// Strict target-to-selector pairing (requirement 2): `gaslessShield`
/// only on `gasless_wrapper`, `lendAndShield`/`redeemAndShield` only on
/// `yield_adapter`, `gaslessCrossChainShield` only on a client chain's
/// `gasless_wrapper_client` — a selector valid on one target is an
/// `INVALID_DATA` mismatch on every other.
fn allowed_selectors(config: &RelayConfig, chain_id: u64, to_lower: &str) -> Option<&'static [&'static str]> {
    if chain_id == config.chain_id {
        if to_lower == config.pool.to_lowercase() {
            return Some(&[
                TRANSACT_SELECTOR,
                TRANSACT_V2_SELECTOR,
                ATOMIC_XCHAIN_UNSHIELD_SELECTOR,
                SHIELD_SELECTOR,
            ]);
        }
        if to_lower == config.adjudicator.to_lowercase() {
            return Some(&[DEPOSIT_FROM_NOTE_SELECTOR]);
        }
        if let Some(gasless_wrapper) = &config.gasless_wrapper {
            if to_lower == gasless_wrapper.to_lowercase() {
                return Some(&[GASLESS_SHIELD_SELECTOR]);
            }
        }
        if let Some(yield_adapter) = &config.yield_adapter {
            if to_lower == yield_adapter.to_lowercase() {
                return Some(&[
                    LEND_AND_SHIELD_SELECTOR,
                    LEND_AND_SHIELD_V2_SELECTOR,
                    REDEEM_AND_SHIELD_SELECTOR,
                    REDEEM_AND_SHIELD_V2_SELECTOR,
                ]);
            }
        }
        return None;
    }

    let client = config.client_chains.iter().find(|c| c.chain_id == chain_id)?;
    if to_lower == client.pool.to_lowercase() {
        return Some(&[
            TRANSACT_SELECTOR,
            TRANSACT_V2_SELECTOR,
            SHIELD_SELECTOR,
            CROSS_CHAIN_SHIELD_SELECTOR,
            CROSS_CHAIN_SHIELD_WITH_FEE_SELECTOR,
        ]);
    }
    if to_lower == client.gasless_wrapper_client.to_lowercase() {
        return Some(&[GASLESS_CROSS_CHAIN_SHIELD_SELECTOR]);
    }
    None
}

/// Real on-chain broadcast wiring (pebble arc-28e, extended per-chain by
/// arc-1c5): present for the hub chain exactly when `--evm-rpc-url` was
/// given at startup, and for a client chain exactly when it was
/// configured via `--client-chain`. `sender` is either
/// `--relayer-sender` or (absent that flag) that chain's own RPC peer's
/// `eth_accounts()[0]`, resolved ONCE at startup by `lib.rs::run` — never
/// re-fetched per request.
pub struct EvmBroadcast {
    pub client: HubCustodianRpcClient,
    pub sender: Address,
}

/// A real CCTP (Cross-Chain Transfer Protocol) delivery's terminal state,
/// keyed by messageHash in `RelayShared::cctp_status` — distinct typed
/// payloads per `docs/process.md`'s state-machine doctrine, never a
/// single free-text status plus optional grab-bag fields. Absent from the
/// map (not yet observed/tracked) is a THIRD fact, `pending`, handled at
/// the call site rather than folded into either variant here.
#[derive(Clone, Debug)]
pub enum CctpDeliveryState {
    Delivered { dest_tx_hash: String, amount: String, fee_executed: String },
    Failed { error: String },
}

/// In-memory relayer state: fee-quote retention (one-deep: `current` and
/// `previous`), the per-chain submit lock (AC-012 step 6), the dedup
/// cache keyed `(chain_id, to_lower, hash(data))` -> tx hash (AC-012 step
/// 8, mirrors `packages/relay/src/dedup-cache.ts`), the `idempotencyKey`
/// -> tx hash replay map (pebble arc-28e, a DIFFERENT key from the dedup
/// cache above: the dedup cache catches the SAME calldata resubmitted
/// under a DIFFERENT idempotency key; this map catches the SAME
/// idempotency key resubmitted, answering the original result without
/// re-running the pipeline), submitted transaction hashes for
/// `GET /status/:txHash`'s offline (no RPC configured for that chain)
/// fallback, `evm_by_chain` (pebble arc-1c5: one real broadcast target
/// per configured chain, hub included, keyed by chain id — the single
/// place `submit`/`chain_head`/`status` resolve "which chain's RPC"),
/// `tx_chain` (pebble arc-1c5: which chain a given txHash was submitted
/// on, so `GET /status/:txHash` without `?chainId=` still asks the right
/// chain), and `cctp_status` (pebble arc-1c5: recorded real CCTP
/// delivery outcomes for `GET /cctp-status/:messageHash`).
#[derive(Default)]
pub struct RelayShared {
    counter: u64,
    current: Option<FeeQuote>,
    previous: Option<FeeQuote>,
    busy: bool,
    dedup: HashMap<(u64, String, u64), String>,
    idempotency: HashMap<String, String>,
    tx_counter: u64,
    submissions: HashSet<String>,
    config: RelayConfig,
    evm_by_chain: HashMap<u64, EvmBroadcast>,
    tx_chain: HashMap<String, u64>,
    cctp_status: HashMap<String, CctpDeliveryState>,
}

impl RelayShared {
    /// Wires `--chain-id`/`--pool`/`--adjudicator`/`--broadcaster-address`/
    /// `--gasless-wrapper`/`--yield-adapter`/`--client-chain` (or their
    /// defaults) into this `RelayShared` — called once from
    /// `lib.rs::run`.
    pub fn configure(&mut self, config: RelayConfig) {
        self.config = config;
    }

    /// The configured wire allowlist — read by `server.rs::health` to
    /// enumerate every configured client chain, never a second copy of
    /// that list.
    pub fn config(&self) -> &RelayConfig {
        &self.config
    }

    /// Wires a real `--evm-rpc-url` broadcast target for the HUB chain
    /// into this `RelayShared` — called once from `lib.rs::run` when the
    /// flag was given. A fresh `RelayShared` otherwise has no entry for
    /// the hub chain id in `evm_by_chain` for the whole process lifetime
    /// (synthetic offline tx hashes, local submitted-tx-map status
    /// lookups).
    pub fn set_evm_broadcast(&mut self, evm: EvmBroadcast) {
        let chain_id = self.config.chain_id;
        self.evm_by_chain.insert(chain_id, evm);
    }

    /// Wires a real broadcast target for a configured `--client-chain`
    /// into this `RelayShared` — called once per client chain from
    /// `lib.rs::run`.
    pub fn set_client_evm_broadcast(&mut self, chain_id: u64, evm: EvmBroadcast) {
        self.evm_by_chain.insert(chain_id, evm);
    }

    /// The real broadcast wiring (RPC client + sender) for `chain_id`,
    /// when one is configured — `crate::metalex`'s cyberSign
    /// sign-and-relay route reads a real `CyberAgreementRegistry.agreements`
    /// view through this SAME per-chain connection (never a second RPC
    /// client construction) before broadcasting `signContractFor` through
    /// it.
    pub fn evm_client(&self, chain_id: u64) -> Option<&EvmBroadcast> {
        self.evm_by_chain.get(&chain_id)
    }

    /// Real on-chain block height for `chain_id` when it has a configured
    /// RPC connection, else `fallback` (the watcher's own last-processed
    /// block, for the hub — the best local stand-in for "chain head" this
    /// daemon has without a live RPC peer). A transient RPC failure here
    /// also falls back rather than failing `/health` itself — `/health`
    /// reporting its own dependency is down is strictly worse than a
    /// slightly-stale `chainHead`.
    pub fn chain_head(&self, chain_id: u64, fallback: u64) -> u64 {
        match self.evm_by_chain.get(&chain_id) {
            Some(evm) => evm.client.block_number().unwrap_or(fallback),
            None => fallback,
        }
    }

    /// Count of distinct transactions this process has relayed since
    /// boot — `/health`'s `chains[0].pendingCount`. This daemon does not
    /// run a background poller reconciling relayed transactions against
    /// their real on-chain outcome (`GET /status/:txHash` is the
    /// authoritative, on-demand check for any ONE transaction), so
    /// "pending" here means "relayed this boot," not "confirmed not yet
    /// observed" — documented rather than silently approximated.
    pub fn pending_count(&self) -> u64 {
        self.dedup.len() as u64
    }

    /// Records a real observed CCTP delivery outcome for `messageHash` —
    /// the only way `GET /cctp-status/:messageHash` ever answers
    /// `delivered`/`failed` instead of its `pending` default. No HTTP
    /// route writes this map in THIS pebble (no CCTP attestation watcher
    /// exists yet); it exists so that fact, once observed, has exactly
    /// one typed home to live in rather than requiring a second ad hoc
    /// store bolted on when that watcher is built.
    pub fn record_cctp_delivery(&mut self, message_hash: &str, state: CctpDeliveryState) {
        self.cctp_status.insert(message_hash.to_string(), state);
    }
}

pub struct FeeQuote {
    pub cache_id: String,
    pub expires_at_ms: i64,
    pub issued_at_ms: i64,
}

fn json_response(status: u16, body: &serde_json::Value) -> Response {
    Response::json(status, body.to_string())
}

/// Every pipeline failure response carries BOTH the legacy `error` string
/// pre-existing `armada-client` tests assert on verbatim, and the `code`
/// token `armada-interface` branches on — intentionally the SAME value for
/// every step except step 5 (`FEE_INSUFFICIENT` legacy / `FEE_TOO_LOW`
/// armada-interface), which has its own `error_response` call below rather
/// than going through this shared helper.
fn error_response(status: u16, error: &str, code: &str) -> Response {
    json_response(status, &serde_json::json!({ "error": error, "code": code }))
}

fn bad_request(message: &str) -> Response {
    json_response(400, &serde_json::json!({ "error": message }))
}

/// `GET /fees`: issues a fresh `FeeQuote`, shifting the previous `current`
/// into `previous` (one-deep retention — AC-005's grace window checks
/// both). `query` is the raw (un-decoded) query string off `?chainId=...`
/// — present and naming a chain id that is neither the configured hub nor
/// a configured `--client-chain` is a `400`, never a silent ignore (a
/// client asking this daemon to quote a chain it is not configured for
/// must not get back a quote for the WRONG chain). Every
/// `armada-interface` fee tier (`transfer`/`unshield`/`crossContract`/
/// `crossChainShield`/`crossChainUnshield`/`shield`/`shieldXchain`) is
/// priced at the same non-zero advertised fee (pebble arc-1c5 — this
/// daemon has no distinct pricing tier per operation yet, but every tier
/// `armada-interface` quotes against must be non-zero to be usable).
pub fn fees(relay: &mut RelayShared, query: &str) -> Response {
    let params = crate::watcher::parse_query(query);
    let resolved_chain_id = match params.get("chainId") {
        Some(raw) => match raw.parse::<u64>() {
            Ok(requested) if is_known_chain(&relay.config, requested) => requested,
            _ => return error_response(400, "unsupported chainId", "INVALID_CHAIN"),
        },
        None => relay.config.chain_id,
    };

    let issued_at_ms = now_ms();
    let expires_at_ms = issued_at_ms + FEE_TTL_MS;
    let cache_id = format!("fee-{resolved_chain_id}-{issued_at_ms}-{}", relay.counter);
    relay.counter += 1;
    relay.previous = relay.current.take();
    relay.current = Some(FeeQuote { cache_id: cache_id.clone(), expires_at_ms, issued_at_ms });

    json_response(
        200,
        &serde_json::json!({
            // armada-interface (camelCase, `src/lib/relayer.ts`'s `FeeQuote` shape).
            "cacheId": cache_id,
            "expiresAt": expires_at_ms,
            "chainId": resolved_chain_id,
            "broadcasterShieldedAddress": relay.config.broadcaster_address,
            "broadcasterRailgunAddress": relay.config.broadcaster_address,
            // legacy armada-client (snake_case).
            "cache_id": cache_id,
            "expires_at_ms": expires_at_ms,
            "chain_id": resolved_chain_id,
            "broadcaster_railgun_address": relay.config.broadcaster_address,
            "fees": {
                // armada-interface's per-operation fee categories — every
                // one of these priced non-zero (pebble arc-1c5; they were
                // free placeholders before).
                "transfer": TRANSFER_FEE.to_string(),
                "unshield": UNSHIELD_FEE.to_string(),
                "crossContract": TRANSFER_FEE.to_string(),
                "crossChainShield": TRANSFER_FEE.to_string(),
                "crossChainUnshield": TRANSFER_FEE.to_string(),
                "shield": TRANSFER_FEE.to_string(),
                "shieldXchain": TRANSFER_FEE.to_string(),
                // legacy armada-client fee fields — no pricing tier of
                // their own yet.
                "yield": "0",
                "gas": "0",
                "gasless": "0",
                "cross_chain": "0",
            },
        }),
    )
}

#[derive(Deserialize)]
struct RelayRequest {
    #[serde(alias = "chainId")]
    chain_id: u64,
    to: String,
    data: String,
    #[serde(alias = "feesCacheId", alias = "fees_cache_id")]
    cache_id: String,
    /// CRITICAL: `armada-interface` never sends `declaredValue` /
    /// `declared_value` — `None` is treated as satisfying the quoted fee
    /// (step 5 below), never rejected. Only an EXPLICIT value below the
    /// advertised fee (or unparseable) fails closed.
    #[serde(default, alias = "declaredValue")]
    declared_value: Option<String>,
    /// Re-submitting the same `idempotencyKey` replays the original
    /// result (step 0 below) instead of re-running the pipeline.
    #[serde(default, alias = "idempotencyKey")]
    idempotency_key: Option<String>,
    // `feeShieldRandom` (armada-interface) carries no meaning for this
    // daemon's pipeline and is accepted-but-ignored by `serde`'s default
    // "unknown fields are ignored" behavior — no field needed here.
}

/// Decode a `0x`-prefixed hex calldata string into raw bytes for a real
/// `eth_sendTransaction` broadcast — `Err` on malformed hex (never
/// silently truncated/zero-filled).
fn decode_hex_data(data: &str) -> Result<Vec<u8>, ()> {
    let stripped = data.strip_prefix("0x").unwrap_or(data);
    hex::decode(stripped).map_err(|_| ())
}

/// Step 9 (submit): a real `eth_sendTransaction` broadcast against
/// `chain_id`'s configured RPC client when one exists, else a
/// deterministic synthetic tx hash (offline tests' historical behavior,
/// preserved byte-for-byte).
fn submit(relay: &mut RelayShared, chain_id: u64, to_lower: &str, data_hex: &str) -> Result<String, ()> {
    if let Some(evm) = relay.evm_by_chain.get(&chain_id) {
        let to: Address = to_lower.parse().map_err(|_| ())?;
        let data_bytes = decode_hex_data(data_hex)?;
        return evm.client.send_transaction(evm.sender, to, &data_bytes).map(|hash| hash.to_string()).map_err(|_| ());
    }
    let hash = format!("0x{:064x}", relay.tx_counter);
    relay.tx_counter += 1;
    Ok(hash)
}

/// `POST /relay`: the 9-step pipeline (AC-004, AC-005, AC-012), preceded
/// by step 0's idempotency-key replay — exact order, first failure wins,
/// never evaluating a later step once an earlier one has failed. Pebble
/// arc-1c5 widened steps 1/2/4/9 to resolve against the configured hub OR
/// any configured client chain (never just the hub) — every other step
/// is unchanged.
pub fn relay(relay: &mut RelayShared, body: &[u8]) -> Response {
    let request: RelayRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("malformed request: {e}")),
    };

    // 0. idempotency replay — a client resending the EXACT SAME
    // `idempotencyKey` gets back the ORIGINAL submission's txHash,
    // skipping the pipeline entirely (never a second submit). Step 8's
    // dedup-by-calldata below only ever fires for a DIFFERENT
    // idempotencyKey over the SAME calldata.
    if let Some(key) = request.idempotency_key.as_deref() {
        if let Some(prior_tx_hash) = relay.idempotency.get(key).cloned() {
            return json_response(
                200,
                &serde_json::json!({
                    "txHash": prior_tx_hash,
                    "tx_hash": prior_tx_hash,
                    "status": "pending",
                    "declared_value": request.declared_value,
                }),
            );
        }
    }

    // 1. chain — the configured hub OR a configured client chain, never
    // just the hub.
    if !is_known_chain(&relay.config, request.chain_id) {
        return error_response(400, "INVALID_CHAIN", "INVALID_CHAIN");
    }

    // 2. target allowlist (per-chain) — also resolves the exact selector
    // set step 4 below checks against, so target and selector can never
    // disagree about which chain they were resolved for.
    let to_lower = request.to.to_lowercase();
    let allowed = match allowed_selectors(&relay.config, request.chain_id, &to_lower) {
        Some(allowed) => allowed,
        None => return error_response(400, "INVALID_TARGET", "INVALID_TARGET"),
    };

    // 3. fee cache / grace window
    let quote = relay
        .current
        .as_ref()
        .filter(|q| q.cache_id == request.cache_id)
        .or_else(|| relay.previous.as_ref().filter(|q| q.cache_id == request.cache_id));
    let quote = match quote {
        Some(q) => q,
        None => return error_response(402, "FEE_EXPIRED", "FEE_EXPIRED"),
    };
    let grace_ms = FEE_TTL_MS * FEE_BUFFER_BPS / 10_000;
    if now_ms() > quote.expires_at_ms + grace_ms {
        return error_response(402, "FEE_EXPIRED", "FEE_EXPIRED");
    }

    // 4. selector allowlist — strict target-to-selector pairing: a
    // selector legal on some OTHER target of this (or another) chain is
    // still INVALID_DATA here.
    let selector_ok = request.data.get(0..10).map(|s| allowed.contains(&s)).unwrap_or(false);
    if !selector_ok {
        return error_response(400, "INVALID_DATA", "INVALID_DATA");
    }

    // 5. fail-closed fee verification — CRITICAL: an OMITTED
    // declared_value/declaredValue (armada-interface never sends it) is
    // treated as satisfying the quoted fee; only an EXPLICIT value below
    // the advertised fee, or an explicit value that fails to parse,
    // fails closed.
    if let Some(raw) = &request.declared_value {
        let satisfies = raw.parse::<u64>().map(|v| v >= advertised_fee()).unwrap_or(false);
        if !satisfies {
            return error_response(402, "FEE_INSUFFICIENT", "FEE_TOO_LOW");
        }
    }

    // 6. lock
    if relay.busy {
        return error_response(503, "RELAYER_BUSY", "RELAYER_BUSY");
    }
    relay.busy = true;

    // From here on every remaining path (steps 7-9, success or failure)
    // MUST reset `relay.busy = false` before returning — a leaked `true`
    // would wedge the relayer forever.

    // 7. gas estimate: deterministic stand-in in offline mode (no real
    // chain); a real broadcast at step 9 submits with its own fixed gas
    // limit, never re-estimated here.

    // 8. dedup — the SAME calldata relayed under a DIFFERENT
    // idempotencyKey (or no idempotencyKey at all) than its original
    // submission is a conflicting resubmission, not a replay. Keyed by
    // chain id as well as target+calldata: the SAME calldata to the SAME
    // target on two DIFFERENT chains is two distinct transactions, never
    // a cross-chain duplicate.
    let hash = hash_data(request.data.as_bytes());
    let key = (request.chain_id, to_lower.clone(), hash);
    if let Some(prior_tx_hash) = relay.dedup.get(&key).cloned() {
        relay.busy = false;
        return json_response(
            409,
            &serde_json::json!({
                "error": "DUPLICATE_TX",
                "code": "DUPLICATE_TX",
                "prior_tx_hash": prior_tx_hash,
                "message": format!("duplicate transaction, original txHash {prior_tx_hash}"),
            }),
        );
    }

    // 9. submit — against request.chain_id's configured RPC (hub or
    // client), resolved by `submit` itself.
    let tx_hash = match submit(relay, request.chain_id, &to_lower, &request.data) {
        Ok(hash) => hash,
        Err(()) => {
            relay.busy = false;
            return error_response(502, "SUBMISSION_FAILED", "SUBMISSION_FAILED");
        }
    };
    relay.dedup.insert(key, tx_hash.clone());
    relay.submissions.insert(tx_hash.clone());
    relay.tx_chain.insert(tx_hash.clone(), request.chain_id);
    if let Some(k) = request.idempotency_key.clone() {
        relay.idempotency.insert(k, tx_hash.clone());
    }
    relay.busy = false;
    json_response(
        200,
        &serde_json::json!({
            "txHash": tx_hash,
            "tx_hash": tx_hash,
            "status": "pending",
            "declared_value": request.declared_value,
        }),
    )
}

/// `POST /relay/metalex`'s own request DTO — camelCase only; no
/// `armada-client` legacy snake_case alias needed since this route is new
/// as of pebble arc-551, with no pre-existing snake_case caller to stay
/// compatible with.
#[derive(Deserialize)]
struct MetalexRelayRequest {
    #[serde(alias = "chainId")]
    chain_id: u64,
    to: String,
    data: String,
}

/// The single MetaLeX allow-list helper (requirement 3): `None` when
/// `to_lower` matches none of `config.metalex_targets` (`400
/// INVALID_TARGET` at the call site). Every configured MetaLeX target
/// shares the exact same `METALEX_SELECTORS` set — unlike the standard
/// `/relay` route's `allowed_selectors`, there is no per-target selector
/// split to resolve here.
fn metalex_allowed_selectors(config: &RelayConfig, to_lower: &str) -> Option<&'static [&'static str]> {
    if config.metalex_targets.iter().any(|target| target.to_lowercase() == to_lower) {
        Some(METALEX_SELECTORS)
    } else {
        None
    }
}

/// `POST /relay/metalex` (pebble arc-551): chain -> MetaLeX target
/// allow-list -> MetaLeX selector allow-list, first failure wins, then a
/// real/synthetic broadcast through the EXACT SAME `submit` step 9 the
/// standard `/relay` route uses (never a second submit pipeline) —
/// `GET /status/:txHash` resolves against it exactly as it would for a
/// standard `/relay` submission. Deliberately carries no
/// fee-cache/idempotency-key/dedup steps: this route bridges a
/// legal/administrative action (signing or voiding a
/// `CyberAgreementRegistry` agreement, executing or depositing into a
/// `LeXscroW`, adopting a `RicardianTripler`, a Gnosis Safe
/// `execTransaction`) that `GET /fees` was never built to price, not a
/// privacy-pool shield flow.
pub fn relay_metalex(relay: &mut RelayShared, body: &[u8]) -> Response {
    let request: MetalexRelayRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("malformed request: {e}")),
    };

    if !is_known_chain(&relay.config, request.chain_id) {
        return error_response(400, "INVALID_CHAIN", "INVALID_CHAIN");
    }

    let to_lower = request.to.to_lowercase();
    let allowed = match metalex_allowed_selectors(&relay.config, &to_lower) {
        Some(allowed) => allowed,
        None => return error_response(400, "INVALID_TARGET", "INVALID_TARGET"),
    };

    let selector_ok = request.data.get(0..10).map(|s| allowed.contains(&s)).unwrap_or(false);
    if !selector_ok {
        return error_response(400, "INVALID_DATA", "INVALID_DATA");
    }

    let tx_hash = match submit(relay, request.chain_id, &to_lower, &request.data) {
        Ok(hash) => hash,
        Err(()) => return error_response(502, "SUBMISSION_FAILED", "SUBMISSION_FAILED"),
    };
    relay.submissions.insert(tx_hash.clone());
    relay.tx_chain.insert(tx_hash.clone(), request.chain_id);
    json_response(200, &serde_json::json!({ "txHash": tx_hash, "tx_hash": tx_hash, "status": "pending" }))
}

/// `GET /status/:txHash[?chainId=<u64>]`: a real `eth_getTransactionReceipt`
/// poll against the resolved chain's RPC when one is configured
/// (never-mined -> `pending`, `status: 0x1` -> `confirmed`, `status: 0x0`
/// -> `failed`), else a local lookup against this process's own
/// submitted-tx set (known -> `confirmed` at the synthetic
/// `blockNumber: 1` every offline submission shares, unknown -> `404`).
/// Chain resolution order (pebble arc-1c5): an explicit `?chainId=`
/// (validated against `is_known_chain`, `400 INVALID_CHAIN` otherwise),
/// else the chain `txHash` was actually submitted on (`tx_chain`), else
/// the hub.
pub fn status(relay: &RelayShared, path: &str, query: &str) -> Response {
    let tx_hash = path.strip_prefix("/status/").unwrap_or("");

    let params = crate::watcher::parse_query(query);
    let chain_id = match params.get("chainId") {
        Some(raw) => match raw.parse::<u64>() {
            Ok(requested) if is_known_chain(&relay.config, requested) => requested,
            _ => return error_response(400, "unsupported chainId", "INVALID_CHAIN"),
        },
        None => relay.tx_chain.get(tx_hash).copied().unwrap_or(relay.config.chain_id),
    };

    if let Some(evm) = relay.evm_by_chain.get(&chain_id) {
        return status_onchain(evm, tx_hash);
    }

    if relay.submissions.contains(tx_hash) {
        json_response(200, &serde_json::json!({ "status": "confirmed", "blockNumber": 1, "txHash": tx_hash }))
    } else {
        error_response(404, "unknown txHash", "NOT_FOUND")
    }
}

fn status_onchain(evm: &EvmBroadcast, tx_hash: &str) -> Response {
    let hash: B256 = match tx_hash.parse() {
        Ok(h) => h,
        Err(_) => return error_response(404, "unknown txHash", "NOT_FOUND"),
    };
    match evm.client.get_transaction_receipt_status(hash) {
        Ok(None) => json_response(200, &serde_json::json!({ "status": "pending", "txHash": tx_hash })),
        Ok(Some(r)) if r.confirmed => {
            json_response(200, &serde_json::json!({ "status": "confirmed", "blockNumber": r.block_number, "txHash": tx_hash }))
        }
        Ok(Some(r)) => json_response(
            200,
            &serde_json::json!({
                "status": "failed",
                "blockNumber": r.block_number,
                "error": "Transaction reverted",
                "txHash": tx_hash,
            }),
        ),
        Err(_) => error_response(502, "status lookup failed", "STATUS_UNAVAILABLE"),
    }
}

/// `0x` + exactly 64 hex characters — a real `bytes32` CCTP messageHash,
/// never a shorter/longer/non-hex lookalike.
fn is_valid_message_hash(s: &str) -> bool {
    match s.strip_prefix("0x") {
        Some(rest) => rest.len() == 64 && rest.bytes().all(|b| b.is_ascii_hexdigit()),
        None => false,
    }
}

/// `GET /cctp-status/:messageHash` (mirrors `armada-interface`'s
/// `src/lib/relayer.ts::fetchCctpDeliveryStatus`): a valid, not-yet-seen
/// `messageHash` answers `200 {"status": "pending"}` — the honest "we
/// have not observed a terminal outcome" default, never a `404` (this
/// route's own `relayer_disabled` 404 in `server.rs` is the ONLY `404`
/// this endpoint produces) and never an invented `delivered`/`failed`.
pub fn cctp_status(relay: &RelayShared, path: &str) -> Response {
    let message_hash = path.strip_prefix("/cctp-status/").unwrap_or("");
    if !is_valid_message_hash(message_hash) {
        return error_response(400, "INVALID_DATA", "INVALID_DATA");
    }

    match relay.cctp_status.get(message_hash) {
        None => json_response(200, &serde_json::json!({ "status": "pending" })),
        Some(CctpDeliveryState::Delivered { dest_tx_hash, amount, fee_executed }) => json_response(
            200,
            &serde_json::json!({
                "status": "delivered",
                "destTxHash": dest_tx_hash,
                "amount": amount,
                "feeExecuted": fee_executed,
            }),
        ),
        Some(CctpDeliveryState::Failed { error }) => {
            json_response(200, &serde_json::json!({ "status": "failed", "error": error }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_request_json(cache_id: &str, declared_value: &str) -> String {
        serde_json::json!({
            "chain_id": CHAIN_ID,
            "to": POOL,
            "data": TRANSACT_SELECTOR,
            "cache_id": cache_id,
            "declared_value": declared_value,
        })
        .to_string()
    }

    fn seed_quote(relay: &mut RelayShared) -> String {
        let issued_at_ms = now_ms();
        let cache_id = "fee-test-0".to_string();
        relay.current =
            Some(FeeQuote { cache_id: cache_id.clone(), expires_at_ms: issued_at_ms + FEE_TTL_MS, issued_at_ms });
        cache_id
    }

    /// The single-threaded HTTP server can never exhibit genuine
    /// concurrent contention over live HTTP (every request runs to
    /// completion before the next connection is even accepted), so
    /// `RELAYER_BUSY` (AC-012 step 6) is proven here as a whitebox unit
    /// test instead: construct `RelayShared { busy: true, .. }` directly,
    /// assert the pipeline short-circuits with `RELAYER_BUSY` without
    /// touching the lock, then prove an ordinary call afterward still
    /// succeeds and leaves `busy` reset to `false` (no leaked lock).
    #[test]
    fn relayer_busy_short_circuits_and_a_later_call_still_succeeds_with_the_lock_reset() {
        let mut relay = RelayShared { busy: true, ..Default::default() };
        let cache_id = seed_quote(&mut relay);
        let body = valid_request_json(&cache_id, "5000");

        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 503);
        assert!(resp.body.contains("RELAYER_BUSY"));
        assert!(relay.busy, "busy must remain true: step 6 never flips it off on the busy path itself");

        relay.busy = false;
        let ok = super::relay(&mut relay, body.as_bytes());
        assert_eq!(ok.status, 200);
        assert!(!relay.busy, "busy must be reset to false after a successful submit");
    }

    #[test]
    fn step1_invalid_chain() {
        let mut relay = RelayShared::default();
        let body = serde_json::json!({"chain_id": 1, "to": POOL, "data": TRANSACT_SELECTOR, "cache_id": "x", "declared_value": "5000"}).to_string();
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 400);
        assert!(resp.body.contains("INVALID_CHAIN"));
    }

    #[test]
    fn step2_invalid_target() {
        let mut relay = RelayShared::default();
        let body = serde_json::json!({"chain_id": CHAIN_ID, "to": "0x00000000000000000000000000000000000099", "data": TRANSACT_SELECTOR, "cache_id": "x", "declared_value": "5000"}).to_string();
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 400);
        assert!(resp.body.contains("INVALID_TARGET"));
    }

    #[test]
    fn step3_fee_expired_unknown_cache_id() {
        let mut relay = RelayShared::default();
        let body = valid_request_json("unknown-cache-id", "5000");
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 402);
        assert!(resp.body.contains("FEE_EXPIRED"));
    }

    #[test]
    fn step3_fee_expired_past_grace_window() {
        let mut relay = RelayShared::default();
        let issued_at_ms = now_ms() - FEE_TTL_MS * 10;
        let cache_id = "fee-old".to_string();
        relay.current =
            Some(FeeQuote { cache_id: cache_id.clone(), expires_at_ms: issued_at_ms + FEE_TTL_MS, issued_at_ms });
        let body = valid_request_json(&cache_id, "5000");
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 402);
        assert!(resp.body.contains("FEE_EXPIRED"));
    }

    #[test]
    fn step4_invalid_data_selector() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let body = serde_json::json!({"chain_id": CHAIN_ID, "to": POOL, "data": "0xdeadbeef", "cache_id": cache_id, "declared_value": "5000"}).to_string();
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 400);
        assert!(resp.body.contains("INVALID_DATA"));
    }

    /// CRITICAL (pebble arc-28e): `armada-interface` never sends
    /// `declared_value`/`declaredValue` — an OMITTED field now satisfies
    /// the quoted fee (200), the inverse of this test's pre-arc-28e name
    /// and assertion.
    #[test]
    fn step5_omitted_declared_value_satisfies_the_quoted_fee() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let body = serde_json::json!({"chain_id": CHAIN_ID, "to": POOL, "data": TRANSACT_SELECTOR, "cache_id": cache_id}).to_string();
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 200);
        let parsed: serde_json::Value = serde_json::from_str(&resp.body).expect("valid json");
        assert_eq!(parsed["status"], "pending");
        assert!(parsed["declared_value"].is_null());
    }

    #[test]
    fn step5_fee_insufficient_declared_value_non_numeric() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let body = valid_request_json(&cache_id, "not-a-number");
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 402);
        assert!(resp.body.contains("FEE_INSUFFICIENT"));
        assert!(resp.body.contains("FEE_TOO_LOW"));
    }

    #[test]
    fn step5_fee_insufficient_declared_value_below_advertised_fee() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let body = valid_request_json(&cache_id, "1");
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 402);
        assert!(resp.body.contains("FEE_INSUFFICIENT"));
        assert!(resp.body.contains("FEE_TOO_LOW"));
    }

    #[test]
    fn step8_duplicate_tx() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let body = valid_request_json(&cache_id, "5000");
        let first = super::relay(&mut relay, body.as_bytes());
        assert_eq!(first.status, 200);
        let second = super::relay(&mut relay, body.as_bytes());
        assert_eq!(second.status, 409);
        assert!(second.body.contains("DUPLICATE_TX"));
        assert!(second.body.contains("prior_tx_hash"));
    }

    /// A resubmission carrying the SAME `idempotencyKey` (and the same
    /// calldata, exactly a client retry) replays the ORIGINAL txHash with
    /// `200`, never the `409 DUPLICATE_TX` a different-idempotencyKey
    /// resubmission of the same calldata gets (`step8_duplicate_tx`
    /// above).
    #[test]
    fn idempotency_key_replay_returns_the_original_tx_hash() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let body = serde_json::json!({
            "chainId": CHAIN_ID,
            "to": POOL,
            "data": TRANSACT_SELECTOR,
            "feesCacheId": cache_id,
            "idempotencyKey": "key-1",
        })
        .to_string();
        let first = super::relay(&mut relay, body.as_bytes());
        assert_eq!(first.status, 200);
        let first_json: serde_json::Value = serde_json::from_str(&first.body).expect("valid json");

        let replay = super::relay(&mut relay, body.as_bytes());
        assert_eq!(replay.status, 200);
        let replay_json: serde_json::Value = serde_json::from_str(&replay.body).expect("valid json");
        assert_eq!(replay_json["txHash"], first_json["txHash"]);
        assert_eq!(replay_json["tx_hash"], first_json["tx_hash"]);
    }

    /// `GET /fees` must carry both the camelCase fields `armada-interface`
    /// reads and the legacy snake_case fields existing `armada-client`
    /// integrations read, off the SAME response, every tier non-zero.
    #[test]
    fn fees_response_carries_both_camel_and_snake_case_fields() {
        let mut relay = RelayShared::default();
        let resp = super::fees(&mut relay, "");
        assert_eq!(resp.status, 200);
        let parsed: serde_json::Value = serde_json::from_str(&resp.body).expect("valid json");
        assert!(parsed["cacheId"].as_str().is_some());
        assert!(parsed["cache_id"].as_str().is_some());
        assert_eq!(parsed["chainId"], CHAIN_ID);
        assert_eq!(parsed["chain_id"], CHAIN_ID);
        assert!(parsed["broadcasterShieldedAddress"].as_str().is_some());
        assert_ne!(parsed["fees"]["crossContract"], "0");
        assert_ne!(parsed["fees"]["shield"], "0");
        assert_ne!(parsed["fees"]["shieldXchain"], "0");
        assert_ne!(parsed["fees"]["crossChainShield"], "0");
        assert_ne!(parsed["fees"]["crossChainUnshield"], "0");
    }

    #[test]
    fn fees_rejects_a_mismatched_chain_id_query_param() {
        let mut relay = RelayShared::default();
        let resp = super::fees(&mut relay, "chainId=999");
        assert_eq!(resp.status, 400);
        assert!(resp.body.contains("INVALID_CHAIN"));
    }

    #[test]
    fn fees_accepts_a_configured_client_chain_id_and_reflects_it_back() {
        let mut relay = RelayShared::default();
        relay.configure(RelayConfig {
            client_chains: vec![ClientChainConfig {
                chain_id: 31338,
                rpc_url: "http://127.0.0.1:1".to_string(),
                pool: "0x00000000000000000000000000000000000021".to_string(),
                gasless_wrapper_client: "0x00000000000000000000000000000000000022".to_string(),
            }],
            ..RelayConfig::default()
        });
        let resp = super::fees(&mut relay, "chainId=31338");
        assert_eq!(resp.status, 200);
        let parsed: serde_json::Value = serde_json::from_str(&resp.body).expect("valid json");
        assert_eq!(parsed["chainId"], 31338);
        assert_eq!(parsed["chain_id"], 31338);
    }

    #[test]
    fn hub_gasless_shield_and_yield_adapter_selectors_are_accepted_when_configured() {
        let gasless_wrapper = "0x0000000000000000000000000000000000000031".to_string();
        let yield_adapter = "0x0000000000000000000000000000000000000032".to_string();
        let mut relay = RelayShared::default();
        relay.configure(RelayConfig {
            gasless_wrapper: Some(gasless_wrapper.clone()),
            yield_adapter: Some(yield_adapter.clone()),
            ..RelayConfig::default()
        });

        let cache_id = seed_quote(&mut relay);
        let gasless_body = serde_json::json!({
            "chainId": CHAIN_ID, "to": gasless_wrapper, "data": "0x6e53fbcb", "feesCacheId": cache_id,
        })
        .to_string();
        let gasless_resp = super::relay(&mut relay, gasless_body.as_bytes());
        assert_eq!(gasless_resp.status, 200, "{}", gasless_resp.body);

        let cache_id = seed_quote(&mut relay);
        let lend_body = serde_json::json!({
            "chainId": CHAIN_ID, "to": yield_adapter, "data": "0x11dd9dcf", "feesCacheId": cache_id,
        })
        .to_string();
        let lend_resp = super::relay(&mut relay, lend_body.as_bytes());
        assert_eq!(lend_resp.status, 200, "{}", lend_resp.body);

        let cache_id = seed_quote(&mut relay);
        let redeem_body = serde_json::json!({
            "chainId": CHAIN_ID, "to": yield_adapter, "data": "0x4ad454fa", "feesCacheId": cache_id,
        })
        .to_string();
        let redeem_resp = super::relay(&mut relay, redeem_body.as_bytes());
        assert_eq!(redeem_resp.status, 200, "{}", redeem_resp.body);

        // Strict pairing: gaslessShield's selector is INVALID_DATA on the
        // yield adapter target, never silently accepted there.
        let cache_id = seed_quote(&mut relay);
        let mismatch_body = serde_json::json!({
            "chainId": CHAIN_ID, "to": yield_adapter, "data": "0x6e53fbcb", "feesCacheId": cache_id,
        })
        .to_string();
        let mismatch_resp = super::relay(&mut relay, mismatch_body.as_bytes());
        assert_eq!(mismatch_resp.status, 400);
        assert!(mismatch_resp.body.contains("INVALID_DATA"));
    }

    #[test]
    fn client_chain_pool_and_gasless_wrapper_client_selectors_are_accepted() {
        let client_pool = "0x0000000000000000000000000000000000000041".to_string();
        let client_gasless = "0x0000000000000000000000000000000000000042".to_string();
        let mut relay = RelayShared::default();
        relay.configure(RelayConfig {
            client_chains: vec![ClientChainConfig {
                chain_id: 31338,
                rpc_url: "http://127.0.0.1:1".to_string(),
                pool: client_pool.clone(),
                gasless_wrapper_client: client_gasless.clone(),
            }],
            ..RelayConfig::default()
        });

        let cache_id = seed_quote(&mut relay);
        let transact_body = serde_json::json!({
            "chainId": 31338, "to": client_pool, "data": TRANSACT_SELECTOR, "feesCacheId": cache_id,
        })
        .to_string();
        let transact_resp = super::relay(&mut relay, transact_body.as_bytes());
        assert_eq!(transact_resp.status, 200, "{}", transact_resp.body);

        let cache_id = seed_quote(&mut relay);
        let cross_chain_body = serde_json::json!({
            "chainId": 31338, "to": client_gasless, "data": "0xd34e1968", "feesCacheId": cache_id,
        })
        .to_string();
        let cross_chain_resp = super::relay(&mut relay, cross_chain_body.as_bytes());
        assert_eq!(cross_chain_resp.status, 200, "{}", cross_chain_resp.body);

        // An unconfigured chain id is INVALID_CHAIN, never silently
        // routed to the hub or another client chain.
        let cache_id = seed_quote(&mut relay);
        let unknown_chain_body = serde_json::json!({
            "chainId": 999, "to": client_pool, "data": TRANSACT_SELECTOR, "feesCacheId": cache_id,
        })
        .to_string();
        let unknown_chain_resp = super::relay(&mut relay, unknown_chain_body.as_bytes());
        assert_eq!(unknown_chain_resp.status, 400);
        assert!(unknown_chain_resp.body.contains("INVALID_CHAIN"));
    }

    #[test]
    fn full_success_path_then_status_lookup() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let body = valid_request_json(&cache_id, "5000");
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 200);
        let parsed: serde_json::Value = serde_json::from_str(&resp.body).expect("valid json");
        let tx_hash = parsed["tx_hash"].as_str().expect("tx_hash present").to_string();
        assert_eq!(parsed["status"], "pending");

        // Offline (no RPC configured for this chain): a known submission
        // reports `confirmed` immediately — this daemon never tracked a
        // separate "still pending" state for its own synthetic tx
        // hashes.
        let status_resp = super::status(&relay, &format!("/status/{tx_hash}"), "");
        assert_eq!(status_resp.status, 200);
        assert!(status_resp.body.contains("confirmed"));

        let unknown_resp = super::status(&relay, "/status/0xdoesnotexist", "");
        assert_eq!(unknown_resp.status, 404);
        assert!(unknown_resp.body.contains("NOT_FOUND"));
    }

    #[test]
    fn cctp_status_rejects_malformed_message_hash_and_defaults_unknown_to_pending() {
        let relay = RelayShared::default();
        let bad = super::cctp_status(&relay, "/cctp-status/not-a-hash");
        assert_eq!(bad.status, 400);
        assert!(bad.body.contains("INVALID_DATA"));

        let valid_hash = format!("0x{}", "ab".repeat(32));
        let unknown = super::cctp_status(&relay, &format!("/cctp-status/{valid_hash}"));
        assert_eq!(unknown.status, 200);
        let parsed: serde_json::Value = serde_json::from_str(&unknown.body).expect("valid json");
        assert_eq!(parsed["status"], "pending");
    }

    #[test]
    fn cctp_status_reports_a_recorded_delivered_or_failed_outcome() {
        let mut relay = RelayShared::default();
        let delivered_hash = format!("0x{}", "cd".repeat(32));
        relay.record_cctp_delivery(
            &delivered_hash,
            CctpDeliveryState::Delivered {
                dest_tx_hash: "0x1111111111111111111111111111111111111111111111111111111111111111".to_string(),
                amount: "1000000".to_string(),
                fee_executed: "100".to_string(),
            },
        );
        let delivered = super::cctp_status(&relay, &format!("/cctp-status/{delivered_hash}"));
        assert_eq!(delivered.status, 200);
        let parsed: serde_json::Value = serde_json::from_str(&delivered.body).expect("valid json");
        assert_eq!(parsed["status"], "delivered");
        assert_eq!(parsed["amount"], "1000000");
        assert_eq!(parsed["feeExecuted"], "100");
        assert!(parsed["destTxHash"].as_str().is_some());

        let failed_hash = format!("0x{}", "ef".repeat(32));
        relay.record_cctp_delivery(&failed_hash, CctpDeliveryState::Failed { error: "attestation timed out".to_string() });
        let failed = super::cctp_status(&relay, &format!("/cctp-status/{failed_hash}"));
        assert_eq!(failed.status, 200);
        let parsed: serde_json::Value = serde_json::from_str(&failed.body).expect("valid json");
        assert_eq!(parsed["status"], "failed");
        assert_eq!(parsed["error"], "attestation timed out");
    }

    #[test]
    fn metalex_relay_accepts_every_canonical_selector_on_the_default_target() {
        let mut relay = RelayShared::default();
        for selector in METALEX_SELECTORS {
            let body = serde_json::json!({
                "chainId": CHAIN_ID,
                "to": DEFAULT_METALEX_TARGET,
                "data": selector,
            })
            .to_string();
            let resp = super::relay_metalex(&mut relay, body.as_bytes());
            assert_eq!(resp.status, 200, "{selector}: {}", resp.body);
        }
    }

    #[test]
    fn metalex_relay_rejects_an_unlisted_target_with_400_invalid_target() {
        let mut relay = RelayShared::default();
        let body = serde_json::json!({
            "chainId": CHAIN_ID,
            "to": "0x0000000000000000000000000000000000000099",
            "data": METALEX_LEXSCROW_EXECUTE_SELECTOR,
        })
        .to_string();
        let resp = super::relay_metalex(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 400);
        assert!(resp.body.contains("INVALID_TARGET"));
    }

    #[test]
    fn metalex_relay_rejects_an_unknown_selector_with_400_invalid_data() {
        let mut relay = RelayShared::default();
        let body = serde_json::json!({
            "chainId": CHAIN_ID,
            "to": DEFAULT_METALEX_TARGET,
            "data": "0xdeadbeef",
        })
        .to_string();
        let resp = super::relay_metalex(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 400);
        assert!(resp.body.contains("INVALID_DATA"));
    }

    #[test]
    fn metalex_relay_rejects_an_unconfigured_chain_id() {
        let mut relay = RelayShared::default();
        let body = serde_json::json!({
            "chainId": 999,
            "to": DEFAULT_METALEX_TARGET,
            "data": METALEX_LEXSCROW_EXECUTE_SELECTOR,
        })
        .to_string();
        let resp = super::relay_metalex(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 400);
        assert!(resp.body.contains("INVALID_CHAIN"));
    }

    /// A configured `--metalex-target` list REPLACES the default target
    /// (requirement 1's "defaulting when empty" applies only when
    /// `--metalex-target` is never given) — once any target is
    /// configured, `DEFAULT_METALEX_TARGET` is no longer allowed unless
    /// it was itself among the configured targets.
    #[test]
    fn metalex_relay_honors_a_configured_custom_metalex_target() {
        let custom_target = "0x0000000000000000000000000000000000000051".to_string();
        let mut relay = RelayShared::default();
        relay.configure(RelayConfig { metalex_targets: vec![custom_target.clone()], ..RelayConfig::default() });

        let default_body = serde_json::json!({
            "chainId": CHAIN_ID, "to": DEFAULT_METALEX_TARGET, "data": METALEX_LEXSCROW_EXECUTE_SELECTOR,
        })
        .to_string();
        let default_resp = super::relay_metalex(&mut relay, default_body.as_bytes());
        assert_eq!(default_resp.status, 400);
        assert!(default_resp.body.contains("INVALID_TARGET"));

        let custom_body = serde_json::json!({
            "chainId": CHAIN_ID, "to": custom_target, "data": METALEX_LEXSCROW_EXECUTE_SELECTOR,
        })
        .to_string();
        let custom_resp = super::relay_metalex(&mut relay, custom_body.as_bytes());
        assert_eq!(custom_resp.status, 200, "{}", custom_resp.body);
    }

    /// `relay_metalex` reuses `submit`'s exact tx-hash/`tx_chain` bookkeeping
    /// (requirement 3's "reusing `RelayShared::evm_by_chain`"), so
    /// `GET /status/:txHash` resolves a MetaLeX submission exactly like
    /// any standard `/relay` one.
    #[test]
    fn metalex_relay_tx_hash_resolves_through_status() {
        let mut relay = RelayShared::default();
        let body = serde_json::json!({
            "chainId": CHAIN_ID, "to": DEFAULT_METALEX_TARGET, "data": METALEX_GNOSIS_SAFE_EXEC_TRANSACTION_SELECTOR,
        })
        .to_string();
        let resp = super::relay_metalex(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 200);
        let parsed: serde_json::Value = serde_json::from_str(&resp.body).expect("valid json");
        let tx_hash = parsed["txHash"].as_str().expect("txHash present").to_string();

        let status_resp = super::status(&relay, &format!("/status/{tx_hash}"), "");
        assert_eq!(status_resp.status, 200);
        assert!(status_resp.body.contains("confirmed"));
    }
}
