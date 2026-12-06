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
//! shares `submit_now` (steps 6/7/9) with `/relay`, so
//! `GET /status/:txHash` resolves a MetaLeX submission exactly like any
//! other.
//!
//! Pebble arc-ccc hardened this module further, closing AC-003/AC-012
//! gaps a live EVM relayer cannot ship with:
//! - `RelayConfig`/`ClientChainConfig` hold `armada_crypto::Address`
//!   (never a `String` re-parsed per request) and every selector is a
//!   `[u8; 4]` byte array, compared against a `data: Vec<u8>` decoded ONCE
//!   at the HTTP edge (`RelayRequest`'s `deserialize_with`s) — a
//!   mixed-case selector or target is handled identically to a lowercase
//!   one, never a second `.get(0..10)`/`.to_lowercase()` string check.
//! - Step 5 decodes the REAL calldata for every selector and verifies
//!   it — pebble arc-7da deleted the `declaredValue`/`declared_value`
//!   bypass this bullet used to describe: an EXPLICIT value no longer
//!   substitutes for the real check on ANY selector (it is accepted on
//!   the wire for `armada-client` compatibility and echoed back in the
//!   response, nothing more). `transact`/`depositFromNote` verify the
//!   embedded USDC `publicOutputs` fee output (`verify_calldata_fee`);
//!   `gaslessShield`/`gaslessCrossChainShield` verify a `ShieldIntent`
//!   fee-shield note against `poseidon2(relayer_mpk, feeShieldRandom)`
//!   (`verify_gasless_fee_note`); every remaining selector structurally
//!   decodes the upstream v2 `Transaction[]` shape and checks
//!   `boundParams.chainID` plus non-empty `nullifiers`/`commitments`/
//!   `commitmentCiphertext` (`verify_v2_calldata`) — fail-closed on a
//!   decode error, a 4-byte stub, or a mismatched/insufficient fee,
//!   never an automatic pass.
//! - `RelayShared::quotes` is `HashMap<u64, QuoteRing>`: quoting one
//!   chain's fees never evicts another chain's one-deep retention.
//! - `ChainBroadcast::submit_lock` is a per-chain `Mutex<()>` (never a
//!   single `busy: bool`): two DIFFERENT chains submit concurrently
//!   without contention, and `lib.rs::run`'s own `relay_live` releases the
//!   `AppState` mutex entirely before acquiring it / calling the real
//!   `eth_estimateGas`/`eth_sendTransaction` — see `relay_live`'s own doc
//!   comment.
//! - `submit_now` calls a real `eth_estimateGas` (step 7) BEFORE ever
//!   broadcasting, failing closed (`GAS_ESTIMATION_FAILED`) on calldata
//!   that would revert — never a deterministic stand-in.
//! - `prepare_relay`/`relay_metalex`/`status` never fabricate a result
//!   when no live chain is wired: a `chain_id` that is configured
//!   (`is_known_chain`) but has no entry in `evm_by_chain` (no real
//!   `--evm-rpc-url`/`--client-chain` RPC for it) is a `503
//!   RELAYER_UNAVAILABLE`, not a synthetic tx hash or a synthetic
//!   `confirmed` receipt. Pebble arc-994 deleted the zero-padded
//!   synthetic-counter tx-hash fallback and the CLI opt-in flag
//!   that used to gate it (`lib.rs::parse_args`) — `--enable-relayer`
//!   now unconditionally requires `--evm-rpc-url` at CLI startup. This
//!   crate's own whitebox unit tests below exercise every step-0-through-5
//!   validation gate without a live chain (those steps never touch
//!   `evm_by_chain`); the final real-broadcast/real-status claims are
//!   proved against a genuine `anvil` chain by `tests/relayer_cbc_anvil.rs`
//!   instead, never by a synthetic stand-in.
//!
//! `RelayShared` is a plain field on `AppState`, no outer lock of its
//! own: `lib.rs::run`'s accept loop still holds the single shared
//! `Arc<Mutex<AppState>>` for most routes (`server::handle`'s existing,
//! unchanged concurrency model), briefly, for in-memory dispatch — see
//! that module's own doc comment. `relay_live` below is the one
//! exception: the ONLY path that needs the AppState mutex released around
//! a blocking JSON-RPC round trip.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use armada_crypto::{Address, B256, U256};
use serde::Deserialize;

use crate::http::Response;
use crate::hub_custodian_rpc::HubCustodianRpcClient;
use crate::poseidon;
use crate::transact_abi;

/// Default chain id / target allowlist — `pub(crate)` so `lib.rs::run` can
/// fall back to them when `--chain-id`/`--pool`/`--adjudicator` are
/// absent, and so every embedded unit test below keeps using the exact
/// values it always has (`RelayConfig::default()` is built from these).
pub(crate) const CHAIN_ID: u64 = 31337;
pub(crate) const POOL: &str = "0x0000000000000000000000000000000000000001";
pub(crate) const ADJUDICATOR: &str = "0x0000000000000000000000000000000000000003";
pub(crate) const DEFAULT_BROADCASTER_ADDRESS: &str = "0x000000000000000000000000000000000000000b";
/// Pebble arc-ccc: the USDC fee token address `verify_calldata_fee`
/// matches a decoded `publicOutputs[].token.tokenAddress` against — ground
/// truth: `scripts/fixtures/fixturenet.manifest.json`'s own `armada.usdc`.
pub(crate) const DEFAULT_USDC_ADDRESS: &str = "0x0000000000000000000000000000000000000002";
/// Pebble arc-ccc: the relayer's own npk identity `verify_calldata_fee`
/// matches a decoded `publicOutputs[].npk` against — a `bytes32`, never
/// reused/padded from the 20-byte `DEFAULT_BROADCASTER_ADDRESS` (a
/// different wire type entirely; see this module's doc comment on "parse,
/// don't validate").
const DEFAULT_RELAYER_NPK_BYTES: [u8; 32] = [0x0d; 32];
/// Pebble arc-7da: the relayer's own master public key —
/// `verify_gasless_fee_note` derives `expected_npk =
/// poseidon2(relayer_mpk, feeShieldRandom)` from this and the caller's
/// one-time randomness, never reused/padded from `relayer_npk` (a
/// DIFFERENT identity: `relayer_npk` is the fixed npk a
/// `transact`/`depositFromNote` fee output must match; `relayer_mpk`
/// derives a FRESH npk per gasless-shield request).
const DEFAULT_RELAYER_MPK_BYTES: [u8; 32] = [0x0e; 32];

#[cfg(test)]
const TRANSACT_SELECTOR: &str = "0x407ae1b2";
/// Upstream `@armada/sdk` (`armada-poc` `origin/main`) 7-field `BoundParams`
/// `PrivacyPool.transact` and `PrivacyPool.atomicCrossChainUnshield` selectors.
#[cfg(test)]
const TRANSACT_V2_SELECTOR: &str = "0xd8ae136a";
#[cfg(test)]
const ATOMIC_XCHAIN_UNSHIELD_SELECTOR: &str = "0x2bcba06a";
#[cfg(test)]
const SHIELD_SELECTOR: &str = "0xcd6a3d7f";
#[cfg(test)]
const CROSS_CHAIN_SHIELD_SELECTOR: &str = "0x14c8fff7";
#[cfg(test)]
const CROSS_CHAIN_SHIELD_WITH_FEE_SELECTOR: &str = "0xd001da95";
#[cfg(test)]
const DEPOSIT_FROM_NOTE_SELECTOR: &str = "0x10a87540";
/// `GaslessShieldWrapper.gaslessShield` (hub) — only legal on
/// `RelayConfig::gasless_wrapper` when configured.
#[cfg(test)]
const GASLESS_SHIELD_SELECTOR: &str = "0x6e53fbcb";
/// `ArmadaYieldAdapter.lendAndShield`/`redeemAndShield` (hub) — only legal
/// on `RelayConfig::yield_adapter` when configured (fork + upstream `@armada/sdk`).
#[cfg(test)]
const LEND_AND_SHIELD_SELECTOR: &str = "0x11dd9dcf";
#[cfg(test)]
const LEND_AND_SHIELD_V2_SELECTOR: &str = "0xf2987ad1";
#[cfg(test)]
const REDEEM_AND_SHIELD_SELECTOR: &str = "0x4ad454fa";
#[cfg(test)]
const REDEEM_AND_SHIELD_V2_SELECTOR: &str = "0x7e220759";
/// `GaslessShieldWrapperClient.gaslessCrossChainShield` — only legal on a
/// configured `ClientChainConfig::gasless_wrapper_client`.
#[cfg(test)]
const GASLESS_CROSS_CHAIN_SHIELD_SELECTOR: &str = "0xd34e1968";

/// `[u8; 4]` byte-array forms of the ten hex selector constants above,
/// used by `allowed_selectors`'s byte comparison (never a `.get(0..10)`
/// string slice) — `transact`/`depositFromNote` reuse `crate::transact_abi`'s
/// own artifact-verified constants rather than a second independently
/// typed copy of the same two selectors.
use transact_abi::{DEPOSIT_FROM_NOTE_SELECTOR as DEPOSIT_FROM_NOTE_SELECTOR_BYTES, TRANSACT_SELECTOR as TRANSACT_SELECTOR_BYTES};
const TRANSACT_V2_SELECTOR_BYTES: [u8; 4] = [0xd8, 0xae, 0x13, 0x6a];
const ATOMIC_XCHAIN_UNSHIELD_SELECTOR_BYTES: [u8; 4] = [0x2b, 0xcb, 0xa0, 0x6a];
const SHIELD_SELECTOR_BYTES: [u8; 4] = [0xcd, 0x6a, 0x3d, 0x7f];
const CROSS_CHAIN_SHIELD_SELECTOR_BYTES: [u8; 4] = [0x14, 0xc8, 0xff, 0xf7];
const CROSS_CHAIN_SHIELD_WITH_FEE_SELECTOR_BYTES: [u8; 4] = [0xd0, 0x01, 0xda, 0x95];
const GASLESS_SHIELD_SELECTOR_BYTES: [u8; 4] = [0x6e, 0x53, 0xfb, 0xcb];
const LEND_AND_SHIELD_SELECTOR_BYTES: [u8; 4] = [0x11, 0xdd, 0x9d, 0xcf];
const LEND_AND_SHIELD_V2_SELECTOR_BYTES: [u8; 4] = [0xf2, 0x98, 0x7a, 0xd1];
const REDEEM_AND_SHIELD_SELECTOR_BYTES: [u8; 4] = [0x4a, 0xd4, 0x54, 0xfa];
const REDEEM_AND_SHIELD_V2_SELECTOR_BYTES: [u8; 4] = [0x7e, 0x22, 0x07, 0x59];
const GASLESS_CROSS_CHAIN_SHIELD_SELECTOR_BYTES: [u8; 4] = [0xd3, 0x4e, 0x19, 0x68];

/// Pebble arc-551's 6 canonical MetaLeX 4-byte selectors, each the real
/// Solidity function selector (`keccak256(signature)[0..4]`, confirmed
/// via `cast sig`) of the named function on its real deployed contract:
///
/// - `CyberAgreementRegistry.signContractFor(address,bytes32,string[],bytes,bool,string)`
///   — ground truth: `MetaLex-Tech/cybercorps-contracts` `develop`
///   branch, `src/CyberAgreementRegistry.sol` (the same contract
///   `crates/armada-crypto/src/metalex_eip712.rs` pins its
///   `DOMAIN_SEPARATOR`/`SIGNATUREDATA_TYPEHASH` ground truth against).
#[cfg(test)]
const METALEX_SIGN_CONTRACT_FOR_SELECTOR: &str = "0xb080df3a";
/// `CyberAgreementRegistry.voidContractFor(bytes32,address,bytes)` — same
/// source as `METALEX_SIGN_CONTRACT_FOR_SELECTOR`.
#[cfg(test)]
const METALEX_VOID_CONTRACT_FOR_SELECTOR: &str = "0x59074800";
/// `LeXscroW.execute()` — ground truth: `MetaLex-Tech/LeXscroW` `main`
/// branch, `src/TokenLexscrow.sol` (identical across every LeXscroW
/// variant, since `execute()` takes no arguments); given verbatim in the
/// pebble statement, reconfirmed here via `cast sig "execute()"`.
#[cfg(test)]
const METALEX_LEXSCROW_EXECUTE_SELECTOR: &str = "0x61461954";
/// `LeXscroW.depositTokensWithPermit(address,uint256,uint256,uint8,bytes32,bytes32)`
/// — same source as `METALEX_LEXSCROW_EXECUTE_SELECTOR`.
#[cfg(test)]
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
#[cfg(test)]
const METALEX_RICARDIAN_TRIPLER_ADOPT_SELECTOR: &str = "0xfe995b7e";
/// Gnosis Safe `execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)`
/// — ground truth: `safe-global/safe-contracts` `v1.3.0`; given verbatim
/// in the pebble statement, reconfirmed here via `cast sig`.
#[cfg(test)]
const METALEX_GNOSIS_SAFE_EXEC_TRANSACTION_SELECTOR: &str = "0x6a761202";

/// The exact 6 canonical MetaLeX selectors (requirement 3) — every
/// configured `--metalex-target` shares this SAME set. Unlike the
/// standard `/relay` route's `allowed_selectors` (which resolves a
/// DIFFERENT selector set per target), `/relay/metalex` has only one
/// target kind to resolve: "is `to` one of the configured MetaLeX
/// targets," so there is no per-target split to make here.
const METALEX_SELECTORS: &[[u8; 4]] = &[
    [0xb0, 0x80, 0xdf, 0x3a], // METALEX_SIGN_CONTRACT_FOR_SELECTOR
    [0x59, 0x07, 0x48, 0x00], // METALEX_VOID_CONTRACT_FOR_SELECTOR
    [0x61, 0x46, 0x19, 0x54], // METALEX_LEXSCROW_EXECUTE_SELECTOR
    [0x03, 0x26, 0x39, 0x5d], // METALEX_LEXSCROW_DEPOSIT_TOKENS_WITH_PERMIT_SELECTOR
    [0xfe, 0x99, 0x5b, 0x7e], // METALEX_RICARDIAN_TRIPLER_ADOPT_SELECTOR
    [0x6a, 0x76, 0x12, 0x02], // METALEX_GNOSIS_SAFE_EXEC_TRANSACTION_SELECTOR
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

#[cfg(test)]
fn addr_lower(a: Address) -> String {
    format!("{a:#x}")
}

fn parse_default_address(s: &str) -> Address {
    s.parse().unwrap_or_else(|e| panic!("hardcoded default address '{s}' must parse: {e}"))
}

/// One configured client chain's armada-interface target set (pebble
/// arc-1c5): `--client-chain "<chainId>=<rpcUrl>|<poolAddr>|<gaslessWrapperClientAddr>"`.
/// `rpc_url` is consumed exactly once, by `lib.rs::run`, to build this
/// chain's own `HubCustodianRpcClient` — it rides along on `RelayConfig`
/// (rather than a second, separately-threaded spec type) so there is only
/// ever one typed shape for "a configured client chain," from CLI parse
/// through to the allowlist this module checks against. `pool`/
/// `gasless_wrapper_client` are parsed into `Address` ONCE, at the CLI
/// boundary (`lib.rs::parse_args`), never re-parsed per request.
#[derive(Clone, Debug)]
pub struct ClientChainConfig {
    pub chain_id: u64,
    pub rpc_url: String,
    pub pool: Address,
    pub gasless_wrapper_client: Address,
}

/// Daemon-wide relayer wire configuration (pebble arc-28e CLI flags
/// `--chain-id`/`--pool`/`--adjudicator`/`--broadcaster-address`, pebble
/// arc-1c5's `--gasless-wrapper`/`--yield-adapter`/`--client-chain`, pebble
/// arc-551's repeatable `--metalex-target`, pebble arc-ccc's
/// `--usdc-address`/`--relayer-npk`). Every target/address field is
/// `armada_crypto::Address`/`B256` — parsed ONCE at the CLI boundary
/// (`lib.rs::parse_args`), never a `String` re-parsed or
/// `.to_lowercase()`-compared per request. `Default` reproduces the
/// historical hardcoded constants exactly (no gasless wrapper, no yield
/// adapter, no client chains, `metalex_targets` defaulted to
/// `DEFAULT_METALEX_TARGET`), so a daemon invoked with none of these
/// flags behaves byte-for-byte like before any of these pebbles.
#[derive(Clone, Debug)]
pub struct RelayConfig {
    pub chain_id: u64,
    pub pool: Address,
    pub adjudicator: Address,
    pub broadcaster_address: String,
    /// Pebble arc-ccc (AC-003/AC-004): the USDC fee token `verify_calldata_fee`
    /// matches a decoded `publicOutputs[].token.tokenAddress` against.
    pub usdc: Address,
    /// Pebble arc-ccc (AC-003/AC-004): the relayer's own npk identity
    /// `verify_calldata_fee` matches a decoded `publicOutputs[].npk`
    /// against — a real `bytes32`, never reused from `broadcaster_address`
    /// (a 20-byte EVM address is a different wire type entirely).
    pub relayer_npk: B256,
    /// Pebble arc-7da (requirement 2): the relayer's own master public
    /// key — `verify_gasless_fee_note` derives `expected_npk =
    /// poseidon2(relayer_mpk, feeShieldRandom)` from this and the
    /// caller's own one-time randomness, never reused from `relayer_npk`
    /// (see `DEFAULT_RELAYER_MPK_BYTES`'s own doc comment).
    pub relayer_mpk: B256,
    pub gasless_wrapper: Option<Address>,
    pub yield_adapter: Option<Address>,
    pub client_chains: Vec<ClientChainConfig>,
    /// Pebble arc-551: repeatable `--metalex-target` allow-list for
    /// `POST /relay/metalex` — never empty once constructed (`Default`
    /// below and `lib.rs::run` both fall back to `[DEFAULT_METALEX_TARGET]`
    /// when no `--metalex-target` was given), so `metalex_allowed_selectors`
    /// never needs to treat "no targets configured" as a THIRD fact
    /// distinct from "target not in the list."
    pub metalex_targets: Vec<Address>,
}

impl Default for RelayConfig {
    fn default() -> Self {
        RelayConfig {
            chain_id: CHAIN_ID,
            pool: parse_default_address(POOL),
            adjudicator: parse_default_address(ADJUDICATOR),
            broadcaster_address: DEFAULT_BROADCASTER_ADDRESS.to_string(),
            usdc: parse_default_address(DEFAULT_USDC_ADDRESS),
            relayer_npk: B256::from(DEFAULT_RELAYER_NPK_BYTES),
            relayer_mpk: B256::from(DEFAULT_RELAYER_MPK_BYTES),
            gasless_wrapper: None,
            yield_adapter: None,
            client_chains: Vec::new(),
            metalex_targets: vec![parse_default_address(DEFAULT_METALEX_TARGET)],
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
/// `None` when `chain_id` is known but `to` matches none of that chain's
/// configured targets (`400 INVALID_TARGET` at the call site). Callers
/// must check `is_known_chain` first: an entirely unconfigured `chain_id`
/// is a different fact (`400 INVALID_CHAIN`), never folded into this
/// function's `None`.
///
/// Strict target-to-selector pairing (requirement 2): `gaslessShield`
/// only on `gasless_wrapper`, `lendAndShield`/`redeemAndShield` only on
/// `yield_adapter`, `gaslessCrossChainShield` only on a client chain's
/// `gasless_wrapper_client` — a selector valid on one target is an
/// `INVALID_DATA` mismatch on every other. `to` is a parsed `Address`
/// (pebble arc-ccc): comparison is exact byte equality, never a
/// `.to_lowercase()` string compare.
fn allowed_selectors(config: &RelayConfig, chain_id: u64, to: Address) -> Option<&'static [[u8; 4]]> {
    if chain_id == config.chain_id {
        if to == config.pool {
            return Some(&[
                TRANSACT_SELECTOR_BYTES,
                TRANSACT_V2_SELECTOR_BYTES,
                ATOMIC_XCHAIN_UNSHIELD_SELECTOR_BYTES,
                SHIELD_SELECTOR_BYTES,
            ]);
        }
        if to == config.adjudicator {
            return Some(&[DEPOSIT_FROM_NOTE_SELECTOR_BYTES]);
        }
        if let Some(gasless_wrapper) = config.gasless_wrapper {
            if to == gasless_wrapper {
                return Some(&[GASLESS_SHIELD_SELECTOR_BYTES]);
            }
        }
        if let Some(yield_adapter) = config.yield_adapter {
            if to == yield_adapter {
                return Some(&[
                    LEND_AND_SHIELD_SELECTOR_BYTES,
                    LEND_AND_SHIELD_V2_SELECTOR_BYTES,
                    REDEEM_AND_SHIELD_SELECTOR_BYTES,
                    REDEEM_AND_SHIELD_V2_SELECTOR_BYTES,
                ]);
            }
        }
        return None;
    }

    let client = config.client_chains.iter().find(|c| c.chain_id == chain_id)?;
    if to == client.pool {
        return Some(&[
            TRANSACT_SELECTOR_BYTES,
            TRANSACT_V2_SELECTOR_BYTES,
            SHIELD_SELECTOR_BYTES,
            CROSS_CHAIN_SHIELD_SELECTOR_BYTES,
            CROSS_CHAIN_SHIELD_WITH_FEE_SELECTOR_BYTES,
        ]);
    }
    if to == client.gasless_wrapper_client {
        return Some(&[GASLESS_CROSS_CHAIN_SHIELD_SELECTOR_BYTES]);
    }
    None
}

/// Real on-chain broadcast wiring (pebble arc-28e, extended per-chain by
/// arc-1c5, hardened by arc-ccc): present for the hub chain exactly when
/// `--evm-rpc-url` was given at startup, and for a client chain exactly
/// when it was configured via `--client-chain`. `sender` is either
/// `--relayer-sender` or (absent that flag) that chain's own RPC peer's
/// `eth_accounts()[0]`, resolved ONCE at startup by `lib.rs::run` — never
/// re-fetched per request. `submit_lock` is this chain's OWN RAII submit
/// lock (pebble arc-ccc, AC-012 step 6) — a global `busy: bool` would
/// serialize every chain behind one flag; wrapping this whole struct in
/// an `Arc` (`RelayShared::evm_by_chain`'s value type) lets a caller clone
/// it out, drop every other lock, and still hold the SAME `submit_lock`
/// instance every other request to this chain contends on.
pub struct ChainBroadcast {
    pub client: HubCustodianRpcClient,
    pub sender: Address,
    submit_lock: Mutex<()>,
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

pub struct FeeQuote {
    pub cache_id: String,
    pub expires_at_ms: i64,
    pub issued_at_ms: i64,
}

/// One chain's fee-quote retention: `current` and one-deep `previous`
/// (AC-005's grace window checks both). Pebble arc-ccc: `RelayShared`
/// keyed this PER CHAIN (`HashMap<u64, QuoteRing>`) — a single shared
/// `current`/`previous` pair meant quoting chain B evicted chain A's
/// in-flight quote even though the two chains share nothing.
#[derive(Default)]
struct QuoteRing {
    current: Option<FeeQuote>,
    previous: Option<FeeQuote>,
}

/// In-memory relayer state: fee-quote retention (`quotes`, one-deep PER
/// CHAIN — pebble arc-ccc), the dedup cache keyed `(chain_id, to,
/// hash(data))` -> tx hash (AC-012 step 8, mirrors
/// `packages/relay/src/dedup-cache.ts`), the `idempotencyKey` -> tx hash
/// replay map (pebble arc-28e, a DIFFERENT key from the dedup cache
/// above: the dedup cache catches the SAME calldata resubmitted under a
/// DIFFERENT idempotency key; this map catches the SAME idempotency key
/// resubmitted, answering the original result without re-running the
/// pipeline), `evm_by_chain` (pebble arc-1c5: one real broadcast target
/// per configured chain, hub included, keyed by chain id — the single
/// place `submit`/`chain_head`/`status` resolve "which chain's RPC," and
/// (pebble arc-994) the ONLY source of truth `status`/`prepare_relay`/
/// `relay_metalex` ever consult: a `chain_id` absent from this map fails
/// closed `503 RELAYER_UNAVAILABLE`, never a synthetic local record;
/// pebble arc-ccc: each value is an `Arc<ChainBroadcast>` so `relay_live`
/// can clone one out from under the `AppState` mutex without holding it
/// for the RPC round trip), `tx_chain` (pebble arc-1c5: which chain a
/// given txHash was submitted on, so `GET /status/:txHash` without
/// `?chainId=` still asks the right chain), and `cctp_status` (pebble
/// arc-1c5: recorded real CCTP delivery outcomes for
/// `GET /cctp-status/:messageHash`).
#[derive(Default)]
pub struct RelayShared {
    counter: u64,
    quotes: HashMap<u64, QuoteRing>,
    dedup: HashMap<(u64, Address, u64), String>,
    idempotency: HashMap<String, String>,
    config: RelayConfig,
    evm_by_chain: HashMap<u64, Arc<ChainBroadcast>>,
    tx_chain: HashMap<String, u64>,
    cctp_status: HashMap<String, CctpDeliveryState>,
    /// Pebble arc-dc6 (AC-006/AC-008), extended to CCTP V2 by pebble
    /// arc-e27: a real observed `MessageSent` awaiting its correlated
    /// `MessageReceived` on the destination chain, keyed by
    /// `(sourceDomain, nonce)` — exactly the pair the real V2
    /// `MessageTransmitterV2.sol` contract's own `usedNonces` mapping is
    /// keyed by (see `cctp.rs`'s own doc comment; V2's `nonce` is a real
    /// `bytes32`, not V1's `uint64`). Value is the real `messageHash`,
    /// burn `amount`, AND `feeExecuted` `cctp::poll_cctp_chain_once`
    /// already decoded from the `MessageSent` log's `BurnMessageV2` body,
    /// carried here so the LATER `MessageReceived` observation (which
    /// carries neither) can promote it straight into `cctp_status`
    /// without a second chain round trip.
    cctp_pending: HashMap<(u32, B256), (B256, U256, U256)>,
}

impl RelayShared {
    /// Wires `--chain-id`/`--pool`/`--adjudicator`/`--broadcaster-address`/
    /// `--usdc-address`/`--relayer-npk`/`--gasless-wrapper`/
    /// `--yield-adapter`/`--client-chain` (or their defaults) into this
    /// `RelayShared` — called once from `lib.rs::run`.
    pub fn configure(&mut self, config: RelayConfig) {
        self.config = config;
    }

    /// The configured wire allowlist — read by `server.rs::health` to
    /// enumerate every configured client chain, never a second copy of
    /// that list.
    pub fn config(&self) -> &RelayConfig {
        &self.config
    }

    /// Wires a real broadcast target for `chain_id` into this
    /// `RelayShared` — called once from `lib.rs::run` per configured
    /// chain (the hub when `--evm-rpc-url` was given, and once per
    /// `--client-chain`, which always carries its own `rpc_url`). A fresh
    /// `RelayShared` otherwise has no entry for `chain_id` in
    /// `evm_by_chain` for the whole process lifetime (synthetic offline
    /// tx hashes, local submitted-tx-map status lookups — see this
    /// module's own doc comment on why that fallback still exists).
    pub fn set_evm_broadcast(&mut self, chain_id: u64, client: HubCustodianRpcClient, sender: Address) {
        self.evm_by_chain.insert(chain_id, Arc::new(ChainBroadcast { client, sender, submit_lock: Mutex::new(()) }));
    }

    /// The real broadcast wiring (RPC client + sender) for `chain_id`,
    /// when one is configured — `crate::metalex`'s cyberSign
    /// sign-and-relay route reads a real `CyberAgreementRegistry.agreements`
    /// view through this SAME per-chain connection (never a second RPC
    /// client construction) before broadcasting `signContractFor` through
    /// it.
    pub fn evm_client(&self, chain_id: u64) -> Option<Arc<ChainBroadcast>> {
        resolve_chain_broadcast(self, chain_id)
    }

    /// Real on-chain head for `chain_id`, distinguishing "no RPC
    /// configured" (`None`) from "RPC configured but the call failed"
    /// (`Some(Err)`) — pebble arc-7fe's honest `/health` needs that
    /// distinction to report `degraded` truthfully. The historical
    /// `chain_head`/`fallback` helper this replaces collapsed both into
    /// one `u64`, which could only ever report a lag of zero even while
    /// the real chain was unreachable.
    pub fn chain_head_result(&self, chain_id: u64) -> Option<Result<u64, String>> {
        self.evm_by_chain.get(&chain_id).map(|cb| cb.client.block_number().map_err(|e| e.to_string()))
    }

    /// Real in-flight count for `chain_id` (AC-030, honest `/health`):
    /// every tx hash this process has submitted on that chain (`tx_chain`)
    /// whose real `eth_getTransactionReceipt` still answers `null` (not
    /// yet mined). Never `dedup.len()` (the "relayed this boot"
    /// approximation this replaces) — that counted every relay this
    /// process ever made, confirmed or not, forever. With no real RPC
    /// configured for `chain_id` (offline mode), a submitted tx hash can
    /// never be confirmed through this daemon at all, so every one of
    /// them counts as pending — documented, not silently approximated as
    /// zero.
    pub fn pending_count_for_chain(&self, chain_id: u64) -> u64 {
        let chain_broadcast = self.evm_by_chain.get(&chain_id);
        self.tx_chain
            .iter()
            .filter(|(_, &cid)| cid == chain_id)
            .filter(|(tx_hash, _)| match chain_broadcast {
                Some(cb) => match tx_hash.parse::<B256>() {
                    Ok(hash) => matches!(cb.client.get_transaction_receipt_status(hash), Ok(None)),
                    Err(_) => false,
                },
                None => true,
            })
            .count() as u64
    }

    /// Records a real observed CCTP delivery outcome for `messageHash` —
    /// the only way `GET /cctp-status/:messageHash` ever answers
    /// `delivered`/`failed` instead of its `pending` default. Written by
    /// `cctp::poll_cctp_chain_once` (pebble arc-dc6) the moment a real
    /// `MessageReceived` is correlated against a previously observed
    /// `MessageSent` via `take_cctp_pending` below.
    pub fn record_cctp_delivery(&mut self, message_hash: &str, state: CctpDeliveryState) {
        self.cctp_status.insert(message_hash.to_string(), state);
    }

    /// Pebble arc-dc6, extended to CCTP V2 (bytes32 nonce, real
    /// feeExecuted) by pebble arc-e27: records a real observed
    /// `MessageSent` awaiting its correlated `MessageReceived` — see
    /// `cctp_pending`'s own doc comment. A message observed `Sent` twice
    /// (a reorg replay, a duplicate poll of the same block range) simply
    /// overwrites its own pending entry with the same real values, never
    /// accumulating stale duplicates.
    pub fn record_cctp_pending(&mut self, source_domain: u32, nonce: B256, message_hash: B256, amount: U256, fee_executed: U256) {
        self.cctp_pending.insert((source_domain, nonce), (message_hash, amount, fee_executed));
    }

    /// Pebble arc-dc6, extended to CCTP V2 by pebble arc-e27: resolves and
    /// REMOVES a pending `MessageSent` by its real `(sourceDomain,
    /// nonce)` correlation key — `None` when no matching `MessageSent`
    /// has been observed yet (the destination chain's poller ran ahead
    /// of the source chain's, or the message predates this process ever
    /// starting). Removed (never left behind) once matched: a real CCTP
    /// nonce is one-shot on the real contract (`usedNonces`), so this
    /// process's own bookkeeping mirrors that.
    pub fn take_cctp_pending(&mut self, source_domain: u32, nonce: B256) -> Option<(B256, U256, U256)> {
        self.cctp_pending.remove(&(source_domain, nonce))
    }
}

fn resolve_chain_broadcast(relay: &RelayShared, chain_id: u64) -> Option<Arc<ChainBroadcast>> {
    relay.evm_by_chain.get(&chain_id).cloned()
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

/// Pebble arc-994: `prepare_relay`/`relay_metalex`/`status` all answer
/// this, never a synthetic tx hash or synthetic receipt, when
/// `request.chain_id` is configured (`is_known_chain`) but
/// `RelayShared::evm_by_chain` has no live `ChainBroadcast` wired for it
/// — a real daemon must broadcast against a real chain or say so
/// honestly, never fabricate a result.
fn relayer_unavailable_response() -> Response {
    error_response(503, "RELAYER_UNAVAILABLE", "RELAYER_UNAVAILABLE")
}

/// `GET /fees`: issues a fresh `FeeQuote`, shifting the previous `current`
/// into `previous` (one-deep retention — AC-005's grace window checks
/// both) FOR THIS CHAIN ONLY (pebble arc-ccc: `RelayShared::quotes` is
/// keyed per chain id, so quoting a second chain never evicts the first
/// chain's in-flight quote). `query` is the raw (un-decoded) query string
/// off `?chainId=...` — present and naming a chain id that is neither the
/// configured hub nor a configured `--client-chain` is a `400`, never a
/// silent ignore (a client asking this daemon to quote a chain it is not
/// configured for must not get back a quote for the WRONG chain). Every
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
    let ring = relay.quotes.entry(resolved_chain_id).or_default();
    ring.previous = ring.current.take();
    ring.current = Some(FeeQuote { cache_id: cache_id.clone(), expires_at_ms, issued_at_ms });

    let broadcaster = relay.config.broadcaster_address.clone();
    json_response(
        200,
        &serde_json::json!({
            // armada-interface (camelCase, `src/lib/relayer.ts`'s `FeeQuote` shape).
            "cacheId": cache_id,
            "expiresAt": expires_at_ms,
            "chainId": resolved_chain_id,
            "broadcasterShieldedAddress": broadcaster,
            "broadcasterRailgunAddress": broadcaster,
            // legacy armada-client (snake_case).
            "cache_id": cache_id,
            "expires_at_ms": expires_at_ms,
            "chain_id": resolved_chain_id,
            "broadcaster_railgun_address": broadcaster,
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

fn deserialize_address<'de, D>(deserializer: D) -> Result<Address, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    raw.parse().map_err(|e| serde::de::Error::custom(format!("invalid address '{raw}': {e}")))
}

/// Decodes a `0x`-prefixed hex calldata string into raw bytes ONCE, at
/// the HTTP edge (pebble arc-ccc) — `armada_crypto::hex::decode` is
/// case-insensitive, so an uppercase-hex selector on an otherwise-valid
/// allowlisted target is accepted identically to a lowercase one (the
/// bug this pebble closes: the OLD `request.data.get(0..10)` string slice
/// compared against lowercase-only allowlist entries, rejecting any
/// other casing).
fn deserialize_hex_bytes<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    let stripped = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")).unwrap_or(raw.as_str());
    armada_crypto::hex::decode(stripped).map_err(|e| serde::de::Error::custom(format!("invalid hex '{raw}': {e}")))
}

/// Decodes an optional 1..=32 byte hex string (with or without `0x`) into a
/// right-aligned `B256` (`feeShieldRandom`): absent stays `None`;
/// present-but-malformed (empty, odd length, non-hex, or >32 bytes) fails closed
/// at the HTTP edge. Supports both 16-byte unprefixed strings from `@armada/sdk`
/// (`armada-interface`) and 32-byte `0x`-prefixed values.
fn deserialize_optional_fee_shield_random<'de, D>(deserializer: D) -> Result<Option<B256>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw: Option<String> = Option::deserialize(deserializer)?;
    match raw {
        None => Ok(None),
        Some(s) => {
            let stripped = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s.as_str());
            if stripped.is_empty() {
                return Err(serde::de::Error::custom("empty feeShieldRandom"));
            }
            let bytes = armada_crypto::hex::decode(stripped)
                .map_err(|e| serde::de::Error::custom(format!("invalid feeShieldRandom '{s}': {e}")))?;
            if bytes.len() > 32 {
                return Err(serde::de::Error::custom(format!("feeShieldRandom exceeds 32 bytes: '{}'", s)));
            }
            let mut padded = [0u8; 32];
            padded[32 - bytes.len()..].copy_from_slice(&bytes);
            Ok(Some(B256::from(padded)))
        }
    }
}

#[derive(Deserialize)]
struct RelayRequest {
    #[serde(alias = "chainId")]
    chain_id: u64,
    #[serde(deserialize_with = "deserialize_address")]
    to: Address,
    #[serde(deserialize_with = "deserialize_hex_bytes")]
    data: Vec<u8>,
    #[serde(alias = "feesCacheId", alias = "fees_cache_id")]
    cache_id: String,
    /// Pebble arc-7da requirement 1: accepted on the wire for
    /// `armada-client` backward compatibility (and echoed back in the
    /// response), but NEVER substitutes for real calldata verification —
    /// step 5 decodes every selector's own real shape regardless of
    /// whether this is present. Kept as `Option<String>` (never parsed
    /// into a typed fee amount) purely so existing `armada-client`
    /// callers that still send it are not broken at the HTTP boundary.
    #[serde(default, alias = "declaredValue")]
    declared_value: Option<String>,
    /// Re-submitting the same `idempotencyKey` replays the original
    /// result (step 0 below) instead of re-running the pipeline.
    #[serde(default, alias = "idempotencyKey")]
    idempotency_key: Option<String>,
    /// Pebble arc-7da requirement 2: the one-time randomness the
    /// shielding party mixes with the relayer's own `relayer_mpk` to
    /// produce the npk its `gaslessShield`/`gaslessCrossChainShield` fee
    /// note's `commitment` must match (`verify_gasless_fee_note`) —
    /// required (fail-closed `None`) on those two selectors, ignored by
    /// every other selector's own step-5 verification. A present-but-
    /// unparseable value fails the whole request closed at the HTTP edge
    /// (`deserialize_optional_b256`), exactly like a malformed `to`/`data`.
    #[serde(default, alias = "feeShieldRandom", deserialize_with = "deserialize_optional_fee_shield_random")]
    fee_shield_random: Option<B256>,
}

/// AC-003/AC-004 fail-closed calldata fee verification: decodes the real
/// `transact`/`depositFromNote` calldata (`crate::transact_abi`) and
/// looks for a `publicOutputs[]` entry whose token is the configured USDC
/// address, whose npk matches the configured relayer identity, and whose
/// value is at least `advertised` — mirrors
/// `packages/relay/src/verify-fee.ts::verifyFee` exactly (the SAME two
/// call shapes, the SAME three checks), ported to this daemon's own
/// `[u8; 4]` selector representation. A decode error, an absent matching
/// output, or an insufficient value are the SAME fact here (`false`) —
/// never a silently-skipped check.
fn verify_calldata_fee(config: &RelayConfig, selector: [u8; 4], data: &[u8], advertised: u64) -> bool {
    let Some(args) = data.get(4..) else { return false };
    match transact_abi::decode_first_tx_fee_outputs(selector, args) {
        Ok(outputs) => outputs
            .iter()
            .any(|o| o.token_address == config.usdc && o.npk == config.relayer_npk && o.value >= advertised as u128),
        Err(_) => false,
    }
}

fn derive_relayer_fee_npk(config: &RelayConfig, fee_shield_random: B256) -> B256 {
    let npk =
        poseidon::poseidon2(U256::from_be_slice(config.relayer_mpk.as_slice()), U256::from_be_slice(fee_shield_random.as_slice()));
    B256::from(npk.to_be_bytes::<32>())
}

/// Verifies `GaslessShieldWrapper.gaslessShield` (`0x6e53fbcb`) calldata:
/// at least one `ShieldRequest` must carry `npk == poseidon2(relayer_mpk, feeShieldRandom)`,
/// `tokenType == 0` (ERC-20), `tokenAddress == config.usdc`, and `value >= advertised`.
fn verify_gasless_shield_calldata(config: &RelayConfig, data: &[u8], fee_shield_random: Option<B256>, advertised: u64) -> bool {
    let Some(fee_shield_random) = fee_shield_random else { return false };
    let Some(args) = data.get(4..) else { return false };
    let Ok(requests) = transact_abi::decode_gasless_shield_requests(args) else { return false };
    let expected_npk = derive_relayer_fee_npk(config, fee_shield_random);
    requests.iter().any(|r| {
        r.npk == expected_npk && r.token_type == 0 && r.token_address == config.usdc && r.value >= advertised as u128
    })
}

/// Verifies `GaslessShieldWrapperClient.gaslessCrossChainShield` (`0xd34e1968`) calldata:
/// `feeNote.npk == poseidon2(relayer_mpk, feeShieldRandom)` and `feeNote.amount >= advertised`.
fn verify_gasless_xchain_calldata(config: &RelayConfig, data: &[u8], fee_shield_random: Option<B256>, advertised: u64) -> bool {
    let Some(fee_shield_random) = fee_shield_random else { return false };
    let Some(args) = data.get(4..) else { return false };
    let Ok(note) = transact_abi::decode_gasless_cross_chain_fee_note(args) else { return false };
    note.amount >= advertised as u128 && note.npk == derive_relayer_fee_npk(config, fee_shield_random)
}

fn verify_v2_summary_ok(summary: transact_abi::V2TransactionSummary, chain_id: u64) -> bool {
    summary.chain_id == chain_id
        && summary.nullifiers_len > 0
        && summary.commitments_len > 0
        && summary.commitment_ciphertext_len > 0
}

/// Fail-closed ABI decode & verification for upstream `armada-poc` /
/// `@armada/sdk` selectors routed on `/relay`.
fn verify_v2_selector_calldata(
    config: &RelayConfig,
    selector: [u8; 4],
    data: &[u8],
    fee_shield_random: Option<B256>,
    chain_id: u64,
    advertised: u64,
) -> bool {
    let Some(args) = data.get(4..) else { return false };
    if selector == TRANSACT_V2_SELECTOR_BYTES {
        return transact_abi::decode_v2_transaction_summary(args).is_ok_and(|s| verify_v2_summary_ok(s, chain_id));
    }
    if selector == LEND_AND_SHIELD_V2_SELECTOR_BYTES || selector == LEND_AND_SHIELD_SELECTOR_BYTES {
        return transact_abi::decode_v2_single_tx_summary(args, 6).is_ok_and(|s| verify_v2_summary_ok(s, chain_id));
    }
    if selector == ATOMIC_XCHAIN_UNSHIELD_SELECTOR_BYTES {
        return transact_abi::decode_v2_single_tx_summary(args, 5).is_ok_and(|s| verify_v2_summary_ok(s, chain_id));
    }
    if selector == REDEEM_AND_SHIELD_V2_SELECTOR_BYTES {
        let Some(fee_shield_random) = fee_shield_random else { return false };
        let Ok(summary) = transact_abi::decode_v2_single_tx_summary(args, 12) else { return false };
        let Ok(fee) = transact_abi::decode_redeem_fee_fields(args) else { return false };
        return verify_v2_summary_ok(summary, chain_id)
            && fee.fee_amount >= advertised as u128
            && fee.fee_npk == derive_relayer_fee_npk(config, fee_shield_random);
    }
    if selector == REDEEM_AND_SHIELD_SELECTOR_BYTES {
        return transact_abi::decode_v2_single_tx_summary(args, 6).is_ok_and(|s| verify_v2_summary_ok(s, chain_id));
    }
    if selector == SHIELD_SELECTOR_BYTES {
        return transact_abi::decode_shield_request_count(args).is_ok_and(|n| n > 0);
    }
    if selector == CROSS_CHAIN_SHIELD_SELECTOR_BYTES {
        return transact_abi::decode_cross_chain_shield_amount(args).is_ok_and(|amt| amt > 0);
    }
    if selector == CROSS_CHAIN_SHIELD_WITH_FEE_SELECTOR_BYTES {
        return transact_abi::decode_cross_chain_shield_with_fee_values(args)
            .is_ok_and(|(user_amt, fee_amt)| user_amt > 0 && fee_amt >= advertised as u128);
    }
    false
}

/// Every real failure `submit_now` (steps 6/7/9) can answer — a `[u8; 4]`
/// of fail-closed facts, never one free-text error string (this module's
/// own state-machine doctrine: each variant routes to its own distinct
/// HTTP status/`code`, `submit_failure_response` below is the one place
/// that mapping lives).
pub(crate) enum SubmitFailure {
    /// Step 6: another request already holds this chain's `submit_lock`.
    Busy,
    /// Step 7: the real `eth_estimateGas` call failed — on a real node
    /// this is what a would-revert transaction looks like BEFORE it is
    /// ever broadcast.
    GasEstimationFailed,
    /// Step 9: the real `eth_sendTransaction` call failed.
    SubmissionFailed,
}

pub(crate) fn submit_failure_response(failure: SubmitFailure) -> Response {
    match failure {
        SubmitFailure::Busy => error_response(503, "RELAYER_BUSY", "RELAYER_BUSY"),
        SubmitFailure::GasEstimationFailed => error_response(502, "GAS_ESTIMATION_FAILED", "GAS_ESTIMATION_FAILED"),
        SubmitFailure::SubmissionFailed => error_response(502, "SUBMISSION_FAILED", "SUBMISSION_FAILED"),
    }
}

fn duplicate_tx_response(prior_tx_hash: &str) -> Response {
    json_response(
        409,
        &serde_json::json!({
            "error": "DUPLICATE_TX",
            "code": "DUPLICATE_TX",
            "prior_tx_hash": prior_tx_hash,
            "message": format!("duplicate transaction, original txHash {prior_tx_hash}"),
        }),
    )
}

/// Steps 6 (per-chain RAII lock, replacing a global `busy: bool`) + 7
/// (real `eth_estimateGas`, fail-closed on a would-revert calldata BEFORE
/// ever broadcasting) + 9 (real `eth_sendTransaction` with
/// `gasLimit = gasEstimate * 1.2`, mirroring
/// `packages/relay/src/pipeline.ts`). Takes only `&ChainBroadcast` — no
/// `RelayShared` borrow, no lock on anything but this ONE chain's own
/// `submit_lock` — so `relay_live` can call this with the `AppState`
/// mutex already dropped.
pub(crate) fn submit_now(chain_broadcast: &ChainBroadcast, to: Address, data: &[u8]) -> Result<String, SubmitFailure> {
    let _submit_guard = chain_broadcast.submit_lock.try_lock().map_err(|_| SubmitFailure::Busy)?;
    let gas_estimate = chain_broadcast
        .client
        .estimate_gas(chain_broadcast.sender, to, data)
        .map_err(|_| SubmitFailure::GasEstimationFailed)?;
    let gas_limit = gas_estimate.saturating_mul(120) / 100;
    chain_broadcast
        .client
        .send_transaction(chain_broadcast.sender, to, data, gas_limit)
        .map(|hash| hash.to_string())
        .map_err(|_| SubmitFailure::SubmissionFailed)
}

/// `prepare_relay`'s two outcomes: either the pipeline already has a
/// final answer (every step 0-5 and step 8's dedup pre-check, plus the
/// no-RPC-configured offline fallback, all resolve here), or it has
/// everything `submit_now` needs and nothing left to check beforehand.
enum PrepareOutcome {
    Responded(Response),
    Submit(PendingSubmission),
}

/// Pebble arc-ccc: carries exactly what `submit_now` plus the final
/// bookkeeping step need, so `relay_live` can drop the `AppState` mutex
/// between `prepare_relay` and `submit_now`/`finalize_relay` without
/// holding anything from `RelayShared` across that gap — `chain_broadcast`
/// is an owned `Arc` clone, not a borrow.
struct PendingSubmission {
    chain_broadcast: Arc<ChainBroadcast>,
    to: Address,
    data: Vec<u8>,
    chain_id: u64,
    dedup_key: (u64, Address, u64),
    idempotency_key: Option<String>,
    declared_value: Option<String>,
}

/// `POST /relay` steps 0-5 plus step 8's dedup pre-check (AC-004, AC-005,
/// AC-012) — exact order, first failure wins. `relay` (the synchronous,
/// whitebox-unit-tested entrypoint) and `relay_live` (the live HTTP
/// path's non-blocking entrypoint, `lib.rs::run`) are both thin wrappers
/// around this SAME function plus `submit_now`/`finalize_relay`, so the
/// validation logic is never duplicated between a "test" and a "real"
/// path. Pebble arc-1c5 widened steps 1/2/4 to resolve against the
/// configured hub OR any configured client chain (never just the hub) —
/// every other step is unchanged. The dedup check (step 8) moved ahead of
/// steps 6/7/9 here relative to `packages/relay/src/pipeline.ts`'s own
/// documented order — a PURE READ, both facts are independently
/// fail-closed, and this lets the non-blocking live path check it
/// entirely under the (brief) lock it already holds, never a second lock
/// acquisition just to re-check it after the real broadcast.
fn prepare_relay(relay: &mut RelayShared, body: &[u8]) -> PrepareOutcome {
    let request: RelayRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return PrepareOutcome::Responded(bad_request(&format!("malformed request: {e}"))),
    };

    // 0. idempotency replay.
    if let Some(key) = request.idempotency_key.as_deref() {
        if let Some(prior_tx_hash) = relay.idempotency.get(key).cloned() {
            return PrepareOutcome::Responded(json_response(
                200,
                &serde_json::json!({
                    "txHash": prior_tx_hash,
                    "tx_hash": prior_tx_hash,
                    "status": "pending",
                    "declared_value": request.declared_value,
                }),
            ));
        }
    }

    // 1. chain.
    if !is_known_chain(&relay.config, request.chain_id) {
        return PrepareOutcome::Responded(error_response(400, "INVALID_CHAIN", "INVALID_CHAIN"));
    }

    // 2. target allowlist (per-chain).
    let allowed = match allowed_selectors(&relay.config, request.chain_id, request.to) {
        Some(allowed) => allowed,
        None => return PrepareOutcome::Responded(error_response(400, "INVALID_TARGET", "INVALID_TARGET")),
    };

    // 3. fee cache / grace window (per chain — pebble arc-ccc).
    let quote = relay.quotes.get(&request.chain_id).and_then(|ring| {
        ring.current
            .as_ref()
            .filter(|q| q.cache_id == request.cache_id)
            .or_else(|| ring.previous.as_ref().filter(|q| q.cache_id == request.cache_id))
    });
    let quote = match quote {
        Some(q) => q,
        None => return PrepareOutcome::Responded(error_response(402, "FEE_EXPIRED", "FEE_EXPIRED")),
    };
    let grace_ms = FEE_TTL_MS * FEE_BUFFER_BPS / 10_000;
    if now_ms() > quote.expires_at_ms + grace_ms {
        return PrepareOutcome::Responded(error_response(402, "FEE_EXPIRED", "FEE_EXPIRED"));
    }

    // 4. selector allowlist — decoded ONCE at the HTTP edge into
    // `request.data`; a mixed-case selector on a valid target was
    // historically rejected here (string-sliced against a lowercase-only
    // allowlist) — fixed by comparing decoded bytes instead.
    let selector: [u8; 4] = match request.data.get(0..4) {
        Some(s) => s.try_into().expect("slice of length 4"),
        None => return PrepareOutcome::Responded(error_response(400, "INVALID_DATA", "INVALID_DATA")),
    };
    if !allowed.contains(&selector) {
        return PrepareOutcome::Responded(error_response(400, "INVALID_DATA", "INVALID_DATA"));
    }

    // 5. fail-closed fee verification (AC-003/AC-004, pebble arc-7da
    // requirement 1): `declared_value`/`declaredValue` is accepted on
    // the wire (armada-client backward compatibility, echoed back in
    // the response) but NEVER substitutes for real calldata
    // verification — every selector below decodes its OWN real shape
    // and fails closed on a decode error, a 4-byte stub, or an
    // insufficient/mismatched fee. The three branches here exhaustively
    // cover every selector `allowed_selectors` can ever let reach this
    // point: the fork's own fee-output shape (`transact`/
    // `depositFromNote`), the gasless fee-note shape (`gaslessShield`/
    // `gaslessCrossChainShield`), and the upstream v2 `Transaction[]`
    // shape (every remaining selector — `TRANSACT_V2`, `SHIELD`,
    // `ATOMIC_XCHAIN_UNSHIELD`, `CROSS_CHAIN_SHIELD`(_WITH_FEE),
    // `LEND_AND_SHIELD`(_V2), `REDEEM_AND_SHIELD`(_V2)).
    let fee_ok = if selector == TRANSACT_SELECTOR_BYTES || selector == DEPOSIT_FROM_NOTE_SELECTOR_BYTES {
        verify_calldata_fee(&relay.config, selector, &request.data, advertised_fee())
    } else if selector == GASLESS_SHIELD_SELECTOR_BYTES {
        verify_gasless_shield_calldata(&relay.config, &request.data, request.fee_shield_random, advertised_fee())
    } else if selector == GASLESS_CROSS_CHAIN_SHIELD_SELECTOR_BYTES {
        verify_gasless_xchain_calldata(&relay.config, &request.data, request.fee_shield_random, advertised_fee())
    } else {
        verify_v2_selector_calldata(&relay.config, selector, &request.data, request.fee_shield_random, request.chain_id, advertised_fee())
    };
    if !fee_ok {
        return PrepareOutcome::Responded(error_response(402, "FEE_INSUFFICIENT", "FEE_TOO_LOW"));
    }

    // 8. dedup pre-check (read-only — see this function's own doc
    // comment on why this runs here rather than after the broadcast).
    let dedup_key = (request.chain_id, request.to, hash_data(&request.data));
    if let Some(prior_tx_hash) = relay.dedup.get(&dedup_key).cloned() {
        return PrepareOutcome::Responded(duplicate_tx_response(&prior_tx_hash));
    }

    // 9's resolution: fail closed (pebble arc-994) when this chain has
    // no live `ChainBroadcast` wired — never a synthetic stand-in tx
    // hash. The dedup/idempotency maps stay untouched: nothing was
    // submitted, so there is nothing to remember.
    let Some(chain_broadcast) = resolve_chain_broadcast(relay, request.chain_id) else {
        return PrepareOutcome::Responded(relayer_unavailable_response());
    };

    PrepareOutcome::Submit(PendingSubmission {
        chain_broadcast,
        to: request.to,
        data: request.data,
        chain_id: request.chain_id,
        dedup_key,
        idempotency_key: request.idempotency_key,
        declared_value: request.declared_value,
    })
}

/// Records the real broadcast outcome (or maps a `SubmitFailure` to its
/// response) and builds the final `POST /relay` response — the single
/// place both `relay` and `relay_live` finish the pipeline.
fn finalize_relay(relay: &mut RelayShared, pending: PendingSubmission, result: Result<String, SubmitFailure>) -> Response {
    let tx_hash = match result {
        Ok(hash) => hash,
        Err(failure) => return submit_failure_response(failure),
    };
    relay.dedup.insert(pending.dedup_key, tx_hash.clone());
    relay.tx_chain.insert(tx_hash.clone(), pending.chain_id);
    if let Some(k) = pending.idempotency_key {
        relay.idempotency.insert(k, tx_hash.clone());
    }
    json_response(
        200,
        &serde_json::json!({
            "txHash": tx_hash,
            "tx_hash": tx_hash,
            "status": "pending",
            "declared_value": pending.declared_value,
        }),
    )
}

/// `POST /relay`: the synchronous, whitebox-unit-tested entrypoint —
/// `prepare_relay` + `submit_now` + `finalize_relay` under the SAME lock
/// the caller already holds for the whole call (this crate's own
/// `#[cfg(test)]` suite below, and every cross-crate `tests/*.rs`
/// integration test that drives `server::handle` directly, both expect
/// exactly this). `lib.rs::run`'s live HTTP server instead calls
/// `relay_live`, which drops the `AppState` mutex around the SAME
/// `submit_now` call.
pub fn relay(relay: &mut RelayShared, body: &[u8]) -> Response {
    match prepare_relay(relay, body) {
        PrepareOutcome::Responded(response) => response,
        PrepareOutcome::Submit(pending) => {
            let result = submit_now(&pending.chain_broadcast, pending.to, &pending.data);
            finalize_relay(relay, pending, result)
        }
    }
}

/// `POST /relay`'s non-blocking live-HTTP-server entrypoint (pebble
/// arc-ccc, requirement 6): called directly from `lib.rs::run`'s accept
/// loop, BEFORE `server::handle` — the one request path that must never
/// hold the shared `Arc<Mutex<AppState>>` across a blocking JSON-RPC round
/// trip, so a concurrent `/health` or `/v2/quick-sync` request is never
/// stalled behind an in-flight relay submission's `eth_estimateGas`/
/// `eth_sendTransaction`.
///
/// Three phases, two of them brief locked sections:
/// 1. (locked) `prepare_relay` — steps 0-5 and 8, resolving an owned
///    `Arc<ChainBroadcast>` clone. The lock is released the instant this
///    returns.
/// 2. (UNLOCKED) `submit_now` — the per-chain `submit_lock` (step 6) plus
///    the real `eth_estimateGas`/`eth_sendTransaction` (steps 7/9). No
///    `AppState` field is touched here.
/// 3. (locked briefly) `finalize_relay` — records the outcome and builds
///    the response.
pub fn relay_live(state: &Arc<Mutex<crate::server::AppState>>, body: &[u8]) -> Response {
    let prepared = {
        let mut guard = match state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if !guard.relayer_enabled {
            return relayer_disabled_response();
        }
        prepare_relay(&mut guard.relay, body)
    };

    let pending = match prepared {
        PrepareOutcome::Responded(response) => return response,
        PrepareOutcome::Submit(pending) => pending,
    };

    let result = submit_now(&pending.chain_broadcast, pending.to, &pending.data);

    let mut guard = match state.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    finalize_relay(&mut guard.relay, pending, result)
}

fn relayer_disabled_response() -> Response {
    json_response(404, &serde_json::json!({ "error": "relayer_disabled" }))
}

#[derive(Deserialize)]
struct MetalexRelayRequest {
    #[serde(alias = "chainId")]
    chain_id: u64,
    #[serde(deserialize_with = "deserialize_address")]
    to: Address,
    #[serde(deserialize_with = "deserialize_hex_bytes")]
    data: Vec<u8>,
}

/// The single MetaLeX allow-list helper (requirement 3): `None` when `to`
/// matches none of `config.metalex_targets` (`400 INVALID_TARGET` at the
/// call site). Every configured MetaLeX target shares the exact same
/// `METALEX_SELECTORS` set — unlike the standard `/relay` route's
/// `allowed_selectors`, there is no per-target selector split to resolve
/// here.
fn metalex_allowed_selectors(config: &RelayConfig, to: Address) -> Option<&'static [[u8; 4]]> {
    if config.metalex_targets.iter().any(|target| *target == to) {
        Some(METALEX_SELECTORS)
    } else {
        None
    }
}

/// `POST /relay/metalex` (pebble arc-551): chain -> MetaLeX target
/// allow-list -> MetaLeX selector allow-list, first failure wins, then a
/// real/synthetic broadcast through the EXACT SAME `submit_now` the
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

    let allowed = match metalex_allowed_selectors(&relay.config, request.to) {
        Some(allowed) => allowed,
        None => return error_response(400, "INVALID_TARGET", "INVALID_TARGET"),
    };

    let selector: [u8; 4] = match request.data.get(0..4) {
        Some(s) => s.try_into().expect("slice of length 4"),
        None => return error_response(400, "INVALID_DATA", "INVALID_DATA"),
    };
    if !allowed.contains(&selector) {
        return error_response(400, "INVALID_DATA", "INVALID_DATA");
    }

    let Some(chain_broadcast) = resolve_chain_broadcast(relay, request.chain_id) else {
        return relayer_unavailable_response();
    };

    let tx_hash = match submit_now(&chain_broadcast, request.to, &request.data) {
        Ok(hash) => hash,
        Err(failure) => return submit_failure_response(failure),
    };
    relay.tx_chain.insert(tx_hash.clone(), request.chain_id);
    json_response(200, &serde_json::json!({ "txHash": tx_hash, "tx_hash": tx_hash, "status": "pending" }))
}

/// `GET /status/:txHash[?chainId=<u64>]`: a real `eth_getTransactionReceipt`
/// poll against the resolved chain's RPC (never-mined -> `pending`,
/// `status: 0x1` -> `confirmed`, `status: 0x0` -> `failed`). Chain
/// resolution order (pebble arc-1c5): an explicit `?chainId=` (validated
/// against `is_known_chain`, `400 INVALID_CHAIN` otherwise), else the
/// chain `txHash` was actually submitted on (`tx_chain`), else the hub.
/// Pebble arc-994: a resolved chain with no live `ChainBroadcast` wired
/// is `503 RELAYER_UNAVAILABLE` — this daemon can never honestly answer
/// "pending/confirmed/failed/unknown" about a chain it has no real RPC
/// connection to, so it says so instead of guessing off its own
/// in-memory submission bookkeeping (the deleted synthetic
/// `blockNumber: 1`/`confirmed` stub).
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

    let Some(chain_broadcast) = relay.evm_by_chain.get(&chain_id) else {
        return relayer_unavailable_response();
    };
    status_onchain(chain_broadcast, tx_hash)
}

fn status_onchain(chain_broadcast: &ChainBroadcast, tx_hash: &str) -> Response {
    let hash: B256 = match tx_hash.parse() {
        Ok(h) => h,
        Err(_) => return error_response(404, "unknown txHash", "NOT_FOUND"),
    };
    match chain_broadcast.client.get_transaction_receipt_status(hash) {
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

    fn addr(s: &str) -> Address {
        s.parse().expect("valid test address")
    }

    /// Every hex-`&str` selector constant (kept for readable test JSON
    /// bodies) must agree with its `[u8; 4]` production counterpart —
    /// guards against the two representations ever drifting apart.
    #[test]
    fn hex_selector_constants_match_their_byte_array_counterparts() {
        fn bytes_of(hex: &str) -> [u8; 4] {
            armada_crypto::hex::decode(hex.strip_prefix("0x").unwrap()).unwrap().try_into().unwrap()
        }
        assert_eq!(bytes_of(TRANSACT_SELECTOR), TRANSACT_SELECTOR_BYTES);
        assert_eq!(bytes_of(TRANSACT_V2_SELECTOR), TRANSACT_V2_SELECTOR_BYTES);
        assert_eq!(bytes_of(ATOMIC_XCHAIN_UNSHIELD_SELECTOR), ATOMIC_XCHAIN_UNSHIELD_SELECTOR_BYTES);
        assert_eq!(bytes_of(SHIELD_SELECTOR), SHIELD_SELECTOR_BYTES);
        assert_eq!(bytes_of(CROSS_CHAIN_SHIELD_SELECTOR), CROSS_CHAIN_SHIELD_SELECTOR_BYTES);
        assert_eq!(bytes_of(CROSS_CHAIN_SHIELD_WITH_FEE_SELECTOR), CROSS_CHAIN_SHIELD_WITH_FEE_SELECTOR_BYTES);
        assert_eq!(bytes_of(DEPOSIT_FROM_NOTE_SELECTOR), DEPOSIT_FROM_NOTE_SELECTOR_BYTES);
        assert_eq!(bytes_of(GASLESS_SHIELD_SELECTOR), GASLESS_SHIELD_SELECTOR_BYTES);
        assert_eq!(bytes_of(LEND_AND_SHIELD_SELECTOR), LEND_AND_SHIELD_SELECTOR_BYTES);
        assert_eq!(bytes_of(LEND_AND_SHIELD_V2_SELECTOR), LEND_AND_SHIELD_V2_SELECTOR_BYTES);
        assert_eq!(bytes_of(REDEEM_AND_SHIELD_SELECTOR), REDEEM_AND_SHIELD_SELECTOR_BYTES);
        assert_eq!(bytes_of(REDEEM_AND_SHIELD_V2_SELECTOR), REDEEM_AND_SHIELD_V2_SELECTOR_BYTES);
        assert_eq!(bytes_of(GASLESS_CROSS_CHAIN_SHIELD_SELECTOR), GASLESS_CROSS_CHAIN_SHIELD_SELECTOR_BYTES);
        assert_eq!(bytes_of(METALEX_SIGN_CONTRACT_FOR_SELECTOR), METALEX_SELECTORS[0]);
        assert_eq!(bytes_of(METALEX_VOID_CONTRACT_FOR_SELECTOR), METALEX_SELECTORS[1]);
        assert_eq!(bytes_of(METALEX_LEXSCROW_EXECUTE_SELECTOR), METALEX_SELECTORS[2]);
        assert_eq!(bytes_of(METALEX_LEXSCROW_DEPOSIT_TOKENS_WITH_PERMIT_SELECTOR), METALEX_SELECTORS[3]);
        assert_eq!(bytes_of(METALEX_RICARDIAN_TRIPLER_ADOPT_SELECTOR), METALEX_SELECTORS[4]);
        assert_eq!(bytes_of(METALEX_GNOSIS_SAFE_EXEC_TRANSACTION_SELECTOR), METALEX_SELECTORS[5]);
    }

    /// Pebble arc-7da requirement 4: real ABI-encoded `transact` calldata
    /// (never the historical 4-byte `TRANSACT_SELECTOR` stub) — step 5
    /// now decodes every selector regardless of `declared_value`, so a
    /// stub payload fails closed on every test that expects success.
    fn valid_request_json(cache_id: &str, declared_value: &str) -> String {
        serde_json::json!({
            "chain_id": CHAIN_ID,
            "to": POOL,
            "data": transact_abi::fixtures::TRANSACT_SUFFICIENT_5000,
            "cache_id": cache_id,
            "declared_value": declared_value,
        })
        .to_string()
    }

    /// Swaps calldata's leading 4-byte selector for `new_selector` —
    /// `verify_v2_calldata`/`verify_gasless_fee_note` decode purely by
    /// shape (the caller, `allowed_selectors`, is the sole selector
    /// authority), so a fixture built for one selector in a shared
    /// family is reused verbatim for a sibling selector in the same
    /// family by this rebase alone.
    fn with_selector(data: &str, new_selector: &str) -> String {
        format!("0x{}{}", new_selector.trim_start_matches("0x"), &data[10..])
    }

    fn seed_quote(relay: &mut RelayShared) -> String {
        let issued_at_ms = now_ms();
        let cache_id = "fee-test-0".to_string();
        let ring = relay.quotes.entry(CHAIN_ID).or_default();
        ring.current = Some(FeeQuote { cache_id: cache_id.clone(), expires_at_ms: issued_at_ms + FEE_TTL_MS, issued_at_ms });
        cache_id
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
        let body = serde_json::json!({"chain_id": CHAIN_ID, "to": "0x0000000000000000000000000000000000000099", "data": TRANSACT_SELECTOR, "cache_id": "x", "declared_value": "5000"}).to_string();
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
        let ring = relay.quotes.entry(CHAIN_ID).or_default();
        ring.current = Some(FeeQuote { cache_id: cache_id.clone(), expires_at_ms: issued_at_ms + FEE_TTL_MS, issued_at_ms });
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

    /// Pebble arc-ccc: an uppercase-hex selector on an otherwise-valid
    /// allowlisted target must be accepted identically to its lowercase
    /// form — the bug this pebble closes (`request.data.get(0..10)`
    /// string slicing against a lowercase-only allowlist used to reject
    /// this). Pebble arc-994: with no live chain wired in this unit
    /// test, "accepted" means reaching the fail-closed
    /// `RELAYER_UNAVAILABLE` stage, never `INVALID_DATA` — proving the
    /// uppercase selector matched the allowlist exactly like its
    /// lowercase form would.
    #[test]
    fn step4_uppercase_hex_selector_is_accepted_identically_to_lowercase() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let data = transact_abi::fixtures::TRANSACT_SUFFICIENT_5000.to_uppercase().replace("0X", "0x");
        let body = serde_json::json!({"chain_id": CHAIN_ID, "to": POOL, "data": data, "cache_id": cache_id}).to_string();
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 503, "{}", resp.body);
        assert!(resp.body.contains("RELAYER_UNAVAILABLE"));
    }

    /// CRITICAL (pebble arc-28e): `armada-interface` never sends
    /// `declared_value`/`declaredValue`. Pebble arc-ccc: an omitted value
    /// on a `depositFromNote` selector now runs the REAL calldata fee
    /// verification instead of an automatic pass — a REAL ABI-encoded
    /// fixture (`crate::transact_abi::fixtures`) with a sufficient USDC
    /// fee output reaches the fail-closed `RELAYER_UNAVAILABLE` stage
    /// (pebble arc-994: no live chain is wired in this unit test), never
    /// `FEE_INSUFFICIENT` — proving the omitted-value path is "verify
    /// the real fee," never "skip the check." The real broadcast this
    /// implies is proved against a genuine `anvil` chain by
    /// `tests/relayer_cbc_anvil.rs`'s own
    /// `real_anvil_fee_verification_and_broadcast_succeed_and_status_confirms`.
    #[test]
    fn step5_omitted_declared_value_runs_real_calldata_fee_verification_and_succeeds() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let data = transact_abi::fixtures::SUFFICIENT_5000;
        let body = serde_json::json!({"chainId": CHAIN_ID, "to": ADJUDICATOR, "data": data, "feesCacheId": cache_id}).to_string();
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 503, "{}", resp.body);
        assert!(resp.body.contains("RELAYER_UNAVAILABLE"));
    }

    /// Pebble arc-ccc: the SAME omitted-`declared_value` path fails
    /// closed on a real `depositFromNote` calldata whose embedded USDC
    /// fee output is below the advertised fee — AC-003/AC-004.
    #[test]
    fn step5_omitted_declared_value_fails_closed_on_an_insufficient_real_fee_output() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let data = transact_abi::fixtures::INSUFFICIENT_1;
        let body = serde_json::json!({"chainId": CHAIN_ID, "to": ADJUDICATOR, "data": data, "feesCacheId": cache_id}).to_string();
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 402);
        assert!(resp.body.contains("FEE_INSUFFICIENT"));
        assert!(resp.body.contains("FEE_TOO_LOW"));
    }

    /// Pebble arc-ccc: a mismatched npk (not this relayer's own
    /// identity) in an otherwise well-formed, well-funded fee output
    /// fails closed exactly the same way — AC-004's identity check.
    #[test]
    fn step5_omitted_declared_value_fails_closed_on_a_mismatched_relayer_identity() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let data = transact_abi::fixtures::WRONG_NPK;
        let body = serde_json::json!({"chainId": CHAIN_ID, "to": ADJUDICATOR, "data": data, "feesCacheId": cache_id}).to_string();
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 402);
        assert!(resp.body.contains("FEE_TOO_LOW"));
    }

    /// Pebble arc-ccc: a non-USDC fee output token fails closed the same
    /// way — AC-004's token check.
    #[test]
    fn step5_omitted_declared_value_fails_closed_on_a_non_usdc_fee_token() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let data = transact_abi::fixtures::WRONG_TOKEN;
        let body = serde_json::json!({"chainId": CHAIN_ID, "to": ADJUDICATOR, "data": data, "feesCacheId": cache_id}).to_string();
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 402);
        assert!(resp.body.contains("FEE_TOO_LOW"));
    }

    /// Pebble arc-ccc: short/malformed calldata (not a real ABI-encoded
    /// transact/depositFromNote payload) also fails closed on the
    /// omitted-declared-value path — this is exactly the bug statement's
    /// "accepts relay requests with omitted declared value without
    /// checking calldata fees," inverted.
    #[test]
    fn step5_omitted_declared_value_fails_closed_on_undecodable_calldata() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let body = serde_json::json!({"chainId": CHAIN_ID, "to": POOL, "data": TRANSACT_SELECTOR, "feesCacheId": cache_id}).to_string();
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 402, "{}", resp.body);
        assert!(resp.body.contains("FEE_TOO_LOW"));
    }

    #[test]
    fn step5_a_nonsense_declared_value_no_longer_gates_anything_real_calldata_still_decides() {
        // Pebble arc-7da requirement 1: `declared_value` is accepted on
        // the wire but never parsed into a fee amount any more — a
        // non-numeric value no longer fails the request on its own; the
        // REAL (sufficient) calldata underneath is what decides. Pebble
        // arc-994: with no live chain wired in this unit test, "decides"
        // means reaching the fail-closed `RELAYER_UNAVAILABLE` stage,
        // never `FEE_INSUFFICIENT`.
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let body = valid_request_json(&cache_id, "not-a-number");
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 503, "{}", resp.body);
        assert!(resp.body.contains("RELAYER_UNAVAILABLE"));
    }

    /// Pebble arc-7da requirement 1 (the bug statement's own words:
    /// "Supplying declaredValue in POST /relay skips calldata decoding
    /// entirely and accepts 4-byte stub data") — an explicit,
    /// comfortably-sufficient `declared_value` alongside a bare 4-byte
    /// stub `data` (no real calldata body at all) MUST fail closed now:
    /// the numeric `declared_value` bypass is gone, every selector's
    /// real shape is decoded regardless.
    #[test]
    fn declared_value_bypass_is_closed_a_4_byte_stub_fails_even_with_a_sufficient_declared_value() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let body = serde_json::json!({
            "chain_id": CHAIN_ID, "to": POOL, "data": TRANSACT_SELECTOR, "cache_id": cache_id, "declared_value": "999999",
        })
        .to_string();
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 402, "{}", resp.body);
        assert!(resp.body.contains("FEE_TOO_LOW"));
    }

    /// The SAME stub-with-high-declared-value request on the real
    /// `depositFromNote` calling convention (`armada-client`'s OTHER
    /// selector family) fails closed identically — the bypass is closed
    /// on every selector, not just `transact`.
    #[test]
    fn declared_value_bypass_is_closed_on_deposit_from_note_too() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let body = serde_json::json!({
            "chain_id": CHAIN_ID, "to": ADJUDICATOR, "data": DEPOSIT_FROM_NOTE_SELECTOR, "cache_id": cache_id, "declared_value": "999999",
        })
        .to_string();
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 402, "{}", resp.body);
        assert!(resp.body.contains("FEE_TOO_LOW"));
    }

    /// Pebble arc-994: duplicate detection (step 8) is a pure read
    /// against `RelayShared::dedup`, checked BEFORE a chain broadcast is
    /// ever resolved — seeded directly here (the exact `(chain_id, to,
    /// hash_data(data))` key a real successful submission would have
    /// written) rather than depending on a live chain to produce a real
    /// first entry.
    #[test]
    fn step8_duplicate_tx() {
        let mut relay = RelayShared::default();
        let data = armada_crypto::hex::decode(transact_abi::fixtures::TRANSACT_SUFFICIENT_5000.strip_prefix("0x").unwrap()).expect("valid hex");
        relay.dedup.insert((CHAIN_ID, addr(POOL), hash_data(&data)), "0xpriorhash".to_string());

        let cache_id = seed_quote(&mut relay);
        let body = valid_request_json(&cache_id, "5000");
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 409);
        assert!(resp.body.contains("DUPLICATE_TX"));
        assert!(resp.body.contains("0xpriorhash"));
    }

    /// A resubmission carrying the SAME `idempotencyKey` replays the
    /// ORIGINAL txHash with `200`, never the `409 DUPLICATE_TX` a
    /// different-idempotencyKey resubmission of the same calldata gets
    /// (`step8_duplicate_tx` above). Pebble arc-994: the replay check
    /// (step 0) is a pure read against `RelayShared::idempotency`,
    /// checked before any chain/selector/fee validation — seeded
    /// directly here rather than depending on a live chain to produce a
    /// real first entry.
    #[test]
    fn idempotency_key_replay_returns_the_original_tx_hash() {
        let mut relay = RelayShared::default();
        relay.idempotency.insert("key-1".to_string(), "0xpriorhash".to_string());
        let body = serde_json::json!({
            "chainId": CHAIN_ID,
            "to": POOL,
            "data": TRANSACT_SELECTOR,
            "feesCacheId": "irrelevant-cache-id",
            "idempotencyKey": "key-1",
        })
        .to_string();
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 200);
        let parsed: serde_json::Value = serde_json::from_str(&resp.body).expect("valid json");
        assert_eq!(parsed["txHash"], "0xpriorhash");
        assert_eq!(parsed["tx_hash"], "0xpriorhash");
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
                pool: addr("0x0000000000000000000000000000000000000021"),
                gasless_wrapper_client: addr("0x0000000000000000000000000000000000000022"),
            }],
            ..RelayConfig::default()
        });
        let resp = super::fees(&mut relay, "chainId=31338");
        assert_eq!(resp.status, 200);
        let parsed: serde_json::Value = serde_json::from_str(&resp.body).expect("valid json");
        assert_eq!(parsed["chainId"], 31338);
        assert_eq!(parsed["chain_id"], 31338);
    }

    /// Pebble arc-ccc: quoting a SECOND chain's fees must never evict the
    /// FIRST chain's in-flight quote (the bug: a single shared
    /// `current`/`previous` pair, keyed by nothing).
    #[test]
    fn fees_quoting_one_chain_never_evicts_another_chains_quote() {
        let mut relay = RelayShared::default();
        relay.configure(RelayConfig {
            client_chains: vec![ClientChainConfig {
                chain_id: 31338,
                rpc_url: "http://127.0.0.1:1".to_string(),
                pool: addr("0x0000000000000000000000000000000000000021"),
                gasless_wrapper_client: addr("0x0000000000000000000000000000000000000022"),
            }],
            ..RelayConfig::default()
        });
        let hub_fees = super::fees(&mut relay, "");
        let hub_cache_id =
            serde_json::from_str::<serde_json::Value>(&hub_fees.body).unwrap()["cacheId"].as_str().unwrap().to_string();

        // Quoting the client chain must not evict the hub's quote above.
        super::fees(&mut relay, "chainId=31338");

        let body = valid_request_json(&hub_cache_id, "5000");
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 503, "hub quote must still resolve: {}", resp.body);
    }

    #[test]
    fn hub_gasless_shield_and_yield_adapter_selectors_are_accepted_when_configured() {
        let gasless_wrapper = addr("0x0000000000000000000000000000000000000031");
        let yield_adapter = addr("0x0000000000000000000000000000000000000032");
        let mut relay = RelayShared::default();
        relay.configure(RelayConfig { gasless_wrapper: Some(gasless_wrapper), yield_adapter: Some(yield_adapter), ..RelayConfig::default() });

        let cache_id = seed_quote(&mut relay);
        let gasless_body = serde_json::json!({
            "chainId": CHAIN_ID,
            "to": addr_lower(gasless_wrapper),
            "data": transact_abi::fixtures::GASLESS_VALID,
            "feesCacheId": cache_id,
            "feeShieldRandom": "1a".repeat(16),
        })
        .to_string();
        let gasless_resp = super::relay(&mut relay, gasless_body.as_bytes());
        assert_eq!(gasless_resp.status, 503, "{}", gasless_resp.body);

        let cache_id = seed_quote(&mut relay);
        let lend_body = serde_json::json!({
            "chainId": CHAIN_ID,
            "to": addr_lower(yield_adapter),
            "data": transact_abi::fixtures::V2_LEND_31337,
            "feesCacheId": cache_id,
        })
        .to_string();
        let lend_resp = super::relay(&mut relay, lend_body.as_bytes());
        assert_eq!(lend_resp.status, 503, "{}", lend_resp.body);

        let cache_id = seed_quote(&mut relay);
        let redeem_body = serde_json::json!({
            "chainId": CHAIN_ID,
            "to": addr_lower(yield_adapter),
            "data": transact_abi::fixtures::V2_REDEEM_31337,
            "feesCacheId": cache_id,
            "feeShieldRandom": "1a".repeat(16),
        })
        .to_string();
        let redeem_resp = super::relay(&mut relay, redeem_body.as_bytes());
        assert_eq!(redeem_resp.status, 503, "{}", redeem_resp.body);

        // Strict pairing: gaslessShield's selector is INVALID_DATA on the
        // yield adapter target, never silently accepted there — this is
        // step 4 (target/selector pairing), reached BEFORE step 5, so a
        // bare selector with no body is still the right fixture here.
        let cache_id = seed_quote(&mut relay);
        let mismatch_body = serde_json::json!({
            "chainId": CHAIN_ID, "to": addr_lower(yield_adapter), "data": "0x6e53fbcb", "feesCacheId": cache_id,
        })
        .to_string();
        let mismatch_resp = super::relay(&mut relay, mismatch_body.as_bytes());
        assert_eq!(mismatch_resp.status, 400);
        assert!(mismatch_resp.body.contains("INVALID_DATA"));
    }

    /// Pebble arc-7da requirement 2: an omitted `feeShieldRandom` on a
    /// `gaslessShield` request fails closed at step 5 — there is nothing
    /// to derive `expected_npk` from, never a silently-skipped check.
    #[test]
    fn gasless_shield_fails_closed_without_fee_shield_random() {
        let gasless_wrapper = addr("0x0000000000000000000000000000000000000031");
        let mut relay = RelayShared::default();
        relay.configure(RelayConfig { gasless_wrapper: Some(gasless_wrapper), ..RelayConfig::default() });
        let cache_id = seed_quote(&mut relay);
        let body = serde_json::json!({
            "chainId": CHAIN_ID, "to": addr_lower(gasless_wrapper), "data": transact_abi::fixtures::GASLESS_VALID, "feesCacheId": cache_id,
        })
        .to_string();
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 402, "{}", resp.body);
        assert!(resp.body.contains("FEE_TOO_LOW"));
    }

    /// Pebble arc-7da requirement 2: an insufficient gasless fee-note
    /// amount (below the advertised fee) fails closed even with a
    /// perfectly matching commitment.
    #[test]
    fn gasless_shield_fails_closed_on_an_insufficient_fee_note_amount() {
        let gasless_wrapper = addr("0x0000000000000000000000000000000000000031");
        let mut relay = RelayShared::default();
        relay.configure(RelayConfig { gasless_wrapper: Some(gasless_wrapper), ..RelayConfig::default() });
        let cache_id = seed_quote(&mut relay);
        let body = serde_json::json!({
            "chainId": CHAIN_ID,
            "to": addr_lower(gasless_wrapper),
            "data": transact_abi::fixtures::GASLESS_INSUFFICIENT,
            "feesCacheId": cache_id,
            "feeShieldRandom": "1a".repeat(16),
        })
        .to_string();
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 402, "{}", resp.body);
        assert!(resp.body.contains("FEE_TOO_LOW"));
    }

    /// Pebble arc-7da requirement 2: a mismatched fee-note commitment (not
    /// derived from THIS relayer's `relayer_mpk`/the caller's own
    /// `feeShieldRandom`) fails closed even with a sufficient amount.
    #[test]
    fn gasless_shield_fails_closed_on_a_mismatched_fee_note_commitment() {
        let gasless_wrapper = addr("0x0000000000000000000000000000000000000031");
        let mut relay = RelayShared::default();
        relay.configure(RelayConfig { gasless_wrapper: Some(gasless_wrapper), ..RelayConfig::default() });
        let cache_id = seed_quote(&mut relay);
        let body = serde_json::json!({
            "chainId": CHAIN_ID,
            "to": addr_lower(gasless_wrapper),
            "data": transact_abi::fixtures::GASLESS_MISMATCHED,
            "feesCacheId": cache_id,
            "feeShieldRandom": format!("0x{}", "1a".repeat(16)),
        })
        .to_string();
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 402, "{}", resp.body);
        assert!(resp.body.contains("FEE_TOO_LOW"));
    }

    /// Pebble arc-7da requirement 3: a `TRANSACT_V2` payload whose
    /// embedded `boundParams.chainID` does not match the request's own
    /// `chain_id` fails closed — never a bare "did it decode" check.
    #[test]
    fn transact_v2_fails_closed_on_a_mismatched_chain_id() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let body = serde_json::json!({
            "chainId": CHAIN_ID, "to": POOL, "data": transact_abi::fixtures::V2_WRONG_CHAIN, "feesCacheId": cache_id,
        })
        .to_string();
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 402, "{}", resp.body);
        assert!(resp.body.contains("FEE_TOO_LOW"));
    }

    /// Pebble arc-7da requirement 3: a `TRANSACT_V2` payload with an
    /// empty `nullifiers` array fails closed.
    #[test]
    fn transact_v2_fails_closed_on_empty_nullifiers() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let body = serde_json::json!({
            "chainId": CHAIN_ID, "to": POOL, "data": transact_abi::fixtures::V2_EMPTY_NULLIFIERS, "feesCacheId": cache_id,
        })
        .to_string();
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 402, "{}", resp.body);
        assert!(resp.body.contains("FEE_TOO_LOW"));
    }

    /// Pebble arc-7da requirement 3: a well-formed `TRANSACT_V2` payload
    /// bound to the right chain, with non-empty arrays, succeeds. Pebble
    /// arc-994: with no live chain wired in this unit test, "succeeds"
    /// means reaching the fail-closed `RELAYER_UNAVAILABLE` stage, never
    /// `FEE_INSUFFICIENT`.
    #[test]
    fn transact_v2_succeeds_on_a_well_formed_payload() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let body = serde_json::json!({
            "chainId": CHAIN_ID, "to": POOL, "data": transact_abi::fixtures::V2_VALID, "feesCacheId": cache_id,
        })
        .to_string();
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 503, "{}", resp.body);
        assert!(resp.body.contains("RELAYER_UNAVAILABLE"));
    }

    #[test]
    fn client_chain_pool_and_gasless_wrapper_client_selectors_are_accepted() {
        let client_pool = addr("0x0000000000000000000000000000000000000041");
        let client_gasless = addr("0x0000000000000000000000000000000000000042");
        let mut relay = RelayShared::default();
        relay.configure(RelayConfig {
            client_chains: vec![ClientChainConfig {
                chain_id: 31338,
                rpc_url: "http://127.0.0.1:1".to_string(),
                pool: client_pool,
                gasless_wrapper_client: client_gasless,
            }],
            ..RelayConfig::default()
        });

        let cache_id = seed_quote_for(&mut relay, 31338);
        let transact_body = serde_json::json!({
            "chainId": 31338,
            "to": addr_lower(client_pool),
            "data": transact_abi::fixtures::TRANSACT_SUFFICIENT_5000,
            "feesCacheId": cache_id,
        })
        .to_string();
        let transact_resp = super::relay(&mut relay, transact_body.as_bytes());
        assert_eq!(transact_resp.status, 503, "{}", transact_resp.body);

        let cache_id = seed_quote_for(&mut relay, 31338);
        let cross_chain_body = serde_json::json!({
            "chainId": 31338,
            "to": addr_lower(client_gasless),
            "data": transact_abi::fixtures::GASLESS_XCHAIN_VALID,
            "feesCacheId": cache_id,
            "feeShieldRandom": "1a".repeat(16),
        })
        .to_string();
        let cross_chain_resp = super::relay(&mut relay, cross_chain_body.as_bytes());
        assert_eq!(cross_chain_resp.status, 503, "{}", cross_chain_resp.body);

        // An unconfigured chain id is INVALID_CHAIN, never silently
        // routed to the hub or another client chain.
        let cache_id = seed_quote_for(&mut relay, 31338);
        let unknown_chain_body = serde_json::json!({
            "chainId": 999, "to": addr_lower(client_pool), "data": TRANSACT_SELECTOR, "feesCacheId": cache_id,
        })
        .to_string();
        let unknown_chain_resp = super::relay(&mut relay, unknown_chain_body.as_bytes());
        assert_eq!(unknown_chain_resp.status, 400);
        assert!(unknown_chain_resp.body.contains("INVALID_CHAIN"));
    }

    fn seed_quote_for(relay: &mut RelayShared, chain_id: u64) -> String {
        let issued_at_ms = now_ms();
        let cache_id = format!("fee-test-{chain_id}");
        let ring = relay.quotes.entry(chain_id).or_default();
        ring.current = Some(FeeQuote { cache_id: cache_id.clone(), expires_at_ms: issued_at_ms + FEE_TTL_MS, issued_at_ms });
        cache_id
    }

    /// Pebble arc-994: no live chain is wired for the default chain id in
    /// this unit test — `relay` and `status` both fail closed with `503
    /// RELAYER_UNAVAILABLE`, never a synthetic tx hash or a synthetic
    /// `confirmed` receipt. The real success + real status-confirms path
    /// this replaces is proved against a genuine `anvil` chain by
    /// `tests/relayer_cbc_anvil.rs`'s own
    /// `real_anvil_fee_verification_and_broadcast_succeed_and_status_confirms`.
    #[test]
    fn relay_and_status_fail_closed_with_no_live_chain_broadcast_configured() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let body = valid_request_json(&cache_id, "5000");
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 503, "{}", resp.body);
        assert!(resp.body.contains("RELAYER_UNAVAILABLE"));

        // Nothing was ever recorded as submitted (fail-closed, never a
        // synthetic bookkeeping entry) — `status` fails the same way for
        // an arbitrary tx hash on this chain, never a `404`/`200` guess.
        let status_resp = super::status(&relay, "/status/0xdoesnotexist", "");
        assert_eq!(status_resp.status, 503, "{}", status_resp.body);
        assert!(status_resp.body.contains("RELAYER_UNAVAILABLE"));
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
                "data": format!("0x{}", armada_crypto::hex::encode(selector)),
            })
            .to_string();
            let resp = super::relay_metalex(&mut relay, body.as_bytes());
            assert_eq!(resp.status, 503, "{selector:?}: {}", resp.body);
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
        let custom_target = addr("0x0000000000000000000000000000000000000051");
        let mut relay = RelayShared::default();
        relay.configure(RelayConfig { metalex_targets: vec![custom_target], ..RelayConfig::default() });

        let default_body = serde_json::json!({
            "chainId": CHAIN_ID, "to": DEFAULT_METALEX_TARGET, "data": METALEX_LEXSCROW_EXECUTE_SELECTOR,
        })
        .to_string();
        let default_resp = super::relay_metalex(&mut relay, default_body.as_bytes());
        assert_eq!(default_resp.status, 400);
        assert!(default_resp.body.contains("INVALID_TARGET"));

        let custom_body = serde_json::json!({
            "chainId": CHAIN_ID, "to": addr_lower(custom_target), "data": METALEX_LEXSCROW_EXECUTE_SELECTOR,
        })
        .to_string();
        let custom_resp = super::relay_metalex(&mut relay, custom_body.as_bytes());
        assert_eq!(custom_resp.status, 503, "{}", custom_resp.body);
    }
}
