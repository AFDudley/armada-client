//! Real PoS fixturenet end-to-end integration suite (docs/SPEC.md "Test
//! environment": a laconic-so fixturenet, real geth + lighthouse, brought
//! to its target state by armada-nitro's reconciler) — NEVER Foundry
//! `anvil`, NEVER `tests/mock_rpc`: every live test below drives a real
//! armada-nitro PoS fixturenet over real JSON-RPC
//! (`armada_daemon::hub_custodian_rpc::HubCustodianRpcClient`, the SAME
//! transport `armada-daemon` itself uses in production) and a real spawned
//! `armada-daemon` subprocess over real HTTP/1.1 — zero simulated RPC
//! peer, zero in-process `server::handle` call standing in for the real
//! server.
//!
//! # Gating
//!
//! `ARMADA_FIXTURENET_MANIFEST=/path/to/manifest.json` must name a real
//! armada-nitro deployment manifest — the SOLE Charter shape
//! `env/reconciler/modules/armada_sol.py` now writes (Wave 3 cutover:
//! the legacy `armada_nitro.py` module and its `armadaNitro` manifest key
//! are atomically deleted upstream; this file never falls back to them,
//! or to the legacy `armada.pool`): `armadaSol.pool`,
//! `charterHubCustodian.{hubCustodianSol, groupKeyX, groupKeyY}`,
//! `charterConsensusApp.consensusAppSol`,
//! `charterAdjudicatorSol.adjudicatorSol`, plus `armada.usdc` and
//! `testAccounts[].{address, privateKeyFile}` (`privateKeyFile` resolved
//! relative to the manifest's OWN directory — `env/reconciler/__main__.py`
//! writes `<state>/manifest.json` with `<state>/keys/<address>.key`
//! alongside it, the exact layout `funding.py`'s own `privateKeyFile`
//! values assume). `ARMADA_FIXTURENET_RPC` optionally overrides the RPC
//! endpoint the manifest's own `network.hostRpcUrl`/`network.rpcUrl`
//! otherwise supplies (HUB_RPC in `scripts/run-fixturenet-e2e.sh`'s
//! terms).
//!
//! Every live test below is `#[ignore]`: plain `cargo test --workspace`
//! never touches the network — this file's non-ignored tests (manifest
//! parsing) are pure-JSON (plus reading the small, committed fixture key
//! files alongside `fixtures/fixturenet_manifest.json`) and run offline,
//! every run. Run the live suite with:
//!
//! ```text
//! ARMADA_FIXTURENET_MANIFEST=/path/to/manifest.json \
//! ARMADA_FIXTURENET_RPC=http://host:port \
//! cargo test --test fixturenet_e2e -- --ignored --nocapture
//! ```
//!
//! or `scripts/run-fixturenet-e2e.sh /path/to/manifest.json [http://host:port]`.
//!
//! A live test that cannot reach its env var or its manifest field PANICS
//! with a clear message (`load_live_manifest`/`live_rpc_url` below) —
//! never silently skips and never falls back to a placeholder value
//! standing in for a real on-chain fact.

use std::env;
use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use armada_crypto::{Address, PersonaSigningKey, Zeroizing, B256, U256};
use armada_daemon::hub_custodian_rpc::HubCustodianRpcClient;
use armada_daemon::{checkpoint_abi, hub_option2, nitro_abi, nitro_peer, option2_swap, pool_wallet, poseidon_t3, raw_tx};
use serde_json::Value;

// ---------------------------------------------------------------------
// Functional core: typed, fail-closed manifest parsing. Parse once, at
// this boundary, into a type every live test below reads from directly —
// never a raw `serde_json::Value` re-walked per test.
// ---------------------------------------------------------------------

/// One `testAccounts[]` entry, fully resolved: the real secp256k1
/// private key `privateKeyFile` names (relative to the manifest's own
/// directory), never just the address — the live challenge/checkpoint
/// test needs real keys to sign real Nitro channel states with.
#[derive(Clone, PartialEq, Eq)]
pub struct TestAccount {
    pub address: Address,
    pub private_key: [u8; 32],
}

impl fmt::Debug for TestAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestAccount").field("address", &self.address).finish_non_exhaustive()
    }
}

/// A parsed armada-nitro PoS fixturenet deployment manifest: every field
/// is a required, already-validated, non-zero value. A manifest missing a
/// field, or naming the zero address/zero group-key coordinate for one,
/// is refused by `parse_manifest` below — never carried through as an
/// `Option`/placeholder a caller could forget to check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixturenetManifest {
    pub chain_id: u64,
    /// `network.hostRpcUrl` (falling back to `network.rpcUrl`) — optional
    /// because `ARMADA_FIXTURENET_RPC` may override it; `live_rpc_url`
    /// below is the single place that resolves the two.
    pub rpc_url: Option<String>,
    /// `armadaSol.pool` — the SOLE deploy path's own privacy pool; this
    /// module never falls back to a legacy `armada.pool`.
    pub pool: Address,
    pub usdc: Address,
    /// `charterAdjudicatorSol.adjudicatorSol` — the real, full-Nitro-
    /// parity, note-native channel adjudicator.
    pub adjudicator: Address,
    /// `charterHubCustodian.hubCustodianSol`.
    pub hub_custodian: Address,
    /// `charterConsensusApp.consensusAppSol` — the zero-arg, unanimous-
    /// only `ConsensusAppSol` every Nitro channel's `FixedPart.
    /// appDefinition` in this suite points at.
    pub consensus_app: Address,
    /// `charterHubCustodian.groupKeyX`.
    pub group_key_x: U256,
    /// `charterHubCustodian.groupKeyY`.
    pub group_key_y: U256,
    /// `testAccounts[0].address` — used as the live daemon's
    /// `--relayer-sender` (an address the daemon reads, never signs
    /// with here): a real PoS node need not have any `eth_accounts()`
    /// unlocked, so the daemon's own `eth_accounts()[0]` fallback
    /// (`lib.rs::run`) cannot be relied on against a live fixturenet.
    pub relayer_sender: Address,
    /// Every `testAccounts[]` entry, address AND real resolved private
    /// key — the live challenge/checkpoint test's own Nitro channel
    /// participants and watchtower checkpoint signer are drawn from
    /// here.
    pub test_accounts: Vec<TestAccount>,
    /// `assets.waUSDC` (Wave B1, ADR-0017 Option 2) — the deployed Aave v3
    /// `StataToken` ERC-4626 vault address this suite's 10th live test
    /// wires via `--wa-usdc`. Optional (`None` when the manifest's own
    /// `assets` section omits it) so every pre-existing manifest-parsing
    /// unit test keeps passing unchanged.
    pub wa_usdc: Option<Address>,
}

#[derive(Debug)]
pub struct ManifestError(pub String);

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for ManifestError {}

fn required_field<'a>(v: &'a Value, parent: &str, key: &str) -> Result<&'a Value, ManifestError> {
    v.get(key)
        .filter(|v| !v.is_null())
        .ok_or_else(|| ManifestError(format!("manifest missing required '{parent}.{key}'")))
}

fn required_address(v: &Value, path: &str) -> Result<Address, ManifestError> {
    let s = v.as_str().ok_or_else(|| ManifestError(format!("{path}: expected an address string")))?;
    let addr: Address = s.parse().map_err(|e| ManifestError(format!("{path}: bad address '{s}': {e}")))?;
    if addr == Address::ZERO {
        return Err(ManifestError(format!("{path}: zero address is never a valid deployment target")));
    }
    Ok(addr)
}

fn required_u256_hex(v: &Value, path: &str) -> Result<U256, ManifestError> {
    let s = v.as_str().ok_or_else(|| ManifestError(format!("{path}: expected a hex string")))?;
    let digits = s.strip_prefix("0x").unwrap_or(s);
    if digits.is_empty() {
        return Err(ManifestError(format!("{path}: empty hex string")));
    }
    let n = U256::from_str_radix(digits, 16).map_err(|e| ManifestError(format!("{path}: bad hex '{s}': {e}")))?;
    if n.is_zero() {
        return Err(ManifestError(format!("{path}: zero is never a valid FROST group-key coordinate")));
    }
    Ok(n)
}

fn required_string<'a>(v: &'a Value, path: &str) -> Result<&'a str, ManifestError> {
    v.as_str().ok_or_else(|| ManifestError(format!("{path}: expected a string")))
}

/// Reads and hex-decodes a real secp256k1 private key from
/// `base_dir.join(rel_path)` (`testAccounts[i].privateKeyFile`, relative
/// to the manifest's own directory) — fail-closed on a missing file, bad
/// hex, or a length other than 32 bytes, never a best-effort partial
/// read.
fn read_private_key(base_dir: &Path, rel_path: &str, path: &str) -> Result<[u8; 32], ManifestError> {
    let key_path = base_dir.join(rel_path);
    let raw = std::fs::read_to_string(&key_path)
        .map_err(|e| ManifestError(format!("{path}: reading {}: {e}", key_path.display())))?;
    let trimmed = raw.trim();
    let digits = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    let bytes = armada_crypto::hex::decode(digits)
        .map_err(|e| ManifestError(format!("{path}: {}: not valid hex: {e}", key_path.display())))?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
        ManifestError(format!(
            "{path}: {}: expected a 32-byte private key, got {} bytes",
            key_path.display(),
            bytes.len()
        ))
    })
}

/// Parses an armada-nitro deployment manifest.json. Fail-closed: any
/// missing or zero-valued required field is a hard `Err`, never a
/// defaulted/placeholder value silently forwarded downstream.
/// `base_dir` resolves every `testAccounts[].privateKeyFile` (relative to
/// the manifest's own directory — `load_live_manifest` passes the real
/// manifest's parent directory; `manifest_parsing_tests` passes this
/// crate's own committed `tests/fixtures/`).
pub fn parse_manifest(raw: &str, base_dir: &Path) -> Result<FixturenetManifest, ManifestError> {
    let v: Value = serde_json::from_str(raw).map_err(|e| ManifestError(format!("malformed manifest JSON: {e}")))?;

    let network = required_field(&v, "manifest", "network")?;
    let chain_id = network
        .get("chainId")
        .and_then(Value::as_u64)
        .ok_or_else(|| ManifestError("network.chainId missing or not a number".to_string()))?;
    let rpc_url = network
        .get("hostRpcUrl")
        .and_then(Value::as_str)
        .or_else(|| network.get("rpcUrl").and_then(Value::as_str))
        .map(str::to_string);

    let armada = required_field(&v, "manifest", "armada")?;
    let usdc = required_address(required_field(armada, "armada", "usdc")?, "armada.usdc")?;

    let armada_sol = required_field(&v, "manifest", "armadaSol")?;
    let pool = required_address(required_field(armada_sol, "armadaSol", "pool")?, "armadaSol.pool")?;

    let hub_custodian_section = required_field(&v, "manifest", "charterHubCustodian")?;
    let hub_custodian = required_address(
        required_field(hub_custodian_section, "charterHubCustodian", "hubCustodianSol")?,
        "charterHubCustodian.hubCustodianSol",
    )?;
    let group_key_x = required_u256_hex(
        required_field(hub_custodian_section, "charterHubCustodian", "groupKeyX")?,
        "charterHubCustodian.groupKeyX",
    )?;
    let group_key_y = required_u256_hex(
        required_field(hub_custodian_section, "charterHubCustodian", "groupKeyY")?,
        "charterHubCustodian.groupKeyY",
    )?;

    let consensus_app_section = required_field(&v, "manifest", "charterConsensusApp")?;
    let consensus_app = required_address(
        required_field(consensus_app_section, "charterConsensusApp", "consensusAppSol")?,
        "charterConsensusApp.consensusAppSol",
    )?;

    let adjudicator_section = required_field(&v, "manifest", "charterAdjudicatorSol")?;
    let adjudicator = required_address(
        required_field(adjudicator_section, "charterAdjudicatorSol", "adjudicatorSol")?,
        "charterAdjudicatorSol.adjudicatorSol",
    )?;

    let test_accounts_raw = v
        .get("testAccounts")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or_else(|| ManifestError("manifest missing non-empty 'testAccounts'".to_string()))?;
    let mut test_accounts = Vec::with_capacity(test_accounts_raw.len());
    for (i, entry) in test_accounts_raw.iter().enumerate() {
        let prefix = format!("testAccounts[{i}]");
        let address = required_address(required_field(entry, &prefix, "address")?, &format!("{prefix}.address"))?;
        let private_key_file =
            required_string(required_field(entry, &prefix, "privateKeyFile")?, &format!("{prefix}.privateKeyFile"))?;
        let private_key = read_private_key(base_dir, private_key_file, &format!("{prefix}.privateKeyFile"))?;
        test_accounts.push(TestAccount { address, private_key });
    }
    let relayer_sender = test_accounts[0].address;

    let wa_usdc = v
        .get("assets")
        .and_then(|assets| assets.get("waUSDC"))
        .map(|addr_v| required_address(addr_v, "assets.waUSDC"))
        .transpose()?;

    Ok(FixturenetManifest {
        chain_id,
        rpc_url,
        pool,
        usdc,
        adjudicator,
        hub_custodian,
        consensus_app,
        group_key_x,
        group_key_y,
        relayer_sender,
        test_accounts,
        wa_usdc,
    })
}

// ---------------------------------------------------------------------
// Pure unit tests — always run under plain `cargo test`, zero network.
// ---------------------------------------------------------------------

#[cfg(test)]
mod manifest_parsing_tests {
    use super::*;

    const FIXTURE: &str = include_str!("fixtures/fixturenet_manifest.json");

    /// `testAccounts[].privateKeyFile` in the committed fixture is
    /// relative to this directory (`tests/fixtures/keys/*.key`, the real
    /// private keys of the well-known anvil/hardhat mnemonic's accounts 0
    /// and 1 — public, not secrets).
    fn fixture_dir() -> PathBuf {
        PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures"))
    }

    fn edit(mutate: impl FnOnce(&mut Value)) -> String {
        let mut v: Value = serde_json::from_str(FIXTURE).expect("fixture is valid JSON");
        mutate(&mut v);
        v.to_string()
    }

    #[test]
    fn parses_a_realistic_fixturenet_manifest() {
        let manifest = parse_manifest(FIXTURE, &fixture_dir()).expect("fixture parses");
        assert_eq!(manifest.chain_id, 1337);
        assert_eq!(manifest.rpc_url.as_deref(), Some("http://127.0.0.1:8545"));
        assert_eq!(manifest.pool, "0x0000000000000000000000000000000000002001".parse::<Address>().unwrap());
        assert_eq!(manifest.usdc, "0x0000000000000000000000000000000000001002".parse::<Address>().unwrap());
        assert_eq!(manifest.adjudicator, "0x0000000000000000000000000000000000003001".parse::<Address>().unwrap());
        assert_eq!(manifest.hub_custodian, "0x0000000000000000000000000000000000003003".parse::<Address>().unwrap());
        assert_eq!(manifest.consensus_app, "0x0000000000000000000000000000000000003002".parse::<Address>().unwrap());
        assert_eq!(
            manifest.group_key_x,
            U256::from_str_radix("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179", 16).unwrap()
        );
        assert_eq!(
            manifest.group_key_y,
            U256::from_str_radix("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b", 16).unwrap()
        );
        assert_eq!(manifest.relayer_sender, "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266".parse::<Address>().unwrap());
        assert_eq!(manifest.wa_usdc, Some("0x0000000000000000000000000000000000004003".parse::<Address>().unwrap()));
        assert_eq!(manifest.test_accounts.len(), 2);
        assert_eq!(
            manifest.test_accounts[0].address,
            "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266".parse::<Address>().unwrap()
        );
        assert_eq!(
            manifest.test_accounts[1].address,
            "0x70997970C51812dc3A010C7d01b50e0d17dc79C8".parse::<Address>().unwrap()
        );
        // Known-answer: the real private key of the well-known anvil/
        // hardhat mnemonic's account 0 (`cast wallet private-key
        // --mnemonic "test test ... junk" --mnemonic-index 0`).
        assert_eq!(
            manifest.test_accounts[0].private_key,
            <[u8; 32]>::try_from(
                armada_crypto::hex::decode("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
                    .unwrap()
                    .as_slice()
            )
            .unwrap()
        );
    }

    #[test]
    fn parses_manifest_with_no_assets_section_as_wa_usdc_none() {
        let raw = edit(|v| {
            v.as_object_mut().unwrap().remove("assets");
        });
        let manifest = parse_manifest(&raw, &fixture_dir()).expect("missing optional 'assets' section still parses");
        assert_eq!(manifest.wa_usdc, None);
    }

    #[test]
    fn rejects_manifest_missing_armada_sol() {
        let raw = edit(|v| {
            v.as_object_mut().unwrap().remove("armadaSol");
        });
        let err = parse_manifest(&raw, &fixture_dir()).expect_err("missing armadaSol must fail closed");
        assert!(err.0.contains("armadaSol"), "{}", err.0);
    }

    #[test]
    fn rejects_manifest_missing_charter_hub_custodian() {
        let raw = edit(|v| {
            v.as_object_mut().unwrap().remove("charterHubCustodian");
        });
        let err = parse_manifest(&raw, &fixture_dir()).expect_err("missing charterHubCustodian must fail closed");
        assert!(err.0.contains("charterHubCustodian"), "{}", err.0);
    }

    #[test]
    fn rejects_manifest_missing_charter_consensus_app() {
        let raw = edit(|v| {
            v.as_object_mut().unwrap().remove("charterConsensusApp");
        });
        let err = parse_manifest(&raw, &fixture_dir()).expect_err("missing charterConsensusApp must fail closed");
        assert!(err.0.contains("charterConsensusApp"), "{}", err.0);
    }

    #[test]
    fn rejects_manifest_missing_charter_adjudicator_sol() {
        let raw = edit(|v| {
            v.as_object_mut().unwrap().remove("charterAdjudicatorSol");
        });
        let err = parse_manifest(&raw, &fixture_dir()).expect_err("missing charterAdjudicatorSol must fail closed");
        assert!(err.0.contains("charterAdjudicatorSol"), "{}", err.0);
    }

    #[test]
    fn rejects_manifest_missing_test_accounts() {
        let raw = edit(|v| {
            v.as_object_mut().unwrap().remove("testAccounts");
        });
        let err = parse_manifest(&raw, &fixture_dir()).expect_err("missing testAccounts must fail closed");
        assert!(err.0.contains("testAccounts"), "{}", err.0);
    }

    #[test]
    fn rejects_zero_address_hub_custodian() {
        let raw = edit(|v| {
            v["charterHubCustodian"]["hubCustodianSol"] =
                Value::String("0x0000000000000000000000000000000000000000".to_string());
        });
        let err = parse_manifest(&raw, &fixture_dir()).expect_err("zero hubCustodianSol address must fail closed");
        assert!(err.0.contains("zero address"), "{}", err.0);
    }

    #[test]
    fn rejects_zero_group_key_coordinate() {
        let raw = edit(|v| {
            v["charterHubCustodian"]["groupKeyX"] = Value::String("0x0".to_string());
        });
        let err = parse_manifest(&raw, &fixture_dir()).expect_err("zero groupKeyX must fail closed");
        assert!(err.0.contains("zero"), "{}", err.0);
    }

    #[test]
    fn rejects_test_account_naming_a_missing_private_key_file() {
        let raw = edit(|v| {
            v["testAccounts"][0]["privateKeyFile"] = Value::String("keys/does-not-exist.key".to_string());
        });
        let err = parse_manifest(&raw, &fixture_dir()).expect_err("missing privateKeyFile must fail closed");
        assert!(err.0.contains("does-not-exist.key"), "{}", err.0);
    }

    #[test]
    fn rejects_malformed_json() {
        let err = parse_manifest("{ not json", &fixture_dir()).expect_err("malformed JSON must fail closed");
        assert!(err.0.contains("malformed manifest JSON"), "{}", err.0);
    }
}

// ---------------------------------------------------------------------
// Live PoS fixturenet suite — every test below is #[ignore]d; run with
// `cargo test --test fixturenet_e2e -- --ignored --nocapture` plus the
// two env vars this module's doc comment names.
// ---------------------------------------------------------------------

fn env_var_or_panic(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| {
        panic!(
            "{name} must be set to run the live fixturenet suite — see this file's module doc \
             comment, or run scripts/run-fixturenet-e2e.sh"
        )
    })
}

fn load_live_manifest() -> FixturenetManifest {
    let path = env_var_or_panic("ARMADA_FIXTURENET_MANIFEST");
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("ARMADA_FIXTURENET_MANIFEST={path}: {e}"));
    let base_dir = Path::new(&path).parent().unwrap_or_else(|| Path::new(".")).to_path_buf();
    parse_manifest(&raw, &base_dir).unwrap_or_else(|e| panic!("ARMADA_FIXTURENET_MANIFEST={path}: {e}"))
}

fn live_rpc_url(manifest: &FixturenetManifest) -> String {
    env::var("ARMADA_FIXTURENET_RPC").ok().or_else(|| manifest.rpc_url.clone()).unwrap_or_else(|| {
        panic!("ARMADA_FIXTURENET_RPC is unset and the manifest has no network.hostRpcUrl/rpcUrl")
    })
}

fn live_client() -> (FixturenetManifest, HubCustodianRpcClient) {
    let manifest = load_live_manifest();
    let rpc_url = live_rpc_url(&manifest);
    let client = HubCustodianRpcClient::new(&rpc_url).unwrap_or_else(|e| panic!("ARMADA_FIXTURENET_RPC '{rpc_url}': {e}"));
    (manifest, client)
}

/// `eth_getCode` at every address the manifest names: a judge never fails
/// open, so an `RpcError` (chain unreachable, say) panics the test
/// instead of being swallowed into "no code" or "has code".
#[test]
#[ignore]
fn every_manifest_address_has_real_deployed_code() {
    let (manifest, client) = live_client();
    for (name, addr) in [
        ("armadaSol.pool", manifest.pool),
        ("armada.usdc", manifest.usdc),
        ("charterAdjudicatorSol.adjudicatorSol", manifest.adjudicator),
        ("charterHubCustodian.hubCustodianSol", manifest.hub_custodian),
        ("charterConsensusApp.consensusAppSol", manifest.consensus_app),
    ] {
        let has_code = client.has_code(addr).unwrap_or_else(|e| panic!("eth_getCode({name}={addr}): {e}"));
        assert!(has_code, "{name} ({addr}) has no deployed code on the live fixturenet");
    }
}

/// The real deployed `HubCustodian`'s `groupKeyX()`/`groupKeyY()` must
/// match the FROST group key the manifest itself recorded (the same
/// invariant `armada_nitro.py::verify` checks via `cast call`); `nonce()`
/// must simply be readable without an RPC error — this suite makes no
/// assumption about its exact value on a long-lived shared fixturenet.
#[test]
#[ignore]
fn hub_custodian_group_key_and_nonce_match_the_live_chain() {
    let (manifest, client) = live_client();
    let x = client.group_key_x(manifest.hub_custodian).expect("groupKeyX()");
    let y = client.group_key_y(manifest.hub_custodian).expect("groupKeyY()");
    assert_eq!(x, manifest.group_key_x, "on-chain groupKeyX diverged from the manifest's recorded FROST group key");
    assert_eq!(y, manifest.group_key_y, "on-chain groupKeyY diverged from the manifest's recorded FROST group key");
    client.nonce(manifest.hub_custodian).expect("nonce()");
}

/// Byte-for-byte parity between the real on-chain `operationHash(nonce,
/// target, value, data)` view call and `armada_crypto::
/// hub_custodian_operation_hash` — the one check that actually proves
/// `OPERATION_TYPEHASH` and the digest formula this crate is pinned to
/// still match the REAL deployed bytecode on the live chain's own real
/// `chainId`, not just a `cast` vector recorded once in a unit test.
#[test]
#[ignore]
fn operation_hash_matches_armada_crypto_byte_for_byte_on_the_live_chain() {
    let (manifest, client) = live_client();
    let live_chain_id = client.chain_id().expect("eth_chainId");
    assert_eq!(
        live_chain_id,
        U256::from(manifest.chain_id),
        "manifest network.chainId diverged from the live chain's real eth_chainId"
    );

    let nonce = client.nonce(manifest.hub_custodian).expect("nonce()");
    let target = manifest.adjudicator; // an arbitrary real on-chain address; never executed here
    let value = U256::ZERO;
    let data: &[u8] = b"";
    let onchain = client
        .operation_hash(manifest.hub_custodian, nonce, target, value, data)
        .expect("operationHash() view call");
    let offchain = armada_crypto::hub_custodian_operation_hash(live_chain_id, manifest.hub_custodian, nonce, target, value, data);
    assert_eq!(
        onchain, offchain,
        "FROST-only HubCustodian.operationHash() parity broke: the live contract's OPERATION_TYPEHASH/digest \
         formula diverged from armada_crypto::hub_custodian_operation_hash"
    );
}

/// `eth_getLogs` against the real deployed custodian from genesis to
/// `latest`, decoded via `decode_log` — the exact read path the
/// watchtower/poller uses every poll cycle (`lib.rs::spawn_evm_poller` ->
/// `watcher.rs`). Proves the live chain answers this query without an
/// RPC error and that every log it returns decodes cleanly (a log this
/// module's own `decode_log` cannot classify stays `None`, which is fine;
/// an `Err` here would mean a malformed `eth_getLogs` response).
#[test]
#[ignore]
fn hub_custodian_logs_are_readable_without_rpc_errors() {
    let (manifest, client) = live_client();
    client.get_hub_custodian_logs(manifest.hub_custodian).expect("eth_getLogs(hubCustodian) from genesis to latest");
}

// --- Real spawned `armada-daemon` subprocess, real HTTP/1.1 ---

struct FixturenetDaemon {
    child: Child,
    base_url: String,
}

impl FixturenetDaemon {
    /// Spawns the REAL compiled `armada-daemon` binary (`env!(
    /// "CARGO_BIN_EXE_armada-daemon")` — set by Cargo because this test
    /// binary's own package also builds that `[[bin]]`) wired to the
    /// live fixturenet, reading its real stdout for the `BOUND_ADDR=`
    /// line it prints once bound (same pattern as
    /// `tests/support/mod.rs::Anvil::spawn` and
    /// `scripts/test.mjs::spawnStage0DaemonArgs`) — never a fixed/guessed
    /// port.
    /// `checkpoint_signer_hex` (`Some("0x...")`) adds `--checkpoint-signer`
    /// — a real PoS node has no unlocked `eth_accounts()`, so the
    /// watchtower's own `checkpoint()` broadcast must sign locally
    /// (`raw_tx.rs`'s own doc comment); `None` preserves every OTHER live
    /// test in this file, which never broadcasts a checkpoint.
    fn spawn(
        manifest: &FixturenetManifest,
        rpc_url: &str,
        db_path: &Path,
        deploy_block: u64,
        checkpoint_signer_hex: Option<&str>,
    ) -> Self {
        let mut args = vec![
            "--listen".to_string(),
            "127.0.0.1:0".to_string(),
            "--db".to_string(),
            db_path.to_str().expect("utf8 scratch db path").to_string(),
            "--evm-rpc-url".to_string(),
            rpc_url.to_string(),
            "--hub-custodian".to_string(),
            manifest.hub_custodian.to_string(),
            "--chain-id".to_string(),
            manifest.chain_id.to_string(),
            "--pool".to_string(),
            manifest.pool.to_string(),
            "--adjudicator".to_string(),
            manifest.adjudicator.to_string(),
            "--usdc-address".to_string(),
            manifest.usdc.to_string(),
            "--relayer-sender".to_string(),
            manifest.relayer_sender.to_string(),
            "--poll-interval-ms".to_string(),
            "1000".to_string(),
            "--deploy-block".to_string(),
            deploy_block.to_string(),
        ];
        if let Some(hex_key) = checkpoint_signer_hex {
            args.push("--checkpoint-signer".to_string());
            args.push(hex_key.to_string());
        }
        Self::spawn_from_args(&args)
    }

    /// W8 chunk E4a: spawns the real `armada-daemon` binary wired with
    /// EVERY live PoS flag the 8th test needs on top of `spawn` above's
    /// own set — `--wallet-signer` (this daemon's own real on-chain
    /// broadcast identity, wiring `executor::LiveEvmExecutor` +
    /// `nitro_peer::NitroPeerManager`), `--consensus-app`, and
    /// `--circuits-dir` (`armada_prover::NativeGroth16Prover`, `POST
    /// /prover/prove`). `db_path` is NEVER removed/recreated here —
    /// the 8th test's own restart step spawns this twice against the
    /// EXACT SAME `db_path` to prove SQLite persistence survives a real
    /// process restart.
    fn spawn_live_pos(
        manifest: &FixturenetManifest,
        rpc_url: &str,
        db_path: &Path,
        deploy_block: u64,
        wallet_signer_hex: &str,
        circuits_dir: &Path,
    ) -> Self {
        let args = vec![
            "--listen".to_string(),
            "127.0.0.1:0".to_string(),
            "--db".to_string(),
            db_path.to_str().expect("utf8 scratch db path").to_string(),
            "--evm-rpc-url".to_string(),
            rpc_url.to_string(),
            "--chain-id".to_string(),
            manifest.chain_id.to_string(),
            "--usdc-address".to_string(),
            manifest.usdc.to_string(),
            "--pool".to_string(),
            manifest.pool.to_string(),
            "--adjudicator".to_string(),
            manifest.adjudicator.to_string(),
            "--hub-custodian".to_string(),
            manifest.hub_custodian.to_string(),
            "--consensus-app".to_string(),
            manifest.consensus_app.to_string(),
            "--relayer-sender".to_string(),
            manifest.relayer_sender.to_string(),
            "--wallet-signer".to_string(),
            wallet_signer_hex.to_string(),
            "--circuits-dir".to_string(),
            circuits_dir.to_str().expect("utf8 circuits dir").to_string(),
            "--poll-interval-ms".to_string(),
            "1000".to_string(),
            "--deploy-block".to_string(),
            deploy_block.to_string(),
        ];
        Self::spawn_from_args(&args)
    }

    /// Shared subprocess-spawn + `BOUND_ADDR=` read loop for `spawn` and
    /// `spawn_live_pos` above — the one place that actually launches
    /// `env!("CARGO_BIN_EXE_armada-daemon")`, so the two callers' own
    /// flag sets never drift on how the real binary is found or how its
    /// real bound port is discovered.
    fn spawn_from_args(args: &[String]) -> Self {
        let bin = env!("CARGO_BIN_EXE_armada-daemon");
        let mut child = Command::new(bin)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {bin}: {e}"));

        let stdout = child.stdout.take().expect("armada-daemon stdout piped");
        let mut reader = BufReader::new(stdout);
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut base_url: Option<String> = None;
        let mut line = String::new();
        while Instant::now() < deadline {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    if let Some(rest) = line.trim_end().strip_prefix("BOUND_ADDR=") {
                        base_url = Some(rest.to_string());
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let base_url = base_url.unwrap_or_else(|| {
            let _ = child.kill();
            panic!("armada-daemon did not print BOUND_ADDR within 15s");
        });
        FixturenetDaemon { child, base_url }
    }
}

impl Drop for FixturenetDaemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn parse_base_url(base_url: &str) -> (String, u16) {
    let rest = base_url.strip_prefix("http://").expect("BOUND_ADDR always starts with http://");
    let (host, port) = rest.split_once(':').expect("BOUND_ADDR always has a port");
    (host.to_string(), port.parse().expect("BOUND_ADDR port is numeric"))
}

/// One real HTTP/1.1 GET over a fresh `TcpStream` against the real
/// spawned daemon — deliberately NOT routed through any in-process
/// `server::handle` call: this is the real transport a real caller uses.
fn http_get(base_url: &str, path: &str) -> (u16, Value) {
    let (host, port) = parse_base_url(base_url);
    let mut stream = TcpStream::connect((host.as_str(), port)).unwrap_or_else(|e| panic!("connect {host}:{port}: {e}"));
    write!(stream, "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n")
        .expect("write request head");
    stream.flush().expect("flush request");

    let mut reader = BufReader::new(&stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).expect("read status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("malformed HTTP status line: {status_line:?}"));

    let mut content_length = 0usize;
    loop {
        let mut header_line = String::new();
        reader.read_line(&mut header_line).expect("read header line");
        let trimmed = header_line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = vec![0u8; content_length];
    reader.read_exact(&mut body).expect("read response body");
    let json: Value = serde_json::from_slice(&body).unwrap_or_else(|e| panic!("malformed JSON body for GET {path}: {e}"));
    (status, json)
}

/// One real HTTP/1.1 POST with a JSON body over a fresh `TcpStream`
/// against the real spawned daemon — the write-side counterpart to
/// `http_get` above, same real-transport discipline.
fn http_post(base_url: &str, path: &str, body: &str) -> (u16, Value) {
    let (host, port) = parse_base_url(base_url);
    let mut stream = TcpStream::connect((host.as_str(), port)).unwrap_or_else(|e| panic!("connect {host}:{port}: {e}"));
    write!(
        stream,
        "POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len(),
    )
    .expect("write request head");
    stream.write_all(body.as_bytes()).expect("write request body");
    stream.flush().expect("flush request");

    let mut reader = BufReader::new(&stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).expect("read status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("malformed HTTP status line: {status_line:?}"));

    let mut content_length = 0usize;
    loop {
        let mut header_line = String::new();
        reader.read_line(&mut header_line).expect("read header line");
        let trimmed = header_line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut resp_body = vec![0u8; content_length];
    reader.read_exact(&mut resp_body).expect("read response body");
    let json: Value =
        serde_json::from_slice(&resp_body).unwrap_or_else(|e| panic!("malformed JSON body for POST {path}: {e}"));
    (status, json)
}

fn scratch_db_path(name: &str) -> std::path::PathBuf {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("fixturenet-e2e");
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    let path = dir.join(format!("{name}.sqlite3"));
    let _ = std::fs::remove_file(&path);
    remove_stale_rust_watcher_sidecars(&dir, name);
    path
}

/// See `tests/poller_cbc_anvil.rs`'s own doc comment on this same helper.
fn remove_stale_rust_watcher_sidecars(dir: &std::path::Path, name: &str) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let prefix = format!("{name}.rust-watcher.");
    for entry in entries.flatten() {
        if entry.file_name().to_string_lossy().starts_with(&prefix) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Starts a REAL `armada-daemon` subprocess wired to the live fixturenet,
/// hits `/health`, the "channel" `/state` route, and the real
/// `/hub-custodian/status` route over real HTTP/1.1, and polls `/health`
/// (bounded) until the background watchtower/poller thread
/// (`lib.rs::spawn_evm_poller` -> `watcher.rs`) has advanced
/// `lastProcessedBlock` past its configured starting point — proving it
/// read real live PoS blocks through to completion without ever
/// reporting `lastError`.
#[test]
#[ignore]
fn daemon_serves_health_state_and_hub_custodian_routes_over_real_http_against_the_live_fixturenet() {
    let (manifest, client) = live_client();
    let rpc_url = live_rpc_url(&manifest);
    let chain_head = client.block_number().expect("eth_blockNumber");
    // Start the poller a handful of blocks behind the real tip so it has
    // real (but few) blocks to scan, instead of a multi-minute walk from
    // genesis on a long-lived shared fixturenet.
    let deploy_block = chain_head.saturating_sub(5);

    let daemon = FixturenetDaemon::spawn(&manifest, &rpc_url, &scratch_db_path("daemon"), deploy_block, None);

    let (status, health) = http_get(&daemon.base_url, "/health");
    assert_eq!(status, 200, "GET /health: {health}");
    assert_ne!(health["status"], Value::String("unhealthy".to_string()), "GET /health reported unhealthy: {health}");
    let hub = &health["chains"][0];
    assert!(hub["chainHead"].as_u64().unwrap_or(0) > 0, "GET /health: hub chainHead was not a real positive block height: {health}");
    assert!(hub["lastError"].is_null(), "GET /health: hub reported a real RPC error: {health}");

    let (status, state) = http_get(&daemon.base_url, "/state");
    assert_eq!(status, 200, "GET /state: {state}");
    assert!(state.get("mode").is_some(), "GET /state missing 'mode': {state}");

    let (status, hub_status) = http_get(&daemon.base_url, "/hub-custodian/status");
    assert_eq!(status, 200, "GET /hub-custodian/status: {hub_status}");
    assert_eq!(hub_status["custodian"], Value::String(manifest.hub_custodian.to_string()));
    let expected_x = format!("0x{:x}", manifest.group_key_x);
    let expected_y = format!("0x{:x}", manifest.group_key_y);
    assert_eq!(hub_status["group_key_x_hex"], Value::String(expected_x), "{hub_status}");
    assert_eq!(hub_status["group_key_y_hex"], Value::String(expected_y), "{hub_status}");

    // Bounded poll for the background poller to actually advance past
    // `deploy_block` — proves it is reading real live blocks end to end,
    // not just that the daemon answered its first request.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let (status, health) = http_get(&daemon.base_url, "/health");
        assert_eq!(status, 200, "GET /health: {health}");
        let hub = &health["chains"][0];
        assert!(hub["lastError"].is_null(), "GET /health: poller reported a real error mid-scan: {health}");
        let last_processed = hub["lastProcessedBlock"].as_u64().unwrap_or(0);
        if last_processed > deploy_block || last_processed >= chain_head {
            break;
        }
        if Instant::now() >= deadline {
            panic!(
                "poller never advanced lastProcessedBlock past {deploy_block} within 30s (last health: {health})"
            );
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

// --- Watchtower-in-the-loop: real challenge(), real checkpoint() ---

fn signing_key_for(account: &TestAccount) -> PersonaSigningKey {
    PersonaSigningKey::from_key_material(Zeroizing::new(account.private_key))
        .unwrap_or_else(|e| panic!("{}'s private key is not a valid secp256k1 scalar: {e}", account.address))
}

/// `PersonaSigningKey::sign_raw_digest`'s own 65-byte `(r, s, v)` output
/// (`v` in `{27, 28}`) into a real `nitro_abi::ChannelSignature` —
/// `AdjudicatorSol.recoverSignedBy`'s plain `ecrecover(digest, v, r, s)`
/// path uses `v`/`r`/`s` exactly as `sign_raw_digest` produces them
/// (`raw` is only consulted for an EIP-1271 contract-wallet participant;
/// every participant here is a plain EOA, so it stays empty).
fn channel_signature_from_raw(sig: &[u8; 65]) -> nitro_abi::ChannelSignature {
    nitro_abi::ChannelSignature { v: sig[64], r: B256::from_slice(&sig[0..32]), s: B256::from_slice(&sig[32..64]), raw: vec![] }
}

/// `watchtower_detects_live_challenge_and_submits_checkpoint_on_pos_fixturenet`:
/// the full watchtower-in-the-loop acceptance path against the real live
/// PoS fixturenet — NEVER anvil, NEVER mock_rpc:
///
/// 1. Builds a real Nitro channel (`FixedPart` pointing at the
///    manifest's own deployed `charterConsensusApp.consensusAppSol`,
///    with a fresh `channelNonce` so repeated runs never collide
///    on-chain) between two of the manifest's own funded
///    `testAccounts`.
/// 2. Builds and unanimously signs turn 1 ("stale", later challenged)
///    and turn 2 ("current", the real checkpoint) states — real
///    secp256k1 signatures over `nitro_abi::state_hash_of`'s own
///    digest, so the real deployed `ConsensusAppSol.stateIsSupported`
///    (`0x9936d812`) genuinely returns `(true, "")` for both.
/// 3. Spawns the real `armada-daemon` subprocess against the live PoS
///    RPC, wired with a real local secp256k1 `--checkpoint-signer` (a
///    real PoS `geth` has no unlocked `eth_accounts()` — see
///    `raw_tx.rs`'s own doc comment), drives its own internal state to
///    `held_turn = 2` (`Shield` -> `OpenYieldChannel` -> `AccrueYield`),
///    and registers the real signed turn-2 `checkpoint()` calldata via
///    `POST /watchtower/register-checkpoint`.
/// 4. Broadcasts the stale, real turn-1 `challenge()` transaction
///    directly against the live `charterAdjudicatorSol.adjudicatorSol`
///    (locally signed, `eth_sendRawTransaction` — the test plays "the
///    adversary" here; `armada-daemon` itself never calls
///    `challenge()`) and waits for its real mined receipt.
/// 5. Polls the daemon's own `/health`/`/watchtower/responses` AND the
///    real on-chain `ChallengeCleared` log for this exact channel until
///    the watchtower has detected the real `ChallengeRegistered` and
///    broadcast its own real `checkpoint()` — proving `turnNumRecord ==
///    2` (the real `ChallengeCleared.newTurnNumRecord`) and the
///    challenge cleared, with zero `lastError` throughout. (`statusOf`
///    itself is `internal` in the real `AdjudicatorSol` — it has no
///    external getter — so `ChallengeCleared`'s own event is the real
///    on-chain oracle this test reads, exactly as a real watcher
///    would.)
#[test]
#[ignore]
fn watchtower_detects_live_challenge_and_submits_checkpoint_on_pos_fixturenet() {
    let (manifest, client) = live_client();
    let rpc_url = live_rpc_url(&manifest);

    assert!(
        manifest.test_accounts.len() >= 4,
        "this test needs >= 4 funded testAccounts (2 Nitro channel participants, 1 challenge() \
         broadcaster, 1 distinct watchtower checkpoint signer) — manifest has {}",
        manifest.test_accounts.len()
    );
    let participant_0 = &manifest.test_accounts[0];
    let participant_1 = &manifest.test_accounts[1];
    let challenge_broadcaster = &manifest.test_accounts[2];
    let checkpoint_signer_account = &manifest.test_accounts[3];

    let participant_0_key = signing_key_for(participant_0);
    let participant_1_key = signing_key_for(participant_1);
    assert_eq!(participant_0_key.address, participant_0.address, "participant 0 key/address mismatch");
    assert_eq!(participant_1_key.address, participant_1.address, "participant 1 key/address mismatch");

    // A fresh, unique channelNonce so repeated runs against a long-lived
    // shared fixturenet never collide on the same on-chain channelId.
    let channel_nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("real wall clock")
        .as_nanos() as u64;

    let fixed_part = nitro_abi::FixedPart {
        participants: vec![participant_0.address, participant_1.address],
        channel_nonce,
        app_definition: manifest.consensus_app,
        challenge_duration: 300,
    };
    let channel_id = nitro_abi::channel_id_of(&fixed_part);

    // Turn 1 ("stale") and turn 2 ("current"): empty outcome/appData,
    // unanimously signed by both participants — `ConsensusAppSol::
    // stateIsSupported` requires `candidate.signedBy == fullMask`.
    let sign_state = |turn_num: u64| -> nitro_abi::SignedVariablePart {
        let variable_part = nitro_abi::VariablePart { outcome: vec![], app_data: vec![], turn_num, is_final: false };
        let state_hash = nitro_abi::state_hash_of(channel_id, &variable_part);
        let sig0 = participant_0_key.sign_raw_digest(state_hash.0);
        let sig1 = participant_1_key.sign_raw_digest(state_hash.0);
        nitro_abi::SignedVariablePart {
            variable_part,
            sigs: vec![channel_signature_from_raw(&sig0), channel_signature_from_raw(&sig1)],
        }
    };
    let turn1_candidate = sign_state(1);
    let turn2_candidate = sign_state(2);

    // `challenge()`'s own `challengerSig`: any participant may authorize
    // posting a challenge over the disputed (turn 1) state.
    let turn1_state_hash = nitro_abi::state_hash_of(channel_id, &turn1_candidate.variable_part);
    let challenge_digest = nitro_abi::forcemove_challenge_digest(turn1_state_hash);
    let challenger_sig = channel_signature_from_raw(&participant_0_key.sign_raw_digest(challenge_digest.0));

    let checkpoint_calldata = {
        let mut out = checkpoint_abi::checkpoint_selector().to_vec();
        out.extend_from_slice(&nitro_abi::encode_checkpoint_args(&fixed_part, &[], &turn2_candidate));
        out
    };
    let checkpoint_calldata_hex = format!("0x{}", armada_crypto::hex::encode(&checkpoint_calldata));

    let challenge_calldata = {
        let mut out = nitro_abi::challenge_selector().to_vec();
        out.extend_from_slice(&nitro_abi::encode_challenge_args(&fixed_part, &[], &turn1_candidate, &challenger_sig));
        out
    };

    let challenge_from_block = client.block_number().expect("eth_blockNumber");

    // Spawn the real armada-daemon subprocess, with a real local
    // secp256k1 checkpoint signer — the only broadcast path a real PoS
    // `geth` with no unlocked accounts accepts (`raw_tx.rs`'s own doc
    // comment).
    let checkpoint_signer_hex = format!("0x{}", armada_crypto::hex::encode(checkpoint_signer_account.private_key));
    let daemon = FixturenetDaemon::spawn(
        &manifest,
        &rpc_url,
        &scratch_db_path("watchtower-challenge"),
        challenge_from_block,
        Some(&checkpoint_signer_hex),
    );

    // Drive the daemon's own internal (Stage 0/1) state machine so its
    // `held_turn` matches our real signed turn-2 candidate's own
    // `turnNum`.
    let logical_channel_id: u64 = 1;
    let (status, resp) = http_post(&daemon.base_url, "/action", r#"{"type":"Shield","amount":100}"#);
    assert_eq!(status, 200, "Shield: {resp}");
    let (status, resp) = http_post(
        &daemon.base_url,
        "/action",
        &format!(r#"{{"type":"OpenYieldChannel","channel_id":{logical_channel_id},"amount":100}}"#),
    );
    assert_eq!(status, 200, "OpenYieldChannel: {resp}"); // turn_num == 1
    let (status, resp) = http_post(&daemon.base_url, "/action", r#"{"type":"AccrueYield","delta":1}"#);
    assert_eq!(status, 200, "AccrueYield: {resp}"); // turn_num == 2

    // Register the real signed turn-2 checkpoint calldata.
    let register_body =
        format!(r#"{{"channel_id":{logical_channel_id},"held_turn":2,"calldata_hex":"{checkpoint_calldata_hex}"}}"#);
    let (status, resp) = http_post(&daemon.base_url, "/watchtower/register-checkpoint", &register_body);
    assert_eq!(status, 200, "POST /watchtower/register-checkpoint: {resp}");

    // Broadcast the stale turn-1 challenge() directly against the live
    // adjudicator — the test plays "the adversary" here, locally signed
    // (a real PoS node has no unlocked accounts) and waits for its real
    // mined receipt.
    let broadcaster_hex = format!("0x{}", armada_crypto::hex::encode(challenge_broadcaster.private_key));
    let broadcaster =
        raw_tx::LocalSigner::from_private_key_hex(&broadcaster_hex).expect("valid challenge broadcaster private key");
    let challenge_tx_hash = broadcaster
        .sign_and_send(
            &client,
            manifest.chain_id,
            manifest.adjudicator,
            &challenge_calldata,
            checkpoint_abi::CHECKPOINT_GAS_LIMIT,
        )
        .unwrap_or_else(|e| panic!("challenge() broadcast failed: {e}"));

    let challenge_deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match client.get_transaction_receipt_status(challenge_tx_hash).expect("eth_getTransactionReceipt") {
            Some(receipt_status) => {
                assert!(receipt_status.confirmed, "challenge() transaction {challenge_tx_hash} reverted on-chain");
                break;
            }
            None => {
                if Instant::now() >= challenge_deadline {
                    panic!("challenge() transaction {challenge_tx_hash} did not confirm within 30s");
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    }

    // Independent on-chain proof the challenge really registered: a real
    // `ChallengeRegistered` log for THIS exact channelId.
    let latest = client.block_number().expect("eth_blockNumber");
    let challenge_registered_topic0 =
        B256::from(armada_crypto::generated::charter_abi::armada_nitro_adjudicator::CHALLENGE_REGISTERED_TOPIC0);
    let registered_logs = client
        .get_logs(manifest.adjudicator, challenge_from_block, latest, Some(&[challenge_registered_topic0]))
        .expect("eth_getLogs(ChallengeRegistered)");
    assert!(
        registered_logs.iter().any(|log| log.topics.get(1) == Some(&channel_id)),
        "no real on-chain ChallengeRegistered log for channelId {channel_id} found in blocks \
         {challenge_from_block}..={latest}"
    );

    // Bounded poll: the watchtower (background poller thread,
    // `lib.rs::spawn_evm_poller` -> `watcher.rs::EvmPoller::poll_once`)
    // must detect the real on-chain `ChallengeRegistered` and broadcast
    // its own real `checkpoint()` — proved by the daemon's own
    // `/watchtower/responses` recording a non-null `tx_hash` for our
    // logical channel, with `lastError` staying `null` throughout.
    let deadline = Instant::now() + Duration::from_secs(60);
    let checkpoint_tx_hash: B256 = loop {
        let (status, health) = http_get(&daemon.base_url, "/health");
        assert_eq!(status, 200, "GET /health: {health}");
        let hub = &health["chains"][0];
        assert!(hub["lastError"].is_null(), "GET /health: watchtower reported a real error: {health}");

        let (status, responses) = http_get(&daemon.base_url, "/watchtower/responses");
        assert_eq!(status, 200, "GET /watchtower/responses: {responses}");
        let found_tx_hash = responses["responses"]
            .as_array()
            .and_then(|rows| {
                rows.iter().find(|row| {
                    row["channel_id"].as_u64() == Some(logical_channel_id) && row["held_turn"].as_u64() == Some(2)
                })
            })
            .and_then(|row| row["tx_hash"].as_str());
        if let Some(tx_hash_str) = found_tx_hash {
            break tx_hash_str.parse().unwrap_or_else(|e| panic!("malformed tx_hash {tx_hash_str}: {e}"));
        }
        if Instant::now() >= deadline {
            panic!(
                "watchtower never broadcast a real checkpoint() for channel {logical_channel_id} within 60s \
                 (last /watchtower/responses: {responses})"
            );
        }
        std::thread::sleep(Duration::from_millis(500));
    };

    let checkpoint_deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match client.get_transaction_receipt_status(checkpoint_tx_hash).expect("eth_getTransactionReceipt") {
            Some(receipt_status) => {
                assert!(
                    receipt_status.confirmed,
                    "watchtower's checkpoint() transaction {checkpoint_tx_hash} reverted on-chain"
                );
                break;
            }
            None => {
                if Instant::now() >= checkpoint_deadline {
                    panic!("watchtower's checkpoint() transaction {checkpoint_tx_hash} did not confirm within 30s");
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    }

    // Independent on-chain proof the checkpoint really cleared the
    // challenge: a real `ChallengeCleared(channelId, newTurnNumRecord)`
    // log for THIS exact channelId, `newTurnNumRecord == 2` — the
    // on-chain fact `AdjudicatorSol.checkpoint()` only emits when it
    // clears an active, unexpired challenge (never `Checkpointed`,
    // which fires only when there was no prior challenge).
    let final_latest = client.block_number().expect("eth_blockNumber");
    let challenge_cleared_topic0 =
        B256::from(armada_crypto::generated::charter_abi::armada_nitro_adjudicator::CHALLENGE_CLEARED_TOPIC0);
    let cleared_logs = client
        .get_logs(manifest.adjudicator, challenge_from_block, final_latest, Some(&[challenge_cleared_topic0]))
        .expect("eth_getLogs(ChallengeCleared)");
    let our_cleared_log = cleared_logs.iter().find(|log| log.topics.get(1) == Some(&channel_id)).unwrap_or_else(|| {
        panic!(
            "no real on-chain ChallengeCleared log for channelId {channel_id} found in blocks \
             {challenge_from_block}..={final_latest}"
        )
    });
    let decoded = armada_daemon::watcher::decode_adjudicator_log(our_cleared_log)
        .expect("decode_adjudicator_log")
        .expect("ChallengeCleared decodes");
    match decoded {
        armada_daemon::watcher::DecodedAdjudicatorLog::ChallengeCleared(event) => {
            assert_eq!(
                event.new_turn_num_record, 2,
                "real on-chain ChallengeCleared.newTurnNumRecord was {}, expected 2 (the real signed turn-2 \
                 checkpoint state)",
                event.new_turn_num_record
            );
        }
        other => panic!("expected ChallengeCleared, decoded {other:?}"),
    }
}

// --- Pool scanner + native Groth16 prover + Nitro peer co-sign (W7 consolidation) ---

/// The same real `armada-circuits` release directory
/// `crates/armada-prover/tests/real_release_proof.rs` proves against —
/// this test reuses its committed `1x1_owned` fixture (below) rather
/// than re-deriving a second witness fixture. `ARMADA_CIRCUITS_RELEASE_DIR`
/// (W8 chunk E4a) makes the directory configurable — defaulting to the
/// unified plain+owned release Chunk E1 produced — so this suite can
/// point at a different release without editing source, mirroring
/// `ARMADA_FIXTURENET_MANIFEST`/`ARMADA_FIXTURENET_RPC`'s own
/// env-var-first convention.
fn armada_circuits_release_dir() -> PathBuf {
    PathBuf::from(env::var("ARMADA_CIRCUITS_RELEASE_DIR").unwrap_or_else(|_| {
        "/home/rix/code/git_puller/repos/armada-circuits/.worktrees/w1-circuits-owned-shapes/release/dev-20261211-full"
            .to_string()
    }))
}

fn parse_decimal_u256(s: &str) -> ruint::aliases::U256 {
    ruint::aliases::U256::from_str_radix(s, 10).unwrap_or_else(|e| panic!("decimal field element '{s}': {e}"))
}

/// Reads `crates/armada-prover/tests/fixtures/1x1_owned.json` (committed
/// alongside this crate's own `Cargo.toml`) and converts its `input`
/// object into `armada_prover::CircuitInputs` — the SAME real witness
/// `real_release_proof.rs`'s own `proves_and_verifies_a_real_1x1_owned_transaction`
/// proves against, never a second, independently-fabricated input set.
fn load_1x1_owned_inputs() -> armada_prover::CircuitInputs {
    let fixture_path = concat!(env!("CARGO_MANIFEST_DIR"), "/../armada-prover/tests/fixtures/1x1_owned.json");
    let raw = std::fs::read_to_string(fixture_path).unwrap_or_else(|e| panic!("{fixture_path}: {e}"));
    let v: Value = serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{fixture_path}: malformed JSON: {e}"));
    let input = v.get("input").and_then(Value::as_object).unwrap_or_else(|| panic!("{fixture_path}: missing 'input' object"));
    let mut inputs: armada_prover::CircuitInputs = std::collections::HashMap::new();
    for (name, value) in input {
        let values: Vec<ruint::aliases::U256> = match value {
            Value::String(s) => vec![parse_decimal_u256(s)],
            Value::Array(items) => {
                items.iter().map(|x| parse_decimal_u256(x.as_str().unwrap_or_else(|| panic!("{name}: expected a decimal string")))).collect()
            }
            other => panic!("{fixture_path}: unexpected input shape for '{name}': {other:?}"),
        };
        inputs.insert(name.clone(), values);
    }
    inputs
}

/// W7 consolidation acceptance: the three newly-wired Wave-7 modules,
/// each proven against the SAME live PoS fixturenet this whole suite
/// drives against — never anvil, never a mocked RPC peer, never a
/// synthetic circuit.
///
/// 1. `pool_wallet::PoolScanner::sync_from_rpc` ingests every real
///    `PoolSol` log from genesis to `latest`; its own in-memory
///    `MerkleTree16` root/next-leaf-index must equal the real deployed
///    `PoolSol.merkleRoot()`/`nextLeafIndex()` view calls — the one
///    check that actually proves the scanner's own incremental tree
///    construction matches the real on-chain tree, not just its own
///    internal bookkeeping.
/// 2. `armada_prover::NativeGroth16Prover::prove_shape("1x1_owned", ..)`
///    against the real `armada-circuits` release directory: a real
///    compiled Circom 2 wasm witness calculation, a real parsed
///    snarkjs `.zkey`, and a real BN254 Groth16 proof, self-verified
///    against the shape's own `vkey.json` before `prove_shape` ever
///    returns `Ok` (see that method's own doc comment) — nothing here
///    re-verifies it; a failed self-verification would already be an
///    `Err`.
/// 3. `nitro_peer::NitroPeerManager` (two independent SQLite-backed
///    peer identities, each one of the manifest's own funded
///    `testAccounts`) proposes and unanimously co-signs a real Nitro
///    channel turn whose `FixedPart.app_definition` is the manifest's
///    own real deployed `charterConsensusApp.consensusAppSol` (its
///    real deployed bytecode is confirmed via `eth_getCode` first),
///    then arms the resulting real checkpoint calldata into
///    `watchtower_checkpoint_payload` via `persist_watchtower_checkpoint`
///    — read back afterward to prove it is genuinely stored, not just
///    returned.
#[test]
#[ignore]
fn linux_daemon_pool_scanner_prover_and_nitro_peer_live_pos() {
    let (manifest, client) = live_client();

    // --- 1. PoolScanner::sync_from_rpc against the live PoolSol --------
    let scanner_db = scratch_db_path("pool-scanner-live");
    let mut scanner =
        pool_wallet::PoolScanner::open(&scanner_db, manifest.chain_id, manifest.pool).unwrap_or_else(|e| panic!("PoolScanner::open: {e}"));
    let to_block = client.block_number().expect("eth_blockNumber");
    scanner.sync_from_rpc(&client, manifest.pool, 0, to_block).unwrap_or_else(|e| panic!("PoolScanner::sync_from_rpc: {e}"));

    let merkle_root_ret = client
        .eth_call(manifest.pool, &armada_crypto::generated::charter_abi::pool_sol::MERKLE_ROOT_SELECTOR)
        .unwrap_or_else(|e| panic!("PoolSol.merkleRoot() eth_call: {e}"));
    assert!(merkle_root_ret.len() >= 32, "PoolSol.merkleRoot(): short return");
    let live_merkle_root = B256::from_slice(&merkle_root_ret[..32]);

    let next_leaf_index_ret = client
        .eth_call(manifest.pool, &armada_crypto::generated::charter_abi::pool_sol::NEXT_LEAF_INDEX_SELECTOR)
        .unwrap_or_else(|e| panic!("PoolSol.nextLeafIndex() eth_call: {e}"));
    assert!(next_leaf_index_ret.len() >= 32, "PoolSol.nextLeafIndex(): short return");
    let live_next_leaf_index: u64 = U256::from_be_slice(&next_leaf_index_ret[..32])
        .try_into()
        .unwrap_or_else(|e| panic!("PoolSol.nextLeafIndex() does not fit a u64: {e}"));

    assert_eq!(
        scanner.tree().root(),
        live_merkle_root,
        "PoolScanner's locally-reconstructed Merkle root diverged from the live on-chain PoolSol.merkleRoot()"
    );
    assert_eq!(
        scanner.tree().next_leaf_index(),
        live_next_leaf_index,
        "PoolScanner's locally-reconstructed next_leaf_index diverged from the live on-chain PoolSol.nextLeafIndex()"
    );

    // --- 2. NativeGroth16Prover against the real armada-circuits release ---
    let circuits_dir = armada_circuits_release_dir();
    let prover = armada_prover::NativeGroth16Prover::from_release_dir(&circuits_dir)
        .unwrap_or_else(|e| panic!("NativeGroth16Prover::from_release_dir({}): {e}", circuits_dir.display()));
    let inputs = load_1x1_owned_inputs();
    let proof = prover.prove_shape("1x1_owned", &inputs).unwrap_or_else(|e| panic!("prove_shape(1x1_owned): {e}"));
    assert_eq!(proof.public_signals.len(), 5, "1x1_owned has exactly 5 public signals (merkleRoot, boundParamsHash, nullifier, commitmentOut, ownerField)");

    // --- 3. NitroPeerManager co-signs a live channel turn targeting the real ConsensusAppSol ---
    assert!(
        manifest.test_accounts.len() >= 2,
        "this test needs >= 2 funded testAccounts (2 Nitro channel participants) — manifest has {}",
        manifest.test_accounts.len()
    );
    assert!(
        client.has_code(manifest.consensus_app).unwrap_or_else(|e| panic!("eth_getCode(consensus_app): {e}")),
        "manifest.consensus_app must be a real deployed ConsensusAppSol"
    );
    let participant_0 = &manifest.test_accounts[0];
    let participant_1 = &manifest.test_accounts[1];

    let mut peer0 = nitro_peer::NitroPeerManager::new(scratch_db_path("nitro-peer-0"), Zeroizing::new(participant_0.private_key))
        .unwrap_or_else(|e| panic!("NitroPeerManager::new (peer0): {e}"));
    let mut peer1 = nitro_peer::NitroPeerManager::new(scratch_db_path("nitro-peer-1"), Zeroizing::new(participant_1.private_key))
        .unwrap_or_else(|e| panic!("NitroPeerManager::new (peer1): {e}"));
    assert_eq!(peer0.address, participant_0.address, "peer0's derived address must match testAccounts[0]");
    assert_eq!(peer1.address, participant_1.address, "peer1's derived address must match testAccounts[1]");

    // A fresh, unique channelNonce so repeated runs against a long-lived
    // shared fixturenet never collide on the same on-chain channelId.
    let channel_nonce =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("real wall clock").as_nanos() as u64;
    let fixed_part = nitro_abi::FixedPart {
        participants: vec![peer0.address, peer1.address],
        channel_nonce,
        app_definition: manifest.consensus_app,
        challenge_duration: 300,
    };

    let (channel_id, peer0_sig, outcome0) = peer0
        .propose_channel(fixed_part.clone(), vec![], nitro_peer::ChannelKind::Ledger)
        .unwrap_or_else(|e| panic!("peer0.propose_channel: {e}"));
    match outcome0 {
        nitro_peer::TurnOutcome::Partial { signer_count: 1, participant_count: 2 } => {}
        other => panic!("expected a Partial(1, 2) outcome from propose_channel, got {other:?}"),
    }

    let (channel_id_echo, _peer1_sig, outcome1) = peer1
        .accept_channel(fixed_part, vec![], nitro_peer::ChannelKind::Ledger, peer0.address, peer0_sig)
        .unwrap_or_else(|e| panic!("peer1.accept_channel: {e}"));
    assert_eq!(channel_id_echo, channel_id, "both peers must derive the same channel_id from the same FixedPart");
    let registration = match outcome1 {
        nitro_peer::TurnOutcome::Unanimous { registration } => registration,
        other => panic!("expected an Unanimous turn-0 registration from accept_channel (2-of-2), got {other:?}"),
    };
    assert_eq!(registration.channel_id, channel_id);
    assert_eq!(registration.channel_nonce, channel_nonce);
    assert_eq!(registration.held_turn, 0);

    nitro_peer::persist_watchtower_checkpoint(&peer1.db_path, &registration)
        .unwrap_or_else(|e| panic!("persist_watchtower_checkpoint: {e}"));

    // Read back: the watchtower checkpoint payload is genuinely armed in
    // SQLite, not just a value this test happens to hold in memory.
    let conn = rusqlite::Connection::open(&peer1.db_path).expect("open peer1's own db");
    let stored_calldata_hex: String = conn
        .query_row(
            "SELECT calldata_hex FROM watchtower_checkpoint_payload WHERE channel_id = ?1",
            rusqlite::params![channel_nonce as i64],
            |row| row.get(0),
        )
        .unwrap_or_else(|e| panic!("watchtower_checkpoint_payload row for channel_nonce {channel_nonce}: {e}"));
    assert_eq!(
        stored_calldata_hex, registration.calldata_hex,
        "the persisted watchtower checkpoint calldata must match the real co-signed registration exactly"
    );
}

// --- Live shield + prover + receipt persistence across a real restart (Chunk E4a) ---

/// `keccak256("balanceOf(address)")[0..4]` — EIP-20's own standard
/// selector, computed here (never hand-transcribed), same discipline as
/// `executor.rs`'s own `ALLOWANCE_SELECTOR`/`encode_erc20_approve`.
fn balance_of_calldata(owner: Address) -> Vec<u8> {
    let selector = armada_crypto::keccak256(b"balanceOf(address)".as_slice());
    let mut data = Vec::with_capacity(36);
    data.extend_from_slice(&selector[0..4]);
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(owner.as_slice());
    data.extend_from_slice(&word);
    data
}

fn live_usdc_balance(client: &HubCustodianRpcClient, usdc: Address, owner: Address) -> U256 {
    let ret = client.eth_call(usdc, &balance_of_calldata(owner)).unwrap_or_else(|e| panic!("USDC.balanceOf: {e}"));
    assert!(ret.len() >= 32, "USDC.balanceOf: short return");
    U256::from_be_slice(&ret[..32])
}

fn live_merkle_root(client: &HubCustodianRpcClient, pool: Address) -> B256 {
    let ret = client
        .eth_call(pool, &armada_crypto::generated::charter_abi::pool_sol::MERKLE_ROOT_SELECTOR)
        .unwrap_or_else(|e| panic!("PoolSol.merkleRoot(): {e}"));
    assert!(ret.len() >= 32, "PoolSol.merkleRoot(): short return");
    B256::from_slice(&ret[..32])
}

fn live_next_leaf_index(client: &HubCustodianRpcClient, pool: Address) -> u64 {
    let ret = client
        .eth_call(pool, &armada_crypto::generated::charter_abi::pool_sol::NEXT_LEAF_INDEX_SELECTOR)
        .unwrap_or_else(|e| panic!("PoolSol.nextLeafIndex(): {e}"));
    assert!(ret.len() >= 32, "PoolSol.nextLeafIndex(): short return");
    U256::from_be_slice(&ret[..32]).try_into().unwrap_or_else(|e| panic!("PoolSol.nextLeafIndex() does not fit a u64: {e}"))
}

/// Chunk E4a's 8th live PoS Rust E2E test: the full Chunk E2 daemon
/// surface over real HTTP against the live PoS fixturenet — `GET
/// /config`, a live `POST /action` `Shield` (with the daemon's own
/// auto-approve pre-step and a real `PoolSol.shield` broadcast), `POST
/// /pool/sync` + `POST /pool/merkle-proof` against the real on-chain
/// Merkle tree, `POST /prover/prove` over real HTTP, and a real daemon
/// kill + restart against the EXACT SAME SQLite db proving
/// `core_model`/`action_receipts` both survive a real process restart —
/// never anvil, never a mocked RPC peer, never a synthetic proof.
#[test]
#[ignore]
fn linux_daemon_live_shield_prover_and_receipt_restart_on_pos() {
    let (manifest, client) = live_client();
    let rpc_url = live_rpc_url(&manifest);
    let wallet_account = &manifest.test_accounts[0];
    let wallet_signer_hex = format!("0x{}", armada_crypto::hex::encode(wallet_account.private_key));
    let circuits_dir = armada_circuits_release_dir();
    let chain_head = client.block_number().expect("eth_blockNumber");
    let deploy_block = chain_head.saturating_sub(5);
    let db_path = scratch_db_path("live-shield-prover-restart");

    let daemon = FixturenetDaemon::spawn_live_pos(&manifest, &rpc_url, &db_path, deploy_block, &wallet_signer_hex, &circuits_dir);

    // --- Step 1: GET /config --------------------------------------------
    let (status, config) = http_get(&daemon.base_url, "/config");
    assert_eq!(status, 200, "GET /config: {config}");
    assert_eq!(config["chain_id"].as_u64(), Some(manifest.chain_id), "{config}");
    assert_eq!(config["contracts"]["usdc"], Value::String(manifest.usdc.to_string()), "{config}");
    assert_eq!(config["contracts"]["pool"], Value::String(manifest.pool.to_string()), "{config}");
    assert_eq!(config["contracts"]["adjudicator"], Value::String(manifest.adjudicator.to_string()), "{config}");
    assert_eq!(config["contracts"]["hub_custodian"], Value::String(manifest.hub_custodian.to_string()), "{config}");
    assert_eq!(config["contracts"]["consensus_app"], Value::String(manifest.consensus_app.to_string()), "{config}");
    assert_eq!(config["wallet_address"], Value::String(wallet_account.address.to_string()), "{config}");
    assert_eq!(config["capabilities"]["live_executor"], Value::Bool(true), "{config}");
    assert_eq!(config["capabilities"]["prover"], Value::Bool(true), "{config}");
    assert_eq!(config["capabilities"]["pool_wallet"], Value::Bool(true), "{config}");
    assert_eq!(config["capabilities"]["nitro_peer"], Value::Bool(true), "{config}");

    // --- Step 2: pre-shield live state + initial pool sync --------------
    let balance_before = live_usdc_balance(&client, manifest.usdc, wallet_account.address);
    let next_leaf_index_before = live_next_leaf_index(&client, manifest.pool);

    let (status, sync0) = http_post(&daemon.base_url, "/pool/sync", &format!(r#"{{"from_block":0,"to_block":{chain_head}}}"#));
    assert_eq!(status, 200, "POST /pool/sync (initial): {sync0}");
    assert_eq!(
        sync0["merkle_root"],
        Value::String(live_merkle_root(&client, manifest.pool).to_string()),
        "POST /pool/sync merkle_root diverged from live PoolSol.merkleRoot(): {sync0}"
    );

    // --- Step 3: live POST /action Shield ---------------------------------
    let gross: u128 = 2_000_000;
    let net: u128 = 1_990_000;
    let random_npk_entropy =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("real wall clock").as_nanos();
    let npk = poseidon_t3::user_npk(U256::from(1u64), U256::from(random_npk_entropy));
    let shield_request = pool_wallet::ShieldRequest {
        preimage: pool_wallet::CommitmentPreimage {
            npk,
            token: pool_wallet::TokenData { token_type: pool_wallet::TokenType::Erc20, token_address: manifest.usdc, token_sub_id: U256::ZERO },
            value: gross,
        },
        ciphertext: pool_wallet::ShieldCiphertext {
            encrypted_bundle: [B256::from_slice(&[0x11; 32]), B256::from_slice(&[0x22; 32]), B256::from_slice(&[0x33; 32])],
            shield_key: B256::from_slice(&[0x44; 32]),
        },
    };
    let shield_calldata = pool_wallet::encode_pool_shield(&[shield_request], Address::ZERO);
    let shield_calldata_hex = format!("0x{}", armada_crypto::hex::encode(&shield_calldata));

    let (status, shield_resp) = http_post(
        &daemon.base_url,
        "/action",
        &format!(r#"{{"type":"Shield","amount":{net},"calldata":"{shield_calldata_hex}"}}"#),
    );
    assert_eq!(status, 200, "POST /action Shield: {shield_resp}");
    assert_eq!(shield_resp["accepted"], Value::Bool(true), "{shield_resp}");
    assert_eq!(shield_resp["mode"]["type"], Value::String("Shielded".to_string()), "{shield_resp}");
    assert_eq!(shield_resp["mode"]["balance"].as_u64(), Some(net as u64), "{shield_resp}");
    let receipts = shield_resp["receipts"].as_array().unwrap_or_else(|| panic!("missing 'receipts' array: {shield_resp}"));
    assert!(!receipts.is_empty(), "no receipts returned: {shield_resp}");
    for receipt in receipts {
        assert_eq!(receipt["status"], Value::Bool(true), "receipt did not mine successfully: {receipt}");
        assert!(receipt["block_number"].as_u64().unwrap_or(0) > 0, "receipt had no real block number: {receipt}");
        assert!(receipt["gas_used"].as_u64().unwrap_or(0) > 0, "receipt had no real gas used: {receipt}");
        let tx_hash = receipt["tx_hash"].as_str().unwrap_or_else(|| panic!("receipt missing tx_hash: {receipt}"));
        assert_ne!(tx_hash, format!("0x{}", "00".repeat(32)), "receipt tx_hash was the zero hash: {receipt}");
    }
    let shield_receipt = receipts
        .iter()
        .find(|r| r["effect_kind"] == Value::String("SubmitShield".to_string()))
        .unwrap_or_else(|| panic!("no SubmitShield receipt in {shield_resp}"));
    let shield_tx_hash = shield_receipt["tx_hash"].as_str().expect("SubmitShield receipt tx_hash").to_string();
    let shield_block_number = shield_receipt["block_number"].as_u64().expect("SubmitShield receipt block_number");

    let balance_after = live_usdc_balance(&client, manifest.usdc, wallet_account.address);
    assert_eq!(
        balance_before - balance_after,
        U256::from(gross),
        "USDC.balanceOf did not decrease by exactly the gross shield amount"
    );

    let new_chain_head = client.block_number().expect("eth_blockNumber");
    let next_leaf_index_after = live_next_leaf_index(&client, manifest.pool);
    assert_eq!(
        next_leaf_index_after - next_leaf_index_before,
        2,
        "PoolSol.nextLeafIndex() did not advance by exactly 2 (user note + Ruling-15 treasury fee note)"
    );

    // --- Step 4: POST /pool/sync + POST /pool/merkle-proof ----------------
    let (status, sync1) = http_post(
        &daemon.base_url,
        "/pool/sync",
        &format!(r#"{{"from_block":{},"to_block":{new_chain_head}}}"#, chain_head + 1),
    );
    assert_eq!(status, 200, "POST /pool/sync (post-shield): {sync1}");
    let live_root_after = live_merkle_root(&client, manifest.pool);
    assert_eq!(sync1["merkle_root"], Value::String(live_root_after.to_string()), "{sync1}");
    assert_eq!(sync1["next_leaf_index"].as_u64(), Some(next_leaf_index_after), "{sync1}");

    let net_commitment = poseidon_t3::commitment_hash(npk, poseidon_t3::erc20_token_id(manifest.usdc), net);
    let (status, proof_resp) =
        http_post(&daemon.base_url, "/pool/merkle-proof", &format!(r#"{{"commitment":"{net_commitment}"}}"#));
    assert_eq!(status, 200, "POST /pool/merkle-proof: {proof_resp}");
    assert_eq!(proof_resp["merkle_root"], Value::String(live_root_after.to_string()), "{proof_resp}");
    let path_elements = proof_resp["path_elements"].as_array().unwrap_or_else(|| panic!("missing 'path_elements': {proof_resp}"));
    assert_eq!(path_elements.len(), 16, "{proof_resp}");
    let leaf_index = proof_resp["leaf_index"].as_u64().unwrap_or_else(|| panic!("missing 'leaf_index': {proof_resp}"));
    let path_vec: Vec<B256> =
        path_elements.iter().map(|v| v.as_str().expect("path element string").parse().expect("valid B256 hex")).collect();
    let proof = pool_wallet::MerkleProof16 {
        leaf_index,
        root: live_root_after,
        path_elements: path_vec.clone().try_into().unwrap_or_else(|v: Vec<B256>| panic!("expected 16 path elements, got {}", v.len())),
    };
    assert!(pool_wallet::MerkleTree16::verify_proof(&proof, net_commitment), "local Merkle proof verification failed");

    // --- Step 5: POST /prover/prove over HTTP ------------------------------
    let inputs = load_1x1_owned_inputs();
    let mut inputs_map = serde_json::Map::new();
    for (name, values) in &inputs {
        inputs_map.insert(name.clone(), Value::Array(values.iter().map(|v| Value::String(format!("0x{v:x}"))).collect()));
    }
    let mut prove_body_map = serde_json::Map::new();
    prove_body_map.insert("shape".to_string(), Value::String("1x1_owned".to_string()));
    prove_body_map.insert("inputs".to_string(), Value::Object(inputs_map));
    let prove_body = Value::Object(prove_body_map).to_string();
    let (status, prove_resp) = http_post(&daemon.base_url, "/prover/prove", &prove_body);
    assert_eq!(status, 200, "POST /prover/prove: {prove_resp}");
    let public_signals = prove_resp["public_signals"].as_array().unwrap_or_else(|| panic!("missing 'public_signals': {prove_resp}"));
    assert_eq!(public_signals.len(), 5, "{prove_resp}");

    let (status, health_after_prove) = http_get(&daemon.base_url, "/health");
    assert_eq!(status, 200, "GET /health after proving: {health_after_prove}");

    // --- Step 6: kill + restart; SQLite persistence ------------------------
    drop(daemon);
    let restarted = FixturenetDaemon::spawn_live_pos(&manifest, &rpc_url, &db_path, deploy_block, &wallet_signer_hex, &circuits_dir);

    let (status, state) = http_get(&restarted.base_url, "/state");
    assert_eq!(status, 200, "GET /state (restarted): {state}");
    assert_eq!(state["mode"]["type"], Value::String("Shielded".to_string()), "{state}");
    assert_eq!(state["mode"]["balance"].as_u64(), Some(net as u64), "{state}");
    assert_eq!(state["history_count"].as_u64(), Some(1), "{state}");

    let (status, receipts_resp) = http_get(&restarted.base_url, "/action/receipts");
    assert_eq!(status, 200, "GET /action/receipts (restarted): {receipts_resp}");
    let restarted_receipts =
        receipts_resp["receipts"].as_array().unwrap_or_else(|| panic!("missing 'receipts': {receipts_resp}"));
    let restarted_shield_receipt = restarted_receipts
        .iter()
        .find(|r| r["effect_kind"] == Value::String("SubmitShield".to_string()))
        .unwrap_or_else(|| panic!("no persisted SubmitShield receipt after restart: {receipts_resp}"));
    assert_eq!(restarted_shield_receipt["tx_hash"], Value::String(shield_tx_hash.clone()), "{receipts_resp}");
    assert_eq!(restarted_shield_receipt["block_number"].as_u64(), Some(shield_block_number), "{receipts_resp}");
}

/// Chunk H2's 9th live PoS Rust E2E test: proves the real Hub Custodian 2-of-3
/// FROST peer service (`armada-daemon --frost-shares share-1,share-2 --hub-custodian ...`)
/// against live PoS Geth + Lighthouse:
/// 1. Fail-closed startup: mismatched `--frost-shares` against live
///    `HubCustodianSol.groupKeyX()/groupKeyY()` exits non-zero before binding.
/// 2. Live 2-daemon HTTP co-signing (`[aliceEOA, hubCustodianSol]`):
///    - Alice EOA daemon (`--wallet-signer`, `peer_kind == "eoa"`) and Hub Custodian
///      FROST daemon (`--frost-shares`, `peer_kind == "hub_custodian_frost"`) co-sign
///      turn 0 (`POST /channels/open`), turn 1, and turn 2 (`POST /channels/propose-turn`
///      + `POST /channels/sign-turn`), cryptographically verifying both ECDSA and 96-byte
///      EIP-1271 FROST signatures off-chain.
/// 3. Live on-chain EIP-1271 FROST verification on both `challenge()` and autonomous
///    watchtower `checkpoint()`:
///    - Adversary broadcasts stale turn-1 `AdjudicatorSol.challenge()` carrying Alice's
///      ECDSA sig + Hub Custodian's 96-byte FROST EIP-1271 sig (verified live by
///      `HubCustodianSol.isValidSignature -> FROSTExternal.verifySignature`).
///    - Watchtower autonomously confirms turn-2 `AdjudicatorSol.checkpoint()` using the
///      exact `calldata_hex` returned by Alice's `POST /channels/sign-turn` -> live
///      on-chain `ChallengeCleared` with `newTurnNumRecord == 2`.
#[test]
#[ignore]
fn two_daemons_eoa_and_hub_custodian_frost_peer_clear_live_pos_challenge() {
    let (manifest, client) = live_client();
    let rpc_url = live_rpc_url(&manifest);
    let manifest_path = env_var_or_panic("ARMADA_FIXTURENET_MANIFEST");
    let manifest_dir = Path::new(&manifest_path).parent().expect("manifest parent dir");
    let share1 = manifest_dir.join("share-1");
    let share2 = manifest_dir.join("share-2");
    assert!(share1.exists() && share2.exists(), "missing FROST shares at {} / {}", share1.display(), share2.display());

    // --- 1. Fail-closed startup check: mismatched FROST shares must exit non-zero ---
    let mut bad_rng = {
        use armada_crypto::rand_chacha::rand_core::SeedableRng as _;
        armada_crypto::rand_chacha::ChaCha20Rng::seed_from_u64(0xdead_beef)
    };
    let wrong_group = armada_crypto::FrostGroup::keygen_2_of_3(&mut bad_rng).expect("wrong keygen");
    let wrong_pkgs = wrong_group.serialize_key_packages().expect("serialize wrong pkgs");
    let bad_dir = scratch_db_path("bad-frost-shares").parent().unwrap().join("bad-frost-shares");
    std::fs::create_dir_all(&bad_dir).expect("mkdir bad_dir");
    let bad_s1 = bad_dir.join("share-1");
    let bad_s2 = bad_dir.join("share-2");
    std::fs::write(&bad_s1, format!(r#"{{"key_package":"{}"}}"#, wrong_pkgs[0])).expect("write bad s1");
    std::fs::write(&bad_s2, format!(r#"{{"key_package":"{}"}}"#, wrong_pkgs[1])).expect("write bad s2");
    let bad_out = Command::new(env!("CARGO_BIN_EXE_armada-daemon"))
        .args([
            "--listen",
            "127.0.0.1:0",
            "--db",
            scratch_db_path("bad-frost-daemon").to_str().unwrap(),
            "--evm-rpc-url",
            &rpc_url,
            "--hub-custodian",
            &manifest.hub_custodian.to_string(),
            "--relayer-sender",
            &manifest.relayer_sender.to_string(),
            "--frost-shares",
            &format!("{},{}", bad_s1.display(), bad_s2.display()),
            "--poll-interval-ms",
            "0",
        ])
        .output()
        .expect("run armada-daemon with mismatched FROST shares");
    assert!(
        !bad_out.status.success(),
        "expected armada-daemon to fail closed on mismatched --frost-shares, but exited 0"
    );

    // --- 2. Spawn real Alice EOA daemon + real Hub Custodian FROST daemon ---
    let alice_account = &manifest.test_accounts[0];
    let adversary_account = &manifest.test_accounts[2];
    let checkpoint_signer_account = &manifest.test_accounts[3];
    let alice_key_hex = format!("0x{}", armada_crypto::hex::encode(alice_account.private_key));
    let checkpoint_signer_hex = format!("0x{}", armada_crypto::hex::encode(checkpoint_signer_account.private_key));

    let alice_peer = FixturenetDaemon::spawn_from_args(&[
        "--listen".to_string(),
        "127.0.0.1:0".to_string(),
        "--db".to_string(),
        scratch_db_path("frost-e2e-alice").to_str().unwrap().to_string(),
        "--evm-rpc-url".to_string(),
        rpc_url.clone(),
        "--hub-custodian".to_string(),
        manifest.hub_custodian.to_string(),
        "--relayer-sender".to_string(),
        manifest.relayer_sender.to_string(),
        "--wallet-signer".to_string(),
        alice_key_hex,
        "--poll-interval-ms".to_string(),
        "0".to_string(),
    ]);

    let hub_peer = FixturenetDaemon::spawn_from_args(&[
        "--listen".to_string(),
        "127.0.0.1:0".to_string(),
        "--db".to_string(),
        scratch_db_path("frost-e2e-hub").to_str().unwrap().to_string(),
        "--evm-rpc-url".to_string(),
        rpc_url.clone(),
        "--hub-custodian".to_string(),
        manifest.hub_custodian.to_string(),
        "--relayer-sender".to_string(),
        manifest.relayer_sender.to_string(),
        "--frost-shares".to_string(),
        format!("{},{}", share1.display(), share2.display()),
        "--poll-interval-ms".to_string(),
        "0".to_string(),
    ]);

    let (st, alice_cfg) = http_get(&alice_peer.base_url, "/config");
    assert_eq!(st, 200, "alice /config: {alice_cfg}");
    assert_eq!(alice_cfg["peer_kind"], Value::String("eoa".to_string()), "{alice_cfg}");
    assert_eq!(alice_cfg["peer_address"], Value::String(alice_account.address.to_string()), "{alice_cfg}");

    let (st, hub_cfg) = http_get(&hub_peer.base_url, "/config");
    assert_eq!(st, 200, "hub /config: {hub_cfg}");
    assert_eq!(hub_cfg["peer_kind"], Value::String("hub_custodian_frost".to_string()), "{hub_cfg}");
    assert_eq!(hub_cfg["peer_address"], Value::String(manifest.hub_custodian.to_string()), "{hub_cfg}");

    // --- 3. Real 2-daemon HTTP co-signing for [aliceEOA, hubCustodianSol] ---
    let channel_nonce: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("wall clock")
        .as_secs()
        % 1_000_000_000;
    let fixed_part = nitro_abi::FixedPart {
        participants: vec![alice_account.address, manifest.hub_custodian],
        channel_nonce,
        app_definition: manifest.consensus_app,
        challenge_duration: 1000,
    };
    let wire_fp = nitro_peer::wire_fixed_part(&fixed_part);
    let open_req = serde_json::json!({
        "fixed_part": wire_fp,
        "initial_outcome": [],
        "kind": { "kind": "Ledger" },
    });
    let (st, alice_open) = http_post(&alice_peer.base_url, "/channels/open", &open_req.to_string());
    assert_eq!(st, 200, "alice open: {alice_open}");
    let channel_id_hex = alice_open["channel_id"].as_str().expect("channel_id").to_string();
    let expected_channel_id = nitro_abi::channel_id_of(&fixed_part);
    assert_eq!(channel_id_hex, expected_channel_id.to_string());

    let hub_open_req = serde_json::json!({
        "fixed_part": wire_fp,
        "initial_outcome": [],
        "kind": { "kind": "Ledger" },
        "proposer": alice_account.address.to_string(),
        "proposer_sig": alice_open["sig"],
    });
    let (st, hub_open) = http_post(&hub_peer.base_url, "/channels/open", &hub_open_req.to_string());
    assert_eq!(st, 200, "hub open: {hub_open}");
    assert_eq!(hub_open["sig"]["raw_hex"].as_str().map(str::len), Some(194), "expected 96-byte FROST sig: {hub_open}");

    let sign0_req = serde_json::json!({
        "channel_id": channel_id_hex,
        "signer": manifest.hub_custodian.to_string(),
        "sig": hub_open["sig"],
    });
    let (st, alice_sign0) = http_post(&alice_peer.base_url, "/channels/sign-turn", &sign0_req.to_string());
    assert_eq!(st, 200, "alice sign turn 0: {alice_sign0}");
    assert_eq!(alice_sign0["status"], Value::String("unanimous".to_string()), "{alice_sign0}");

    // Helper: co-sign turn N across Alice EOA daemon + Hub Custodian FROST daemon
    let co_sign = |turn_num: u64| -> (nitro_abi::ChannelSignature, nitro_abi::ChannelSignature, Value) {
        let vp = nitro_abi::VariablePart { outcome: Vec::new(), app_data: Vec::new(), turn_num, is_final: false };
        let wire_vp = nitro_peer::wire_variable_part(&vp);
        let prop_body = serde_json::json!({ "channel_id": channel_id_hex, "variable_part": wire_vp });
        let (st, a_prop) = http_post(&alice_peer.base_url, "/channels/propose-turn", &prop_body.to_string());
        assert_eq!(st, 200, "alice propose turn {turn_num}: {a_prop}");

        let hub_prop_body = serde_json::json!({
            "channel_id": channel_id_hex,
            "variable_part": wire_vp,
            "proposer": alice_account.address.to_string(),
            "proposer_sig": a_prop["sig"],
        });
        let (st, h_prop) = http_post(&hub_peer.base_url, "/channels/propose-turn", &hub_prop_body.to_string());
        assert_eq!(st, 200, "hub propose turn {turn_num}: {h_prop}");

        let sign_body = serde_json::json!({
            "channel_id": channel_id_hex,
            "signer": manifest.hub_custodian.to_string(),
            "sig": h_prop["sig"],
        });
        let (st, a_out) = http_post(&alice_peer.base_url, "/channels/sign-turn", &sign_body.to_string());
        assert_eq!(st, 200, "alice sign turn {turn_num}: {a_out}");
        assert_eq!(a_out["status"], Value::String("unanimous".to_string()), "{a_out}");

        let a_sig = nitro_peer::channel_signature_from_wire(
            &serde_json::from_value(a_prop["sig"].clone()).expect("wire alice sig"),
        )
        .expect("alice ChannelSignature");
        let h_sig = nitro_peer::channel_signature_from_wire(
            &serde_json::from_value(h_prop["sig"].clone()).expect("wire hub sig"),
        )
        .expect("hub ChannelSignature");
        (a_sig, h_sig, a_out)
    };

    let (alice_sig1, hub_sig1, _out1) = co_sign(1);
    let (_alice_sig2, _hub_sig2, out2) = co_sign(2);
    let checkpoint_calldata_hex = out2["calldata_hex"].as_str().expect("turn 2 calldata_hex").to_string();

    // --- 4. Arm watchtower with exact FROST-signed turn-2 calldata_hex & clear live stale challenge ---
    let challenge_from_block = client.block_number().expect("eth_blockNumber");
    let watchtower = FixturenetDaemon::spawn(
        &manifest,
        &rpc_url,
        &scratch_db_path("frost-e2e-watchtower"),
        challenge_from_block,
        Some(&checkpoint_signer_hex),
    );
    let (st, resp) = http_post(&watchtower.base_url, "/action", r#"{"type":"Shield","amount":100}"#);
    assert_eq!(st, 200, "Shield: {resp}");
    let (st, resp) = http_post(
        &watchtower.base_url,
        "/action",
        &format!(r#"{{"type":"OpenYieldChannel","channel_id":{channel_nonce},"amount":100}}"#),
    );
    assert_eq!(st, 200, "OpenYieldChannel: {resp}");
    let (st, resp) = http_post(&watchtower.base_url, "/action", r#"{"type":"AccrueYield","delta":1}"#);
    assert_eq!(st, 200, "AccrueYield: {resp}");

    let register_body = format!(
        r#"{{"channel_id":{channel_nonce},"held_turn":2,"calldata_hex":"{checkpoint_calldata_hex}"}}"#
    );
    let (st, resp) = http_post(&watchtower.base_url, "/watchtower/register-checkpoint", &register_body);
    assert_eq!(st, 200, "register-checkpoint: {resp}");

    let turn1_candidate = nitro_abi::SignedVariablePart {
        variable_part: nitro_abi::VariablePart { outcome: Vec::new(), app_data: Vec::new(), turn_num: 1, is_final: false },
        sigs: vec![alice_sig1, hub_sig1],
    };
    let alice_signing_key =
        PersonaSigningKey::from_key_material(Zeroizing::new(alice_account.private_key)).expect("alice signing key");
    let turn1_state_hash = nitro_abi::state_hash_of(expected_channel_id, &turn1_candidate.variable_part);
    let challenge_digest = nitro_abi::forcemove_challenge_digest(turn1_state_hash);
    let challenger_sig = channel_signature_from_raw(&alice_signing_key.sign_raw_digest(challenge_digest.0));
    let challenge_calldata = {
        let mut out = nitro_abi::challenge_selector().to_vec();
        out.extend_from_slice(&nitro_abi::encode_challenge_args(&fixed_part, &[], &turn1_candidate, &challenger_sig));
        out
    };

    let broadcaster_hex = format!("0x{}", armada_crypto::hex::encode(adversary_account.private_key));
    let broadcaster = raw_tx::LocalSigner::from_private_key_hex(&broadcaster_hex).expect("adversary signer");
    let challenge_tx_hash = broadcaster
        .sign_and_send(
            &client,
            manifest.chain_id,
            manifest.adjudicator,
            &challenge_calldata,
            checkpoint_abi::CHECKPOINT_GAS_LIMIT,
        )
        .unwrap_or_else(|e| panic!("FROST-signed challenge() broadcast failed: {e}"));

    let challenge_deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match client.get_transaction_receipt_status(challenge_tx_hash).expect("eth_getTransactionReceipt") {
            Some(receipt_status) => {
                assert!(receipt_status.confirmed, "FROST challenge() {challenge_tx_hash} reverted on-chain");
                break;
            }
            None => {
                assert!(Instant::now() < challenge_deadline, "FROST challenge() did not confirm within 30s");
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    }

    let watch_deadline = Instant::now() + Duration::from_secs(60);
    let cleared_topic = B256::from(armada_crypto::keccak256("ChallengeCleared(bytes32,uint48)").0);
    loop {
        let head = client.block_number().expect("eth_blockNumber");
        let logs = client
            .get_logs(manifest.adjudicator, challenge_from_block, head, Some(&[cleared_topic]))
            .expect("get_logs ChallengeCleared");
        if let Some(log) = logs.iter().find(|l| l.topics.get(1) == Some(&expected_channel_id)) {
            let new_turn = U256::from_be_slice(&log.data[..32]).to::<u64>();
            assert_eq!(new_turn, 2, "expected ChallengeCleared newTurnNumRecord == 2, got {new_turn}");
            break;
        }
        assert!(
            Instant::now() < watch_deadline,
            "watchtower did not clear FROST-signed challenge() within 60s for channel {expected_channel_id}"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Real `keccak256("transfer(address,uint256)")[0..4]` (`0xa9059cbb`) ERC-20
/// `transfer` calldata encoder — this test's own `testAccounts[1] ->
/// HubCustodianSol` USDC funding step, kept local to this module since no
/// existing export in this crate is `pub` for a plain ERC-20 transfer.
fn encode_erc20_transfer(to: Address, amount: U256) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 64);
    out.extend_from_slice(&[0xa9, 0x05, 0x9c, 0xbb]);
    out.extend_from_slice(&[0u8; 12]);
    out.extend_from_slice(to.as_slice());
    out.extend_from_slice(&amount.to_be_bytes::<32>());
    out
}

fn wait_for_real_confirmation(client: &HubCustodianRpcClient, tx_hash: B256, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match client.get_transaction_receipt_status(tx_hash).expect("eth_getTransactionReceipt") {
            Some(receipt_status) => {
                assert!(receipt_status.confirmed, "{what} transaction {tx_hash} reverted on-chain");
                break;
            }
            None => {
                if Instant::now() >= deadline {
                    panic!("{what} transaction {tx_hash} did not confirm within 30s");
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    }
}

/// Wave B1's 10th live PoS Rust E2E test: proves ADR-0017 Option 2
/// (AC-040..AC-043) wired end-to-end against live PoS Geth + Lighthouse —
/// `core_model::hub_swap_step` as the SOLE gate for Option 2 Hub FROST
/// signing, a real `hub_vault::HubVaultClient` wrap/redeem against a real
/// deployed Aave v3 `waUSDC`, and the AC-041 anti-bypass fail-closed
/// rejection on `POST /channels/propose-turn` for a registered Option 2
/// swap channel:
///
/// 1. Spawns the Hub Custodian FROST daemon (`--frost-shares`,
///    `--hub-custodian`, `--wa-usdc`, `--wallet-signer testAccounts[1]`)
///    and confirms `GET /config` reports `capabilities.hub_vault == true`
///    and `contracts.wa_usdc == manifest.wa_usdc`.
/// 2. Transfers 20 USDC from `testAccounts[1]` to the real deployed
///    `HubCustodianSol`, then `POST /hub/vault/wrap` — a real FROST-signed
///    `HubCustodianSol.execute()` depositing it into Aave v3 `waUSDC` —
///    and confirms `GET /hub/inventory` shows the real minted
///    `wa_usdc_balance`.
/// 3. `POST /hub/vault/redeem` — a real FROST-signed `execute()` redeeming
///    every minted share back into USDC.
/// 4. Opens a real 2-participant Nitro channel `[alice, hubCustodianSol]`,
///    registers it as an Option 2 swap channel (`POST /hub/swap/fund`),
///    proves `POST /channels/propose-turn` now fails closed (AC-041), then
///    runs the real `POST /hub/swap/quote` -> `POST /hub/swap/countersign`
///    round trip and confirms the real 96-byte FROST signature plus the
///    resulting `hub_swap_state == "HoldingYieldAsset"`.
#[test]
#[ignore]
fn option2_hub_frost_wrap_redeem_and_gated_swap_on_pos() {
    let (manifest, client) = live_client();
    let rpc_url = live_rpc_url(&manifest);
    let manifest_path = env_var_or_panic("ARMADA_FIXTURENET_MANIFEST");
    let manifest_dir = Path::new(&manifest_path).parent().expect("manifest parent dir");
    let share1 = manifest_dir.join("share-1");
    let share2 = manifest_dir.join("share-2");
    assert!(share1.exists() && share2.exists(), "missing FROST shares at {} / {}", share1.display(), share2.display());
    let wa_usdc = manifest.wa_usdc.expect("ARMADA_FIXTURENET_MANIFEST must configure assets.waUSDC for this test");

    let gas_account = &manifest.test_accounts[1];
    let gas_signer_hex = format!("0x{}", armada_crypto::hex::encode(gas_account.private_key));

    // --- 1. Spawn the Hub Custodian FROST daemon with the real Option 2 vault wired ---
    let hub = FixturenetDaemon::spawn_from_args(&[
        "--listen".to_string(),
        "127.0.0.1:0".to_string(),
        "--db".to_string(),
        scratch_db_path("option2-hub").to_str().unwrap().to_string(),
        "--evm-rpc-url".to_string(),
        rpc_url.clone(),
        "--hub-custodian".to_string(),
        manifest.hub_custodian.to_string(),
        "--wa-usdc".to_string(),
        wa_usdc.to_string(),
        "--chain-id".to_string(),
        manifest.chain_id.to_string(),
        "--usdc-address".to_string(),
        manifest.usdc.to_string(),
        "--pool".to_string(),
        manifest.pool.to_string(),
        "--adjudicator".to_string(),
        manifest.adjudicator.to_string(),
        "--relayer-sender".to_string(),
        manifest.relayer_sender.to_string(),
        "--wallet-signer".to_string(),
        gas_signer_hex.clone(),
        "--frost-shares".to_string(),
        format!("{},{}", share1.display(), share2.display()),
        "--poll-interval-ms".to_string(),
        "0".to_string(),
    ]);

    let (st, cfg) = http_get(&hub.base_url, "/config");
    assert_eq!(st, 200, "hub /config: {cfg}");
    assert_eq!(cfg["capabilities"]["hub_vault"], Value::Bool(true), "{cfg}");
    assert_eq!(cfg["contracts"]["wa_usdc"], Value::String(wa_usdc.to_string()), "{cfg}");
    assert_eq!(cfg["peer_kind"], Value::String("hub_custodian_frost".to_string()), "{cfg}");

    // --- 2. Transfer 20 USDC to HubCustodianSol, then wrap it into waUSDC ---
    let gas_broadcaster = raw_tx::LocalSigner::from_private_key_hex(&gas_signer_hex).expect("gas broadcaster signer");
    let twenty_usdc = U256::from(20_000_000u64);
    let transfer_calldata = encode_erc20_transfer(manifest.hub_custodian, twenty_usdc);
    let transfer_tx_hash = gas_broadcaster
        .sign_and_send(&client, manifest.chain_id, manifest.usdc, &transfer_calldata, 200_000)
        .unwrap_or_else(|e| panic!("USDC transfer to HubCustodianSol failed: {e}"));
    wait_for_real_confirmation(&client, transfer_tx_hash, "USDC transfer");

    let (st, wrap_resp) = http_post(&hub.base_url, "/hub/vault/wrap", r#"{"assets":"20000000","max_slippage_bps":200}"#);
    assert_eq!(st, 200, "POST /hub/vault/wrap: {wrap_resp}");
    let shares_minted: u64 =
        wrap_resp["shares_minted"].as_str().expect("shares_minted").parse().expect("shares_minted is a decimal u64");
    assert!(shares_minted >= 19_900_000, "expected >= 19_900_000 shares minted, got {shares_minted}: {wrap_resp}");

    let (st, inventory) = http_get(&hub.base_url, "/hub/inventory");
    assert_eq!(st, 200, "GET /hub/inventory: {inventory}");
    let wa_usdc_balance: u64 =
        inventory["wa_usdc_balance"].as_str().expect("wa_usdc_balance").parse().expect("decimal u64");
    assert!(wa_usdc_balance >= 19_900_000, "GET /hub/inventory wa_usdc_balance too low: {inventory}");

    // --- 3. Redeem every minted share back into USDC ---
    let (st, redeem_resp) =
        http_post(&hub.base_url, "/hub/vault/redeem", &format!(r#"{{"shares":"{shares_minted}","max_slippage_bps":200}}"#));
    assert_eq!(st, 200, "POST /hub/vault/redeem: {redeem_resp}");
    let assets_received: u64 =
        redeem_resp["assets_received"].as_str().expect("assets_received").parse().expect("decimal u64");
    assert!(assets_received >= 19_900_000, "expected >= 19_900_000 USDC redeemed, got {assets_received}: {redeem_resp}");

    // --- 4. Open a real [alice, hubCustodianSol] Nitro channel, register it
    // as an Option 2 swap channel, and prove the AC-041 anti-bypass gate ---
    let alice_account = &manifest.test_accounts[0];
    let alice_key_hex = format!("0x{}", armada_crypto::hex::encode(alice_account.private_key));
    let alice = FixturenetDaemon::spawn_from_args(&[
        "--listen".to_string(),
        "127.0.0.1:0".to_string(),
        "--db".to_string(),
        scratch_db_path("option2-alice").to_str().unwrap().to_string(),
        "--evm-rpc-url".to_string(),
        rpc_url.clone(),
        "--hub-custodian".to_string(),
        manifest.hub_custodian.to_string(),
        "--relayer-sender".to_string(),
        manifest.relayer_sender.to_string(),
        "--wallet-signer".to_string(),
        alice_key_hex,
        "--poll-interval-ms".to_string(),
        "0".to_string(),
    ]);

    let channel_nonce: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("wall clock")
        .as_secs()
        % 1_000_000_000
        + 1;
    let fixed_part = nitro_abi::FixedPart {
        participants: vec![alice_account.address, manifest.hub_custodian],
        channel_nonce,
        app_definition: manifest.consensus_app,
        challenge_duration: 1000,
    };
    let wire_fp = nitro_peer::wire_fixed_part(&fixed_part);
    let open_req = serde_json::json!({ "fixed_part": wire_fp, "initial_outcome": [], "kind": { "kind": "Ledger" } });
    let (st, alice_open) = http_post(&alice.base_url, "/channels/open", &open_req.to_string());
    assert_eq!(st, 200, "alice open: {alice_open}");
    let channel_id_hex = alice_open["channel_id"].as_str().expect("channel_id").to_string();
    let expected_channel_id = nitro_abi::channel_id_of(&fixed_part);
    assert_eq!(channel_id_hex, expected_channel_id.to_string());

    let hub_open_req = serde_json::json!({
        "fixed_part": wire_fp,
        "initial_outcome": [],
        "kind": { "kind": "Ledger" },
        "proposer": alice_account.address.to_string(),
        "proposer_sig": alice_open["sig"],
    });
    let (st, hub_open) = http_post(&hub.base_url, "/channels/open", &hub_open_req.to_string());
    assert_eq!(st, 200, "hub open: {hub_open}");

    let sign0_req = serde_json::json!({
        "channel_id": channel_id_hex,
        "signer": manifest.hub_custodian.to_string(),
        "sig": hub_open["sig"],
    });
    let (st, alice_sign0) = http_post(&alice.base_url, "/channels/sign-turn", &sign0_req.to_string());
    assert_eq!(st, 200, "alice sign turn 0: {alice_sign0}");
    assert_eq!(alice_sign0["status"], Value::String("unanimous".to_string()), "{alice_sign0}");

    // Registers `channel_id` as an Option 2 swap channel on the HUB
    // daemon's own `hub_option2_channels` table — `SwapFunded{user_usdc:
    // 20_000_000, hub_wa_usdc: 20_000_000}`.
    let fund_req = serde_json::json!({
        "channel_id": channel_id_hex,
        "channel_nonce": channel_nonce,
        "user_usdc": "20000000",
        "hub_wa_usdc": "20000000",
    });
    let (st, fund_resp) = http_post(&hub.base_url, "/hub/swap/fund", &fund_req.to_string());
    assert_eq!(st, 200, "POST /hub/swap/fund: {fund_resp}");
    assert_eq!(fund_resp["state"], Value::String("SwapFunded".to_string()), "{fund_resp}");

    // AC-041: Alice proposes turn 1 on her own daemon (self-signed), then
    // sends that proposal straight to the HUB daemon's `/channels/
    // propose-turn` — this MUST fail closed now that the channel is a
    // registered Option 2 swap channel.
    let bypass_vp = nitro_abi::VariablePart { outcome: Vec::new(), app_data: Vec::new(), turn_num: 1, is_final: false };
    let wire_bypass_vp = nitro_peer::wire_variable_part(&bypass_vp);
    let alice_propose_req = serde_json::json!({ "channel_id": channel_id_hex, "variable_part": wire_bypass_vp });
    let (st, alice_propose) = http_post(&alice.base_url, "/channels/propose-turn", &alice_propose_req.to_string());
    assert_eq!(st, 200, "alice self-propose turn 1: {alice_propose}");

    let bypass_req = serde_json::json!({
        "channel_id": channel_id_hex,
        "variable_part": wire_bypass_vp,
        "proposer": alice_account.address.to_string(),
        "proposer_sig": alice_propose["sig"],
    });
    let (st, bypass_resp) = http_post(&hub.base_url, "/channels/propose-turn", &bypass_req.to_string());
    assert_eq!(st, 400, "expected AC-041 fail-closed rejection, got {st}: {bypass_resp}");
    assert_eq!(
        bypass_resp["error"],
        Value::String("option2 swap channels must countersign via /hub/swap/countersign".to_string()),
        "{bypass_resp}"
    );

    // --- The REAL Option 2 swap path: /hub/swap/quote -> /hub/swap/countersign ---
    let quote_req = serde_json::json!({
        "channel_id": channel_id_hex,
        "direction": "usdc_to_wausdc",
        "amount_in": "10000000",
        "ttl_secs": 300,
    });
    let (st, quote_resp) = http_post(&hub.base_url, "/hub/swap/quote", &quote_req.to_string());
    assert_eq!(st, 200, "POST /hub/swap/quote: {quote_resp}");
    let amount_out: u64 = quote_resp["amount_out"].as_str().expect("amount_out").parse().expect("decimal u64");
    assert!(amount_out > 0, "{quote_resp}");

    let swap_balances = option2_swap::DualAssetBalances {
        user_usdc: 20_000_000 - 10_000_000,
        hub_usdc: 10_000_000,
        user_wa_usdc: amount_out,
        hub_wa_usdc: 20_000_000 - amount_out,
    };
    let user_dest = hub_option2::destination_of(alice_account.address);
    let hub_dest = hub_option2::destination_of(manifest.hub_custodian);
    let swap_outcome = option2_swap::build_dual_asset_outcome(manifest.usdc, wa_usdc, user_dest, hub_dest, swap_balances, 0);
    let swap_vp = nitro_abi::VariablePart { outcome: swap_outcome, app_data: Vec::new(), turn_num: 2, is_final: false };
    let wire_swap_vp = nitro_peer::wire_variable_part(&swap_vp);
    let alice_swap_propose_req = serde_json::json!({ "channel_id": channel_id_hex, "variable_part": wire_swap_vp });
    let (st, alice_swap_propose) = http_post(&alice.base_url, "/channels/propose-turn", &alice_swap_propose_req.to_string());
    assert_eq!(st, 200, "alice self-propose the real swap turn 2: {alice_swap_propose}");

    let countersign_req = serde_json::json!({
        "channel_id": channel_id_hex,
        "variable_part": wire_swap_vp,
        "proposer": alice_account.address.to_string(),
        "proposer_sig": alice_swap_propose["sig"],
    });
    let (st, countersign_resp) = http_post(&hub.base_url, "/hub/swap/countersign", &countersign_req.to_string());
    assert_eq!(st, 200, "POST /hub/swap/countersign: {countersign_resp}");
    assert_eq!(countersign_resp["hub_swap_state"], Value::String("HoldingYieldAsset".to_string()), "{countersign_resp}");
    assert_eq!(
        countersign_resp["sig"]["raw_hex"].as_str().map(str::len),
        Some(194),
        "expected a real 96-byte FROST EIP-1271 signature: {countersign_resp}"
    );
}
