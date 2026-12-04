//! `scripts/test.mjs --verify-hub-custodian-evm`'s fixture generator: the
//! ONE piece of this oracle that must run in Rust (real FROST
//! keygen/signing has no JS implementation in this repo, and none should
//! be added — one audited crypto core). Connects to a real `anvil` (its
//! `--evm-rpc-url` argv), deploys a real `HubCustodian` with a real
//! 2-of-3 FROST group, and precomputes three real FROST-signed
//! `execute()` payloads (`authorizeDelegate`, `revokeDelegate`,
//! `rotateGroupKey`, in that nonce order) plus a real delegate ECDSA
//! keypair — all printed as one JSON object on stdout. The JS oracle
//! submits each payload over real HTTP to a real `armada-daemon`
//! (`POST /hub-custodian/execute`) and cross-checks the result against
//! `cast call`; this binary itself never calls `execute` or judges
//! anything — it only emits real observations (the deployed values and
//! signatures), exactly `docs/ORACLES.md` §7's "emits observations, the
//! runner judges" split.
#![forbid(unsafe_code)]

use armada_crypto::rand_chacha::rand_core::SeedableRng;
use armada_crypto::rand_chacha::ChaCha20Rng;
use armada_crypto::{hub_custodian_abi as abi, hub_custodian_operation_hash, DelegateKey, FrostGroup, U256};
use armada_daemon::hub_custodian_rpc::HubCustodianRpcClient;

const REVOCATION_DELAY: u64 = 5;

fn hex_u256(v: U256) -> String {
    format!("0x{v:x}")
}

fn hex_bytes(data: &[u8]) -> String {
    format!("0x{}", armada_crypto::hex::encode(data))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let rpc_url = args
        .iter()
        .position(|a| a == "--evm-rpc-url")
        .and_then(|i| args.get(i + 1))
        .expect("usage: hub_custodian_fixture --evm-rpc-url <url>");

    let client = HubCustodianRpcClient::new(rpc_url).expect("valid RPC url");
    let deployer = client.accounts().expect("eth_accounts")[0];
    let chain_id = client.chain_id().expect("eth_chainId");

    let mut rng = ChaCha20Rng::seed_from_u64(0xA67);
    let group1 = FrostGroup::keygen_2_of_3(&mut rng).expect("FROST keygen (group 1)");
    let (group1_x, group1_y) = group1.group_key();

    let custodian = client
        .deploy_hub_custodian(deployer, group1_x, group1_y, U256::from(REVOCATION_DELAY))
        .expect("deploy HubCustodian");

    let delegate = DelegateKey::random(&mut rng);

    // Nonce 0: authorizeDelegate(delegate).
    let authorize_calldata = abi::encode_authorize_delegate(delegate.address);
    let authorize_hash =
        hub_custodian_operation_hash(chain_id, custodian, U256::from(0u64), custodian, U256::ZERO, &authorize_calldata);
    let authorize_sig = group1.sign_threshold(&[1, 2], authorize_hash, &mut rng).expect("sign authorizeDelegate");

    // Nonce 1: revokeDelegate(delegate).
    let revoke_calldata = abi::encode_revoke_delegate(delegate.address);
    let revoke_hash =
        hub_custodian_operation_hash(chain_id, custodian, U256::from(1u64), custodian, U256::ZERO, &revoke_calldata);
    let revoke_sig = group1.sign_threshold(&[2, 3], revoke_hash, &mut rng).expect("sign revokeDelegate");

    // Nonce 2: rotateGroupKey(group2).
    let group2 = FrostGroup::keygen_2_of_3(&mut rng).expect("FROST keygen (group 2)");
    let (group2_x, group2_y) = group2.group_key();
    let rotate_calldata = abi::encode_rotate_group_key(group2_x, group2_y);
    let rotate_hash =
        hub_custodian_operation_hash(chain_id, custodian, U256::from(2u64), custodian, U256::ZERO, &rotate_calldata);
    let rotate_sig = group1.sign_threshold(&[1, 3], rotate_hash, &mut rng).expect("sign rotateGroupKey");

    let fixture = serde_json::json!({
        "deployer": deployer.to_string(),
        "custodian": custodian.to_string(),
        "chain_id_hex": hex_u256(chain_id),
        "revocation_delay": REVOCATION_DELAY,
        "group1_key_x_hex": hex_u256(group1_x),
        "group1_key_y_hex": hex_u256(group1_y),
        "group2_key_x_hex": hex_u256(group2_x),
        "group2_key_y_hex": hex_u256(group2_y),
        "delegate_address": delegate.address.to_string(),
        "delegate_private_key_hex": hex_bytes(&delegate.to_bytes()),
        "authorize": {
            "data_hex": hex_bytes(&authorize_calldata),
            "commitment_x_hex": hex_u256(authorize_sig.commitment_x),
            "commitment_y_hex": hex_u256(authorize_sig.commitment_y),
            "z_hex": hex_u256(authorize_sig.z),
        },
        "revoke": {
            "data_hex": hex_bytes(&revoke_calldata),
            "commitment_x_hex": hex_u256(revoke_sig.commitment_x),
            "commitment_y_hex": hex_u256(revoke_sig.commitment_y),
            "z_hex": hex_u256(revoke_sig.z),
        },
        "rotate": {
            "data_hex": hex_bytes(&rotate_calldata),
            "commitment_x_hex": hex_u256(rotate_sig.commitment_x),
            "commitment_y_hex": hex_u256(rotate_sig.commitment_y),
            "z_hex": hex_u256(rotate_sig.z),
        },
    });

    println!("{fixture}");
}
