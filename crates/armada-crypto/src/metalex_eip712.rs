//! MetaLeX EIP-712 typed-data digest builders (M3, AC-036-adjacent): the
//! fixed-domain `CyberAgreementRegistry` `SignatureData`/`VoidSignatureData`
//! digests, a dynamic-domain builder for `RoundManager`/`DealManager`
//! officer signatures, `RicardianTripler` adoption's raw (non-EIP-712)
//! digest, Gnosis Safe `SafeTx`, EIP-2612 `Permit`, and `ArmadaGaslessShield`
//! v1 `ShieldIntent`. `#![forbid(unsafe_code)]` (crate-level): every digest
//! here is plain `alloy_primitives::keccak256` over a hand-built ABI word
//! layout — the same approach `crates/armada-crypto/src/hub_custodian.rs`
//! and `crates/armada-crypto/src/deposit_binding.rs` already use — never a
//! Solidity ABI codec dependency.
//!
//! A typed-data digest is always `crate::metalex::eip712_digest(domain_separator,
//! struct_hash)` (this crate's existing `"\x19\x01" || domain || structHash`
//! builder, re-exported from `crate::metalex`) over a per-message
//! `struct_hash`; the module below only builds the two inputs that feed it.
//!
//! # Ground truth
//!
//! `CyberAgreementRegistry`'s domain and `SignatureData`/`VoidSignatureData`
//! type strings were recovered verbatim from the real deployed source
//! (`CyberAgreementRegistry.sol`, MetaLex-Tech/cybercorps-contracts
//! `develop` branch — `name = "CyberAgreementRegistry"`, `version = "1"`,
//! `SIGNATUREDATA_TYPEHASH`/`VOIDSIGNATUREDATA_TYPEHASH` constants,
//! `_hashTypedDataV4`/`_hashVoidTypedDataV4`/`_hashStringArray`), and its
//! `DOMAIN_SEPARATOR()`/`SIGNATUREDATA_TYPEHASH()` are pinned against the
//! live Ethereum mainnet contract at
//! `0xa9E808B8eCBB60Bb19abF026B5b863215BC4c134` (`chainId=1`) — see the
//! unit tests below. `RoundManager`/`DealManager`'s dynamic per-consumer
//! domain mirrors `EIP712Lib.hashTypedData(name, version,
//! verifyingContract, structHash)` in the same repository (`src/libs/
//! EIP712Lib.sol`): the EIP-712 domain typehash and encoding are identical
//! to `CyberAgreementRegistry`'s own, only `name`/`version`/
//! `verifyingContract` vary per call site instead of being fixed at
//! construction.
//!
//! Gnosis Safe's `SafeTx` domain (`EIP712Domain(uint256 chainId,address
//! verifyingContract)` — no `name`/`version`, unlike the two domains
//! above) and its `SafeTx` type string are copied verbatim from
//! `safe-global/safe-contracts` `v1.3.0` `GnosisSafe.sol`
//! (`DOMAIN_SEPARATOR_TYPEHASH`/`SAFE_TX_TYPEHASH`). EIP-2612's `Permit`
//! type string is the standard verbatim from EIP-2612 itself. Every
//! typehash and every full digest below is cross-checked against `cast`
//! (Foundry's independent `keccak256`/ABI encoder — a completely separate
//! implementation, never this module hashing against itself) in
//! `scripts/test.mjs --verify-metalex-digests` and in this module's own
//! unit tests.
//!
//! `ArmadaGaslessShield` v1's `ShieldIntent` (domain name
//! `"ArmadaGaslessShield"`, version `"1"`) is this repository's own type —
//! `crates/daemon/src/relay.rs`'s `GaslessShieldWrapper.gaslessShield`
//! selector flow is the on-chain action it authorizes gaslessly: `owner`
//! (the shielding party), `pool` (the `PrivacyPool`/`GaslessShieldWrapper`
//! target), `commitment` (the note commitment being shielded), `amount`,
//! `nonce`, `deadline`.
//!
//! `RicardianTripler` adoption's digest is intentionally NOT EIP-712 typed
//! data — it is the bare `keccak256(abi.encode(details))` the pebble
//! statement names, so the caller ABI-encodes its own `details` tuple
//! (exactly like `crate::deposit_binding::deposit_binding` takes an
//! already-encoded `(bytes32, uint256)` pair) and this module only hashes
//! the resulting bytes.

use alloy_primitives::{keccak256, Address, B256, U256};

use crate::metalex::eip712_digest;

fn pad_address(addr: Address) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[12..].copy_from_slice(addr.as_slice());
    out
}

fn pad_u8(value: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[31] = value;
    out
}

/// `_hashStringArray`: `keccak256(abi.encodePacked(keccak256(item)
/// for item in array))` — EIP-712's array-of-dynamic-type encoding rule,
/// applied to `string[]` exactly as `CyberAgreementRegistry.sol`'s helper
/// of the same name does.
fn hash_string_array(items: &[String]) -> [u8; 32] {
    let mut concatenated = Vec::with_capacity(items.len() * 32);
    for item in items {
        concatenated.extend_from_slice(keccak256(item.as_bytes()).as_slice());
    }
    keccak256(concatenated).0
}

// ---------------------------------------------------------------------
// Generic EIP-712 domain: `EIP712Domain(string name,string version,
// uint256 chainId,address verifyingContract)` — shared by
// `CyberAgreementRegistry`, the dynamic `RoundManager`/`DealManager`
// officer-signature domain, EIP-2612 `Permit`, and `ArmadaGaslessShield`'s
// `ShieldIntent` (every one of those four uses this exact domain shape;
// only Gnosis Safe's `SafeTx` domain differs, see `safe_domain_separator`
// below).
// ---------------------------------------------------------------------

const EIP712_DOMAIN_TYPE: &str =
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";

/// `keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")`.
pub fn eip712_domain_typehash() -> [u8; 32] {
    keccak256(EIP712_DOMAIN_TYPE.as_bytes()).0
}

/// `keccak256(abi.encode(EIP712_DOMAIN_TYPEHASH, keccak256(bytes(name)),
/// keccak256(bytes(version)), chainId, verifyingContract))`.
pub fn eip712_domain_separator(name: &str, version: &str, chain_id: U256, verifying_contract: Address) -> [u8; 32] {
    let mut encoded = [0u8; 32 * 5];
    encoded[0..32].copy_from_slice(&eip712_domain_typehash());
    encoded[32..64].copy_from_slice(keccak256(name.as_bytes()).as_slice());
    encoded[64..96].copy_from_slice(keccak256(version.as_bytes()).as_slice());
    encoded[96..128].copy_from_slice(&chain_id.to_be_bytes::<32>());
    encoded[128..160].copy_from_slice(&pad_address(verifying_contract));
    keccak256(encoded).0
}

/// Dynamic-domain EIP-712 digest for `RoundManager`/`DealManager` officer
/// signatures — mirrors `EIP712Lib.hashTypedData(name, version,
/// verifyingContract, structHash)` exactly: `domain_name`/`domain_version`
/// differ per consumer (`"RoundManager"`/`"DealManager"`) and
/// `verifying_contract` is the calling proxy's own address, never a fixed
/// constant the way `CyberAgreementRegistry`'s domain is. `struct_hash` is
/// the caller's own `hashStruct` of whatever officer-signed payload that
/// consumer defines.
pub fn officer_signature_digest(
    domain_name: &str,
    domain_version: &str,
    chain_id: U256,
    verifying_contract: Address,
    struct_hash: [u8; 32],
) -> [u8; 32] {
    eip712_digest(
        eip712_domain_separator(domain_name, domain_version, chain_id, verifying_contract),
        struct_hash,
    )
}

// ---------------------------------------------------------------------
// CyberAgreementRegistry: fixed domain (name="CyberAgreementRegistry",
// version="1"), `SignatureData`, `VoidSignatureData`.
// ---------------------------------------------------------------------

/// `CyberAgreementRegistry.name()` — a `string public constant`, never
/// configurable per-deployment.
pub const CYBER_AGREEMENT_REGISTRY_NAME: &str = "CyberAgreementRegistry";
/// `CyberAgreementRegistry.version()`, set to `"1"` in `initialize`.
pub const CYBER_AGREEMENT_REGISTRY_VERSION: &str = "1";

/// `CyberAgreementRegistry.DOMAIN_SEPARATOR()`.
pub fn cyber_agreement_registry_domain_separator(chain_id: U256, verifying_contract: Address) -> [u8; 32] {
    eip712_domain_separator(CYBER_AGREEMENT_REGISTRY_NAME, CYBER_AGREEMENT_REGISTRY_VERSION, chain_id, verifying_contract)
}

const SIGNATURE_DATA_TYPE: &str = "SignatureData(bytes32 contractId,address signer,string legalContractUri,string[] globalFields,string[] partyFields,string[] globalValues,string[] partyValues)";

/// `CyberAgreementRegistry.SIGNATUREDATA_TYPEHASH()`.
pub fn signature_data_typehash() -> [u8; 32] {
    keccak256(SIGNATURE_DATA_TYPE.as_bytes()).0
}

/// This data is what each party signs (`CyberAgreementRegistry.sol`'s
/// `SignatureData` struct) — `signer` is the party a delegate signs for,
/// so the same delegate signature can bind one party without covering the
/// others.
#[derive(Debug, Clone)]
pub struct SignatureData {
    pub contract_id: B256,
    pub signer: Address,
    pub legal_contract_uri: String,
    pub global_fields: Vec<String>,
    pub party_fields: Vec<String>,
    pub global_values: Vec<String>,
    pub party_values: Vec<String>,
}

/// `_hashTypedDataV4`'s inner `keccak256(abi.encode(...))` — the
/// `hashStruct(SignatureData)` EIP-712 requires before the top-level
/// `eip712_digest` wrap.
pub fn signature_data_struct_hash(data: &SignatureData) -> [u8; 32] {
    let mut encoded = Vec::with_capacity(32 * 8);
    encoded.extend_from_slice(&signature_data_typehash());
    encoded.extend_from_slice(data.contract_id.as_slice());
    encoded.extend_from_slice(&pad_address(data.signer));
    encoded.extend_from_slice(keccak256(data.legal_contract_uri.as_bytes()).as_slice());
    encoded.extend_from_slice(&hash_string_array(&data.global_fields));
    encoded.extend_from_slice(&hash_string_array(&data.party_fields));
    encoded.extend_from_slice(&hash_string_array(&data.global_values));
    encoded.extend_from_slice(&hash_string_array(&data.party_values));
    keccak256(encoded).0
}

/// `_hashTypedDataV4(data)` — the full EIP-712 digest a party signs to
/// consent to `data`.
pub fn signature_data_digest(chain_id: U256, verifying_contract: Address, data: &SignatureData) -> [u8; 32] {
    eip712_digest(
        cyber_agreement_registry_domain_separator(chain_id, verifying_contract),
        signature_data_struct_hash(data),
    )
}

const VOID_SIGNATURE_DATA_TYPE: &str = "VoidSignatureData(bytes32 contractId,address party)";

/// `CyberAgreementRegistry.VOIDSIGNATUREDATA_TYPEHASH()`.
pub fn void_signature_data_typehash() -> [u8; 32] {
    keccak256(VOID_SIGNATURE_DATA_TYPE.as_bytes()).0
}

/// `CyberAgreementRegistry.sol`'s `VoidSignatureData` struct — what a
/// party signs to request voiding an agreement.
#[derive(Debug, Clone, Copy)]
pub struct VoidSignatureData {
    pub contract_id: B256,
    pub party: Address,
}

pub fn void_signature_data_struct_hash(data: &VoidSignatureData) -> [u8; 32] {
    let mut encoded = [0u8; 32 * 3];
    encoded[0..32].copy_from_slice(&void_signature_data_typehash());
    encoded[32..64].copy_from_slice(data.contract_id.as_slice());
    encoded[64..96].copy_from_slice(&pad_address(data.party));
    keccak256(encoded).0
}

/// `_hashVoidTypedDataV4(data)`.
pub fn void_signature_data_digest(chain_id: U256, verifying_contract: Address, data: &VoidSignatureData) -> [u8; 32] {
    eip712_digest(
        cyber_agreement_registry_domain_separator(chain_id, verifying_contract),
        void_signature_data_struct_hash(data),
    )
}

// ---------------------------------------------------------------------
// RoundManager / DealManager officer-signed payloads (M9/arc-da3,
// AC-036/AC-038 cyberRAISE Act 2): `submitEOI`/`recallEOI` on
// `RoundManager` and `payDeal`'s officer-signed payment authorization on
// `DealManager`, both through the SAME dynamic-domain
// `officer_signature_digest` this module already builds for that pair of
// consumers (see that function's own doc comment).
//
// # Ground truth
//
// Unlike `CyberAgreementRegistry`/`RicardianTripler` adoption above,
// MetaLeX's `RoundManager`/`DealManager` cyberRAISE contracts are not
// published in a public repository at the time this module was written —
// the same situation `crates/daemon/src/relay.rs`'s
// `METALEX_RICARDIAN_TRIPLER_ADOPT_SELECTOR` doc comment already
// documents for `RicardianTripler`. These three type strings are this
// crate's own best-available reconstruction of an officer-signed
// EOI submission/recall and deal payment, built from the same
// `EIP712Lib.hashTypedData(name, version, verifyingContract, structHash)`
// shape `officer_signature_digest` already implements for this exact
// contract pair — they could not be independently confirmed against real
// deployed source the way `CyberAgreementRegistry`'s types were. Every
// typehash/struct-hash/digest below IS independently cross-checked
// against `ethers`'s own `keccak256`/`AbiCoder` (a completely separate
// implementation, never this module hashing against itself) in this
// module's own unit tests below.
// ---------------------------------------------------------------------

/// `RoundManager`'s EIP-712 domain name — `crates/daemon/src/metalex_cyberraise.rs`'s
/// `--metalex-target`-allow-listed `round_manager` address is this
/// digest's `verifying_contract`.
pub const ROUND_MANAGER_NAME: &str = "RoundManager";
pub const ROUND_MANAGER_VERSION: &str = "1";
/// `DealManager`'s EIP-712 domain name — same allow-list, `deal_manager`.
pub const DEAL_MANAGER_NAME: &str = "DealManager";
pub const DEAL_MANAGER_VERSION: &str = "1";

const SUBMIT_EOI_TYPE: &str = "SubmitEOI(bytes32 roundId,address bidder,uint256 amount)";

pub fn submit_eoi_typehash() -> [u8; 32] {
    keccak256(SUBMIT_EOI_TYPE.as_bytes()).0
}

/// What a cyberRAISE bidder's officer key signs to submit an Expression
/// Of Interest into `roundId` for `amount` — the engagement's own derived
/// clean address (AC-037) is always `bidder`.
#[derive(Debug, Clone, Copy)]
pub struct SubmitEoiData {
    pub round_id: B256,
    pub bidder: Address,
    pub amount: U256,
}

pub fn submit_eoi_struct_hash(data: &SubmitEoiData) -> [u8; 32] {
    let mut encoded = [0u8; 32 * 4];
    encoded[0..32].copy_from_slice(&submit_eoi_typehash());
    encoded[32..64].copy_from_slice(data.round_id.as_slice());
    encoded[64..96].copy_from_slice(&pad_address(data.bidder));
    encoded[96..128].copy_from_slice(&data.amount.to_be_bytes::<32>());
    keccak256(encoded).0
}

/// `officer_signature_digest(ROUND_MANAGER_NAME, ROUND_MANAGER_VERSION, ...)`
/// over `submit_eoi_struct_hash(data)`.
pub fn submit_eoi_digest(chain_id: U256, verifying_contract: Address, data: &SubmitEoiData) -> [u8; 32] {
    officer_signature_digest(ROUND_MANAGER_NAME, ROUND_MANAGER_VERSION, chain_id, verifying_contract, submit_eoi_struct_hash(data))
}

const RECALL_EOI_TYPE: &str = "RecallEOI(bytes32 roundId,address bidder)";

pub fn recall_eoi_typehash() -> [u8; 32] {
    keccak256(RECALL_EOI_TYPE.as_bytes()).0
}

/// What a bidder's officer key signs to recall (withdraw) a previously
/// submitted EOI from `roundId`.
#[derive(Debug, Clone, Copy)]
pub struct RecallEoiData {
    pub round_id: B256,
    pub bidder: Address,
}

pub fn recall_eoi_struct_hash(data: &RecallEoiData) -> [u8; 32] {
    let mut encoded = [0u8; 32 * 3];
    encoded[0..32].copy_from_slice(&recall_eoi_typehash());
    encoded[32..64].copy_from_slice(data.round_id.as_slice());
    encoded[64..96].copy_from_slice(&pad_address(data.bidder));
    keccak256(encoded).0
}

pub fn recall_eoi_digest(chain_id: U256, verifying_contract: Address, data: &RecallEoiData) -> [u8; 32] {
    officer_signature_digest(ROUND_MANAGER_NAME, ROUND_MANAGER_VERSION, chain_id, verifying_contract, recall_eoi_struct_hash(data))
}

const DEAL_PAYMENT_TYPE: &str = "DealPayment(bytes32 dealId,address payer,uint256 amount)";

pub fn deal_payment_typehash() -> [u8; 32] {
    keccak256(DEAL_PAYMENT_TYPE.as_bytes()).0
}

/// What the `CyberAgreementRegistry`-finalized party's officer key signs
/// to authorize `DealManager` paying `amount` against `dealId` —
/// `crates/daemon/src/metalex_cyberraise.rs::sign_deal_and_pay` only ever
/// builds this once the SAME `dealId`, read as a `CyberAgreementRegistry`
/// `contractId`, already names `payer` as its on-chain `finalizer`
/// (AC-036 non-reuse: a deal payment is bound to whichever party actually
/// finalized that agreement, never a different signer).
#[derive(Debug, Clone, Copy)]
pub struct DealPaymentData {
    pub deal_id: B256,
    pub payer: Address,
    pub amount: U256,
}

pub fn deal_payment_struct_hash(data: &DealPaymentData) -> [u8; 32] {
    let mut encoded = [0u8; 32 * 4];
    encoded[0..32].copy_from_slice(&deal_payment_typehash());
    encoded[32..64].copy_from_slice(data.deal_id.as_slice());
    encoded[64..96].copy_from_slice(&pad_address(data.payer));
    encoded[96..128].copy_from_slice(&data.amount.to_be_bytes::<32>());
    keccak256(encoded).0
}

pub fn deal_payment_digest(chain_id: U256, verifying_contract: Address, data: &DealPaymentData) -> [u8; 32] {
    officer_signature_digest(DEAL_MANAGER_NAME, DEAL_MANAGER_VERSION, chain_id, verifying_contract, deal_payment_struct_hash(data))
}

// ---------------------------------------------------------------------
// RicardianTripler adoption: raw (non-EIP-712) `keccak256(abi.encode(details))`.
// ---------------------------------------------------------------------

/// `keccak256(abi.encode(details))` — `details` is already ABI-encoded by
/// the caller (its own typed tuple), hashed directly with no `"\x19\x01"`
/// typed-data wrapper and no domain separator, matching
/// `crate::deposit_binding::deposit_binding`'s "caller pre-encodes, this
/// function only hashes" shape.
pub fn ricardian_tripler_adoption_digest(abi_encoded_details: &[u8]) -> [u8; 32] {
    keccak256(abi_encoded_details).0
}

// ---------------------------------------------------------------------
// Gnosis Safe `SafeTx` — domain `EIP712Domain(uint256 chainId,address
// verifyingContract)` (no name/version, unlike every domain above).
// ---------------------------------------------------------------------

const SAFE_EIP712_DOMAIN_TYPE: &str = "EIP712Domain(uint256 chainId,address verifyingContract)";

/// `GnosisSafe.DOMAIN_SEPARATOR_TYPEHASH` (`safe-contracts` `v1.3.0`).
pub fn safe_domain_typehash() -> [u8; 32] {
    keccak256(SAFE_EIP712_DOMAIN_TYPE.as_bytes()).0
}

pub fn safe_domain_separator(chain_id: U256, verifying_contract: Address) -> [u8; 32] {
    let mut encoded = [0u8; 32 * 3];
    encoded[0..32].copy_from_slice(&safe_domain_typehash());
    encoded[32..64].copy_from_slice(&chain_id.to_be_bytes::<32>());
    encoded[64..96].copy_from_slice(&pad_address(verifying_contract));
    keccak256(encoded).0
}

const SAFE_TX_TYPE: &str = "SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)";

/// `GnosisSafe.SAFE_TX_TYPEHASH` (`safe-contracts` `v1.3.0`).
pub fn safe_tx_typehash() -> [u8; 32] {
    keccak256(SAFE_TX_TYPE.as_bytes()).0
}

/// `GnosisSafe.sol`'s `SafeTx` payload — `operation` is `Enum.Operation`
/// (`0` = `Call`, `1` = `DelegateCall`), kept as a bare `u8` here (the
/// core's job is the digest, not re-deriving the Solidity enum).
#[derive(Debug, Clone)]
pub struct SafeTx {
    pub to: Address,
    pub value: U256,
    pub data: Vec<u8>,
    pub operation: u8,
    pub safe_tx_gas: U256,
    pub base_gas: U256,
    pub gas_price: U256,
    pub gas_token: Address,
    pub refund_receiver: Address,
    pub nonce: U256,
}

pub fn safe_tx_struct_hash(tx: &SafeTx) -> [u8; 32] {
    let mut encoded = [0u8; 32 * 11];
    encoded[0..32].copy_from_slice(&safe_tx_typehash());
    encoded[32..64].copy_from_slice(&pad_address(tx.to));
    encoded[64..96].copy_from_slice(&tx.value.to_be_bytes::<32>());
    encoded[96..128].copy_from_slice(keccak256(&tx.data).as_slice());
    encoded[128..160].copy_from_slice(&pad_u8(tx.operation));
    encoded[160..192].copy_from_slice(&tx.safe_tx_gas.to_be_bytes::<32>());
    encoded[192..224].copy_from_slice(&tx.base_gas.to_be_bytes::<32>());
    encoded[224..256].copy_from_slice(&tx.gas_price.to_be_bytes::<32>());
    encoded[256..288].copy_from_slice(&pad_address(tx.gas_token));
    encoded[288..320].copy_from_slice(&pad_address(tx.refund_receiver));
    encoded[320..352].copy_from_slice(&tx.nonce.to_be_bytes::<32>());
    keccak256(encoded).0
}

/// `GnosisSafe.getTransactionHash(...)` — the digest an owner signs to
/// approve `tx`.
pub fn safe_tx_digest(chain_id: U256, verifying_contract: Address, tx: &SafeTx) -> [u8; 32] {
    eip712_digest(safe_domain_separator(chain_id, verifying_contract), safe_tx_struct_hash(tx))
}

// ---------------------------------------------------------------------
// EIP-2612 `Permit` — domain is the generic `EIP712_DOMAIN_TYPE` above,
// keyed by the ERC-20 token's own `name()`/`version()`.
// ---------------------------------------------------------------------

const PERMIT_TYPE: &str = "Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)";

/// EIP-2612's standard `PERMIT_TYPEHASH`.
pub fn permit_typehash() -> [u8; 32] {
    keccak256(PERMIT_TYPE.as_bytes()).0
}

#[derive(Debug, Clone, Copy)]
pub struct Permit {
    pub owner: Address,
    pub spender: Address,
    pub value: U256,
    pub nonce: U256,
    pub deadline: U256,
}

pub fn permit_struct_hash(permit: &Permit) -> [u8; 32] {
    let mut encoded = [0u8; 32 * 6];
    encoded[0..32].copy_from_slice(&permit_typehash());
    encoded[32..64].copy_from_slice(&pad_address(permit.owner));
    encoded[64..96].copy_from_slice(&pad_address(permit.spender));
    encoded[96..128].copy_from_slice(&permit.value.to_be_bytes::<32>());
    encoded[128..160].copy_from_slice(&permit.nonce.to_be_bytes::<32>());
    encoded[160..192].copy_from_slice(&permit.deadline.to_be_bytes::<32>());
    keccak256(encoded).0
}

/// `IERC20Permit`'s digest: `token_name`/`token_version` are the ERC-20
/// token's own `name()`/`"1"` (EIP-2612's domain, keyed by the token being
/// permitted, not by `Permit` itself).
pub fn permit_digest(token_name: &str, token_version: &str, chain_id: U256, verifying_contract: Address, permit: &Permit) -> [u8; 32] {
    eip712_digest(
        eip712_domain_separator(token_name, token_version, chain_id, verifying_contract),
        permit_struct_hash(permit),
    )
}

// ---------------------------------------------------------------------
// ArmadaGaslessShield v1 `ShieldIntent`.
// ---------------------------------------------------------------------

/// `ArmadaGaslessShield`'s EIP-712 domain name.
pub const ARMADA_GASLESS_SHIELD_NAME: &str = "ArmadaGaslessShield";
/// `ArmadaGaslessShield` v1's EIP-712 domain version.
pub const ARMADA_GASLESS_SHIELD_VERSION: &str = "1";

const SHIELD_INTENT_TYPE: &str =
    "ShieldIntent(address owner,address pool,bytes32 commitment,uint256 amount,uint256 nonce,uint256 deadline)";

pub fn shield_intent_typehash() -> [u8; 32] {
    keccak256(SHIELD_INTENT_TYPE.as_bytes()).0
}

/// The gasless-shield intent a shielding party signs off-chain:
/// `crates/daemon/src/relay.rs`'s `GaslessShieldWrapper.gaslessShield`
/// relayer flow executes it on their behalf once a relayer recovers the
/// signer from this digest.
#[derive(Debug, Clone, Copy)]
pub struct ShieldIntentV1 {
    pub owner: Address,
    pub pool: Address,
    pub commitment: B256,
    pub amount: U256,
    pub nonce: U256,
    pub deadline: U256,
}

pub fn shield_intent_struct_hash(intent: &ShieldIntentV1) -> [u8; 32] {
    let mut encoded = [0u8; 32 * 7];
    encoded[0..32].copy_from_slice(&shield_intent_typehash());
    encoded[32..64].copy_from_slice(&pad_address(intent.owner));
    encoded[64..96].copy_from_slice(&pad_address(intent.pool));
    encoded[96..128].copy_from_slice(intent.commitment.as_slice());
    encoded[128..160].copy_from_slice(&intent.amount.to_be_bytes::<32>());
    encoded[160..192].copy_from_slice(&intent.nonce.to_be_bytes::<32>());
    encoded[192..224].copy_from_slice(&intent.deadline.to_be_bytes::<32>());
    keccak256(encoded).0
}

pub fn shield_intent_domain_separator(chain_id: U256, verifying_contract: Address) -> [u8; 32] {
    eip712_domain_separator(ARMADA_GASLESS_SHIELD_NAME, ARMADA_GASLESS_SHIELD_VERSION, chain_id, verifying_contract)
}

pub fn shield_intent_digest(chain_id: U256, verifying_contract: Address, intent: &ShieldIntentV1) -> [u8; 32] {
    eip712_digest(shield_intent_domain_separator(chain_id, verifying_contract), shield_intent_struct_hash(intent))
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::str::FromStr;

    fn addr(byte: u8) -> Address {
        Address::from_slice(&[byte; 20])
    }

    fn word(byte: u8) -> B256 {
        B256::from_slice(&[byte; 32])
    }

    fn b256(hex_str: &str) -> B256 {
        B256::from_str(hex_str).expect("valid B256")
    }

    // Ground truth: `cast call --rpc-url <mainnet> 0xa9E808B8eCBB60Bb19abF026B5b863215BC4c134
    // DOMAIN_SEPARATOR()` / `SIGNATUREDATA_TYPEHASH()`, and independently
    // `cast keccak "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"`
    // plus `cast abi-encode`/`cast keccak` composed by hand — see module doc.
    #[test]
    fn cyber_agreement_registry_domain_separator_matches_mainnet_ground_truth() {
        let verifying_contract = Address::from_str("0xa9E808B8eCBB60Bb19abF026B5b863215BC4c134").expect("valid address");
        assert_eq!(
            B256::from(cyber_agreement_registry_domain_separator(U256::from(1u64), verifying_contract)),
            b256("0x2449d9cb31bee23a0bc07db884e744da4fdb3d6614e0811a30fb96d3b874a4f4")
        );
    }

    #[test]
    fn signature_data_typehash_matches_cast_ground_truth() {
        assert_eq!(
            B256::from(signature_data_typehash()),
            b256("0xe37d17c3ab7740aee31093101f9d27d139a5c3b35324b266efe5d085d6486f05")
        );
    }

    #[test]
    fn void_signature_data_typehash_matches_cast_ground_truth() {
        assert_eq!(
            B256::from(void_signature_data_typehash()),
            b256("0x1043cbec5fb235e9476e2138b618a5ea2ce04efc2a9811170f42c81b0d72f95d")
        );
    }

    #[test]
    fn signature_data_digest_matches_cast_known_answer_vector() {
        let data = SignatureData {
            contract_id: word(0x11),
            signer: Address::from_str("0x0000000000000000000000000000000000000001").expect("valid address"),
            legal_contract_uri: "ipfs://example".to_string(),
            global_fields: vec!["companyName".to_string(), "companyType".to_string()],
            party_fields: vec!["name".to_string(), "contactDetails".to_string()],
            global_values: vec!["Acme Inc".to_string(), "Delaware C-Corp".to_string()],
            party_values: vec!["Jane Doe".to_string(), "jane@example.com".to_string()],
        };
        let verifying_contract = Address::from_str("0xa9E808B8eCBB60Bb19abF026B5b863215BC4c134").expect("valid address");
        assert_eq!(
            B256::from(signature_data_struct_hash(&data)),
            b256("0x7809792e45e5d6a2fee205c838ccb13467d0afae9b49efa7eeff07b525f36ba0")
        );
        assert_eq!(
            B256::from(signature_data_digest(U256::from(1u64), verifying_contract, &data)),
            b256("0xb2fa2b3af757a042a9e4668c2c2c900050737e0c01c2c55b285ad739497dbc50")
        );
    }

    #[test]
    fn void_signature_data_digest_matches_cast_known_answer_vector() {
        let data = VoidSignatureData { contract_id: word(0x22), party: Address::from_str("0x0000000000000000000000000000000000000002").expect("valid address") };
        let verifying_contract = Address::from_str("0xa9E808B8eCBB60Bb19abF026B5b863215BC4c134").expect("valid address");
        assert_eq!(
            B256::from(void_signature_data_struct_hash(&data)),
            b256("0x60a30326556bf9a3dbd0e97c9aaed3f762264439468d0955da2e01704c28d4bd")
        );
        assert_eq!(
            B256::from(void_signature_data_digest(U256::from(1u64), verifying_contract, &data)),
            b256("0x1009797c37e2163888a7878f2e04e09ff62416d35c47cd01e26b6fcbf9de7d0b")
        );
    }

    #[test]
    fn officer_signature_digest_matches_cast_known_answer_vector() {
        let verifying_contract = Address::from_str("0x000000000000000000000000000000000000000a").expect("valid address");
        let struct_hash = [0x33u8; 32];
        assert_eq!(
            B256::from(eip712_domain_separator("RoundManager", "1", U256::from(1u64), verifying_contract)),
            b256("0xf81e4ddf1938170ba285d80286046985d4e39e22ddd20f9c99e3f29c537a0872")
        );
        assert_eq!(
            B256::from(officer_signature_digest("RoundManager", "1", U256::from(1u64), verifying_contract, struct_hash)),
            b256("0xa7c0abe755fd2bbd0e7170f7d35d470097e6f1f684be20b6e6623d4059292bc1")
        );
    }

    #[test]
    fn ricardian_tripler_adoption_digest_matches_cast_known_answer_vector() {
        // `cast abi-encode "f(address,bytes32,uint256)" <adopter> <termsHash> <timestamp>`
        let adopter = addr(0xbb);
        let terms_hash = word(0xcc);
        let timestamp = U256::from(123_456_789u64);
        let mut encoded = Vec::with_capacity(32 * 3);
        encoded.extend_from_slice(&pad_address(adopter));
        encoded.extend_from_slice(terms_hash.as_slice());
        encoded.extend_from_slice(&timestamp.to_be_bytes::<32>());
        assert_eq!(
            B256::from(ricardian_tripler_adoption_digest(&encoded)),
            b256("0x80652c82e8627029eb49940502a84b7ad41272183c8d7c4313fc1bf2086e6a16")
        );
    }

    #[test]
    fn safe_tx_digest_matches_cast_known_answer_vector() {
        assert_eq!(
            B256::from(safe_domain_typehash()),
            b256("0x47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218")
        );
        assert_eq!(
            B256::from(safe_tx_typehash()),
            b256("0xbb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8")
        );
        let verifying_contract = addr(0x11);
        let tx = SafeTx {
            to: addr(0x22),
            value: U256::from(1_000_000_000_000_000_000u64),
            data: hex::decode("deadbeef").expect("valid hex"),
            operation: 0,
            safe_tx_gas: U256::from(100_000u64),
            base_gas: U256::from(50_000u64),
            gas_price: U256::ZERO,
            gas_token: Address::ZERO,
            refund_receiver: Address::ZERO,
            nonce: U256::from(7u64),
        };
        assert_eq!(
            B256::from(safe_domain_separator(U256::from(1u64), verifying_contract)),
            b256("0xf0dcfe86ad4a409690a57dbaae9b1e14c5ea1750a48271a0a3a6037a8100624d")
        );
        assert_eq!(
            B256::from(safe_tx_struct_hash(&tx)),
            b256("0x495b84ba116c578c2fb20ac52d05a6e38722e18c404e182164dc79d3b68d49ac")
        );
        assert_eq!(
            B256::from(safe_tx_digest(U256::from(1u64), verifying_contract, &tx)),
            b256("0x88c2c2ff42f7cdd78e4d40816b5bb3f95654c328c197e76fefb9d60f76fa6019")
        );
    }

    #[test]
    fn permit_digest_matches_cast_known_answer_vector() {
        assert_eq!(
            B256::from(permit_typehash()),
            b256("0x6e71edae12b1b97f4d1f60370fef10105fa2faae0126114a169c64845d6126c9")
        );
        let verifying_contract = addr(0x44);
        let permit = Permit {
            owner: addr(0x55),
            spender: addr(0x66),
            value: U256::from(2_500_000_000_000_000_000u64),
            nonce: U256::from(3u64),
            deadline: U256::from(1_999_999_999u64),
        };
        assert_eq!(
            B256::from(eip712_domain_separator("ArmadaShieldedUSD", "1", U256::from(1u64), verifying_contract)),
            b256("0x4ca34fb7e0ff3f6f2737b54af621cb60e28c50584f2eb747553652be1e7bcfb6")
        );
        assert_eq!(
            B256::from(permit_struct_hash(&permit)),
            b256("0xc983f59d47a86eb857e39a70d8e7e55c8c071306b44c2b7f45a570321f9d3d1f")
        );
        assert_eq!(
            B256::from(permit_digest("ArmadaShieldedUSD", "1", U256::from(1u64), verifying_contract, &permit)),
            b256("0x002b8ff6841fd8525e658ff7e6f6f9443fcbbdd688cb51f1e1adc772ace5455c")
        );
    }

    #[test]
    fn shield_intent_digest_matches_cast_known_answer_vector() {
        assert_eq!(
            B256::from(shield_intent_typehash()),
            b256("0x82fa8937c9926ef549e0276e944e275f9e29b105a9c00da2c05ffa57bb3dc26c")
        );
        let verifying_contract = addr(0x77);
        let intent = ShieldIntentV1 {
            owner: addr(0x88),
            pool: addr(0x99),
            commitment: word(0xaa),
            amount: U256::from(750_000_000_000_000_000u64),
            nonce: U256::from(42u64),
            deadline: U256::from(1_999_999_999u64),
        };
        assert_eq!(
            B256::from(shield_intent_domain_separator(U256::from(1u64), verifying_contract)),
            b256("0x69e3e8c4572ad09ecc2bb1e882dc3f34bd97399996227c898d25e8144ad7535d")
        );
        assert_eq!(
            B256::from(shield_intent_struct_hash(&intent)),
            b256("0x1f5dffc4ac0301e4b23aef80189623a51b06618ac6a243167b168c24e1ac3acc")
        );
        assert_eq!(
            B256::from(shield_intent_digest(U256::from(1u64), verifying_contract, &intent)),
            b256("0xd207ca8677d24bd199b917f4494fb29eb8edbf7425080d79579e45d401ba7f1e")
        );
    }

    // Ground truth: independently computed via `ethers`'s own `keccak256`/
    // `AbiCoder` (a completely separate implementation from this module),
    // see `crates/armada-crypto/src/metalex_eip712.rs`'s own module doc
    // comment on why no `cast`-against-real-deployed-source ground truth
    // exists for these three (unpublished contracts).
    #[test]
    fn submit_eoi_digest_matches_independently_computed_known_answer_vector() {
        assert_eq!(
            B256::from(submit_eoi_typehash()),
            b256("0x6ea4b394fe8365d9880333b96bba111632ad885e106a642b24970167adb833d0")
        );
        let round_manager = Address::from_str("0x0000000000000000000000000000000000000abc").expect("valid address");
        let bidder = Address::from_str("0x0000000000000000000000000000000000000001").expect("valid address");
        let data = SubmitEoiData { round_id: word(0x11), bidder, amount: U256::from(1_000_000u64) };
        assert_eq!(
            B256::from(submit_eoi_struct_hash(&data)),
            b256("0x0ec3a994be08f6e6aad889b42c09beec2fc2ceb13605b156fbba0fe832c39ff1")
        );
        assert_eq!(
            B256::from(submit_eoi_digest(U256::from(1u64), round_manager, &data)),
            b256("0xc720729572cb16c1fd35d6eb5642e0d6757c0fe3324593710e607f1f55da3ef5")
        );

        let recall_data = RecallEoiData { round_id: word(0x11), bidder };
        assert_eq!(
            B256::from(recall_eoi_typehash()),
            b256("0xfc1f9471894c9217626bff0fbbc6205c83b36a6cdf4668ce5dc7ba7f3ffd3da4")
        );
        assert_eq!(
            B256::from(recall_eoi_struct_hash(&recall_data)),
            b256("0xd4ae5c717ff9b83a2d84b885df7d09cb81709d50014ec5106d87b746410dcc24")
        );
        assert_eq!(
            B256::from(recall_eoi_digest(U256::from(1u64), round_manager, &recall_data)),
            b256("0x6a850c39616230ad4b3d7c4314909d9c34656567f3435a1c9551678adce89f0b")
        );
    }

    #[test]
    fn deal_payment_digest_matches_independently_computed_known_answer_vector() {
        assert_eq!(
            B256::from(deal_payment_typehash()),
            b256("0xa37cfe5df8bebdecc46e7cad9eda54ffd5473b1848cd0d61bda4e51b0c1dd869")
        );
        let deal_manager = Address::from_str("0x0000000000000000000000000000000000000def").expect("valid address");
        let payer = Address::from_str("0x0000000000000000000000000000000000000001").expect("valid address");
        let data = DealPaymentData { deal_id: word(0x22), payer, amount: U256::from(1_000_000u64) };
        assert_eq!(
            B256::from(deal_payment_struct_hash(&data)),
            b256("0x870b1c05fc6794c8a2ed2608b9af0dd95568c322da40e6af59bd511a432ca86d")
        );
        assert_eq!(
            B256::from(deal_payment_digest(U256::from(1u64), deal_manager, &data)),
            b256("0x6007e2ea0e1c74df3e6a0214369837ac3f53f2d643b6028058677889e456bb90")
        );
    }
}
