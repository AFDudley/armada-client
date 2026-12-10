//! Real local secp256k1 signing of a raw EIP-1559 (type `0x02`) Ethereum
//! transaction, assembled byte-for-byte via this module's own minimal RLP
//! encoder — zero new crate (mirrors `hub_custodian_rpc.rs`'s own "zero
//! new crates" transport style).
//!
//! A real PoS `geth` node run without `--unlock`/an imported keystore has
//! NO unlocked accounts: `eth_sendTransaction` from an arbitrary `from`
//! address fails (`"unknown account"`/`"authentication needed"`), exactly
//! unlike `anvil`'s own pre-unlocked dev accounts (every anvil-only test
//! in this crate's `tests/` directory still uses that `eth_sendTransaction`
//! path unchanged — see `hub_custodian_rpc::HubCustodianRpcClient::
//! send_transaction`). Every account that must broadcast its own
//! transaction against a real PoS fixturenet — the watchtower's own
//! `checkpoint()` sender (`watcher.rs::EvmPoller::poll_once`) — therefore
//! signs it locally with a real `k256` secp256k1 key
//! (`armada_crypto::PersonaSigningKey`, reused here for a literal raw
//! private key rather than a KDF-derived persona key: `from_key_material`
//! treats its 32-byte input as a plain secp256k1 scalar either way) and
//! submits the already-signed raw bytes via `eth_sendRawTransaction` —
//! this module owns exactly that: `Eip1559Transaction::sign` builds the
//! real signing digest and returns the final, ready-to-broadcast raw
//! transaction bytes.
//!
//! # Ground truth
//!
//! `encode_signed_matches_a_real_cast_mktx_known_answer` is a known-answer
//! test against `cast mktx` (a real, independent `alloy`-based
//! implementation, never this module's own code) — `cast mktx
//! --private-key 0x0...1 --chain 31337 --nonce 5 --gas-limit 3000000
//! --priority-gas-price 2000000000 --gas-price 5000000000
//! 0x5555555555555555555555555555555555555555 --value 0 0xdeadbeef`,
//! built fully offline (no `--rpc-url`: every field explicit), against the
//! SAME well-known private key `1` `crates/armada-crypto/src/metalex/
//! signer.rs`'s own known-answer tests use.
#![forbid(unsafe_code)]

use armada_crypto::{keccak256, Address, PersonaSigningKey, U256, Zeroizing};

use crate::hub_custodian_rpc::HubCustodianRpcClient;

/// The big-endian minimal (no leading zero byte) representation of a
/// `U256` — canonical RLP integer encoding treats the zero value as the
/// EMPTY byte string, never a lone `0x00` byte.
fn minimal_be_bytes_u256(value: U256) -> Vec<u8> {
    let bytes = value.to_be_bytes::<32>();
    match bytes.iter().position(|&b| b != 0) {
        Some(i) => bytes[i..].to_vec(),
        None => Vec::new(),
    }
}

fn minimal_be_bytes_u64(value: u64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    match bytes.iter().position(|&b| b != 0) {
        Some(i) => bytes[i..].to_vec(),
        None => Vec::new(),
    }
}

/// RLP-encodes a byte string: a single byte `< 0x80` self-encodes with no
/// prefix; up to 55 bytes get a one-byte `0x80 + len` prefix; longer
/// strings get a `0xb7 + len(len)` prefix followed by `len`'s own
/// big-endian bytes. This module never emits a string longer than ~55
/// bytes except `data` (arbitrary `checkpoint()`/`challenge()` calldata),
/// so the long-string branch is real, exercised code, not dead weight.
fn rlp_encode_bytes(data: &[u8]) -> Vec<u8> {
    if data.len() == 1 && data[0] < 0x80 {
        return vec![data[0]];
    }
    let mut out = Vec::with_capacity(1 + data.len());
    if data.len() <= 55 {
        out.push(0x80 + data.len() as u8);
    } else {
        let len_bytes = minimal_be_bytes_u64(data.len() as u64);
        out.push(0xb7 + len_bytes.len() as u8);
        out.extend_from_slice(&len_bytes);
    }
    out.extend_from_slice(data);
    out
}

fn rlp_encode_u64(value: u64) -> Vec<u8> {
    rlp_encode_bytes(&minimal_be_bytes_u64(value))
}

fn rlp_encode_uint(value: U256) -> Vec<u8> {
    rlp_encode_bytes(&minimal_be_bytes_u256(value))
}

/// RLP-encodes a list from its already-RLP-encoded item bytes.
fn rlp_encode_list(items: &[Vec<u8>]) -> Vec<u8> {
    let payload_len: usize = items.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(1 + payload_len);
    if payload_len <= 55 {
        out.push(0xc0 + payload_len as u8);
    } else {
        let len_bytes = minimal_be_bytes_u64(payload_len as u64);
        out.push(0xf7 + len_bytes.len() as u8);
        out.extend_from_slice(&len_bytes);
    }
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

/// A real, locally-signable EIP-1559 transaction: every field a real
/// `eth_sendRawTransaction` peer requires, with an always-empty access
/// list (no caller of this module needs one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Eip1559Transaction {
    pub chain_id: u64,
    pub nonce: u64,
    pub max_priority_fee_per_gas: U256,
    pub max_fee_per_gas: U256,
    pub gas_limit: u64,
    pub to: Address,
    pub value: U256,
    pub data: Vec<u8>,
}

impl Eip1559Transaction {
    /// The 9 RLP-encoded fields EIP-1559 signs over: `[chainId, nonce,
    /// maxPriorityFeePerGas, maxFeePerGas, gasLimit, to, value, data,
    /// accessList]` — shared by both the signing digest (below) and the
    /// final signed encoding (`sign`), which only appends `yParity, r, s`.
    fn rlp_fields(&self) -> Vec<Vec<u8>> {
        vec![
            rlp_encode_u64(self.chain_id),
            rlp_encode_u64(self.nonce),
            rlp_encode_uint(self.max_priority_fee_per_gas),
            rlp_encode_uint(self.max_fee_per_gas),
            rlp_encode_u64(self.gas_limit),
            rlp_encode_bytes(self.to.as_slice()),
            rlp_encode_uint(self.value),
            rlp_encode_bytes(&self.data),
            rlp_encode_list(&[]),
        ]
    }

    /// `keccak256(0x02 || rlp([...9 unsigned fields...]))` — the EIP-1559
    /// signing digest, raw (never EIP-191-prefixed): `PersonaSigningKey::
    /// sign_raw_digest` signs this directly.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut preimage = Vec::with_capacity(1);
        preimage.push(0x02u8);
        preimage.extend_from_slice(&rlp_encode_list(&self.rlp_fields()));
        keccak256(&preimage).0
    }

    /// Signs with `signer` and returns the final raw transaction bytes
    /// (`0x02 || rlp([...9 fields..., yParity, r, s])`), ready for
    /// `eth_sendRawTransaction` — `yParity` is `sign_raw_digest`'s
    /// Ethereum-`v` (`{27, 28}`) minus 27, the `{0, 1}` a typed
    /// transaction's signature uses (never the legacy `27`/`28` encoding,
    /// and never `EIP-155`'s `chainId`-folded `v`, both of which only
    /// apply to legacy, type-0 transactions).
    pub fn sign(&self, signer: &PersonaSigningKey) -> Vec<u8> {
        let digest = self.signing_digest();
        let sig = signer.sign_raw_digest(digest);
        let y_parity = u64::from(sig[64] - 27);
        let r = U256::from_be_bytes::<32>(sig[0..32].try_into().expect("32-byte r"));
        let s = U256::from_be_bytes::<32>(sig[32..64].try_into().expect("32-byte s"));

        let mut fields = self.rlp_fields();
        fields.push(rlp_encode_u64(y_parity));
        fields.push(rlp_encode_uint(r));
        fields.push(rlp_encode_uint(s));

        let mut out = Vec::with_capacity(1);
        out.push(0x02u8);
        out.extend_from_slice(&rlp_encode_list(&fields));
        out
    }
}

/// `maxFeePerGas = 2 * baseFeePerGas + maxPriorityFeePerGas` — generous
/// headroom against a few blocks of base-fee increase (a convention most
/// wallets follow, not a protocol requirement); a transaction whose
/// `maxFeePerGas` undershoots a later block's real base fee simply does
/// not get included until the base fee falls back under it.
pub fn suggested_max_fee_per_gas(base_fee_per_gas: U256, max_priority_fee_per_gas: U256) -> U256 {
    base_fee_per_gas * U256::from(2u64) + max_priority_fee_per_gas
}

/// A real secp256k1 key that signs and broadcasts its own raw
/// transactions locally — the watchtower's own `checkpoint()` sender
/// when `--checkpoint-signer` is configured (`lib.rs::parse_args`,
/// `watcher.rs::EvmPoller::poll_once`), or a live-fixturenet test's own
/// `challenge()` broadcaster. `PersonaSigningKey::from_key_material`
/// treats its 32-byte input as a plain secp256k1 scalar regardless of
/// provenance, so a literal raw private key works unchanged.
pub struct LocalSigner {
    pub address: Address,
    signing_key: PersonaSigningKey,
}

/// Never formats the private key material — only the (already public)
/// derived address.
impl core::fmt::Debug for LocalSigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LocalSigner").field("address", &self.address).finish_non_exhaustive()
    }
}

impl LocalSigner {
    /// Parses a `0x`-prefixed 32-byte secp256k1 private key — fail-closed
    /// (an `Err`, never a best-effort partial parse) on bad hex, the
    /// wrong length, or a value outside the secp256k1 scalar field.
    pub fn from_private_key_hex(hex_key: &str) -> Result<Self, String> {
        let digits = hex_key.strip_prefix("0x").ok_or_else(|| "private key must start with 0x".to_string())?;
        let bytes = armada_crypto::hex::decode(digits).map_err(|e| format!("private key is not valid hex: {e}"))?;
        let material: [u8; 32] =
            bytes.try_into().map_err(|b: Vec<u8>| format!("private key must be 32 bytes, got {}", b.len()))?;
        let signing_key = PersonaSigningKey::from_key_material(Zeroizing::new(material))
            .map_err(|e| format!("private key is not a valid secp256k1 scalar: {e}"))?;
        let address = signing_key.address;
        Ok(Self { address, signing_key })
    }

    /// Builds a real EIP-1559 transaction against `client`'s own live
    /// chain state (its pending nonce, the node's own suggested priority
    /// fee, the latest block's real base fee), signs it with this key,
    /// and broadcasts it via `eth_sendRawTransaction` — the one call site
    /// every locally-signed broadcast in this crate goes through.
    pub fn sign_and_send(
        &self,
        client: &HubCustodianRpcClient,
        chain_id: u64,
        to: Address,
        data: &[u8],
        gas_limit: u64,
    ) -> Result<armada_crypto::B256, String> {
        let nonce = client.pending_transaction_count(self.address).map_err(|e| e.to_string())?;
        let priority_fee = client.max_priority_fee_per_gas().map_err(|e| e.to_string())?;
        let base_fee = client.latest_base_fee_per_gas().map_err(|e| e.to_string())?;
        let tx = Eip1559Transaction {
            chain_id,
            nonce,
            max_priority_fee_per_gas: priority_fee,
            max_fee_per_gas: suggested_max_fee_per_gas(base_fee, priority_fee),
            gas_limit,
            to,
            value: U256::ZERO,
            data: data.to_vec(),
        };
        let raw = tx.sign(&self.signing_key);
        client.send_raw_transaction(&raw).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use armada_crypto::hex;
    use core::str::FromStr;

    fn private_key_one() -> PersonaSigningKey {
        let mut material = [0u8; 32];
        material[31] = 1;
        PersonaSigningKey::from_key_material(Zeroizing::new(material)).expect("valid scalar")
    }

    /// Known-answer test against reality (`docs/test-validity.md`): see
    /// this module's own doc comment for the exact `cast mktx` invocation
    /// this fixture's `(chainId, nonce, maxPriorityFeePerGas, maxFeePerGas,
    /// gasLimit, to, value, data)` reproduces byte-for-byte, built fully
    /// offline against the well-known private key `1`.
    #[test]
    fn encode_signed_matches_a_real_cast_mktx_known_answer() {
        let tx = Eip1559Transaction {
            chain_id: 31337,
            nonce: 5,
            max_priority_fee_per_gas: U256::from(2_000_000_000u64),
            max_fee_per_gas: U256::from(5_000_000_000u64),
            gas_limit: 3_000_000,
            to: Address::from_slice(&[0x55; 20]),
            value: U256::ZERO,
            data: hex::decode("deadbeef").expect("valid hex"),
        };

        let raw = tx.sign(&private_key_one());
        let expected = hex::decode(
            "02f872827a6905847735940085012a05f200832dc6c09455555555555555555555555555555555555555558084deadbeefc001a0366864479d9ebed7e95b871ea1bcfc4c5980f412b923c87b2144b29949badd3da04df3d554114900960cd931b5b0277a1b0584b989a23fca770b7f62d2f230a89e",
        )
        .expect("valid hex fixture");
        assert_eq!(raw, expected);
    }

    #[test]
    fn minimal_be_bytes_u256_encodes_zero_as_empty() {
        assert!(minimal_be_bytes_u256(U256::ZERO).is_empty());
        assert_eq!(minimal_be_bytes_u256(U256::from(1u64)), vec![0x01]);
        assert_eq!(minimal_be_bytes_u256(U256::from(256u64)), vec![0x01, 0x00]);
    }

    #[test]
    fn rlp_encode_bytes_matches_known_rlp_vectors() {
        // Canonical RLP vectors (Ethereum Yellow Paper appendix B).
        assert_eq!(rlp_encode_bytes(&[]), vec![0x80]);
        assert_eq!(rlp_encode_bytes(&[0x00]), vec![0x00]);
        assert_eq!(rlp_encode_bytes(b"dog"), vec![0x83, b'd', b'o', b'g']);
    }

    /// Known-answer test against reality: the same private key `1` /
    /// address vector `crates/armada-crypto/src/metalex/signer.rs`'s own
    /// `address_matches_cast_known_answer_vector_for_private_key_one`
    /// test pins (`cast wallet address --private-key 0x0...1`).
    #[test]
    fn local_signer_from_private_key_hex_derives_the_real_cast_address() {
        let signer =
            LocalSigner::from_private_key_hex("0x0000000000000000000000000000000000000000000000000000000000000001")
                .expect("valid private key");
        assert_eq!(signer.address, Address::from_str("0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf").expect("valid"));
    }

    #[test]
    fn local_signer_from_private_key_hex_rejects_missing_0x_prefix_and_wrong_length() {
        assert!(LocalSigner::from_private_key_hex("0000000000000000000000000000000000000000000000000000000000000001")
            .is_err());
        assert!(LocalSigner::from_private_key_hex("0x01").is_err());
    }
}
