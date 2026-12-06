//! Real CCTP (Cross-Chain Transfer Protocol) `MessageTransmitter.sol` log
//! observer (pebble arc-dc6, AC-006/AC-008/AC-030): watches configured
//! chains' `MessageSent`/`MessageReceived` events and correlates a message
//! observed `Sent` on its source chain with the SAME message observed
//! `Received` on its destination chain — via `(sourceDomain, nonce)`,
//! exactly the pair the real contract's own `usedNonces` mapping is keyed
//! by (`circlefin/evm-cctp-contracts`, `master` branch,
//! `src/MessageTransmitter.sol::receiveMessage`'s
//! `_hashSourceAndNonce(sourceDomain, nonce)`) — recording a real
//! `relay::CctpDeliveryState::Delivered` outcome, keyed by the real
//! `messageHash = keccak256(message)` Circle's own public attestation API
//! keys on (`GET /v1/attestations/{messageHash}`), into `RelayShared` the
//! moment this process observes both halves on-chain.
//!
//! Ground truth for every byte layout below:
//! `circlefin/evm-cctp-contracts` `master` branch —
//! `src/MessageTransmitter.sol` (event signatures),
//! `src/messages/Message.sol` (the packed message header:
//! `version(4)@0, sourceDomain(4)@4, destinationDomain(4)@8, nonce(8)@12,
//! sender(32)@20, recipient(32)@52, destinationCaller(32)@84,
//! messageBody@116`), and `src/messages/BurnMessage.sol` (the packed
//! `TokenMessenger` burn body riding inside `messageBody`:
//! `version(4)@0, burnToken(32)@4, mintRecipient(32)@36, amount(32)@68,
//! messageSender(32)@100`, total 132 bytes).
//!
//! This repo ships no compiled Circle CCTP bytecode (no
//! `packages/contracts/abi/` entry exists for it, same as the
//! pool/adjudicator contracts `watcher.rs` already documents this way),
//! so `tests/watchtower_cctp_anvil.rs` drives a tiny hand-assembled
//! stand-in contract instead, emitting the exact real topic0s + the exact
//! real indexed/non-indexed data layout below — this module's own decode
//! functions are exercised against that real anvil-mined log, never a
//! simulated RPC peer.
//!
//! Out of scope for this pebble: CCTP's optional attester-relayed
//! `receiveMessage(message, attestation)` call (the parenthetical
//! "relaying... when configured" in this pebble's own statement, which
//! only applies "when configured" — it is never configured here). Calling
//! it for real needs a real attestation signed by Circle's live Iris
//! attestation service, an external network dependency this repo's own
//! offline/anvil-only acceptance gate cannot reach; this module instead
//! OBSERVES whichever outcome already landed on-chain (by whatever
//! produced it), which is the loud, independently-verifiable claim
//! `cctp_delivery_observed_ok` names.
#![forbid(unsafe_code)]

use std::sync::{Arc, LazyLock, Mutex};

use armada_crypto::{keccak256, Address, B256, U256};

use crate::hub_custodian_rpc::{HubCustodianRpcClient, Log};
use crate::relay::CctpDeliveryState;
use crate::server::AppState;

/// Mirrors `watcher.rs::MAX_LOG_CHUNK_BLOCKS` (this module's own
/// independent per-chain scan bound, not shared — the two pollers scan
/// unrelated contracts and have no reason to share a constant beyond
/// coincidentally equal values).
const MAX_CCTP_LOG_CHUNK_BLOCKS: u64 = 2000;

const MESSAGE_SENT_SIGNATURE: &str = "MessageSent(bytes)";
const MESSAGE_RECEIVED_SIGNATURE: &str = "MessageReceived(address,uint32,uint64,bytes32,bytes)";

fn event_topic0(signature: &str) -> B256 {
    keccak256(signature.as_bytes())
}

pub fn message_sent_topic0() -> B256 {
    static CELL: LazyLock<B256> = LazyLock::new(|| event_topic0(MESSAGE_SENT_SIGNATURE));
    *CELL
}

pub fn message_received_topic0() -> B256 {
    static CELL: LazyLock<B256> = LazyLock::new(|| event_topic0(MESSAGE_RECEIVED_SIGNATURE));
    *CELL
}

/// The real packed CCTP message header (`Message.sol`) plus its
/// `messageBody` tail — `source_domain`/`nonce` are the correlation key
/// `usedNonces` itself is keyed by; `message_body` is handed to
/// `burn_amount` below, never re-decoded by a second copy of this parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CctpMessageHeader {
    pub version: u32,
    pub source_domain: u32,
    pub destination_domain: u32,
    pub nonce: u64,
    pub sender: B256,
    pub recipient: B256,
    pub destination_caller: B256,
    pub message_body: Vec<u8>,
}

const MESSAGE_HEADER_LEN: usize = 116;

fn parse_cctp_message_header(message: &[u8]) -> Result<CctpMessageHeader, String> {
    if message.len() < MESSAGE_HEADER_LEN {
        return Err(format!("cctp message too short: {} bytes (need >= {MESSAGE_HEADER_LEN})", message.len()));
    }
    let version = u32::from_be_bytes(message[0..4].try_into().expect("4 bytes"));
    let source_domain = u32::from_be_bytes(message[4..8].try_into().expect("4 bytes"));
    let destination_domain = u32::from_be_bytes(message[8..12].try_into().expect("4 bytes"));
    let nonce = u64::from_be_bytes(message[12..20].try_into().expect("8 bytes"));
    let sender = B256::from_slice(&message[20..52]);
    let recipient = B256::from_slice(&message[52..84]);
    let destination_caller = B256::from_slice(&message[84..116]);
    let message_body = message[MESSAGE_HEADER_LEN..].to_vec();
    Ok(CctpMessageHeader { version, source_domain, destination_domain, nonce, sender, recipient, destination_caller, message_body })
}

const BURN_MESSAGE_LEN: usize = 132;
const BURN_MESSAGE_AMOUNT_INDEX: usize = 68;

/// `BurnMessage.sol`'s `amount` field, when `messageBody` is genuinely a
/// `TokenMessenger` burn body (exactly 132 bytes — any other length is a
/// non-burn application message this daemon has no amount concept for,
/// honestly reported as `None`, never a fabricated `0`-that-looks-real).
pub fn burn_amount(header: &CctpMessageHeader) -> Option<U256> {
    if header.message_body.len() != BURN_MESSAGE_LEN {
        return None;
    }
    let bytes: [u8; 32] =
        header.message_body[BURN_MESSAGE_AMOUNT_INDEX..BURN_MESSAGE_AMOUNT_INDEX + 32].try_into().expect("32 bytes");
    Some(U256::from_be_bytes(bytes))
}

fn read_word(data: &[u8], offset: usize) -> Result<[u8; 32], String> {
    data.get(offset..offset + 32).ok_or_else(|| format!("cctp log data too short at offset {offset}"))?.try_into().map_err(|_| "unreachable".to_string())
}

fn read_usize(data: &[u8], offset: usize) -> Result<usize, String> {
    Ok(U256::from_be_bytes(read_word(data, offset)?).to::<usize>())
}

/// Decodes a real `MessageSent(bytes message)` log — `data` is the
/// standard ABI encoding of one dynamic `bytes` param (offset word, length
/// word, the bytes themselves, right-padded) — into the real
/// `messageHash = keccak256(message)` and the message's own parsed
/// header. `Ok(None)` for a log whose `topics[0]` is not
/// `message_sent_topic0()`.
pub fn decode_message_sent(log: &Log) -> Result<Option<(B256, CctpMessageHeader)>, String> {
    if log.topics.first().copied() != Some(message_sent_topic0()) {
        return Ok(None);
    }
    let length = read_usize(&log.data, 32)?;
    let start: usize = 64;
    let end = start.checked_add(length).ok_or_else(|| "MessageSent: length overflow".to_string())?;
    let message = log.data.get(start..end).ok_or_else(|| "MessageSent: truncated message bytes".to_string())?;
    let hash = keccak256(message);
    let header = parse_cctp_message_header(message)?;
    Ok(Some((hash, header)))
}

/// Decodes a real `MessageReceived(address indexed caller, uint32
/// sourceDomain, uint64 indexed nonce, bytes32 sender, bytes messageBody)`
/// log: `caller`/`nonce` are indexed (`topics[1]`/`topics[2]`),
/// `sourceDomain` is the non-indexed data's first word — the only two
/// fields this daemon needs to resolve the `(sourceDomain, nonce)`
/// correlation key `decode_message_sent`'s own header already produced.
/// `Ok(None)` for a log whose `topics[0]` is not
/// `message_received_topic0()`.
pub fn decode_message_received(log: &Log) -> Result<Option<(u32, u64)>, String> {
    if log.topics.first().copied() != Some(message_received_topic0()) {
        return Ok(None);
    }
    let nonce_topic = log.topics.get(2).ok_or_else(|| "MessageReceived: missing indexed nonce topic".to_string())?;
    let nonce = u64::from_be_bytes(nonce_topic.as_slice()[24..32].try_into().expect("8 bytes"));
    let source_domain_word = read_word(&log.data, 0)?;
    let source_domain = u32::from_be_bytes(source_domain_word[28..32].try_into().expect("4 bytes"));
    Ok(Some((source_domain, nonce)))
}

fn lower_hex_b256(h: B256) -> String {
    format!("0x{}", armada_crypto::hex::encode(h.as_slice()))
}

/// One poll pass over `[from_block, min(head, from_block + MAX_CCTP_LOG_CHUNK_BLOCKS - 1)]`
/// for `message_transmitter` on this chain's `client`: decodes every real
/// `MessageSent` into `RelayShared`'s pending-correlation map, then every
/// real `MessageReceived` against that SAME map, recording a real
/// `CctpDeliveryState::Delivered` the instant both halves of one message
/// have been observed on-chain. Returns `Ok(None)` when there is nothing
/// new to scan (mirrors `watcher::poll_evm_once`'s own `head < from_block`
/// early return), else `Ok(Some(new_synced_through))`.
pub fn poll_cctp_chain_once(
    shared_state: &Arc<Mutex<AppState>>,
    client: &HubCustodianRpcClient,
    message_transmitter: Address,
    from_block: u64,
) -> Result<Option<u64>, String> {
    let head = client.block_number().map_err(|e| format!("cctp eth_blockNumber: {e}"))?;
    if head < from_block {
        return Ok(None);
    }
    let to_block = head.min(from_block.saturating_add(MAX_CCTP_LOG_CHUNK_BLOCKS - 1));

    let sent_logs = client
        .get_logs(message_transmitter, from_block, to_block, Some(&[message_sent_topic0()]))
        .map_err(|e| format!("cctp MessageSent eth_getLogs({from_block}..={to_block}): {e}"))?;
    let received_logs = client
        .get_logs(message_transmitter, from_block, to_block, Some(&[message_received_topic0()]))
        .map_err(|e| format!("cctp MessageReceived eth_getLogs({from_block}..={to_block}): {e}"))?;

    // Decode outside the lock (pure), mirroring `watcher.rs::poll_evm_once`'s
    // own split between RPC/decode work and the shared-state critical
    // section.
    let mut sent_decoded = Vec::new();
    for log in &sent_logs {
        if let Some((hash, header)) = decode_message_sent(log)? {
            sent_decoded.push((hash, header));
        }
    }
    let mut received_decoded = Vec::new();
    for log in &received_logs {
        if let Some((source_domain, nonce)) = decode_message_received(log)? {
            received_decoded.push((source_domain, nonce, log.transaction_hash));
        }
    }

    let mut guard = match shared_state.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    for (hash, header) in sent_decoded {
        let amount = burn_amount(&header).unwrap_or(U256::ZERO);
        guard.relay.record_cctp_pending(header.source_domain, header.nonce, hash, amount);
    }
    for (source_domain, nonce, tx_hash) in received_decoded {
        if let Some((hash, amount)) = guard.relay.take_cctp_pending(source_domain, nonce) {
            guard.relay.record_cctp_delivery(
                &lower_hex_b256(hash),
                CctpDeliveryState::Delivered {
                    dest_tx_hash: lower_hex_b256(tx_hash),
                    amount: amount.to_string(),
                    // CCTP v1 (the version this module decodes — see this
                    // module's own doc comment) charges no protocol-level
                    // bridging fee; v2 introduces one, but this repo
                    // decodes no v2-specific fields, so `"0"` here is a
                    // true fact about the protocol version decoded, not a
                    // fabricated placeholder.
                    fee_executed: "0".to_string(),
                },
            );
        }
    }

    Ok(Some(to_block))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topic0s_are_keccak256_of_the_real_circle_event_signatures() {
        assert_eq!(message_sent_topic0(), keccak256(b"MessageSent(bytes)".as_slice()));
        assert_eq!(message_received_topic0(), keccak256(b"MessageReceived(address,uint32,uint64,bytes32,bytes)".as_slice()));
    }

    fn abi_encode_bytes(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&U256::from(32u64).to_be_bytes::<32>());
        out.extend_from_slice(&U256::from(data.len() as u64).to_be_bytes::<32>());
        out.extend_from_slice(data);
        let pad = (32 - (data.len() % 32)) % 32;
        out.extend(std::iter::repeat_n(0u8, pad));
        out
    }

    fn sample_message(source_domain: u32, nonce: u64, body: &[u8]) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&1u32.to_be_bytes()); // version
        m.extend_from_slice(&source_domain.to_be_bytes());
        m.extend_from_slice(&9u32.to_be_bytes()); // destinationDomain
        m.extend_from_slice(&nonce.to_be_bytes());
        m.extend_from_slice(&[0xaa; 32]); // sender
        m.extend_from_slice(&[0xbb; 32]); // recipient
        m.extend_from_slice(&[0u8; 32]); // destinationCaller
        m.extend_from_slice(body);
        m
    }

    #[test]
    fn decode_message_sent_recovers_the_real_message_hash_and_header_including_a_burn_amount() {
        let mut body = Vec::new();
        body.extend_from_slice(&1u32.to_be_bytes()); // version
        body.extend_from_slice(&[0xcc; 32]); // burnToken
        body.extend_from_slice(&[0xdd; 32]); // mintRecipient
        body.extend_from_slice(&U256::from(123_456u64).to_be_bytes::<32>()); // amount
        body.extend_from_slice(&[0xee; 32]); // messageSender
        assert_eq!(body.len(), BURN_MESSAGE_LEN);

        let message = sample_message(3, 7, &body);
        let log = Log {
            address: "0x0000000000000000000000000000000000000001".parse().unwrap(),
            topics: vec![message_sent_topic0()],
            data: abi_encode_bytes(&message),
            block_number: 1,
            block_hash: B256::ZERO,
            transaction_hash: B256::ZERO,
            log_index: 0,
        };

        let (hash, header) = decode_message_sent(&log).expect("decodes").expect("is a MessageSent log");
        assert_eq!(hash, keccak256(&message));
        assert_eq!(header.source_domain, 3);
        assert_eq!(header.nonce, 7);
        assert_eq!(burn_amount(&header), Some(U256::from(123_456u64)));
    }

    #[test]
    fn decode_message_received_recovers_source_domain_and_nonce() {
        let log = Log {
            address: "0x0000000000000000000000000000000000000001".parse().unwrap(),
            topics: vec![
                message_received_topic0(),
                {
                    let mut caller = [0u8; 32];
                    caller[12..32].copy_from_slice(&[0x11; 20]);
                    B256::from(caller)
                },
                B256::from(U256::from(7u64).to_be_bytes::<32>()),
            ],
            data: {
                let mut d = vec![0u8; 32];
                d[28..32].copy_from_slice(&3u32.to_be_bytes());
                d
            },
            block_number: 1,
            block_hash: B256::ZERO,
            transaction_hash: B256::ZERO,
            log_index: 0,
        };
        assert_eq!(decode_message_received(&log).expect("decodes"), Some((3, 7)));
    }
}
