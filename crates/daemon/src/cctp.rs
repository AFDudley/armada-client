//! Real CCTP (Cross-Chain Transfer Protocol) V2 `MessageTransmitterV2.sol`
//! log observer (pebble arc-dc6, extended to Circle CCTP V2 by pebble
//! arc-e27; AC-006/AC-008/AC-030): watches configured chains'
//! `MessageSent`/`MessageReceived` events and correlates a message
//! observed `Sent` on its source chain with the SAME message observed
//! `Received` on its destination chain — via `(sourceDomain, nonce)`,
//! exactly the pair the real V2 contract's own `usedNonces` mapping is
//! keyed by (`circlefin/evm-cctp-contracts`, `master` branch,
//! `src/v2/MessageTransmitterV2.sol::receiveMessage`'s
//! `_hashSourceAndNonce(sourceDomain, nonce)`, where V2's `nonce` is a
//! real `bytes32`, not V1's `uint64`) — recording a real
//! `relay::CctpDeliveryState::Delivered` outcome, keyed by the real
//! `messageHash = keccak256(message)` Circle's own public attestation API
//! keys on (`GET /v2/attestations/{messageHash}`), into `RelayShared` the
//! moment this process observes both halves on-chain.
//!
//! Ground truth for every byte layout below:
//! `circlefin/evm-cctp-contracts` `master` branch —
//! `src/v2/MessageTransmitterV2.sol` (event signatures),
//! `src/v2/MessageV2.sol` (the packed message header:
//! `version(4)@0, sourceDomain(4)@4, destinationDomain(4)@8, nonce(32)@12,
//! sender(32)@44, recipient(32)@76, destinationCaller(32)@108,
//! minFinalityThreshold(4)@140, finalityThresholdExecuted(4)@144,
//! messageBody@148`, total 148 bytes), and `src/v2/BurnMessageV2.sol`
//! (the packed `TokenMessengerV2` burn body riding inside `messageBody`:
//! `version(4)@0, burnToken(32)@4, mintRecipient(32)@36, amount(32)@68,
//! messageSender(32)@100, maxFee(32)@132, feeExecuted(32)@164,
//! expirationBlock(32)@196, hookData@228`, at least 228 bytes).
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
const MESSAGE_RECEIVED_SIGNATURE: &str = "MessageReceived(address,uint32,bytes32,bytes32,uint32,bytes)";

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

/// The real packed CCTP V2 message header (`MessageV2.sol`) plus its
/// `messageBody` tail — `source_domain`/`nonce` are the correlation key
/// `usedNonces` itself is keyed by (V2's `nonce` is a real `bytes32`, not
/// V1's `uint64`); `message_body` is handed to `burn_message_v2_amounts`
/// below, never re-decoded by a second copy of this parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CctpMessageV2Header {
    pub version: u32,
    pub source_domain: u32,
    pub destination_domain: u32,
    pub nonce: B256,
    pub sender: B256,
    pub recipient: B256,
    pub destination_caller: B256,
    pub min_finality_threshold: u32,
    pub finality_threshold_executed: u32,
    pub message_body: Vec<u8>,
}

const MESSAGE_V2_HEADER_LEN: usize = 148;

fn parse_cctp_message_v2_header(message: &[u8]) -> Result<CctpMessageV2Header, String> {
    if message.len() < MESSAGE_V2_HEADER_LEN {
        return Err(format!("cctp v2 message too short: {} bytes (need >= {MESSAGE_V2_HEADER_LEN})", message.len()));
    }
    let version = u32::from_be_bytes(message[0..4].try_into().expect("4 bytes"));
    let source_domain = u32::from_be_bytes(message[4..8].try_into().expect("4 bytes"));
    let destination_domain = u32::from_be_bytes(message[8..12].try_into().expect("4 bytes"));
    let nonce = B256::from_slice(&message[12..44]);
    let sender = B256::from_slice(&message[44..76]);
    let recipient = B256::from_slice(&message[76..108]);
    let destination_caller = B256::from_slice(&message[108..140]);
    let min_finality_threshold = u32::from_be_bytes(message[140..144].try_into().expect("4 bytes"));
    let finality_threshold_executed = u32::from_be_bytes(message[144..148].try_into().expect("4 bytes"));
    let message_body = message[MESSAGE_V2_HEADER_LEN..].to_vec();
    Ok(CctpMessageV2Header {
        version,
        source_domain,
        destination_domain,
        nonce,
        sender,
        recipient,
        destination_caller,
        min_finality_threshold,
        finality_threshold_executed,
        message_body,
    })
}

const BURN_MESSAGE_V2_MIN_LEN: usize = 228;
const BURN_MESSAGE_V2_AMOUNT_INDEX: usize = 68;
const BURN_MESSAGE_V2_FEE_EXECUTED_INDEX: usize = 164;

/// `BurnMessageV2.sol`'s `amount` AND `feeExecuted` fields, when
/// `messageBody` is genuinely a `TokenMessengerV2` burn body (at least
/// 228 bytes — any shorter is a non-burn application message this daemon
/// has no amount/fee concept for, honestly reported as `None`, never a
/// fabricated `0`-that-looks-real). Unlike CCTP V1 (which charges no
/// protocol-level bridging fee), V2's `feeExecuted` is a genuine
/// non-zero on-chain fact this struct extracts for real, never hardcoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BurnMessageV2Amounts {
    pub amount: U256,
    pub fee_executed: U256,
}

pub fn burn_message_v2_amounts(header: &CctpMessageV2Header) -> Option<BurnMessageV2Amounts> {
    if header.message_body.len() < BURN_MESSAGE_V2_MIN_LEN {
        return None;
    }
    let amount_bytes: [u8; 32] =
        header.message_body[BURN_MESSAGE_V2_AMOUNT_INDEX..BURN_MESSAGE_V2_AMOUNT_INDEX + 32].try_into().expect("32 bytes");
    let fee_executed_bytes: [u8; 32] = header.message_body
        [BURN_MESSAGE_V2_FEE_EXECUTED_INDEX..BURN_MESSAGE_V2_FEE_EXECUTED_INDEX + 32]
        .try_into()
        .expect("32 bytes");
    Some(BurnMessageV2Amounts { amount: U256::from_be_bytes(amount_bytes), fee_executed: U256::from_be_bytes(fee_executed_bytes) })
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
/// `messageHash = keccak256(message)` and the message's own parsed V2
/// header. `Ok(None)` for a log whose `topics[0]` is not
/// `message_sent_topic0()`.
pub fn decode_message_sent(log: &Log) -> Result<Option<(B256, CctpMessageV2Header)>, String> {
    if log.topics.first().copied() != Some(message_sent_topic0()) {
        return Ok(None);
    }
    let length = read_usize(&log.data, 32)?;
    let start: usize = 64;
    let end = start.checked_add(length).ok_or_else(|| "MessageSent: length overflow".to_string())?;
    let message = log.data.get(start..end).ok_or_else(|| "MessageSent: truncated message bytes".to_string())?;
    let hash = keccak256(message);
    let header = parse_cctp_message_v2_header(message)?;
    Ok(Some((hash, header)))
}

/// Decodes a real CCTP V2 `MessageReceived(address indexed caller, uint32
/// sourceDomain, bytes32 indexed nonce, bytes32 sender, uint32 indexed
/// finalityThresholdExecuted, bytes messageBody)` log: `caller`/`nonce`/
/// `finalityThresholdExecuted` are indexed (`topics[1]`/`topics[2]`/
/// `topics[3]`), `sourceDomain` is the non-indexed data's first word —
/// the two fields this daemon needs to resolve the `(sourceDomain,
/// nonce)` correlation key `decode_message_sent`'s own header already
/// produced, plus the real `finalityThresholdExecuted` fail-closed
/// decoded alongside them. `Ok(None)` for a log whose `topics[0]` is not
/// `message_received_topic0()`.
pub fn decode_message_received(log: &Log) -> Result<Option<(u32, B256, u32)>, String> {
    if log.topics.first().copied() != Some(message_received_topic0()) {
        return Ok(None);
    }
    let nonce_topic = log.topics.get(2).ok_or_else(|| "MessageReceived: missing indexed nonce topic".to_string())?;
    let nonce = *nonce_topic;
    let finality_threshold_topic =
        log.topics.get(3).ok_or_else(|| "MessageReceived: missing indexed finalityThresholdExecuted topic".to_string())?;
    let finality_threshold_executed = u32::from_be_bytes(finality_threshold_topic.as_slice()[28..32].try_into().expect("4 bytes"));
    let source_domain_word = read_word(&log.data, 0)?;
    let source_domain = u32::from_be_bytes(source_domain_word[28..32].try_into().expect("4 bytes"));
    Ok(Some((source_domain, nonce, finality_threshold_executed)))
}

fn lower_hex_b256(h: B256) -> String {
    format!("0x{}", armada_crypto::hex::encode(h.as_slice()))
}

/// One poll pass over `[from_block, min(head, from_block + MAX_CCTP_LOG_CHUNK_BLOCKS - 1)]`
/// for `message_transmitter` on this chain's `client`: decodes every real
/// `MessageSent` into `RelayShared`'s pending-correlation map, then every
/// real `MessageReceived` against that SAME map, recording a real
/// `CctpDeliveryState::Delivered` — with the REAL decoded `amount` AND
/// `feeExecuted` (never hardcoded) — the instant both halves of one
/// message have been observed on-chain. Returns `Ok(None)` when there is
/// nothing new to scan (mirrors `watcher::poll_evm_once`'s own
/// `head < from_block` early return), else `Ok(Some(new_synced_through))`.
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
        if let Some((source_domain, nonce, _finality_threshold_executed)) = decode_message_received(log)? {
            received_decoded.push((source_domain, nonce, log.transaction_hash));
        }
    }

    let mut guard = match shared_state.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    for (hash, header) in sent_decoded {
        let amounts = burn_message_v2_amounts(&header).ok_or_else(|| {
            format!(
                "cctp MessageSent 0x{} burn message body too short for amount/fee_executed (source_domain={}, nonce={})",
                lower_hex_b256(hash),
                header.source_domain,
                header.nonce
            )
        })?;
        guard.relay.record_cctp_pending(header.source_domain, header.nonce, hash, amounts.amount, amounts.fee_executed);
    }
    for (source_domain, nonce, tx_hash) in received_decoded {
        if let Some((hash, amount, fee_executed)) = guard.relay.take_cctp_pending(source_domain, nonce) {
            guard.relay.record_cctp_delivery(
                &lower_hex_b256(hash),
                CctpDeliveryState::Delivered {
                    dest_tx_hash: lower_hex_b256(tx_hash),
                    amount: amount.to_string(),
                    fee_executed: fee_executed.to_string(),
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
    fn topic0s_are_keccak256_of_the_real_circle_v2_event_signatures() {
        assert_eq!(message_sent_topic0(), keccak256(b"MessageSent(bytes)".as_slice()));
        assert_eq!(
            message_received_topic0(),
            keccak256(b"MessageReceived(address,uint32,bytes32,bytes32,uint32,bytes)".as_slice())
        );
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

    fn sample_message_v2(source_domain: u32, nonce: B256, body: &[u8]) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&1u32.to_be_bytes()); // version
        m.extend_from_slice(&source_domain.to_be_bytes());
        m.extend_from_slice(&9u32.to_be_bytes()); // destinationDomain
        m.extend_from_slice(nonce.as_slice());
        m.extend_from_slice(&[0xaa; 32]); // sender
        m.extend_from_slice(&[0xbb; 32]); // recipient
        m.extend_from_slice(&[0u8; 32]); // destinationCaller
        m.extend_from_slice(&1000u32.to_be_bytes()); // minFinalityThreshold
        m.extend_from_slice(&2000u32.to_be_bytes()); // finalityThresholdExecuted
        m.extend_from_slice(body);
        m
    }

    fn sample_burn_body_v2(amount: u64, fee_executed: u64) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&1u32.to_be_bytes()); // version
        body.extend_from_slice(&[0xcc; 32]); // burnToken
        body.extend_from_slice(&[0xdd; 32]); // mintRecipient
        body.extend_from_slice(&U256::from(amount).to_be_bytes::<32>()); // amount
        body.extend_from_slice(&[0xee; 32]); // messageSender
        body.extend_from_slice(&U256::ZERO.to_be_bytes::<32>()); // maxFee
        body.extend_from_slice(&U256::from(fee_executed).to_be_bytes::<32>()); // feeExecuted
        body.extend_from_slice(&U256::ZERO.to_be_bytes::<32>()); // expirationBlock
        assert_eq!(body.len(), BURN_MESSAGE_V2_MIN_LEN);
        body
    }

    /// `cctp_v2_header_ok`: the 148-byte `MessageV2` header decodes every
    /// field at its real documented byte offset, including the `bytes32`
    /// `nonce` and both finality fields V1 never carried.
    #[test]
    fn parses_the_real_148_byte_message_v2_header_including_bytes32_nonce_and_finality_fields() {
        let nonce = B256::from(U256::from(0x1234u64).to_be_bytes::<32>());
        let body = sample_burn_body_v2(123_456, 50);
        let message = sample_message_v2(3, nonce, &body);
        assert_eq!(message.len(), MESSAGE_V2_HEADER_LEN + BURN_MESSAGE_V2_MIN_LEN);

        let header = parse_cctp_message_v2_header(&message).expect("parses");
        assert_eq!(header.version, 1);
        assert_eq!(header.source_domain, 3);
        assert_eq!(header.destination_domain, 9);
        assert_eq!(header.nonce, nonce);
        assert_eq!(header.min_finality_threshold, 1000);
        assert_eq!(header.finality_threshold_executed, 2000);
        assert_eq!(header.message_body, body);
    }

    /// `cctp_v2_fee_executed_ok`: `BurnMessageV2`'s `feeExecuted` is
    /// extracted as a REAL non-zero value alongside `amount`, never the
    /// V1-era hardcoded `0`.
    #[test]
    fn burn_message_v2_amounts_extracts_real_amount_and_a_real_nonzero_fee_executed() {
        let nonce = B256::from(U256::from(7u64).to_be_bytes::<32>());
        let body = sample_burn_body_v2(123_456, 50);
        let message = sample_message_v2(3, nonce, &body);
        let header = parse_cctp_message_v2_header(&message).expect("parses");

        let amounts = burn_message_v2_amounts(&header).expect("burn body present");
        assert_eq!(amounts.amount, U256::from(123_456u64));
        assert_eq!(amounts.fee_executed, U256::from(50u64));
        assert_ne!(amounts.fee_executed, U256::ZERO, "feeExecuted must be a real decoded non-zero value, never a hardcoded 0");
    }

    #[test]
    fn decode_message_sent_recovers_the_real_message_hash_and_v2_header_including_burn_amounts() {
        let nonce = B256::from(U256::from(7u64).to_be_bytes::<32>());
        let body = sample_burn_body_v2(123_456, 50);
        let message = sample_message_v2(3, nonce, &body);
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
        assert_eq!(header.nonce, nonce);
        let amounts = burn_message_v2_amounts(&header).expect("burn body present");
        assert_eq!(amounts.amount, U256::from(123_456u64));
        assert_eq!(amounts.fee_executed, U256::from(50u64));
    }

    #[test]
    fn decode_message_received_recovers_source_domain_bytes32_nonce_and_finality_threshold() {
        let nonce = B256::from(U256::from(7u64).to_be_bytes::<32>());
        let log = Log {
            address: "0x0000000000000000000000000000000000000001".parse().unwrap(),
            topics: vec![
                message_received_topic0(),
                {
                    let mut caller = [0u8; 32];
                    caller[12..32].copy_from_slice(&[0x11; 20]);
                    B256::from(caller)
                },
                nonce,
                B256::from(U256::from(2000u64).to_be_bytes::<32>()),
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
        assert_eq!(decode_message_received(&log).expect("decodes"), Some((3, nonce, 2000)));
    }

    #[test]
    fn decode_message_received_fails_closed_when_the_finality_threshold_topic_is_missing() {
        let nonce = B256::from(U256::from(7u64).to_be_bytes::<32>());
        let log = Log {
            address: "0x0000000000000000000000000000000000000001".parse().unwrap(),
            topics: vec![
                message_received_topic0(),
                {
                    let mut caller = [0u8; 32];
                    caller[12..32].copy_from_slice(&[0x11; 20]);
                    B256::from(caller)
                },
                nonce,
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
        assert!(decode_message_received(&log).is_err(), "a log missing the real indexed finalityThresholdExecuted topic must fail closed");
    }
}
