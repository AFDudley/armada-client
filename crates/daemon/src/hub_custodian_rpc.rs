//! Real JSON-RPC client for `HubCustodian.sol`, over a plain
//! `std::net::TcpStream` HTTP/1.1 POST — zero new crates, mirroring
//! `crates/daemon/src/http.rs`'s own one-request-per-connection transport
//! style (`Content-Length` request/response framing, `Connection: close`).
//! Deploys the REAL compiled bytecode `include_str!`ed verbatim from
//! `packages/contracts/abi/HubCustodian.artifact.json`, drives
//! FROST-signed `execute`/`rotateGroupKey` operations (pebble arc-b15
//! atomically deleted every delegate-management RPC helper: HubCustodian
//! authorization from this client is FROST-only), and decodes real
//! `Executed`/`GroupKeyRotated` logs for watcher ingestion — no mocks, no
//! simulated RPC peer.
#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};
use armada_crypto::{hex, hub_custodian_abi as abi, hub_custodian_events as events, Address, GroupSignature, B256, U256};
use serde_json::{json, Value};

const HUB_CUSTODIAN_ARTIFACT: &str = include_str!("../../../packages/contracts/abi/HubCustodian.artifact.json");
const FROST_EXTERNAL_ARTIFACT: &str = include_str!("../../../packages/contracts/abi/FROSTExternal.artifact.json");

/// A gas limit generous enough for every call this client makes (deploy,
/// `execute`, `rotateGroupKey`) — set explicitly on every
/// `eth_sendTransaction` so a REVERTING call always mines with
/// `receipt.status == 0` instead of sometimes failing earlier, during
/// `anvil`'s own gas estimation, as a raw JSON-RPC error. That keeps
/// every rejection path this module's test suite exercises observable
/// the SAME way: a receipt, never two different failure shapes for the
/// same underlying revert.
const GAS_LIMIT_HEX: &str = "0x2dc6c0"; // 3,000,000

/// A judge never fails open: every method below returns `Err(RpcError)`
/// on a connection failure, a malformed response, or an RPC-level error —
/// never a default/placeholder success value standing in for "could not
/// observe the real chain".
#[derive(Debug, Clone)]
pub struct RpcError(pub String);

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for RpcError {}

#[derive(Debug, Clone)]
pub struct Log {
    pub address: Address,
    pub topics: Vec<B256>,
    pub data: Vec<u8>,
    pub block_number: u64,
    pub block_hash: B256,
    pub transaction_hash: B256,
    pub log_index: u64,
}

#[derive(Debug, Clone)]
pub struct BlockHeader {
    pub number: u64,
    pub hash: B256,
    pub parent_hash: B256,
    pub timestamp: u64,
}

#[derive(Debug, Clone)]
pub struct Receipt {
    pub status: bool,
    pub contract_address: Option<Address>,
    pub logs: Vec<Log>,
}

/// `eth_getTransactionReceipt`'s two mined outcomes, for the relayer's
/// `GET /status/:txHash` (`relay.rs::status_onchain`) — `confirmed: true`
/// is a real `status: "0x1"`, `false` is a real on-chain revert
/// (`"0x0"`). A still-pending transaction is `None` at the call site
/// (`get_transaction_receipt_status` below), never folded into this type:
/// "not yet mined" and "mined but reverted" are different facts.
#[derive(Debug, Clone, Copy)]
pub struct TxReceiptStatus {
    pub confirmed: bool,
    pub block_number: u64,
}

/// A decoded `HubCustodian` event — one typed variant per event this
/// module's watcher ingestion branches on, never a free-text
/// `(name, json)` pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HubCustodianEvent {
    Executed { nonce: U256, target: Address, value: U256, data: Vec<u8> },
    GroupKeyRotated { group_key_x: U256, group_key_y: U256 },
}

/// Decodes one real `eth_getLogs` entry into its typed `HubCustodianEvent`
/// — `None` for a log whose `topics[0]` is none of `HubCustodian`'s two
/// known events (never silently coerced into one of them).
pub fn decode_log(log: &Log) -> Option<HubCustodianEvent> {
    let topic0 = *log.topics.first()?;
    if topic0.0 == events::EXECUTED_TOPIC0 {
        let nonce = U256::from_be_slice(log.topics.get(1)?.as_slice());
        let target = Address::from_slice(&log.topics.get(2)?.as_slice()[12..32]);
        if log.data.len() < 96 {
            return None;
        }
        let value = U256::from_be_slice(&log.data[0..32]);
        let len = U256::from_be_slice(&log.data[64..96]).to::<usize>();
        let data = log.data.get(96..96 + len)?.to_vec();
        Some(HubCustodianEvent::Executed { nonce, target, value, data })
    } else if topic0.0 == events::GROUP_KEY_ROTATED_TOPIC0 {
        if log.data.len() < 64 {
            return None;
        }
        let group_key_x = U256::from_be_slice(&log.data[0..32]);
        let group_key_y = U256::from_be_slice(&log.data[32..64]);
        Some(HubCustodianEvent::GroupKeyRotated { group_key_x, group_key_y })
    } else {
        None
    }
}

pub struct HubCustodianRpcClient {
    host: String,
    port: u16,
}

fn parse_hex_u256(value: &Value) -> Result<U256, RpcError> {
    let s = value.as_str().ok_or_else(|| RpcError(format!("expected hex string, got {value}")))?;
    let digits = s.strip_prefix("0x").unwrap_or(s);
    if digits.is_empty() {
        return Ok(U256::ZERO);
    }
    U256::from_str_radix(digits, 16).map_err(|e| RpcError(format!("bad hex u256 '{s}': {e}")))
}

fn parse_hex_u64(value: &Value) -> Result<u64, RpcError> {
    Ok(parse_hex_u256(value)?.to::<u64>())
}

fn parse_address(value: &Value) -> Result<Address, RpcError> {
    let s = value.as_str().ok_or_else(|| RpcError(format!("expected address string, got {value}")))?;
    s.parse::<Address>().map_err(|e| RpcError(format!("bad address '{s}': {e}")))
}

fn parse_bytes(value: &Value) -> Result<Vec<u8>, RpcError> {
    let s = value.as_str().ok_or_else(|| RpcError(format!("expected hex bytes, got {value}")))?;
    let digits = s.strip_prefix("0x").unwrap_or(s);
    hex::decode(digits).map_err(|e| RpcError(format!("bad hex bytes '{s}': {e}")))
}

fn parse_b256(value: &Value) -> Result<B256, RpcError> {
    let bytes = parse_bytes(value)?;
    if bytes.len() != 32 {
        return Err(RpcError(format!("expected 32-byte hash, got {} bytes", bytes.len())));
    }
    Ok(B256::from_slice(&bytes))
}

fn hex_bytes(data: &[u8]) -> String {
    format!("0x{}", hex::encode(data))
}

fn hex_quantity(v: U256) -> String {
    format!("0x{v:x}")
}

impl HubCustodianRpcClient {
    /// Parses `http://host:port` (the exact shape `armada-daemon`'s own
    /// `--listen`/`BOUND_ADDR` announcement uses) into a client.
    pub fn new(rpc_url: &str) -> Result<Self, RpcError> {
        let rest = rpc_url
            .strip_prefix("http://")
            .ok_or_else(|| RpcError(format!("unsupported RPC URL scheme: '{rpc_url}' (expected http://)")))?;
        let (host, port_str) =
            rest.split_once(':').ok_or_else(|| RpcError(format!("RPC URL missing port: '{rpc_url}'")))?;
        let port: u16 = port_str.parse().map_err(|e| RpcError(format!("bad RPC port '{port_str}': {e}")))?;
        Ok(Self { host: host.to_string(), port })
    }

    /// One JSON-RPC request/response round trip over a fresh
    /// `TcpStream` — real socket I/O, no in-process stand-in for the RPC
    /// peer.
    fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let request_body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
        let mut stream = TcpStream::connect((self.host.as_str(), self.port))
            .map_err(|e| RpcError(format!("connect {}:{}: {e}", self.host, self.port)))?;
        write!(
            stream,
            "POST / HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.host,
            self.port,
            request_body.len(),
        )
        .map_err(|e| RpcError(format!("write request head: {e}")))?;
        stream.write_all(request_body.as_bytes()).map_err(|e| RpcError(format!("write request body: {e}")))?;
        stream.flush().map_err(|e| RpcError(format!("flush: {e}")))?;

        let mut reader = BufReader::new(&stream);
        let mut status_line = String::new();
        reader.read_line(&mut status_line).map_err(|e| RpcError(format!("read status line: {e}")))?;
        if !status_line.starts_with("HTTP/1.1 200") && !status_line.starts_with("HTTP/1.0 200") {
            return Err(RpcError(format!("unexpected RPC HTTP status: {}", status_line.trim_end())));
        }

        let mut content_length: usize = 0;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).map_err(|e| RpcError(format!("read header line: {e}")))?;
            let trimmed = line.trim_end();
            if trimmed.is_empty() {
                break;
            }
            if let Some((name, value)) = trimmed.split_once(':') {
                if name.trim().eq_ignore_ascii_case("content-length") {
                    content_length = value
                        .trim()
                        .parse()
                        .map_err(|e| RpcError(format!("bad Content-Length '{}': {e}", value.trim())))?;
                }
            }
        }

        let mut body = vec![0u8; content_length];
        reader.read_exact(&mut body).map_err(|e| RpcError(format!("read response body: {e}")))?;
        let response: Value = serde_json::from_slice(&body).map_err(|e| RpcError(format!("malformed JSON-RPC response: {e}")))?;

        if let Some(error) = response.get("error") {
            return Err(RpcError(format!("JSON-RPC error: {error}")));
        }
        response.get("result").cloned().ok_or_else(|| RpcError("JSON-RPC response missing 'result'".to_string()))
    }

    pub fn chain_id(&self) -> Result<U256, RpcError> {
        parse_hex_u256(&self.call("eth_chainId", json!([]))?)
    }

    pub fn accounts(&self) -> Result<Vec<Address>, RpcError> {
        let result = self.call("eth_accounts", json!([]))?;
        let array = result.as_array().ok_or_else(|| RpcError("eth_accounts: expected array".to_string()))?;
        array.iter().map(parse_address).collect()
    }

    /// `eth_getCode`: real on-chain check for "is there a deployed
    /// contract at this address at all" — `"0x"` means no code, exactly
    /// EVM's own definition of "nothing lives here" (an EOA or an
    /// address nothing has ever deployed to).
    pub fn has_code(&self, address: Address) -> Result<bool, RpcError> {
        let result = self.call("eth_getCode", json!([address.to_string(), "latest"]))?;
        let code = parse_bytes(&result)?;
        Ok(!code.is_empty())
    }

    pub fn block_timestamp(&self) -> Result<u64, RpcError> {
        let result = self.call("eth_getBlockByNumber", json!(["latest", false]))?;
        let timestamp =
            result.get("timestamp").ok_or_else(|| RpcError("eth_getBlockByNumber: missing timestamp".to_string()))?;
        parse_hex_u64(timestamp)
    }

    pub fn increase_time(&self, seconds: u64) -> Result<(), RpcError> {
        self.call("evm_increaseTime", json!([seconds]))?;
        self.call("evm_mine", json!([]))?;
        Ok(())
    }

    /// Pins the NEXT mined block's timestamp to an EXACT absolute value
    /// via `evm_setNextBlockTimestamp`, then mines it. Unlike
    /// `increase_time` (a wall-clock-relative `evm_increaseTime`), the
    /// mined timestamp here cannot drift with how much real time elapses
    /// between RPC calls — a boundary assertion ("valid up to, not
    /// including, timestamp T") needs that determinism to stay reliable
    /// under the system load `cargo test --workspace`'s full parallel
    /// anvil fan-out produces (pebble arc-5cb).
    pub fn set_next_block_timestamp(&self, timestamp: u64) -> Result<(), RpcError> {
        self.call("evm_setNextBlockTimestamp", json!([timestamp]))?;
        self.call("evm_mine", json!([]))?;
        Ok(())
    }

    /// `eth_call` (read-only, no transaction mined).
    pub fn eth_call(&self, to: Address, data: &[u8]) -> Result<Vec<u8>, RpcError> {
        let result =
            self.call("eth_call", json!([{"to": to.to_string(), "data": hex_bytes(data)}, "latest"]))?;
        parse_bytes(&result)
    }

    /// Sends a transaction with an explicit `GAS_LIMIT_HEX` (see its doc
    /// comment), waits (bounded) for its receipt, and returns it —
    /// `to: None` deploys a contract.
    fn send_and_wait(&self, from: Address, to: Option<Address>, data: &[u8], value: U256) -> Result<Receipt, RpcError> {
        let mut tx = json!({
            "from": from.to_string(),
            "data": hex_bytes(data),
            "gas": GAS_LIMIT_HEX,
        });
        if let Some(to) = to {
            tx["to"] = json!(to.to_string());
        }
        if !value.is_zero() {
            tx["value"] = json!(hex_quantity(value));
        }
        let tx_hash = self.call("eth_sendTransaction", json!([tx]))?;
        let tx_hash = parse_b256(&tx_hash)?;
        self.wait_for_receipt(tx_hash)
    }

    /// Bounded poll for the receipt of an already-sent transaction — not
    /// a retry of a failed operation, a wait for `anvil`'s own
    /// (near-instant, but still asynchronous over the socket) block
    /// inclusion, exactly like `scripts/test.mjs::spawnStage0Daemon`'s
    /// bounded wait for `BOUND_ADDR`.
    fn wait_for_receipt(&self, tx_hash: B256) -> Result<Receipt, RpcError> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let result = self.call("eth_getTransactionReceipt", json!([tx_hash.to_string()]))?;
            if !result.is_null() {
                return parse_receipt(&result);
            }
            if Instant::now() >= deadline {
                return Err(RpcError(format!("transaction {tx_hash} did not confirm within 10s")));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Deploys the REAL compiled `FROSTExternal` library bytecode
    /// (`packages/contracts/abi/FROSTExternal.artifact.json`) — the
    /// externally-linked `FROST` verifier `deploy_hub_custodian` below
    /// links into every `HubCustodianSol` it deploys (see that method's
    /// own doc comment). A plain library deployment: no constructor
    /// args, so the artifact's `bytecode.object` is already valid,
    /// complete init code.
    pub fn deploy_frost_external(&self, deployer: Address) -> Result<Address, RpcError> {
        let artifact: Value = serde_json::from_str(FROST_EXTERNAL_ARTIFACT)
            .map_err(|e| RpcError(format!("malformed FROSTExternal.artifact.json: {e}")))?;
        let bytecode_hex = artifact
            .get("bytecode")
            .and_then(|b| b.get("object"))
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError("FROSTExternal.artifact.json missing bytecode.object".to_string()))?;
        let init_code = hex::decode(bytecode_hex.strip_prefix("0x").unwrap_or(bytecode_hex))
            .map_err(|e| RpcError(format!("malformed FROSTExternal bytecode hex: {e}")))?;
        self.deploy_raw(deployer, &init_code)
    }

    /// Flattens a forge/solc-style `bytecode.linkReferences` JSON object
    /// (`{file: {libraryName: [{start, length}, ...]}}`) into one flat
    /// list — `HubCustodian.artifact.json` links against exactly one
    /// externally-linked library (`FROST`), so this never needs to
    /// distinguish placeholders by name/file, only patch every one of
    /// them to the same deployed address.
    fn parse_link_references(link_references: &Value) -> Result<Vec<armada_crypto::hub_custodian::LinkReference>, RpcError> {
        let files = link_references
            .as_object()
            .ok_or_else(|| RpcError("artifact linkReferences: expected an object".to_string()))?;
        let mut out = Vec::new();
        for libs in files.values() {
            let libs = libs
                .as_object()
                .ok_or_else(|| RpcError("artifact linkReferences: expected an object of libraries".to_string()))?;
            for spots in libs.values() {
                let spots = spots
                    .as_array()
                    .ok_or_else(|| RpcError("artifact linkReferences: expected an array of placeholder spots".to_string()))?;
                for spot in spots {
                    let start = spot
                        .get("start")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| RpcError("artifact linkReferences: spot missing start".to_string()))?;
                    let length = spot
                        .get("length")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| RpcError("artifact linkReferences: spot missing length".to_string()))?;
                    out.push(armada_crypto::hub_custodian::LinkReference { start: start as usize, length: length as usize });
                }
            }
        }
        Ok(out)
    }

    /// Deploys the REAL Charter-emitted, Blanc-verified `HubCustodianSol`
    /// bytecode (`packages/contracts/abi/HubCustodian.artifact.json`,
    /// `include_str!`ed above) with the given FROST group public key —
    /// its constructor takes ONLY `(groupKeyX, groupKeyY)`, never a
    /// `revocationDelay` (the legacy Opus `HubCustodian.sol` this module
    /// replaced had one; the real Charter contract has none — see
    /// `armada_crypto::hub_custodian`'s module doc). `execute`'s FROST
    /// check there is an externally-linked `library FROST` (`public`
    /// visibility ⇒ `DELEGATECALL`, never inlined): this method deploys
    /// `FROSTExternal` first (`deploy_frost_external`, above) and links
    /// its address into every `bytecode.linkReferences` placeholder
    /// before deploying. Returns the deployed `HubCustodian` address —
    /// `Err` (never a placeholder address) if either deployment
    /// reverted (e.g. an off-curve group key).
    pub fn deploy_hub_custodian(&self, deployer: Address, group_key_x: U256, group_key_y: U256) -> Result<Address, RpcError> {
        let frost_external = self.deploy_frost_external(deployer)?;

        let artifact: Value = serde_json::from_str(HUB_CUSTODIAN_ARTIFACT)
            .map_err(|e| RpcError(format!("malformed HubCustodian.artifact.json: {e}")))?;
        let bytecode = artifact.get("bytecode").ok_or_else(|| RpcError("HubCustodian.artifact.json missing bytecode".to_string()))?;
        let bytecode_hex = bytecode
            .get("object")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError("HubCustodian.artifact.json missing bytecode.object".to_string()))?;
        let link_references = Self::parse_link_references(
            bytecode.get("linkReferences").ok_or_else(|| RpcError("HubCustodian.artifact.json missing bytecode.linkReferences".to_string()))?,
        )?;
        let linked_hex = armada_crypto::hub_custodian::link_library(bytecode_hex, &link_references, frost_external);
        let mut init_code = hex::decode(linked_hex.strip_prefix("0x").unwrap_or(&linked_hex))
            .map_err(|e| RpcError(format!("malformed linked HubCustodian bytecode hex: {e}")))?;
        init_code.extend_from_slice(&abi::encode_constructor(group_key_x, group_key_y));

        let receipt = self.send_and_wait(deployer, None, &init_code, U256::ZERO)?;
        if !receipt.status {
            return Err(RpcError("HubCustodian deployment reverted".to_string()));
        }
        receipt.contract_address.ok_or_else(|| RpcError("deployment receipt missing contractAddress".to_string()))
    }

    /// Deploys arbitrary already-assembled EVM init code — pebble arc-7fe's
    /// real-anvil pool-event test fixture (a tiny hand-assembled contract
    /// that `LOG1`s its calldata verbatim under a fixed topic0, standing in
    /// for the pool contract this repo ships no compiled bytecode for)
    /// deploys through this, never through a mocked RPC peer. `Err` (never
    /// a placeholder address) on a reverted deployment.
    pub fn deploy_raw(&self, deployer: Address, init_code: &[u8]) -> Result<Address, RpcError> {
        let receipt = self.send_and_wait(deployer, None, init_code, U256::ZERO)?;
        if !receipt.status {
            return Err(RpcError("raw deployment reverted".to_string()));
        }
        receipt.contract_address.ok_or_else(|| RpcError("deployment receipt missing contractAddress".to_string()))
    }

    /// Sends an arbitrary call against an already-deployed contract and
    /// waits for its receipt — `deploy_raw`'s generic call-side
    /// counterpart.
    pub fn call_and_wait(&self, from: Address, to: Address, data: &[u8]) -> Result<Receipt, RpcError> {
        self.send_and_wait(from, Some(to), data, U256::ZERO)
    }

    /// `execute(target, value, data, signature)` — a FROST-signed
    /// operation. `Ok(Receipt)` always (even `status == false`, a real
    /// on-chain revert) so a test can assert on EITHER outcome; a
    /// transport/connection failure is the only `Err`.
    pub fn execute(
        &self,
        from: Address,
        custodian: Address,
        target: Address,
        value: U256,
        data: &[u8],
        signature: GroupSignature,
    ) -> Result<Receipt, RpcError> {
        let calldata = abi::encode_execute(target, value, data, signature);
        self.send_and_wait(from, Some(custodian), &calldata, U256::ZERO)
    }

    pub fn rotate_group_key(
        &self,
        from: Address,
        custodian: Address,
        target: Address,
        signature: GroupSignature,
        new_group_key_x: U256,
        new_group_key_y: U256,
    ) -> Result<Receipt, RpcError> {
        let inner = abi::encode_rotate_group_key(new_group_key_x, new_group_key_y);
        self.execute(from, custodian, target, U256::ZERO, &inner, signature)
    }

    /// `operationHash(nonce,target,value,data)` — the on-chain view
    /// function; cross-checking it against
    /// `armada_crypto::hub_custodian_operation_hash` is how this
    /// module's own test suite proves byte-for-byte parity against the
    /// REAL deployed contract, not just against a `cast` vector pinned
    /// once in `armada-crypto`'s own unit tests.
    pub fn operation_hash(&self, custodian: Address, nonce: U256, target: Address, value: U256, data: &[u8]) -> Result<B256, RpcError> {
        let calldata = abi::encode_operation_hash(nonce, target, value, data);
        let ret = self.eth_call(custodian, &calldata)?;
        abi::decode_u256(&ret).map(|v| B256::from(v.to_be_bytes::<32>())).ok_or_else(|| RpcError("operationHash: short return".to_string()))
    }

    pub fn nonce(&self, custodian: Address) -> Result<U256, RpcError> {
        let ret = self.eth_call(custodian, &abi::encode_nonce())?;
        abi::decode_u256(&ret).ok_or_else(|| RpcError("nonce(): short return".to_string()))
    }

    pub fn group_key_x(&self, custodian: Address) -> Result<U256, RpcError> {
        let ret = self.eth_call(custodian, &abi::encode_group_key_x())?;
        abi::decode_u256(&ret).ok_or_else(|| RpcError("groupKeyX(): short return".to_string()))
    }

    pub fn group_key_y(&self, custodian: Address) -> Result<U256, RpcError> {
        let ret = self.eth_call(custodian, &abi::encode_group_key_y())?;
        abi::decode_u256(&ret).ok_or_else(|| RpcError("groupKeyY(): short return".to_string()))
    }

    /// `isValidSignature(bytes32,bytes)` — the real on-chain EIP-1271
    /// check `crates/daemon/src/channels.rs::Eip1271Rejection` is backed
    /// by. Returns the raw `bytes4` (`EIP1271_MAGIC_VALUE` on acceptance,
    /// `EIP1271_INVALID_VALUE` / `0xffffffff` otherwise) — never
    /// collapsed into a `bool` here, so a caller can tell "rejected" from
    /// "malformed return" (`None`) rather than conflating them.
    pub fn is_valid_signature(&self, custodian: Address, hash: B256, signature: &[u8]) -> Result<[u8; 4], RpcError> {
        let ret = self.eth_call(custodian, &abi::encode_is_valid_signature(hash, signature))?;
        abi::decode_bytes4(&ret).ok_or_else(|| RpcError("isValidSignature(): short return".to_string()))
    }

    /// `crate::channels::HubCustodianChannel`'s custodian-aware
    /// `isValidSignature` verification (pebble arc-a67 moved this here
    /// from `crate::channels::verify_hub_custodian_signature`, which is
    /// DELETED: this client, not a channel-module free function, is what
    /// holds the real JSON-RPC connection the on-chain check needs). The
    /// caller's selector must be the real EIP-1271 selector, the digest
    /// must match the channel's real `depositBinding` hash, and the
    /// allocation under settlement must be `AllocationType::Shield` —
    /// checked in this fixed order, first failure wins, exactly like
    /// `crates/daemon/src/relay.rs`'s 9-step pipeline — and ONLY THEN is
    /// `signature` checked against the REAL deployed `custodian`
    /// contract's own `isValidSignature(bytes32,bytes)` over real
    /// JSON-RPC, never a local registry/epoch counter.
    pub fn verify_custodian_signature(
        &self,
        custodian: Address,
        selector: u32,
        digest: B256,
        expected_digest: B256,
        allocation_type: crate::channels::AllocationType,
        signature: &[u8],
    ) -> crate::channels::Eip1271Result {
        use crate::channels::{AllocationType, Eip1271Rejection, EIP1271_MAGIC_VALUE};

        if selector != EIP1271_MAGIC_VALUE {
            return Err(Eip1271Rejection::WrongSelector);
        }
        if digest != expected_digest {
            return Err(Eip1271Rejection::WrongBinding);
        }
        if allocation_type != AllocationType::Shield {
            return Err(Eip1271Rejection::WrongAllocationType);
        }

        let has_code = self.has_code(custodian).map_err(|e| Eip1271Rejection::Rpc(e.to_string()))?;
        if !has_code {
            return Err(Eip1271Rejection::UnknownCustodian);
        }

        match self.is_valid_signature(custodian, digest, signature) {
            Ok(magic) if magic == EIP1271_MAGIC_VALUE.to_be_bytes() => Ok(EIP1271_MAGIC_VALUE),
            Ok(_) => Err(Eip1271Rejection::OnChainRejected),
            Err(e) => Err(Eip1271Rejection::Rpc(e.to_string())),
        }
    }

    /// `eth_getLogs` against `custodian` from genesis to `latest`,
    /// decoded via `decode_log` — the real watcher-ingestion read path.
    pub fn get_hub_custodian_logs(&self, custodian: Address) -> Result<Vec<(Log, Option<HubCustodianEvent>)>, RpcError> {
        let result = self.call(
            "eth_getLogs",
            json!([{"address": custodian.to_string(), "fromBlock": "0x0", "toBlock": "latest"}]),
        )?;
        let array = result.as_array().ok_or_else(|| RpcError("eth_getLogs: expected array".to_string()))?;
        array
            .iter()
            .map(|entry| {
                let log = parse_log(entry)?;
                let decoded = decode_log(&log);
                Ok((log, decoded))
            })
            .collect()
    }

    /// `eth_getLogs` over a bounded `[from_block, to_block]` range for
    /// `address`, optionally filtering topic0 against any hash in `topics`.
    pub fn get_logs(
        &self,
        address: Address,
        from_block: u64,
        to_block: u64,
        topics: Option<&[B256]>,
    ) -> Result<Vec<Log>, RpcError> {
        let mut filter = json!({
            "address": address.to_string(),
            "fromBlock": format!("0x{from_block:x}"),
            "toBlock": format!("0x{to_block:x}"),
        });
        if let Some(ts) = topics {
            if ts.len() == 1 {
                filter["topics"] = json!([ts[0].to_string()]);
            } else if !ts.is_empty() {
                let list: Vec<String> = ts.iter().map(|t| t.to_string()).collect();
                filter["topics"] = json!([list]);
            }
        }
        let result = self.call("eth_getLogs", json!([filter]))?;
        let array = result.as_array().ok_or_else(|| RpcError("eth_getLogs: expected array".to_string()))?;
        array.iter().map(parse_log).collect()
    }

    /// `eth_getBalance(address, "latest")` — the real on-chain native ETH
    /// balance, in wei. `crate::metalex`'s cyberSign engagement routes use
    /// this directly (never a derived/cached guess) to confirm a freshly
    /// derived clean address has received zero inbound native-ETH value.
    pub fn get_balance(&self, address: Address) -> Result<U256, RpcError> {
        parse_hex_u256(&self.call("eth_getBalance", json!([address.to_string(), "latest"]))?)
    }

    /// `eth_getLogs` over `[from_block, to_block]` filtered by `topics`
    /// ONLY — no `address` key in the filter, so this scans every
    /// contract on the chain rather than one specific deployment.
    /// `crate::metalex`'s "zero inbound ERC-20 transfers to a clean
    /// address" check uses this (topic0 = the standard `Transfer` event
    /// signature, topic2 = the padded recipient) since a freshly derived
    /// clean address is not itself a deployed contract this client could
    /// otherwise scope the filter to.
    pub fn get_logs_for_topics(&self, topics: &[B256], from_block: u64, to_block: u64) -> Result<Vec<Log>, RpcError> {
        let list: Vec<String> = topics.iter().map(|t| t.to_string()).collect();
        let filter = json!({
            "fromBlock": format!("0x{from_block:x}"),
            "toBlock": format!("0x{to_block:x}"),
            "topics": list,
        });
        let result = self.call("eth_getLogs", json!([filter]))?;
        let array = result.as_array().ok_or_else(|| RpcError("eth_getLogs: expected array".to_string()))?;
        array.iter().map(parse_log).collect()
    }

    /// `eth_getBlockByNumber` (header only, `includeTransactions = false`),
    /// returning `None` when the node answers `null` for an unmined height.
    pub fn get_block_by_number(&self, num: u64) -> Result<Option<BlockHeader>, RpcError> {
        let result = self.call("eth_getBlockByNumber", json!([format!("0x{num:x}"), false]))?;
        if result.is_null() {
            return Ok(None);
        }
        let number =
            parse_hex_u64(result.get("number").ok_or_else(|| RpcError("block missing number".to_string()))?)?;
        let hash = parse_b256(result.get("hash").ok_or_else(|| RpcError("block missing hash".to_string()))?)?;
        let parent_hash =
            parse_b256(result.get("parentHash").ok_or_else(|| RpcError("block missing parentHash".to_string()))?)?;
        let timestamp =
            parse_hex_u64(result.get("timestamp").ok_or_else(|| RpcError("block missing timestamp".to_string()))?)?;
        Ok(Some(BlockHeader { number, hash, parent_hash, timestamp }))
    }

    /// `eth_blockNumber`: the real chain's current block height —
    /// `relay.rs`'s `/health` wiring (`RelayShared::chain_head_result`)
    /// and `watcher.rs`'s poller/reorg detection both read this directly,
    /// never a locally-faked counter.
    pub fn block_number(&self) -> Result<u64, RpcError> {
        parse_hex_u64(&self.call("eth_blockNumber", json!([]))?)
    }

    /// `evm_snapshot` (the Anvil/Hardhat JSON-RPC extension): a real
    /// point-in-time chain-state snapshot id — pebble arc-7fe's reorg test
    /// uses this plus `evm_revert` below to force a REAL chain reorg on a
    /// real `anvil`, never a simulated one.
    pub fn evm_snapshot(&self) -> Result<String, RpcError> {
        let result = self.call("evm_snapshot", json!([]))?;
        result.as_str().map(str::to_string).ok_or_else(|| RpcError("evm_snapshot: expected string id".to_string()))
    }

    /// `evm_revert`: restores the chain to a prior `evm_snapshot` id — a
    /// real state rollback on the real `anvil` process. Mining a different
    /// real transaction afterward then produces a genuine parent-hash
    /// mismatch at the same height, for the poller's reorg check to catch.
    pub fn evm_revert(&self, snapshot_id: &str) -> Result<bool, RpcError> {
        let result = self.call("evm_revert", json!([snapshot_id]))?;
        result.as_bool().ok_or_else(|| RpcError("evm_revert: expected bool".to_string()))
    }

    /// `eth_estimateGas` (AC-012 step 7): the real on-chain gas-estimation
    /// call, which the node (anvil/geth) REVERTS/errors on exactly when
    /// the real transaction itself would revert — the relayer's own
    /// fail-closed "would this revert" check before ever broadcasting,
    /// never a fixed stand-in gas number. Returns the raw estimate
    /// (never pre-multiplied by a safety margin here — the caller, the
    /// relayer's own 9-step pipeline, applies its own `* 1.2` buffer).
    pub fn estimate_gas(&self, from: Address, to: Address, data: &[u8]) -> Result<u64, RpcError> {
        let tx = json!({
            "from": from.to_string(),
            "to": to.to_string(),
            "data": hex_bytes(data),
        });
        parse_hex_u64(&self.call("eth_estimateGas", json!([tx]))?)
    }

    /// Fire-and-forget `eth_sendTransaction` for the relayer (pebble
    /// arc-28e): unlike `send_and_wait`/`execute` above (which block for a
    /// receipt because every existing caller needs the on-chain OUTCOME
    /// immediately), the relayer's own 9-step pipeline must answer
    /// `200 pending` the instant the node accepts the transaction into
    /// its mempool — `get_transaction_receipt_status` below is the
    /// separate, later poll for the real outcome. `gas_limit` is the
    /// caller's own (already-buffered) real `estimate_gas` result, never
    /// this client's fixed `GAS_LIMIT_HEX` (that constant stays reserved
    /// for the FROST-signed `execute`/`rotate_group_key`/... calls
    /// above, which have no gas-estimation step of their own).
    pub fn send_transaction(&self, from: Address, to: Address, data: &[u8], gas_limit: u64) -> Result<B256, RpcError> {
        let tx = json!({
            "from": from.to_string(),
            "to": to.to_string(),
            "data": hex_bytes(data),
            "gas": format!("0x{gas_limit:x}"),
        });
        let result = self.call("eth_sendTransaction", json!([tx]))?;
        parse_b256(&result)
    }

    /// `eth_sendRawTransaction`: broadcasts an already-signed raw
    /// transaction (`raw_tx::Eip1559Transaction::sign`'s own output) —
    /// the ONLY broadcast path a real PoS `geth` node with no unlocked
    /// accounts accepts (see `raw_tx.rs`'s own doc comment).
    pub fn send_raw_transaction(&self, raw: &[u8]) -> Result<B256, RpcError> {
        let result = self.call("eth_sendRawTransaction", json!([hex_bytes(raw)]))?;
        parse_b256(&result)
    }

    /// `eth_getTransactionCount(address, "pending")`: the next nonce a
    /// local signer must use — `"pending"` (never `"latest"`) so two
    /// transactions from the same sender queued in the same tick (or
    /// still in the mempool from a prior tick) never collide on the same
    /// nonce.
    pub fn pending_transaction_count(&self, address: Address) -> Result<u64, RpcError> {
        parse_hex_u64(&self.call("eth_getTransactionCount", json!([address.to_string(), "pending"]))?)
    }

    /// `eth_maxPriorityFeePerGas`: a real node's own suggested tip — the
    /// `maxPriorityFeePerGas` a locally-signed EIP-1559 transaction uses.
    pub fn max_priority_fee_per_gas(&self) -> Result<U256, RpcError> {
        parse_hex_u256(&self.call("eth_maxPriorityFeePerGas", json!([]))?)
    }

    /// The latest block's real `baseFeePerGas` (EIP-1559; present on
    /// every post-London chain, including this crate's own PoS
    /// fixturenet target) — `maxFeePerGas` for a locally-signed
    /// transaction is derived from this plus a generous multiplier
    /// (`raw_tx::checkpoint_max_fee_per_gas`), never a fixed guess.
    pub fn latest_base_fee_per_gas(&self) -> Result<U256, RpcError> {
        let result = self.call("eth_getBlockByNumber", json!(["latest", false]))?;
        let base_fee = result
            .get("baseFeePerGas")
            .ok_or_else(|| RpcError("eth_getBlockByNumber: missing baseFeePerGas (pre-London chain?)".to_string()))?;
        parse_hex_u256(base_fee)
    }

    /// `eth_getTransactionReceipt`, decoded into exactly the three states
    /// `relay.rs::status_onchain` needs: `None` (`result: null` — not yet
    /// mined), or `Some(TxReceiptStatus)` carrying the real
    /// `status`/`blockNumber` — never the full `Receipt` (`logs` et al.)
    /// `wait_for_receipt` returns above, which a minimal JSON-RPC peer
    /// (this module's own test mock) has no reason to populate.
    pub fn get_transaction_receipt_status(&self, tx_hash: B256) -> Result<Option<TxReceiptStatus>, RpcError> {
        let result = self.call("eth_getTransactionReceipt", json!([tx_hash.to_string()]))?;
        if result.is_null() {
            return Ok(None);
        }
        let status_hex = result.get("status").ok_or_else(|| RpcError("receipt missing status".to_string()))?;
        let confirmed = parse_hex_u64(status_hex)? == 1;
        let block_number_hex =
            result.get("blockNumber").ok_or_else(|| RpcError("receipt missing blockNumber".to_string()))?;
        let block_number = parse_hex_u64(block_number_hex)?;
        Ok(Some(TxReceiptStatus { confirmed, block_number }))
    }

    /// `eth_getTransactionByHash`'s real `input` field (the calldata the
    /// transaction was actually mined with) — pebble arc-dc6's own anvil
    /// suite uses this to prove a broadcast `checkpoint()` tx's REAL
    /// on-chain calldata matches the exact bytes
    /// `checkpoint_abi::encode_checkpoint_calldata` produced, never a
    /// re-derived guess. `Err` (never a placeholder) when the node has
    /// never heard of `tx_hash` (`result: null`).
    pub fn get_transaction_input(&self, tx_hash: B256) -> Result<Vec<u8>, RpcError> {
        let result = self.call("eth_getTransactionByHash", json!([tx_hash.to_string()]))?;
        if result.is_null() {
            return Err(RpcError(format!("eth_getTransactionByHash({tx_hash}): no such transaction")));
        }
        let input = result.get("input").ok_or_else(|| RpcError("transaction missing input".to_string()))?;
        parse_bytes(input)
    }
}

fn parse_log(value: &Value) -> Result<Log, RpcError> {
    let address = parse_address(value.get("address").ok_or_else(|| RpcError("log missing address".to_string()))?)?;
    let topics_json = value.get("topics").and_then(Value::as_array).ok_or_else(|| RpcError("log missing topics".to_string()))?;
    let topics = topics_json.iter().map(parse_b256).collect::<Result<Vec<_>, _>>()?;
    let data = parse_bytes(value.get("data").ok_or_else(|| RpcError("log missing data".to_string()))?)?;
    let block_number = parse_hex_u64(value.get("blockNumber").ok_or_else(|| RpcError("log missing blockNumber".to_string()))?)?;
    let block_hash = parse_b256(value.get("blockHash").ok_or_else(|| RpcError("log missing blockHash".to_string()))?)?;
    let transaction_hash =
        parse_b256(value.get("transactionHash").ok_or_else(|| RpcError("log missing transactionHash".to_string()))?)?;
    let log_index = parse_hex_u64(value.get("logIndex").ok_or_else(|| RpcError("log missing logIndex".to_string()))?)?;
    Ok(Log { address, topics, data, block_number, block_hash, transaction_hash, log_index })
}

fn parse_receipt(value: &Value) -> Result<Receipt, RpcError> {
    let status_hex = value.get("status").ok_or_else(|| RpcError("receipt missing status".to_string()))?;
    let status = parse_hex_u64(status_hex)? == 1;
    let contract_address = match value.get("contractAddress") {
        Some(Value::Null) | None => None,
        Some(v) => Some(parse_address(v)?),
    };
    let logs_json = value.get("logs").and_then(Value::as_array).ok_or_else(|| RpcError("receipt missing logs".to_string()))?;
    let logs = logs_json.iter().map(parse_log).collect::<Result<Vec<_>, _>>()?;
    Ok(Receipt { status, contract_address, logs })
}
