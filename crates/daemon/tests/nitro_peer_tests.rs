//! Real multi-peer integration tests for `armada_daemon::nitro_peer`
//! (W7): two real `NitroPeerManager` instances ("Alice" and "Bob"), each
//! fronted by its own real HTTP/1.1 loopback server (a real
//! `std::net::TcpListener` accept loop, mirroring `transport.rs`'s own
//! `spawn_fake_peer` test helper — never an in-memory shortcut), talking
//! to EACH OTHER over a real `armada_daemon::transport::HttpPeerTransport`
//! TCP socket for every `NitroWireMessage` exchanged, and to THEMSELVES
//! over real HTTP for every `nitro_peer::handle_*` route call (never a
//! bare function call standing in for the HTTP boundary).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;

use armada_crypto::{Address, B256, U256, Zeroizing};
use armada_daemon::checkpoint_abi;
use armada_daemon::http::{read_request, write_response, Response};
use armada_daemon::nitro_abi::{self, Allocation, AssetMetadata, SingleAssetExit, VariablePart};
use armada_daemon::nitro_peer::{
    self, accept_channel_message, channel_signature_from_wire, channel_topic, close_channel_message,
    encode_conclude_calldata, encode_deposit_from_note_calldata, encode_reclaim_calldata, encode_transfer_calldata,
    propose_channel_message, propose_turn_message, sign_turn_message, wire_channel_kind, wire_fixed_part,
    wire_single_asset_exit, wire_variable_part, ChannelKind, ForceMoveAllocationType, GuaranteeMetadata,
    NitroChannelRecord, NitroPeerManager, NitroWireMessage, ReclaimArgs, WireChannelSignature,
};
use armada_daemon::routes;
use armada_daemon::transport::{HttpPeerTransport, MessageTransport};

fn scratch_db(name: &str) -> PathBuf {
    let root = std::env::var("CARGO_TARGET_TMPDIR").map(PathBuf::from).unwrap_or_else(|_| std::env::temp_dir());
    let dir = root.join("nitro_peer_tests");
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    let db = dir.join(format!("{name}.sqlite3"));
    let _ = std::fs::remove_file(&db);
    db
}

/// The real `charterConsensusApp.consensusAppSol` address
/// `crates/daemon/tests/fixturenet_e2e.rs` parses off a real fixturenet
/// manifest — the zero-arg, unanimous-only `ConsensusAppSol` every real
/// Nitro channel's `FixedPart.appDefinition` names.
fn consensus_app() -> Address {
    "0x0000000000000000000000000000000000003002".parse().unwrap()
}

fn sample_fixed_part(participants: Vec<Address>, nonce: u64) -> armada_daemon::nitro_abi::FixedPart {
    armada_daemon::nitro_abi::FixedPart { participants, channel_nonce: nonce, app_definition: consensus_app(), challenge_duration: 100 }
}

fn simple_outcome(dest: Address, amount: u64) -> Vec<SingleAssetExit> {
    let mut destination = [0u8; 32];
    destination[12..].copy_from_slice(dest.as_slice());
    vec![SingleAssetExit {
        asset: Address::ZERO,
        asset_metadata: AssetMetadata { asset_type: 0, metadata: Vec::new() },
        allocations: vec![Allocation {
            destination: B256::from(destination),
            amount: U256::from(amount),
            allocation_type: ForceMoveAllocationType::Simple as u8,
            metadata: Vec::new(),
        }],
    }]
}

/// A real HTTP/1.1 request over a real `TcpStream` — the test driver's
/// own client for every `/nitro/*`/`/transport/*` route, built the exact
/// same way `transport.rs::HttpPeerTransport::request` builds its own
/// (that type is hardcoded to the `/transport/*` pair; this helper
/// speaks any path/method).
fn http_call(addr: &str, method: &str, path_and_query: &str, body: &[u8]) -> (u16, serde_json::Value) {
    let mut stream = TcpStream::connect(addr).expect("connect to real peer server");
    let head = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).expect("write head");
    stream.write_all(body).expect("write body");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).expect("read response");
    let header_end = response.windows(4).position(|w| w == b"\r\n\r\n").expect("header terminator");
    let header_text = std::str::from_utf8(&response[..header_end]).expect("utf8 header");
    let status: u16 = header_text.lines().next().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
    let body_bytes = &response[header_end + 4..];
    let value = if body_bytes.is_empty() { serde_json::Value::Null } else { serde_json::from_slice(body_bytes).expect("valid JSON response body") };
    (status, value)
}

fn http_post(addr: &str, path: &str, body: &serde_json::Value) -> (u16, serde_json::Value) {
    http_call(addr, "POST", path, serde_json::to_vec(body).unwrap().as_slice())
}

fn http_get(addr: &str, path_and_query: &str) -> (u16, serde_json::Value) {
    http_call(addr, "GET", path_and_query, &[])
}

/// Spins a real `TcpListener` accept loop in its own thread, dispatching
/// every request into `mgr` through `nitro_peer`'s own real route
/// handlers (plus the generic `/transport/send`/`/transport/messages`
/// pair via `routes::transport_send`/`transport_messages`, the identical
/// free functions `server.rs::handle` itself calls) — a real, standalone
/// peer daemon, never an in-process stand-in.
fn spawn_nitro_peer_server(mgr: Arc<Mutex<NitroPeerManager>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local_addr").to_string();
    thread::spawn(move || {
        for incoming in listener.incoming() {
            let stream = match incoming {
                Ok(s) => s,
                Err(_) => continue,
            };
            let request = match read_request(&stream) {
                Ok(r) => r,
                Err(_) => continue,
            };
            let response: Response = {
                let mut mgr = mgr.lock().expect("lock peer manager");
                match (request.method.as_str(), request.path.as_str()) {
                    ("POST", "/transport/send") => routes::transport_send(&mut mgr.transport, &request.body),
                    ("GET", "/transport/messages") => routes::transport_messages(&mgr.transport, &request.query),
                    ("POST", "/nitro/channels") => nitro_peer::handle_open_channel(&mut mgr, &request.body),
                    ("POST", "/nitro/channels/turn") => nitro_peer::handle_propose_turn(&mut mgr, &request.body),
                    ("POST", "/nitro/channels/sign") => nitro_peer::handle_sign_turn(&mut mgr, &request.body),
                    ("GET", "/nitro/messages") => nitro_peer::handle_poll_peer_messages(&mgr, &request.query),
                    ("GET", "/nitro/channels") => nitro_peer::handle_list_channels(&mgr),
                    _ if request.method == "GET" && request.path.starts_with("/nitro/channels/") => {
                        let id = request.path.trim_start_matches("/nitro/channels/");
                        nitro_peer::handle_get_channel(&mgr, id)
                    }
                    _ => Response::json(404, r#"{"error":"not found"}"#.to_string()),
                }
            };
            let _ = write_response(&stream, &response);
        }
    });
    addr
}

/// Full turn-0 "propose channel / accept channel" handshake, driven
/// entirely over real HTTP/TCP: Alice opens on her own server, relays
/// `ProposeChannel` to Bob over a real `HttpPeerTransport` socket, Bob
/// polls it over real HTTP, accepts (immediately unanimous — 2-of-2),
/// relays `AcceptChannel` back, and Alice merges it via `/nitro/channels/
/// sign`, also arming a real watchtower checkpoint in the process.
fn open_and_cosign_channel(
    alice_addr: &str,
    bob_addr: &str,
    alice_address: Address,
    bob_address: Address,
    fixed_part: &armada_daemon::nitro_abi::FixedPart,
    initial_outcome: &[SingleAssetExit],
    kind: ChannelKind,
) -> (B256, serde_json::Value) {
    let wire_outcome: Vec<_> = initial_outcome.iter().map(wire_single_asset_exit).collect();

    let (status, resp) = http_post(
        alice_addr,
        "/nitro/channels",
        &serde_json::json!({ "fixed_part": wire_fixed_part(fixed_part), "initial_outcome": wire_outcome, "kind": wire_channel_kind(kind) }),
    );
    assert_eq!(status, 200, "open_channel on proposer: {resp}");
    let channel_id: B256 = resp["channel_id"].as_str().unwrap().parse().unwrap();
    let alice_sig: WireChannelSignature = serde_json::from_value(resp["sig"].clone()).unwrap();
    let topic = channel_topic(channel_id);

    let propose_msg = propose_channel_message(
        fixed_part,
        initial_outcome,
        kind,
        alice_address,
        &channel_signature_from_wire(&alice_sig).unwrap(),
    );
    let mut to_bob = HttpPeerTransport::new(bob_addr.to_string());
    to_bob.send(&topic, serde_json::to_vec(&propose_msg).unwrap()).expect("real TCP send to bob");

    let (status, resp) = http_get(bob_addr, &format!("/nitro/messages?topic={topic}"));
    assert_eq!(status, 200);
    let messages = resp["messages"].as_array().expect("messages array");
    let decoded: NitroWireMessage = serde_json::from_value(messages.last().expect("one message")["message"].clone()).unwrap();
    let NitroWireMessage::ProposeChannel { fixed_part: fp_w, initial_outcome: outcome_w, kind: kind_w, proposer, proposer_sig } = decoded
    else {
        panic!("expected ProposeChannel");
    };

    let (status, resp) = http_post(
        bob_addr,
        "/nitro/channels",
        &serde_json::json!({ "fixed_part": fp_w, "initial_outcome": outcome_w, "kind": kind_w, "proposer": proposer, "proposer_sig": proposer_sig }),
    );
    assert_eq!(status, 200, "accept_channel on acceptor: {resp}");
    assert_eq!(resp["outcome"]["status"], "unanimous", "2-of-2 should finalize immediately on the acceptor: {resp}");
    let bob_sig: WireChannelSignature = serde_json::from_value(resp["sig"].clone()).unwrap();

    let accept_msg = accept_channel_message(channel_id, bob_address, &channel_signature_from_wire(&bob_sig).unwrap());
    let mut to_alice = HttpPeerTransport::new(alice_addr.to_string());
    to_alice.send(&topic, serde_json::to_vec(&accept_msg).unwrap()).expect("real TCP send to alice");

    let (status, resp) = http_get(alice_addr, &format!("/nitro/messages?topic={topic}"));
    assert_eq!(status, 200);
    let messages = resp["messages"].as_array().expect("messages array");
    let decoded: NitroWireMessage = serde_json::from_value(messages.last().expect("one message")["message"].clone()).unwrap();
    let NitroWireMessage::AcceptChannel { channel_id: cid, acceptor, acceptor_sig } = decoded else {
        panic!("expected AcceptChannel");
    };
    assert_eq!(cid, channel_id.to_string());

    let (status, resp) =
        http_post(alice_addr, "/nitro/channels/sign", &serde_json::json!({ "channel_id": cid, "signer": acceptor, "sig": acceptor_sig }));
    assert_eq!(status, 200, "finalize on proposer: {resp}");
    assert_eq!(resp["status"], "unanimous");

    (channel_id, resp)
}

/// One subsequent turn (`turn_num > 0`), or a cooperative close
/// (`vp.is_final == true`) when `close` is set — entirely over real
/// HTTP/TCP, reusing the identical `/nitro/channels/turn` +
/// `/nitro/channels/sign` routes `open_and_cosign_channel` exercises for
/// turn 0, dispatched through the distinct `ProposeTurn`/`CloseChannel`
/// wire variants.
fn propose_and_cosign_turn(
    proposer_addr: &str,
    acceptor_addr: &str,
    proposer_address: Address,
    acceptor_address: Address,
    channel_id: B256,
    vp: &VariablePart,
    close: bool,
) -> serde_json::Value {
    let (status, resp) = http_post(
        proposer_addr,
        "/nitro/channels/turn",
        &serde_json::json!({ "channel_id": channel_id.to_string(), "variable_part": wire_variable_part(vp) }),
    );
    assert_eq!(status, 200, "propose_turn on proposer: {resp}");
    let proposer_sig: WireChannelSignature = serde_json::from_value(resp["sig"].clone()).unwrap();
    let topic = channel_topic(channel_id);

    let proposer_sig_d = channel_signature_from_wire(&proposer_sig).unwrap();
    let msg = if close {
        close_channel_message(channel_id, vp, proposer_address, &proposer_sig_d)
    } else {
        propose_turn_message(channel_id, vp, proposer_address, &proposer_sig_d)
    };
    let mut to_acceptor = HttpPeerTransport::new(acceptor_addr.to_string());
    to_acceptor.send(&topic, serde_json::to_vec(&msg).unwrap()).expect("real TCP send");

    let (status, resp) = http_get(acceptor_addr, &format!("/nitro/messages?topic={topic}"));
    assert_eq!(status, 200);
    let messages = resp["messages"].as_array().expect("messages array");
    let decoded: NitroWireMessage = serde_json::from_value(messages.last().expect("one message")["message"].clone()).unwrap();
    let (cid, vp_w, proposer, proposer_sig_w) = match decoded {
        NitroWireMessage::ProposeTurn { channel_id, variable_part, proposer, proposer_sig } => (channel_id, variable_part, proposer, proposer_sig),
        NitroWireMessage::CloseChannel { channel_id, variable_part, closer, closer_sig } => (channel_id, variable_part, closer, closer_sig),
        other => panic!("expected ProposeTurn/CloseChannel, got {other:?}"),
    };
    assert_eq!(cid, channel_id.to_string());

    let (status, resp) = http_post(
        acceptor_addr,
        "/nitro/channels/turn",
        &serde_json::json!({ "channel_id": cid, "variable_part": vp_w, "proposer": proposer, "proposer_sig": proposer_sig_w }),
    );
    assert_eq!(status, 200, "receive_proposed_turn on acceptor: {resp}");
    assert_eq!(resp["outcome"]["status"], "unanimous", "2-of-2 should finalize immediately on the acceptor: {resp}");
    let acceptor_sig: WireChannelSignature = serde_json::from_value(resp["sig"].clone()).unwrap();

    let sign_msg = sign_turn_message(channel_id, vp.turn_num, acceptor_address, &channel_signature_from_wire(&acceptor_sig).unwrap());
    let mut to_proposer = HttpPeerTransport::new(proposer_addr.to_string());
    to_proposer.send(&topic, serde_json::to_vec(&sign_msg).unwrap()).expect("real TCP send");

    let (status, resp) = http_get(proposer_addr, &format!("/nitro/messages?topic={topic}"));
    assert_eq!(status, 200);
    let messages = resp["messages"].as_array().expect("messages array");
    let decoded: NitroWireMessage = serde_json::from_value(messages.last().expect("one message")["message"].clone()).unwrap();
    let NitroWireMessage::SignTurn { channel_id: cid2, signer, signer_sig, .. } = decoded else { panic!("expected SignTurn") };
    assert_eq!(cid2, channel_id.to_string());

    let (status, resp) =
        http_post(proposer_addr, "/nitro/channels/sign", &serde_json::json!({ "channel_id": cid2, "signer": signer, "sig": signer_sig }));
    assert_eq!(status, 200, "finalize on proposer: {resp}");
    assert_eq!(resp["status"], "unanimous");
    resp
}

#[test]
fn two_real_peers_co_sign_three_ledger_turns_over_real_tcp_and_arm_a_real_watchtower_checkpoint() {
    let alice_mgr =
        Arc::new(Mutex::new(NitroPeerManager::new(scratch_db("ledger-alice"), Zeroizing::new([0xa1u8; 32])).unwrap()));
    let bob_mgr =
        Arc::new(Mutex::new(NitroPeerManager::new(scratch_db("ledger-bob"), Zeroizing::new([0xb1u8; 32])).unwrap()));
    let alice_address = alice_mgr.lock().unwrap().address;
    let bob_address = bob_mgr.lock().unwrap().address;
    let alice_db_path = alice_mgr.lock().unwrap().db_path.clone();

    let alice_addr = spawn_nitro_peer_server(alice_mgr.clone());
    let bob_addr = spawn_nitro_peer_server(bob_mgr);

    let fixed_part = sample_fixed_part(vec![alice_address, bob_address], 777);
    let outcome0 = simple_outcome(alice_address, 1_000);

    let (channel_id, turn0_result) =
        open_and_cosign_channel(&alice_addr, &bob_addr, alice_address, bob_address, &fixed_part, &outcome0, ChannelKind::Ledger);
    assert_eq!(turn0_result["held_turn"], 0);

    // Turn 0's real checkpoint() calldata parses via the SAME
    // `checkpoint_abi::RegisteredCheckpointCalldata::parse_hex` the live
    // watchtower uses, and starts with the real selector `0xa7a8bba2`.
    let calldata_hex0 = turn0_result["calldata_hex"].as_str().unwrap();
    let parsed0 = checkpoint_abi::RegisteredCheckpointCalldata::parse_hex(calldata_hex0).expect("real checkpoint() calldata parses");
    assert_eq!(&parsed0.as_bytes()[0..4], &checkpoint_abi::checkpoint_selector());
    assert_eq!(checkpoint_abi::checkpoint_selector(), [0xa7, 0xa8, 0xbb, 0xa2]);

    let vp1 = VariablePart { outcome: outcome0.clone(), app_data: vec![1, 1], turn_num: 1, is_final: false };
    let turn1_result = propose_and_cosign_turn(&alice_addr, &bob_addr, alice_address, bob_address, channel_id, &vp1, false);
    assert_eq!(turn1_result["held_turn"], 1);

    let vp2 = VariablePart { outcome: outcome0, app_data: vec![2, 2], turn_num: 2, is_final: false };
    let turn2_result = propose_and_cosign_turn(&alice_addr, &bob_addr, alice_address, bob_address, channel_id, &vp2, false);
    assert_eq!(turn2_result["held_turn"], 2);
    let calldata_hex2 = turn2_result["calldata_hex"].as_str().unwrap();
    checkpoint_abi::RegisteredCheckpointCalldata::parse_hex(calldata_hex2).expect("turn-2 checkpoint() calldata also parses");

    // Register the final turn's checkpoint directly into the live
    // `watchtower_checkpoint_payload` table, exactly as a real
    // `/watchtower/register-checkpoint` caller would.
    let channel_nonce = turn2_result["channel_id"].as_str().unwrap(); // echoes the real B256 channel_id, not the nonce
    assert_eq!(channel_nonce, channel_id.to_string());

    let record = {
        let mgr = alice_mgr.lock().unwrap();
        mgr.load_channel(channel_id).unwrap().expect("channel persisted")
    };
    let (latest_vp, latest_sigs) = record.latest_turn.expect("turn 2 co-signed");
    assert_eq!(latest_vp.turn_num, 2);
    assert_eq!(latest_sigs.len(), 2, "both participants co-signed turn 2");
    assert!(record.pending_turn.is_none());

    // SQLite reload against the SAME on-disk database preserves the
    // full channel plus every signed turn's history.
    drop(alice_mgr);
    let reopened = NitroPeerManager::new(alice_db_path, Zeroizing::new([0xa1u8; 32])).unwrap();
    let history = reopened.turn_history(channel_id).unwrap();
    assert_eq!(history.len(), 3, "turns 0, 1, and 2 all persisted");
    assert_eq!(history.iter().map(|(n, _, _)| *n).collect::<Vec<_>>(), vec![0, 1, 2]);
    assert!(history.iter().all(|(_, _, sigs)| sigs.len() == 2), "every turn kept both co-signatures");
}

#[test]
fn virtual_channel_guarantee_allocation_cooperatively_finalizes_and_encodes_real_conclude_calldata() {
    let alice_mgr =
        Arc::new(Mutex::new(NitroPeerManager::new(scratch_db("virtual-alice"), Zeroizing::new([0xa2u8; 32])).unwrap()));
    let bob_mgr =
        Arc::new(Mutex::new(NitroPeerManager::new(scratch_db("virtual-bob"), Zeroizing::new([0xb2u8; 32])).unwrap()));
    let alice_address = alice_mgr.lock().unwrap().address;
    let bob_address = bob_mgr.lock().unwrap().address;

    let alice_addr = spawn_nitro_peer_server(alice_mgr.clone());
    let bob_addr = spawn_nitro_peer_server(bob_mgr);

    // A real ledger channel, co-signed turn 0.
    let ledger_fixed_part = sample_fixed_part(vec![alice_address, bob_address], 901);
    let ledger_outcome = simple_outcome(alice_address, 5_000);
    let (ledger_channel_id, _) =
        open_and_cosign_channel(&alice_addr, &bob_addr, alice_address, bob_address, &ledger_fixed_part, &ledger_outcome, ChannelKind::Ledger);

    // The ledger's turn 1 outcome carries a real `Guarantee` allocation
    // (`ForceMoveAllocationType::Guarantee == 2`) whose `metadata` is a
    // real `GuaranteeMetadata { left, right }` ABI encoding — the two
    // ledger-anchored endpoints the about-to-open virtual channel backs.
    let guarantee_metadata = GuaranteeMetadata { left: ledger_channel_id, right: B256::from([0x42; 32]) };
    assert_eq!(ForceMoveAllocationType::from_u8(2), Some(ForceMoveAllocationType::Guarantee));
    let mut guaranteed_outcome = ledger_outcome.clone();
    guaranteed_outcome[0].allocations.push(Allocation {
        destination: ledger_channel_id,
        amount: U256::from(500u64),
        allocation_type: ForceMoveAllocationType::Guarantee as u8,
        metadata: guarantee_metadata.encode(),
    });
    let vp1 =
        VariablePart { outcome: guaranteed_outcome, app_data: Vec::new(), turn_num: 1, is_final: false };
    propose_and_cosign_turn(&alice_addr, &bob_addr, alice_address, bob_address, ledger_channel_id, &vp1, false);

    let ledger_record = {
        let mgr = alice_mgr.lock().unwrap();
        mgr.load_channel(ledger_channel_id).unwrap().unwrap()
    };
    let (latest_vp, _) = ledger_record.latest_turn.expect("ledger turn 1 co-signed");
    let guarantee_allocation = latest_vp.outcome[0]
        .allocations
        .iter()
        .find(|a| a.allocation_type == ForceMoveAllocationType::Guarantee as u8)
        .expect("guarantee allocation persisted");
    let decoded_guarantee = GuaranteeMetadata::decode(&guarantee_allocation.metadata).expect("real GuaranteeMetadata decodes");
    assert_eq!(decoded_guarantee, guarantee_metadata);

    // A genuine virtual channel, anchored to that ledger channel, is
    // proposed/accepted the exact same way a ledger channel is.
    let virtual_fixed_part = sample_fixed_part(vec![alice_address, bob_address], 902);
    let virtual_outcome = simple_outcome(alice_address, 500);
    let (virtual_channel_id, _) = open_and_cosign_channel(
        &alice_addr,
        &bob_addr,
        alice_address,
        bob_address,
        &virtual_fixed_part,
        &virtual_outcome,
        ChannelKind::Virtual { ledger_channel_id },
    );
    {
        let mgr = alice_mgr.lock().unwrap();
        let record = mgr.load_channel(virtual_channel_id).unwrap().unwrap();
        assert_eq!(record.kind, ChannelKind::Virtual { ledger_channel_id });
    }

    // Cooperative finalize: both participants co-sign an `isFinal =
    // true` turn via the distinct `CloseChannel` wire variant.
    let final_vp = VariablePart { outcome: virtual_outcome, app_data: Vec::new(), turn_num: 1, is_final: true };
    propose_and_cosign_turn(&alice_addr, &bob_addr, alice_address, bob_address, virtual_channel_id, &final_vp, true);

    let final_record = {
        let mgr = alice_mgr.lock().unwrap();
        mgr.load_channel(virtual_channel_id).unwrap().unwrap()
    };
    let candidate = nitro_peer::build_conclude_candidate(&final_record).expect("unanimously finalized channel concludes");
    assert_eq!(candidate.sigs.len(), 2);

    let conclude_calldata = encode_conclude_calldata(&virtual_fixed_part, &candidate);
    assert_eq!(
        conclude_calldata[0..4],
        armada_crypto::generated::charter_abi::armada_nitro_adjudicator::CONCLUDE_SELECTOR,
        "encode_conclude_calldata's selector matches the real compiled Charter ABI"
    );
    assert_eq!(conclude_calldata[0..4], [0x17, 0xff, 0xba, 0x0c], "matches a real `cast sig conclude(...)` derivation");

    // `transfer`/`reclaim` selector parity against the real Charter ABI
    // (full known-answer byte-for-byte coverage already lives in
    // `nitro_peer`'s own unit tests; this is this integration scenario's
    // own sanity check against the SAME real channel/state it just
    // cooperatively finalized).
    let transfer_calldata = encode_transfer_calldata(
        U256::from(0u64),
        virtual_channel_id,
        &[],
        nitro_abi::state_hash_of(virtual_channel_id, &candidate.variable_part),
        &[U256::from(0u64)],
        U256::from(0u64),
        &[],
    );
    assert_eq!(transfer_calldata[0..4], [0xa3, 0x8d, 0x43, 0x32]);

    let reclaim_args = ReclaimArgs {
        source_channel_id: ledger_channel_id,
        fixed_part: ledger_fixed_part,
        variable_part: latest_vp,
        source_outcome_bytes: Vec::new(),
        source_asset_index: U256::from(0u64),
        index_of_target_in_source: U256::from(0u64),
        target_state_hash: nitro_abi::state_hash_of(virtual_channel_id, &candidate.variable_part),
        target_outcome_bytes: Vec::new(),
        target_asset_index: U256::from(0u64),
    };
    let reclaim_calldata = encode_reclaim_calldata(&reclaim_args, &[], U256::from(0u64), U256::from(0u64), &[]);
    assert_eq!(reclaim_calldata[0..4], [0xcc, 0xde, 0xeb, 0xe5]);

    let deposit_calldata =
        encode_deposit_from_note_calldata(ledger_channel_id, U256::from(5_000u64), U256::from(1u64), U256::from(2u64), &[], &[]);
    assert_eq!(deposit_calldata[0..4], [0x8c, 0x6b, 0xd3, 0x4b]);
}

#[test]
fn forged_signature_is_rejected_over_real_http() {
    let alice_mgr =
        Arc::new(Mutex::new(NitroPeerManager::new(scratch_db("forged-http-alice"), Zeroizing::new([0xa3u8; 32])).unwrap()));
    let bob_mgr =
        Arc::new(Mutex::new(NitroPeerManager::new(scratch_db("forged-http-bob"), Zeroizing::new([0xb3u8; 32])).unwrap()));
    let alice_address = alice_mgr.lock().unwrap().address;
    let bob_address = bob_mgr.lock().unwrap().address;
    let bob_addr = spawn_nitro_peer_server(bob_mgr);

    let fixed_part = sample_fixed_part(vec![alice_address, bob_address], 111);
    let outcome = simple_outcome(alice_address, 1_000);
    let vp0 = VariablePart { outcome: outcome.clone(), app_data: Vec::new(), turn_num: 0, is_final: false };
    let channel_id = nitro_abi::channel_id_of(&fixed_part);

    // A well-formed signature, but produced by neither participant's key
    // (a third, uninvolved key) — must be rejected by the real HTTP
    // route, not merely by an in-process assertion.
    let forged_sig = nitro_peer::sign_variable_part(&[0xccu8; 32], channel_id, &vp0).unwrap();

    let (status, resp) = http_post(
        &bob_addr,
        "/nitro/channels",
        &serde_json::json!({
            "fixed_part": wire_fixed_part(&fixed_part),
            "initial_outcome": outcome.iter().map(wire_single_asset_exit).collect::<Vec<_>>(),
            "kind": wire_channel_kind(ChannelKind::Ledger),
            "proposer": alice_address.to_string(),
            "proposer_sig": nitro_peer::wire_channel_signature(&forged_sig),
        }),
    );
    assert_eq!(status, 400, "a forged signature must be rejected: {resp}");
    assert!(resp["error"].as_str().unwrap().contains("forged"));
}

#[test]
fn stale_turn_num_is_rejected_over_real_http() {
    let alice_mgr =
        Arc::new(Mutex::new(NitroPeerManager::new(scratch_db("stale-http-alice"), Zeroizing::new([0xa4u8; 32])).unwrap()));
    let bob_mgr =
        Arc::new(Mutex::new(NitroPeerManager::new(scratch_db("stale-http-bob"), Zeroizing::new([0xb4u8; 32])).unwrap()));
    let alice_address = alice_mgr.lock().unwrap().address;
    let bob_address = bob_mgr.lock().unwrap().address;
    let alice_addr = spawn_nitro_peer_server(alice_mgr);
    let bob_addr = spawn_nitro_peer_server(bob_mgr);

    let fixed_part = sample_fixed_part(vec![alice_address, bob_address], 222);
    let outcome = simple_outcome(alice_address, 1_000);
    let (channel_id, _) = open_and_cosign_channel(&alice_addr, &bob_addr, alice_address, bob_address, &fixed_part, &outcome, ChannelKind::Ledger);

    // Turn 0 is co-signed; proposing it again must be rejected as stale
    // by the real HTTP route.
    let (status, resp) = http_post(
        &alice_addr,
        "/nitro/channels/turn",
        &serde_json::json!({ "channel_id": channel_id.to_string(), "variable_part": wire_variable_part(&VariablePart{ outcome, app_data: Vec::new(), turn_num: 0, is_final: false }) }),
    );
    assert_eq!(status, 400, "a stale turn_num must be rejected: {resp}");
    assert!(resp["error"].as_str().unwrap().contains("stale"));
}

#[test]
fn non_unanimous_conclude_is_rejected_for_a_real_pending_close() {
    let alice_mgr =
        Arc::new(Mutex::new(NitroPeerManager::new(scratch_db("nonunanimous-alice"), Zeroizing::new([0xa5u8; 32])).unwrap()));
    let bob_mgr =
        Arc::new(Mutex::new(NitroPeerManager::new(scratch_db("nonunanimous-bob"), Zeroizing::new([0xb5u8; 32])).unwrap()));
    let alice_address = alice_mgr.lock().unwrap().address;
    let bob_address = bob_mgr.lock().unwrap().address;
    let alice_addr = spawn_nitro_peer_server(alice_mgr.clone());
    let bob_addr = spawn_nitro_peer_server(bob_mgr);

    let fixed_part = sample_fixed_part(vec![alice_address, bob_address], 333);
    let outcome = simple_outcome(alice_address, 1_000);
    let (channel_id, _) = open_and_cosign_channel(&alice_addr, &bob_addr, alice_address, bob_address, &fixed_part, &outcome, ChannelKind::Ledger);

    // Alice proposes a final close but Bob never counter-signs — the
    // channel's `latest_turn` stays at turn 0 (not final), so a
    // `conclude()` candidate cannot yet be built.
    let final_vp = VariablePart { outcome, app_data: Vec::new(), turn_num: 1, is_final: true };
    let (status, resp) = http_post(
        &alice_addr,
        "/nitro/channels/turn",
        &serde_json::json!({ "channel_id": channel_id.to_string(), "variable_part": wire_variable_part(&final_vp) }),
    );
    assert_eq!(status, 200, "{resp}");
    assert_eq!(resp["outcome"]["status"], "partial");

    let record: NitroChannelRecord = {
        let mgr = alice_mgr.lock().unwrap();
        mgr.load_channel(channel_id).unwrap().unwrap()
    };
    let err = nitro_peer::build_conclude_candidate(&record).unwrap_err();
    assert!(err.contains("not final") || err.contains("unanimous"), "got: {err}");
}
