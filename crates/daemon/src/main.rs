//! `armada-daemon` binary entry point — an intentionally thin shell: parse
//! argv, hand off to `armada_daemon::run`. All routing/persistence logic
//! lives in the library crate (`src/lib.rs` and its modules), where it is
//! reachable by `crates/daemon/tests/*`.
#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let config = match armada_daemon::parse_args(&args) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("armada-daemon: {}", e.0);
            eprintln!("usage: armada-daemon --listen <host:port> --db <path> [--enable-relayer --evm-rpc-url <url> [--hub-custodian <address>] [--relayer-sender <0xaddr>] [--checkpoint-signer <0xprivatekey>] [--poll-interval-ms <u64>] [--deploy-block <u64>]] [--chain-id <u64>] [--pool <0xaddr>] [--adjudicator <0xaddr>] [--consensus-app <0xaddr>] [--broadcaster-address <0zk...>] [--usdc-address <0xaddr>] [--relayer-npk <0x32byte>] [--relayer-mpk <0x32byte>] [--gasless-wrapper <0xaddr>] [--client-chain <chainId>=<rpcUrl>|<poolAddr>|<gaslessWrapperClientAddr>]... [--metalex-target <0xaddr>]... [--cctp-message-transmitter <chainId>=<0xaddr>]... [--static-dir <path>] [--wallet-signer <0xprivatekey>] [--frost-shares <share1>,<share2>] [--circuits-dir <path>] [--wa-usdc <0xaddr>] [--hub-peer-url <url>]");
            return ExitCode::from(2);
        }
    };
    match armada_daemon::run(config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("armada-daemon: {e}");
            ExitCode::FAILURE
        }
    }
}
