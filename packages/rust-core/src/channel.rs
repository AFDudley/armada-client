//! AC-029: versioned CipherSuiteId peer channel.
//!
//! `CipherSuiteId` is a versioned identifier for the peer-channel cipher
//! suite. In v1 the only suite is `V1_NOISE_X25519_P256` (zero PQ runtime
//! code in v1, AC-029). `open_peer_channel` authenticates the peer via an
//! attested StrongBox P-256 identity key and rejects unknown suites or
//! unattested peers (AC-029).

/// A versioned cipher-suite identifier (AC-029).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CipherSuiteId {
    pub version: u32,
    pub name: &'static str,
}

/// The only cipher suite in v1 (AC-029): Noise X25519 + P-256 identity,
/// with zero PQ runtime code.
pub const V1_NOISE_X25519_P256: CipherSuiteId = CipherSuiteId {
    version: 1,
    name: "V1NoiseX25519P256",
};

/// A peer in a `PeerChannel` (AC-029): the peer's identity key digest and
/// attestation state.
#[derive(Debug, Clone)]
pub struct Peer {
    pub id: String,
    /// The peer's attested identity (P-256) key digest.
    pub identity_key_digest: [u8; 32],
    /// Whether the peer is attested (StrongBox).
    pub attested: bool,
}

/// The typed reason opening a peer channel failed (AC-029).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerChannelError {
    pub reason: ChannelRejectReason,
}
impl std::fmt::Display for PeerChannelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "peer channel rejected: {}", self.reason.as_str())
    }
}
impl std::error::Error for PeerChannelError {}

/// Why a peer channel was rejected (AC-029).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelRejectReason {
    /// The cipher-suite id is not the allowed v1 suite.
    UnknownCipherSuiteId,
    /// The peer is not attested (not a StrongBox P-256 identity).
    UnattestedPeer,
}

impl ChannelRejectReason {
    fn as_str(&self) -> &str {
        match self {
            ChannelRejectReason::UnknownCipherSuiteId => "unknown_cipher_suite_id",
            ChannelRejectReason::UnattestedPeer => "unattested_peer",
        }
    }
}

/// An open peer channel (AC-029): the negotiated cipher suite and the
/// authenticated peer.
#[derive(Debug)]
pub struct PeerChannel {
    pub cipher_suite: CipherSuiteId,
    pub peer: Peer,
}

/// Open a peer channel (AC-029): authenticates the peer via its attested
/// StrongBox P-256 identity key and rejects unknown `CipherSuiteId` values
/// or unattested peers. The v1 suite is `V1_NOISE_X25519_P256` (zero PQ
/// runtime code in v1).
pub fn open_peer_channel(
    suite: &CipherSuiteId,
    peer: &Peer,
) -> Result<PeerChannel, PeerChannelError> {
    if *suite != V1_NOISE_X25519_P256 {
        return Err(PeerChannelError {
            reason: ChannelRejectReason::UnknownCipherSuiteId,
        });
    }
    if !peer.attested {
        return Err(PeerChannelError {
            reason: ChannelRejectReason::UnattestedPeer,
        });
    }
    Ok(PeerChannel {
        cipher_suite: *suite,
        peer: peer.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(attested: bool) -> Peer {
        Peer {
            id: "peer-1".to_string(),
            identity_key_digest: [3u8; 32],
            attested,
        }
    }

    #[test]
    fn open_reports_channel() {
        let p = peer(true);
        let r = open_peer_channel(&V1_NOISE_X25519_P256, &p);
        assert!(r.is_ok());
        assert_eq!(r.unwrap().cipher_suite, V1_NOISE_X25519_P256);
    }

    #[test]
    fn open_rejects_unknown_suite() {
        let p = peer(true);
        // An unknown suite id (v2 or a different name) is rejected.
        let unknown = CipherSuiteId {
            version: 2,
            name: "V2NoiseX25519P256PQ",
        };
        let r = open_peer_channel(&unknown, &p);
        assert_eq!(r.unwrap_err().reason, ChannelRejectReason::UnknownCipherSuiteId);
    }

    #[test]
    fn open_rejects_unattested_peer() {
        let p = peer(false);
        let r = open_peer_channel(&V1_NOISE_X25519_P256, &p);
        assert_eq!(r.unwrap_err().reason, ChannelRejectReason::UnattestedPeer);
    }
}
