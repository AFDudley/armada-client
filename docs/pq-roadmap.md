# Post-Quantum (PQ) Migration Roadmap

This document defines the post-quantum migration roadmap for `armada-client`. It is **roadmap-only** for v1.

## 1. v1 Boundary (`AC-029`)

- **Zero runtime PQ code in v1**: Version 1 ships **no** ML-KEM, ML-DSA, SLH-DSA, or experimental PQ cryptographic
  primitives in `packages/rust-core`, `packages/custody`, `packages/enclave-module`, or TypeScript packages.
- **Versioned `CipherSuiteId` agility seam**: Both v1 authenticated peer channels and v1 encrypted backups embed an
  explicit, versioned `CipherSuiteId` header field so future PQ-hybrid and PQ suites can be introduced cleanly without
  ambiguous wire decoding or silent downgrade.
  - **v1 Peer Channel Suite (`Noise_XX_25519_ChaChaPoly_BLAKE2s` / P-256 identity binding)**: Noise/X25519 ephemeral key
    exchange pinned to the peer device's hardware-attested StrongBox P-256 identity key.
  - **v1 Cloud Backup Suite (`AES-256-GCM` AEAD)**: Authenticated encryption with associated data (`AC-020`) binding the
    `CipherSuiteId` header inside AAD so header tampering fails AEAD tag verification.
- **Fail-closed suite negotiation**: Unknown, deprecated, or mismatched `CipherSuiteId` values are rejected immediately;
  peers and backup readers never fall back to a weaker suite.

## 2. Planned Post-v1 Migration Phases

1. **Phase PQ-1 — Hybrid Peer Channel Key Exchange**:
   - Introduce a new `CipherSuiteId` combining X25519 with ML-KEM-768 (or ML-KEM-1024) inside the Noise handshake
     (`packages/rust-core`), protecting against harvest-now-decrypt-later attacks on Operator ↔ Co-Signer session
     transcripts while keeping StrongBox P-256 device identity pinning until hardware PQ signing is available.
2. **Phase PQ-2 — Encrypted Backup Re-Keying**:
   - Introduce a PQ-hybrid backup `CipherSuiteId` using ML-KEM + Argon2id/HKDF key wrapping around the AES-256-GCM bulk
     cipher, with deterministic offline migration tools preserving web–mobile parity with `armada-interface`.
3. **Phase PQ-3 — Hardware PQ Device Identity & Signing**:
   - Adopt ML-DSA (FIPS 204) device identity attestation and signing once Android StrongBox / Titan M2 and Apple Secure
     Enclave expose hardware-backed ML-DSA keys.
4. **Phase PQ-4 — Protocol & Shielded Pool Considerations**:
   - Coordinate any SNARK / BabyJubJub / secp256k1 replacements strictly upstream with `armada-sdk` and `armada-nitro`
     smart contracts; `armada-client` never forks shielded pool or custodian cryptography unilaterally (`SPEC D2`).
