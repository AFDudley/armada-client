// ENAVEnclaveModule — Expo native module bridge (AC-014/015/016/025).
//
// Exposes `SecureEnclaveKeyWrap` (`wrap`/`unwrap`/`destroyKey`, defined in
// SEKeyWrap.swift) and `AppAttestPeer` (`getAttestation`, defined in
// AppAttestPeer.swift) to JavaScript as the native module `ArmadaEnclave`.
// This file is the imperative shell only — SEKeyWrap.swift and
// AppAttestPeer.swift already carry all the logic and stay
// standalone-compilable; this module just keeps one key-wrap/peer handle
// per `keyId` and moves bytes across the Expo Modules bridge.

import ExpoModulesCore
import Foundation

public final class ENAVEnclaveModule: Module {
  private var keyWraps: [String: SecureEnclaveKeyWrap] = [:]
  private var peers: [String: AppAttestPeer] = [:]

  public func definition() -> ModuleDefinition {
    Name("ArmadaEnclave")

    // AC-015: wrap a 32-byte secret through the Secure Enclave KEK.
    AsyncFunction("wrap") { (keyId: String, plaintext: [UInt8]) -> [UInt8] in
      let result = try self.keyWrap(for: keyId).wrap(plaintext: Data(plaintext))
      return [UInt8](result.blob)
    }

    // AC-014: fails closed (throws) on a biometric/passcode auth failure or
    // a tampered ciphertext/tag.
    AsyncFunction("unwrap") { (keyId: String, blob: [UInt8]) -> [UInt8] in
      let plaintext = try self.keyWrap(for: keyId).unwrap(blob: Data(blob))
      return [UInt8](plaintext)
    }

    // AC-016: a complete wipe; subsequent wrap/unwrap on this keyId throws.
    AsyncFunction("destroyKey") { (keyId: String, handleId: String) in
      self.keyWrap(for: keyId).destroyKey(handleId: handleId)
    }

    // AC-025: optional iOS peer attestation (DCAppAttestService).
    AsyncFunction("getAttestation") { (keyId: String, attestation: [UInt8]) -> [String: Any] in
      let result = self.peer(for: keyId).check(attestation: Data(attestation))
      return ["ok": result.ok, "keyId": result.keyId]
    }
  }

  /// Returns this module's `SecureEnclaveKeyWrap` handle for `keyId`, creating it on first use.
  private func keyWrap(for keyId: String) -> SecureEnclaveKeyWrap {
    if let existing = keyWraps[keyId] {
      return existing
    }
    let created = SecureEnclaveKeyWrap(keyId: keyId)
    keyWraps[keyId] = created
    return created
  }

  /// Returns this module's `AppAttestPeer` handle for `keyId`, creating it on first use.
  private func peer(for keyId: String) -> AppAttestPeer {
    if let existing = peers[keyId] {
      return existing
    }
    let created = AppAttestPeer(keyId: keyId)
    peers[keyId] = created
    return created
  }
}
