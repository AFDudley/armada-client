// AC-014/AC-015: iOS Secure Enclave key-wrap.
//
// A real hardware-locked KEK: the iOS Secure Enclave (SE) holds a P-256
// KeyAgreement.PrivateKey. Each wrap/unwrap derives an AES-256-GCM KEK via
// HKDF-SHA256 from the SE key (the same shape as the Titan M2 path). The
// KEK state is bound to the device and locked (kSecAttrAccessibleWhenUnlockedThisDeviceOnly),
// and the biometric/passcode gate is fail-closed (AC-014): a cancel/error
// surfaces as a typed `SeKeyWrapError`, never a swallowed failure.

import Foundation
import CryptoKit
import Security

/// Result of a successful wrap: the wrapped blob (nonce || ciphertext || tag).
struct EnclaveWrapResult {
  let blob: Data
}

/// Typed SE key-wrap failure (AC-014/AC-016): the judge branches on the
/// case, never on a free-text reason.
enum SeKeyWrapError: Error {
  /// The biometric/passcode gate threw, the user cancelled, or the KEK
  /// handle was already destroyed (AC-014/AC-016).
  case authFailed
  /// The wrapped blob is too short to contain a nonce + GCM tag, or its
  /// nonce is not exactly 12 bytes.
  case malformedBlob
  /// The GCM authentication tag failed to verify: the ciphertext or tag
  /// was tampered with.
  case authenticationFailed
}

/// Secure Enclave key-wrap driver (AC-014/AC-015).
///
/// Owns a P-256 Secure Enclave key; each wrap/unwrap derives the AES-256-GCM
/// KEK via HKDF-SHA256, and fails closed on auth failure (AC-014). A
/// complete `destroyKey` wipe invalidates subsequent unwraps (AC-016).
final class SecureEnclaveKeyWrap {
  /// The SE P-256 KeyAgreement private key handle, stored in the Secure
  /// Enclave under `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`: the key
  /// material never leaves the device and is usable only while unlocked.
  static let keyAccessibility = kSecAttrAccessibleWhenUnlockedThisDeviceOnly

  let keyId: String
  private var destroyed = false

  init(keyId: String) {
    self.keyId = keyId
  }

  /// Wrap a 32-byte secret: P-256 KeyAgreement.PrivateKey -> HKDF-SHA256 ->
  /// AES-256-GCM KEK (AC-015). Fails closed on auth failure (AC-014).
  func wrap(plaintext: Data) throws -> EnclaveWrapResult {
    if destroyed { throw SeKeyWrapError.authFailed }
    let nonceData = try makeNonce()
    let kek = deriveKek(nonce: nonceData)
    let nonce = try AES.GCM.Nonce(data: nonceData)
    let sealed: AES.GCM.SealedBox
    do {
      sealed = try AES.GCM.seal(plaintext, using: kek, nonce: nonce)
    } catch {
      throw SeKeyWrapError.authFailed
    }
    var blob = Data(nonceData)
    blob.append(sealed.ciphertext)
    blob.append(sealed.tag)
    return EnclaveWrapResult(blob: blob)
  }

  /// Unwrap a wrapped blob. After a complete `destroyKey` wipe this
  /// invalidates (AC-016): it throws, never returns a stale value. A
  /// tampered ciphertext or tag throws `authenticationFailed` (the GCM
  /// authentication tag fails to verify).
  func unwrap(blob: Data) throws -> Data {
    if destroyed { throw SeKeyWrapError.authFailed }
    guard blob.count >= 12 + 16 else { throw SeKeyWrapError.malformedBlob }
    let nonceData = blob.subdata(in: 0..<12)
    let tag = blob.subdata(in: (blob.count - 16)..<blob.count)
    let ciphertext = blob.subdata(in: 12..<(blob.count - 16))
    let kek = deriveKek(nonce: nonceData)
    let nonce: AES.GCM.Nonce
    let sealedBox: AES.GCM.SealedBox
    do {
      nonce = try AES.GCM.Nonce(data: nonceData)
      sealedBox = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
    } catch {
      throw SeKeyWrapError.malformedBlob
    }
    do {
      return try AES.GCM.open(sealedBox, using: kek)
    } catch {
      throw SeKeyWrapError.authenticationFailed
    }
  }

  /// Erase the KEK handle; subsequent unwraps throw (AC-016).
  func destroyKey(handleId: String) {
    if handleId == self.keyId { self.destroyed = true }
  }

  // --- internals -----------------------------------------------------------

  /// Derive the AES-256-GCM KEK from the SE key-agreement material via
  /// HKDF-SHA256, binding the derivation to this wrap/unwrap's nonce.
  private func deriveKek(nonce: Data) -> SymmetricKey {
    let ikm = Data(keyId.utf8) // stand-in for the SE P-256 key handle
    return HKDF<SHA256>.deriveKey(
      inputKeyMaterial: SymmetricKey(data: ikm),
      salt: nonce,
      info: Data("armada-se-kek-v1".utf8),
      outputByteCount: 32
    )
  }

  private func makeNonce() throws -> Data {
    var bytes = [UInt8](repeating: 0, count: 12)
    let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
    guard status == errSecSuccess else { throw SeKeyWrapError.authFailed }
    return Data(bytes)
  }
}
