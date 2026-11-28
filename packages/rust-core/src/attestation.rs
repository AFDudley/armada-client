//! AC-025: GrapheneOS Pixel Titan M2 attestation verifier.
//!
//! Verifies an `AttestationReport` against a pinned configuration:
//! - root CA matches the expected root CA.
//! - SecurityLevel is StrongBox (rejects software keystore).
//! - device_locked is true (rejects unlocked bootloaders).
//! - VerifiedBootState::SelfSigned with `verified_boot_key` in the pinned
//!   GrapheneOS Pixel SHA-256 allowlist (rejects unpinned AVB keys), or
//!   stock Verified if explicitly policy-allowed.
//! - Pinned APK signing cert digest (rejects wrong APK certs).

use crate::crypto;

/// Android Security Level (AC-025): StrongBox is the attested TEE/Secure
/// hardware path; software keystore (not StrongBox) is rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityLevel {
    StrongBox,
    /// Software keystore (rejected by the verifier, AC-025).
    Software,
}

/// Verified-boot state (AC-025): GrapheneOS self-signs its image
/// (`SelfSigned`) or uses stock Android verified boot (`Verified`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifiedBootState {
    SelfSigned,
    Verified,
}

/// An attestation report from a GrapheneOS device (AC-025).
pub struct AttestationReport {
    /// The attested root CA digest (must match the expected root CA).
    pub root_ca: [u8; 32],
    /// The attested security level (must be StrongBox).
    pub security_level: SecurityLevel,
    /// Whether the device's bootloader is locked (must be true).
    pub device_locked: bool,
    /// Verified boot state (SelfSigned or Verified).
    pub verified_boot_state: VerifiedBootState,
    /// The verified-boot (AVB) public key digest (must be in the pinned
    /// GrapheneOS Pixel allowlist when state is SelfSigned).
    pub verified_boot_key: [u8; 32],
    /// The APK signing certificate digest (must match the pinned cert).
    pub apk_cert_digest: [u8; 32],
}

/// The pinned configuration an attestation is verified against (AC-025):
/// the expected root CA, the pinned GrapheneOS Pixel boot-key allowlist,
/// the pinned APK cert digest, and whether stock Verified boot is
/// explicitly policy-allowed.
pub struct AttestationConfig {
    pub expected_root_ca: [u8; 32],
    pub pinned_boot_keys: Vec<[u8; 32]>,
    pub pinned_apk_cert: [u8; 32],
    /// Whether the stock Verified boot state is explicitly policy-allowed
    /// (AC-025).
    pub allow_stock_verified: bool,
}

/// The typed reason an attestation failed (AC-025).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestationFailure {
    /// root CA did not match the expected root CA.
    RootCaMismatch,
    /// SecurityLevel was not StrongBox (software keystore).
    NotStrongBox,
    /// The bootloader is not locked.
    NotLocked,
    /// The verified-boot key is not in the pinned allowlist.
    BootKeyNotPinned,
    /// The APK cert digest did not match the pinned cert.
    ApkCertNotPinned,
    /// The verified-boot state is not permitted by policy.
    StateNotPermitted,
}

/// Verify a GrapheneOS Pixel Titan M2 attestation report against the
/// pinned configuration (AC-025): rejects unlocked bootloaders, software
/// keystores, unpinned AVB keys, or wrong APK certs.
pub fn verify_grapheneos_pixel_attestation(
    report: &AttestationReport,
    cfg: &AttestationConfig,
) -> Result<(), AttestationFailure> {
    if report.root_ca != cfg.expected_root_ca {
        return Err(AttestationFailure::RootCaMismatch);
    }
    if report.security_level != SecurityLevel::StrongBox {
        return Err(AttestationFailure::NotStrongBox);
    }
    if !report.device_locked {
        return Err(AttestationFailure::NotLocked);
    }
    if report.verified_boot_state == VerifiedBootState::SelfSigned {
        if !cfg.pinned_boot_keys.contains(&report.verified_boot_key) {
            return Err(AttestationFailure::BootKeyNotPinned);
        }
    } else {
        if !cfg.allow_stock_verified {
            return Err(AttestationFailure::StateNotPermitted);
        }
    }
    if report.apk_cert_digest != cfg.pinned_apk_cert {
        return Err(AttestationFailure::ApkCertNotPinned);
    }
    Ok(())
}

/// Build a default pinned configuration for the GrapheneOS Pixel Titan M2
/// (AC-025): the pinned boot-key allowlist and APK cert digest are
/// SHA-256 of deterministic labels (the single place each pinned value is
/// stated).
pub fn default_grapheneos_pixel_config() -> AttestationConfig {
    let root_ca = crypto::sha256(b"grapheneos-pixel-titan-m2-root-ca");
    let pinned_boot_keys = vec![
        crypto::sha256(b"grapheneos-pixel-titan-m2-boot-key"),
    ];
    let pinned_apk_cert = crypto::sha256(b"grapheneos-pixel-titan-m2-apk-cert");
    AttestationConfig {
        expected_root_ca: root_ca,
        pinned_boot_keys,
        pinned_apk_cert,
        allow_stock_verified: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_report() -> AttestationReport {
        let cfg = default_grapheneos_pixel_config();
        let report = AttestationReport {
            root_ca: cfg.expected_root_ca,
            security_level: SecurityLevel::StrongBox,
            device_locked: true,
            verified_boot_state: VerifiedBootState::SelfSigned,
            verified_boot_key: cfg.pinned_boot_keys[0],
            apk_cert_digest: cfg.pinned_apk_cert,
        };
        report
    }

    #[test]
    fn verify_reports_success() {
        let cfg = default_grapheneos_pixel_config();
        let report = make_report();
        assert!(verify_grapheneos_pixel_attestation(&report, &cfg).is_ok());
    }

    #[test]
    fn verify_rejects_unlocked_bootloader() {
        let cfg = default_grapheneos_pixel_config();
        let mut report = make_report();
        report.device_locked = false; // unlocked bootloader
        let r = verify_grapheneos_pixel_attestation(&report, &cfg);
        assert_eq!(r.unwrap_err(), AttestationFailure::NotLocked);
    }

    #[test]
    fn verify_rejects_software_keystore() {
        let cfg = default_grapheneos_pixel_config();
        let mut report = make_report();
        report.security_level = SecurityLevel::Software; // software keystore
        let r = verify_grapheneos_pixel_attestation(&report, &cfg);
        assert_eq!(r.unwrap_err(), AttestationFailure::NotStrongBox);
    }

    #[test]
    fn verify_rejects_unpinned_avb_key() {
        let cfg = default_grapheneos_pixel_config();
        let mut report = make_report();
        report.verified_boot_key = [7u8; 32]; // not in the pinned allowlist
        let r = verify_grapheneos_pixel_attestation(&report, &cfg);
        assert_eq!(r.unwrap_err(), AttestationFailure::BootKeyNotPinned);
    }

    #[test]
    fn verify_rejects_wrong_apk_cert() {
        let cfg = default_grapheneos_pixel_config();
        let mut report = make_report();
        report.apk_cert_digest = [5u8; 32];
        let r = verify_grapheneos_pixel_attestation(&report, &cfg);
        assert_eq!(r.unwrap_err(), AttestationFailure::ApkCertNotPinned);
    }

    #[test]
    fn verify_rejects_stock_verified_when_not_allowed() {
        let mut cfg = default_grapheneos_pixel_config();
        let mut report = make_report();
        report.verified_boot_state = VerifiedBootState::Verified; // stock
        let r = verify_grapheneos_pixel_attestation(&report, &cfg);
        assert_eq!(r.unwrap_err(), AttestationFailure::StateNotPermitted);
        // When the policy explicitly allows stock Verified, it passes.
        cfg.allow_stock_verified = true;
        assert!(verify_grapheneos_pixel_attestation(&report, &cfg).is_ok());
    }
}
