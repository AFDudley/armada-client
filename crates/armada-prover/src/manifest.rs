//! SHA-256 verified `armada-circuits` release artifact loader.
//!
//! An `armada-circuits` release directory (e.g. `release/dev-20261209/`)
//! lays its artifacts out as `<dir>/manifest.json` plus one subdirectory
//! per circuit shape: `<shape>/main_<shape>.wasm`, `<shape>/final.zkey`,
//! `<shape>/vkey.json`. `manifest.json` maps each shape to the SHA-256
//! digest of its `wasm`/`zkey`/`vkey` bytes:
//! `{"<shape>": {"wasm": "<hex>", "zkey": "<hex>", "vkey": "<hex>"}}`.
//!
//! `ReleaseManifest::parse` parses that JSON into a typed digest table;
//! `load_verified_artifacts` reads the three files for one shape off disk,
//! hashes each with `armada_crypto::sha256`, and fails closed
//! (`ManifestError`) on a missing shape entry or any digest mismatch
//! before returning the bytes — a tampered or truncated artifact is never
//! handed to the witness calculator or zkey parser.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use serde::Deserialize;

/// The three SHA-256 digests `manifest.json` records for one circuit
/// shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactDigests {
    pub wasm: [u8; 32],
    pub zkey: [u8; 32],
    pub vkey: [u8; 32],
}

#[derive(Deserialize)]
struct RawDigests {
    wasm: String,
    zkey: String,
    vkey: String,
}

/// Why loading a release artifact failed.
#[derive(Debug)]
pub enum ManifestError {
    /// `manifest.json` itself is not valid JSON in the expected shape.
    InvalidManifest(serde_json::Error),
    /// A digest field is not valid hex, or not 32 bytes once decoded.
    InvalidDigest { shape: String, field: &'static str },
    /// No manifest entry names this shape.
    UnknownShape(String),
    /// Reading an artifact file off disk failed.
    Io { path: String, source: std::io::Error },
    /// An artifact's observed SHA-256 does not match the manifest's.
    Tampered {
        path: String,
        expected: [u8; 32],
        observed: [u8; 32],
    },
}

impl std::fmt::Display for ManifestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ManifestError::InvalidManifest(e) => write!(f, "invalid manifest.json: {e}"),
            ManifestError::InvalidDigest { shape, field } => {
                write!(f, "shape {shape:?}: invalid {field} digest")
            }
            ManifestError::UnknownShape(shape) => {
                write!(f, "manifest.json has no entry for shape {shape:?}")
            }
            ManifestError::Io { path, source } => write!(f, "reading {path}: {source}"),
            ManifestError::Tampered {
                path,
                expected,
                observed,
            } => write!(
                f,
                "{path}: SHA-256 mismatch (expected {}, observed {})",
                armada_crypto::hex::encode(expected),
                armada_crypto::hex::encode(observed)
            ),
        }
    }
}

impl std::error::Error for ManifestError {}

fn decode_digest(shape: &str, field: &'static str, hex: &str) -> Result<[u8; 32], ManifestError> {
    let bytes =
        armada_crypto::hex::decode(hex).map_err(|_| ManifestError::InvalidDigest {
            shape: shape.to_string(),
            field,
        })?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| ManifestError::InvalidDigest {
        shape: shape.to_string(),
        field,
    })
}

/// A parsed `manifest.json`: one `ArtifactDigests` entry per circuit
/// shape.
#[derive(Debug, Clone)]
pub struct ReleaseManifest {
    shapes: HashMap<String, ArtifactDigests>,
}

impl ReleaseManifest {
    /// Parses `manifest.json`'s contents.
    pub fn parse(json: &str) -> Result<Self, ManifestError> {
        let raw: HashMap<String, RawDigests> =
            serde_json::from_str(json).map_err(ManifestError::InvalidManifest)?;
        let mut shapes = HashMap::with_capacity(raw.len());
        for (shape, digests) in raw {
            let wasm = decode_digest(&shape, "wasm", &digests.wasm)?;
            let zkey = decode_digest(&shape, "zkey", &digests.zkey)?;
            let vkey = decode_digest(&shape, "vkey", &digests.vkey)?;
            shapes.insert(shape, ArtifactDigests { wasm, zkey, vkey });
        }
        Ok(ReleaseManifest { shapes })
    }

    /// Reads and parses `<dir>/manifest.json`.
    pub fn load(dir: &Path) -> Result<Self, ManifestError> {
        let path = dir.join("manifest.json");
        let json = fs::read_to_string(&path).map_err(|source| ManifestError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Self::parse(&json)
    }

    pub fn digests(&self, shape: &str) -> Result<&ArtifactDigests, ManifestError> {
        self.shapes
            .get(shape)
            .ok_or_else(|| ManifestError::UnknownShape(shape.to_string()))
    }
}

/// The three SHA-256-verified artifact byte buffers for one circuit
/// shape.
#[derive(Debug)]
pub struct VerifiedArtifacts {
    pub wasm: Vec<u8>,
    pub zkey: Vec<u8>,
    pub vkey_json: String,
}

fn read_and_verify(path: &Path, expected: [u8; 32]) -> Result<Vec<u8>, ManifestError> {
    let bytes = fs::read(path).map_err(|source| ManifestError::Io {
        path: path.display().to_string(),
        source,
    })?;
    let observed = armada_crypto::sha256(&bytes);
    if observed != expected {
        return Err(ManifestError::Tampered {
            path: path.display().to_string(),
            expected,
            observed,
        });
    }
    Ok(bytes)
}

/// Loads `<dir>/<shape>/main_<shape>.wasm`, `<dir>/<shape>/final.zkey`,
/// and `<dir>/<shape>/vkey.json`, verifying each against `manifest`'s
/// recorded SHA-256 digests. Fails closed on a missing shape, a missing
/// file, or any digest mismatch.
pub fn load_verified_artifacts(
    dir: &Path,
    manifest: &ReleaseManifest,
    shape: &str,
) -> Result<VerifiedArtifacts, ManifestError> {
    let digests = manifest.digests(shape)?;
    let shape_dir = dir.join(shape);
    let wasm = read_and_verify(
        &shape_dir.join(format!("main_{shape}.wasm")),
        digests.wasm,
    )?;
    let zkey = read_and_verify(&shape_dir.join("final.zkey"), digests.zkey)?;
    let vkey_bytes = read_and_verify(&shape_dir.join("vkey.json"), digests.vkey)?;
    let vkey_json = String::from_utf8(vkey_bytes).map_err(|_| ManifestError::InvalidDigest {
        shape: shape.to_string(),
        field: "vkey",
    })?;
    Ok(VerifiedArtifacts {
        wasm,
        zkey,
        vkey_json,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_MANIFEST: &str = r#"{"1x1_owned":{"wasm":"0000000000000000000000000000000000000000000000000000000000000001","zkey":"0000000000000000000000000000000000000000000000000000000000000002","vkey":"0000000000000000000000000000000000000000000000000000000000000003"}}"#;

    #[test]
    fn parses_digests_for_a_known_shape() {
        let manifest = ReleaseManifest::parse(SAMPLE_MANIFEST).unwrap();
        let digests = manifest.digests("1x1_owned").unwrap();
        assert_eq!(digests.wasm[31], 0x01);
        assert_eq!(digests.zkey[31], 0x02);
        assert_eq!(digests.vkey[31], 0x03);
    }

    #[test]
    fn unknown_shape_is_refused() {
        let manifest = ReleaseManifest::parse(SAMPLE_MANIFEST).unwrap();
        let err = manifest.digests("2x2_owned").unwrap_err();
        assert!(matches!(err, ManifestError::UnknownShape(_)));
    }

    #[test]
    fn tampered_wasm_bytes_are_rejected() {
        let dir = std::env::temp_dir().join(format!(
            "armada-prover-manifest-test-{}",
            std::process::id()
        ));
        let shape_dir = dir.join("1x1_owned");
        fs::create_dir_all(&shape_dir).unwrap();

        let real_bytes = b"not a real wasm module, just test bytes";
        let digest = armada_crypto::sha256(real_bytes);
        let manifest_json = format!(
            r#"{{"1x1_owned":{{"wasm":"{}","zkey":"{}","vkey":"{}"}}}}"#,
            armada_crypto::hex::encode(digest),
            armada_crypto::hex::encode(digest),
            armada_crypto::hex::encode(digest),
        );
        fs::write(dir.join("manifest.json"), &manifest_json).unwrap();
        fs::write(shape_dir.join("main_1x1_owned.wasm"), real_bytes).unwrap();
        fs::write(shape_dir.join("final.zkey"), real_bytes).unwrap();
        fs::write(shape_dir.join("vkey.json"), real_bytes).unwrap();

        let manifest = ReleaseManifest::load(&dir).unwrap();
        // Baseline: untampered bytes load cleanly.
        load_verified_artifacts(&dir, &manifest, "1x1_owned").unwrap();

        // Tamper with the wasm bytes after the manifest was written.
        fs::write(shape_dir.join("main_1x1_owned.wasm"), b"tampered bytes!!").unwrap();
        let err = load_verified_artifacts(&dir, &manifest, "1x1_owned").unwrap_err();
        assert!(matches!(err, ManifestError::Tampered { .. }));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tampered_zkey_bytes_are_rejected() {
        let dir = std::env::temp_dir().join(format!(
            "armada-prover-manifest-test-zkey-{}",
            std::process::id()
        ));
        let shape_dir = dir.join("1x1_owned");
        fs::create_dir_all(&shape_dir).unwrap();

        let real_bytes = b"not a real zkey, just test bytes";
        let digest = armada_crypto::sha256(real_bytes);
        let manifest_json = format!(
            r#"{{"1x1_owned":{{"wasm":"{}","zkey":"{}","vkey":"{}"}}}}"#,
            armada_crypto::hex::encode(digest),
            armada_crypto::hex::encode(digest),
            armada_crypto::hex::encode(digest),
        );
        fs::write(dir.join("manifest.json"), &manifest_json).unwrap();
        fs::write(shape_dir.join("main_1x1_owned.wasm"), real_bytes).unwrap();
        fs::write(shape_dir.join("final.zkey"), real_bytes).unwrap();
        fs::write(shape_dir.join("vkey.json"), real_bytes).unwrap();

        let manifest = ReleaseManifest::load(&dir).unwrap();
        fs::write(shape_dir.join("final.zkey"), b"tampered zkey!!!").unwrap();
        let err = load_verified_artifacts(&dir, &manifest, "1x1_owned").unwrap_err();
        assert!(matches!(err, ManifestError::Tampered { .. }));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_shape_dir_is_an_io_error() {
        let dir = std::env::temp_dir().join(format!(
            "armada-prover-manifest-test-missing-{}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("manifest.json"), SAMPLE_MANIFEST).unwrap();
        let manifest = ReleaseManifest::load(&dir).unwrap();
        let err = load_verified_artifacts(&dir, &manifest, "1x1_owned").unwrap_err();
        assert!(matches!(err, ManifestError::Io { .. }));
        fs::remove_dir_all(&dir).unwrap();
    }
}
