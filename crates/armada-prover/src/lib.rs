//! Native pure-Rust BN254 Groth16 prover for the zero-Node `armada-daemon`.
//!
//! See `CLAUDE.md` for the crate's scope and `src/CLAUDE.md` for the
//! module layout. The public surface is:
//!
//! - [`NativeGroth16Prover::from_release_dir`] — opens an `armada-circuits`
//!   release directory (SHA-256-verifies its `manifest.json` on demand,
//!   per shape).
//! - [`NativeGroth16Prover::prove_shape`] — runs the real compiled
//!   Circom 2 wasm witness calculator, parses the real snarkjs `.zkey`,
//!   computes a real BN254 Groth16 proof, and pairing-checks it against
//!   the circuit's own `vkey.json` before returning it.
//! - [`verify_vkey_json`] — a standalone real BN254 pairing check of any
//!   [`EvmSnarkProof`] + public-signal vector against a snarkjs
//!   `vkey.json` string.
//! - [`EvmSnarkProof`] — the exact EVM/`AdjudicatorSol.SnarkProof` wire
//!   shape: `G1Point { x, y }`, `G2Point { x: [x_c1, x_c0], y: [y_c1,
//!   y_c0] }` (EIP-197/snarkjs Fq2 coordinate order — see
//!   `crates/daemon/src/transact_abi.rs` and
//!   `packages/contracts/abi/ArmadaNitroAdjudicator.json`'s
//!   `AdjudicatorSol.SnarkProof`/`G1Point`/`G2Point` for the contract side
//!   of this contract).

pub mod manifest;
pub mod qap;
pub mod witness;
pub mod zkey;

use std::path::{Path, PathBuf};

use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_ff::Zero;
use ark_groth16::{prepare_verifying_key, Groth16, Proof as ArkProof, VerifyingKey};
use ark_std::UniformRand;
use rand_core::{OsRng, RngCore, SeedableRng};
use ruint::aliases::U256;
use serde::Deserialize;

pub use manifest::{ArtifactDigests, ManifestError, ReleaseManifest, VerifiedArtifacts};
pub use witness::{CircuitInputs, WitnessError};
pub use zkey::ZkeyError;

/// Every way `NativeGroth16Prover` can refuse to produce or verify a
/// proof.
#[derive(Debug)]
pub enum ProverError {
    Manifest(ManifestError),
    Witness(WitnessError),
    Zkey(ZkeyError),
    /// `ark_groth16`'s own R1CS synthesis error during proving/verifying.
    Groth16(String),
    /// A snarkjs `vkey.json` string did not parse into the expected
    /// shape.
    VkeyParse(String),
    /// A decimal field-element string (in a `vkey.json`) is not a
    /// canonical element of the field it names.
    NonCanonicalFieldElement { field: &'static str, value: String },
    /// A `vkey.json` G1/G2 point was not affine (`z != 1`) — this reader
    /// only supports the affine encoding snarkjs always emits.
    UnsupportedProjectivePoint,
    /// A freshly computed proof failed its own circuit's `vkey.json`
    /// pairing check — `prove_shape` never returns an unverified proof.
    ProofFailedSelfVerification,
}

impl std::fmt::Display for ProverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProverError::Manifest(e) => write!(f, "{e}"),
            ProverError::Witness(e) => write!(f, "{e}"),
            ProverError::Zkey(e) => write!(f, "{e}"),
            ProverError::Groth16(e) => write!(f, "groth16: {e}"),
            ProverError::VkeyParse(e) => write!(f, "vkey.json: {e}"),
            ProverError::NonCanonicalFieldElement { field, value } => {
                write!(f, "vkey.json: {field} value {value:?} is not a canonical field element")
            }
            ProverError::UnsupportedProjectivePoint => {
                write!(f, "vkey.json: expected an affine point (z == 1), got a projective one")
            }
            ProverError::ProofFailedSelfVerification => {
                write!(f, "freshly computed proof failed its own vkey.json pairing check")
            }
        }
    }
}

impl std::error::Error for ProverError {}

impl From<ManifestError> for ProverError {
    fn from(e: ManifestError) -> Self {
        ProverError::Manifest(e)
    }
}
impl From<WitnessError> for ProverError {
    fn from(e: WitnessError) -> Self {
        ProverError::Witness(e)
    }
}
impl From<ZkeyError> for ProverError {
    fn from(e: ZkeyError) -> Self {
        ProverError::Zkey(e)
    }
}

/// An EVM G1 point: `AdjudicatorSol.G1Point { x, y }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvmG1Point {
    pub x: U256,
    pub y: U256,
}

/// An EVM G2 point: `AdjudicatorSol.G2Point { x: uint256[2], y:
/// uint256[2] }`, each pair in EIP-197/snarkjs `[c1, c0]` order (the
/// *reverse* of `ark_bn254::Fq2::new(c0, c1)`'s argument order).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvmG2Point {
    pub x: [U256; 2],
    pub y: [U256; 2],
}

/// `AdjudicatorSol.SnarkProof { a: G1Point, b: G2Point, c: G1Point }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvmSnarkProof {
    pub a: EvmG1Point,
    pub b: EvmG2Point,
    pub c: EvmG1Point,
}

fn fq_to_u256(v: &Fq) -> U256 {
    (*v).into()
}

fn fr_to_u256(v: &Fr) -> U256 {
    (*v).into()
}

fn u256_to_fq(v: U256) -> Result<Fq, ProverError> {
    Fq::try_from(v).map_err(|_| ProverError::NonCanonicalFieldElement {
        field: "Fq",
        value: v.to_string(),
    })
}

fn u256_to_fr(v: U256) -> Result<Fr, ProverError> {
    Fr::try_from(v).map_err(|_| ProverError::NonCanonicalFieldElement {
        field: "Fr",
        value: v.to_string(),
    })
}

fn g1_to_evm(p: &G1Affine) -> Result<EvmG1Point, ProverError> {
    let (x, y) = p
        .xy()
        .ok_or(ProverError::UnsupportedProjectivePoint)?;
    Ok(EvmG1Point {
        x: fq_to_u256(x),
        y: fq_to_u256(y),
    })
}

fn g2_to_evm(p: &G2Affine) -> Result<EvmG2Point, ProverError> {
    let (x, y) = p
        .xy()
        .ok_or(ProverError::UnsupportedProjectivePoint)?;
    Ok(EvmG2Point {
        x: [fq_to_u256(&x.c1), fq_to_u256(&x.c0)],
        y: [fq_to_u256(&y.c1), fq_to_u256(&y.c0)],
    })
}

fn evm_to_g1(p: &EvmG1Point) -> Result<G1Affine, ProverError> {
    let x = u256_to_fq(p.x)?;
    let y = u256_to_fq(p.y)?;
    if x.is_zero() && y.is_zero() {
        Ok(G1Affine::identity())
    } else {
        Ok(G1Affine::new(x, y))
    }
}

fn evm_to_g2(p: &EvmG2Point) -> Result<G2Affine, ProverError> {
    let x = Fq2::new(u256_to_fq(p.x[1])?, u256_to_fq(p.x[0])?);
    let y = Fq2::new(u256_to_fq(p.y[1])?, u256_to_fq(p.y[0])?);
    if x.is_zero() && y.is_zero() {
        Ok(G2Affine::identity())
    } else {
        Ok(G2Affine::new(x, y))
    }
}

impl EvmSnarkProof {
    fn from_ark(proof: &ArkProof<Bn254>) -> Result<Self, ProverError> {
        Ok(EvmSnarkProof {
            a: g1_to_evm(&proof.a)?,
            b: g2_to_evm(&proof.b)?,
            c: g1_to_evm(&proof.c)?,
        })
    }

    fn to_ark(self) -> Result<ArkProof<Bn254>, ProverError> {
        Ok(ArkProof {
            a: evm_to_g1(&self.a)?,
            b: evm_to_g2(&self.b)?,
            c: evm_to_g1(&self.c)?,
        })
    }
}

/// A real, pairing-verified BN254 Groth16 proof over one circuit shape's
/// public signals, in EVM wire format.
#[derive(Debug, Clone)]
pub struct VerifiedProof {
    pub proof: EvmSnarkProof,
    pub public_signals: Vec<U256>,
}

/// A snarkjs `vkey.json`'s decimal-string field shape. G1/G2 points are
/// always exported affine (`z == "1"`/`z == ("1","0")`); any other `z`
/// is refused.
#[derive(Deserialize)]
struct SnarkjsVkey {
    vk_alpha_1: [String; 3],
    vk_beta_2: [[String; 2]; 3],
    vk_gamma_2: [[String; 2]; 3],
    vk_delta_2: [[String; 2]; 3],
    #[serde(rename = "IC")]
    ic: Vec<[String; 3]>,
}

fn decimal_to_fq(s: &str) -> Result<Fq, ProverError> {
    let v = U256::from_str_radix(s, 10).map_err(|_| ProverError::NonCanonicalFieldElement {
        field: "Fq",
        value: s.to_string(),
    })?;
    u256_to_fq(v)
}

fn parse_g1(point: &[String; 3]) -> Result<G1Affine, ProverError> {
    if point[2] != "1" {
        return Err(ProverError::UnsupportedProjectivePoint);
    }
    let x = decimal_to_fq(&point[0])?;
    let y = decimal_to_fq(&point[1])?;
    if x.is_zero() && y.is_zero() {
        Ok(G1Affine::identity())
    } else {
        Ok(G1Affine::new(x, y))
    }
}

fn parse_g2(point: &[[String; 2]; 3]) -> Result<G2Affine, ProverError> {
    if point[2][0] != "1" || point[2][1] != "0" {
        return Err(ProverError::UnsupportedProjectivePoint);
    }
    let x = Fq2::new(decimal_to_fq(&point[0][0])?, decimal_to_fq(&point[0][1])?);
    let y = Fq2::new(decimal_to_fq(&point[1][0])?, decimal_to_fq(&point[1][1])?);
    if x.is_zero() && y.is_zero() {
        Ok(G2Affine::identity())
    } else {
        Ok(G2Affine::new(x, y))
    }
}

fn parse_snarkjs_vkey(vkey_json: &str) -> Result<VerifyingKey<Bn254>, ProverError> {
    let raw: SnarkjsVkey =
        serde_json::from_str(vkey_json).map_err(|e| ProverError::VkeyParse(e.to_string()))?;
    let gamma_abc_g1 = raw
        .ic
        .iter()
        .map(parse_g1)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(VerifyingKey {
        alpha_g1: parse_g1(&raw.vk_alpha_1)?,
        beta_g2: parse_g2(&raw.vk_beta_2)?,
        gamma_g2: parse_g2(&raw.vk_gamma_2)?,
        delta_g2: parse_g2(&raw.vk_delta_2)?,
        gamma_abc_g1,
    })
}

/// Seeds a `rand_chacha::ChaCha20Rng` CSPRNG from OS entropy
/// (`rand_core::OsRng`) for the Groth16 prover's zero-knowledge blinding
/// factors `r`/`s`.
fn os_csprng() -> rand_chacha::ChaCha20Rng {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    rand_chacha::ChaCha20Rng::from_seed(seed)
}

/// Real BN254 pairing check of `proof`/`public_signals` against a snarkjs
/// `vkey.json` string — independent of how the proof was produced.
pub fn verify_vkey_json(
    vkey_json: &str,
    proof: &EvmSnarkProof,
    public_signals: &[U256],
) -> Result<bool, ProverError> {
    let vk = parse_snarkjs_vkey(vkey_json)?;
    let pvk = prepare_verifying_key(&vk);
    let ark_proof = proof.to_ark()?;
    let inputs = public_signals
        .iter()
        .map(|v| u256_to_fr(*v))
        .collect::<Result<Vec<_>, _>>()?;
    Groth16::<Bn254>::verify_proof(&pvk, &ark_proof, &inputs)
        .map_err(|e| ProverError::Groth16(e.to_string()))
}

/// Opens an `armada-circuits` release directory and proves circuit
/// shapes from it.
pub struct NativeGroth16Prover {
    dir: PathBuf,
    manifest: ReleaseManifest,
}

impl NativeGroth16Prover {
    /// Reads and parses `<dir>/manifest.json`. Does not read any circuit
    /// artifacts yet — those are SHA-256 verified per shape, on demand,
    /// in [`Self::prove_shape`].
    pub fn from_release_dir(dir: &Path) -> Result<Self, ProverError> {
        let manifest = ReleaseManifest::load(dir)?;
        Ok(NativeGroth16Prover {
            dir: dir.to_path_buf(),
            manifest,
        })
    }

    /// Proves `shape` against `inputs`: SHA-256-verifies the shape's
    /// wasm/zkey/vkey, runs the real compiled witness calculator, parses
    /// the real snarkjs `.zkey`, computes a real BN254 Groth16 proof with
    /// OS-CSPRNG-seeded blinding, and pairing-checks the result against
    /// the shape's own `vkey.json` before returning it.
    pub fn prove_shape(
        &self,
        shape: &str,
        inputs: &CircuitInputs,
    ) -> Result<VerifiedProof, ProverError> {
        let artifacts = manifest::load_verified_artifacts(&self.dir, &self.manifest, shape)?;
        let full_witness = witness::calculate_witness(&artifacts.wasm, inputs, true)?;
        let (proving_key, matrices) = zkey::read_zkey(&artifacts.zkey)?;

        let num_inputs = matrices.num_instance_variables;
        let num_constraints = matrices.num_constraints;

        let mut rng = os_csprng();
        let r = Fr::rand(&mut rng);
        let s = Fr::rand(&mut rng);

        let ark_proof = Groth16::<Bn254, qap::CircomReduction>::create_proof_with_reduction_and_matrices(
            &proving_key,
            r,
            s,
            &matrices,
            num_inputs,
            num_constraints,
            &full_witness,
        )
        .map_err(|e| ProverError::Groth16(e.to_string()))?;

        let public_signals_fr = &full_witness[1..num_inputs];
        let public_signals: Vec<U256> = public_signals_fr.iter().map(fr_to_u256).collect();
        let proof = EvmSnarkProof::from_ark(&ark_proof)?;

        if !verify_vkey_json(&artifacts.vkey_json, &proof, &public_signals)? {
            return Err(ProverError::ProofFailedSelfVerification);
        }

        Ok(VerifiedProof {
            proof,
            public_signals,
        })
    }
}
