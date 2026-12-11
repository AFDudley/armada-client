//! snarkjs binary `.zkey` Groth16 proving-key reader.
//!
//! A snarkjs Groth16 `.zkey` is a sequence of length-prefixed binary
//! sections after a `"zkey"` magic + `u32` version:
//!
//! ```text
//! Header(1)        prover type (1 = groth16)
//! HeaderGroth(2)    n8q, q, n8r, r, nVars, nPublic, domainSize,
//!                   vk_alpha1, vk_beta1, vk_beta2, vk_gamma2, vk_delta1,
//!                   vk_delta2
//! IC(3)             nPublic+1 G1 points (the `gamma_abc_g1` query)
//! Coefs(4)          sparse A/B QAP coefficients: (matrix, constraint,
//!                   signal, value) tuples
//! PointsA(5)        nVars G1 points (the `a_query`)
//! PointsB1(6)       nVars G1 points (the `b_g1_query`)
//! PointsB2(7)       nVars G2 points (the `b_g2_query`)
//! PointsC(8)        nVars-nPublic-1 G1 points (the `l_query`)
//! PointsH(9)        domainSize G1 points (the `h_query`)
//! Contributions(10) ceremony metadata (not read here)
//! ```
//!
//! This mirrors the section layout and Montgomery-form field decoding
//! `arkworks-rs/circom-compat`'s `ark-circom` crate's `zkey.rs` documents
//! and implements, reading directly into `ark_groth16::ProvingKey<Bn254>`
//! and `ark_relations::r1cs::ConstraintMatrices<Fr>` — the exact two
//! types `ark_groth16::Groth16::create_proof_with_reduction_and_matrices`
//! consumes. This crate does not depend on `ark-circom` itself (see
//! `../Cargo.toml`'s top comment for why), so the reader is reimplemented
//! here against the same real, versioned binary format.

use std::io::{Cursor, Read, Seek, SeekFrom};

use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ff::{BigInteger256, PrimeField};
use ark_groth16::{ProvingKey, VerifyingKey};
use ark_relations::r1cs::ConstraintMatrices;
use ark_serialize::CanonicalDeserialize;
use std::collections::HashMap;

/// Why parsing a `.zkey` failed.
#[derive(Debug)]
pub enum ZkeyError {
    /// The file does not start with the `"zkey"` magic bytes.
    BadMagic,
    /// A required section ID is absent.
    MissingSection(u32),
    /// Reading or decoding a section's bytes failed.
    Decode(String),
}

impl std::fmt::Display for ZkeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ZkeyError::BadMagic => write!(f, "not a snarkjs zkey file (bad magic)"),
            ZkeyError::MissingSection(id) => write!(f, "zkey is missing section {id}"),
            ZkeyError::Decode(msg) => write!(f, "zkey decode error: {msg}"),
        }
    }
}

impl std::error::Error for ZkeyError {}

impl From<std::io::Error> for ZkeyError {
    fn from(e: std::io::Error) -> Self {
        ZkeyError::Decode(e.to_string())
    }
}

impl From<ark_serialize::SerializationError> for ZkeyError {
    fn from(e: ark_serialize::SerializationError) -> Self {
        ZkeyError::Decode(e.to_string())
    }
}

fn read_u32<R: Read>(r: &mut R) -> Result<u32, ZkeyError> {
    Ok(u32::deserialize_uncompressed(r)?)
}

fn read_u64<R: Read>(r: &mut R) -> Result<u64, ZkeyError> {
    let mut buf = [0u8; 8];
    r.read_exact(&mut buf)?;
    Ok(u64::from_le_bytes(buf))
}

fn read_bigint256<R: Read>(r: &mut R) -> Result<BigInteger256, ZkeyError> {
    Ok(BigInteger256::deserialize_uncompressed(r)?)
}

/// Skips the Montgomery-to-canonical reduction: snarkjs stores Coefs
/// section values pre-multiplied by `R^2`, so round-tripping through
/// `Fr::new_unchecked` (interpret as Montgomery form) then `.into_bigint()`
/// (decode out of Montgomery form) divides out one factor of `R`, leaving
/// the single factor the rest of this reader's Montgomery-form field
/// values already carry.
fn deserialize_field_fr<R: Read>(r: &mut R) -> Result<Fr, ZkeyError> {
    let bigint = read_bigint256(r)?;
    Ok(Fr::new_unchecked(Fr::new_unchecked(bigint).into_bigint()))
}

/// Reads a base-field element already in Montgomery form (circom/snarkjs
/// points are stored Montgomery-encoded, so this skips the
/// multiply-by-`R` `Fq::new` would otherwise perform).
fn deserialize_field<R: Read>(r: &mut R) -> Result<Fq, ZkeyError> {
    let bigint = read_bigint256(r)?;
    Ok(Fq::new_unchecked(bigint))
}

fn deserialize_field2<R: Read>(r: &mut R) -> Result<Fq2, ZkeyError> {
    let c0 = deserialize_field(r)?;
    let c1 = deserialize_field(r)?;
    Ok(Fq2::new(c0, c1))
}

fn deserialize_g1<R: Read>(r: &mut R) -> Result<G1Affine, ZkeyError> {
    use ark_ff::Zero;
    let x = deserialize_field(r)?;
    let y = deserialize_field(r)?;
    if x.is_zero() && y.is_zero() {
        Ok(G1Affine::identity())
    } else {
        Ok(G1Affine::new(x, y))
    }
}

fn deserialize_g2<R: Read>(r: &mut R) -> Result<G2Affine, ZkeyError> {
    use ark_ff::Zero;
    let f1 = deserialize_field2(r)?;
    let f2 = deserialize_field2(r)?;
    if f1.is_zero() && f2.is_zero() {
        Ok(G2Affine::identity())
    } else {
        Ok(G2Affine::new(f1, f2))
    }
}

fn deserialize_g1_vec<R: Read>(r: &mut R, n: u32) -> Result<Vec<G1Affine>, ZkeyError> {
    (0..n).map(|_| deserialize_g1(r)).collect()
}

fn deserialize_g2_vec<R: Read>(r: &mut R, n: u32) -> Result<Vec<G2Affine>, ZkeyError> {
    (0..n).map(|_| deserialize_g2(r)).collect()
}

struct ZVerifyingKey {
    alpha_g1: G1Affine,
    beta_g1: G1Affine,
    beta_g2: G2Affine,
    gamma_g2: G2Affine,
    delta_g1: G1Affine,
    delta_g2: G2Affine,
}

impl ZVerifyingKey {
    fn read<R: Read>(r: &mut R) -> Result<Self, ZkeyError> {
        Ok(ZVerifyingKey {
            alpha_g1: deserialize_g1(r)?,
            beta_g1: deserialize_g1(r)?,
            beta_g2: deserialize_g2(r)?,
            gamma_g2: deserialize_g2(r)?,
            delta_g1: deserialize_g1(r)?,
            delta_g2: deserialize_g2(r)?,
        })
    }
}

struct HeaderGroth {
    n_vars: usize,
    n_public: usize,
    domain_size: u32,
    verifying_key: ZVerifyingKey,
}

impl HeaderGroth {
    fn read<R: Read>(r: &mut R) -> Result<Self, ZkeyError> {
        let _n8q = read_u32(r)?;
        let _q = read_bigint256(r)?;
        let _n8r = read_u32(r)?;
        let _r = read_bigint256(r)?;
        let n_vars = read_u32(r)? as usize;
        let n_public = read_u32(r)? as usize;
        let domain_size = read_u32(r)?;
        let verifying_key = ZVerifyingKey::read(r)?;
        Ok(HeaderGroth {
            n_vars,
            n_public,
            domain_size,
            verifying_key,
        })
    }
}

struct BinFile<'a> {
    sections: HashMap<u32, u64>,
    cursor: Cursor<&'a [u8]>,
}

impl<'a> BinFile<'a> {
    fn new(bytes: &'a [u8]) -> Result<Self, ZkeyError> {
        let mut cursor = Cursor::new(bytes);
        let mut magic = [0u8; 4];
        cursor.read_exact(&mut magic)?;
        if &magic != b"zkey" {
            return Err(ZkeyError::BadMagic);
        }
        let _version = read_u32(&mut cursor)?;
        let num_sections = read_u32(&mut cursor)?;

        let mut sections = HashMap::new();
        for _ in 0..num_sections {
            let section_id = read_u32(&mut cursor)?;
            let section_length = read_u64(&mut cursor)?;
            sections.insert(section_id, cursor.stream_position()?);
            cursor.seek(SeekFrom::Current(section_length as i64))?;
        }

        Ok(BinFile { sections, cursor })
    }

    fn seek_section(&mut self, id: u32) -> Result<(), ZkeyError> {
        let position = *self
            .sections
            .get(&id)
            .ok_or(ZkeyError::MissingSection(id))?;
        self.cursor.seek(SeekFrom::Start(position))?;
        Ok(())
    }

    fn groth_header(&mut self) -> Result<HeaderGroth, ZkeyError> {
        self.seek_section(2)?;
        HeaderGroth::read(&mut self.cursor)
    }

    fn g1_section(&mut self, id: u32, n: u32) -> Result<Vec<G1Affine>, ZkeyError> {
        self.seek_section(id)?;
        deserialize_g1_vec(&mut self.cursor, n)
    }

    fn g2_section(&mut self, id: u32, n: u32) -> Result<Vec<G2Affine>, ZkeyError> {
        self.seek_section(id)?;
        deserialize_g2_vec(&mut self.cursor, n)
    }

    fn proving_key(&mut self) -> Result<ProvingKey<Bn254>, ZkeyError> {
        let header = self.groth_header()?;
        // Section 3 (IC) holds nPublic+1 points — the range is
        // non-inclusive of the constant-1 instance variable.
        let ic = self.g1_section(3, header.n_public as u32 + 1)?;
        let a_query = self.g1_section(5, header.n_vars as u32)?;
        let b_g1_query = self.g1_section(6, header.n_vars as u32)?;
        let b_g2_query = self.g2_section(7, header.n_vars as u32)?;
        let l_query = self.g1_section(8, (header.n_vars - header.n_public - 1) as u32)?;
        let h_query = self.g1_section(9, header.domain_size)?;

        let vk = VerifyingKey::<Bn254> {
            alpha_g1: header.verifying_key.alpha_g1,
            beta_g2: header.verifying_key.beta_g2,
            gamma_g2: header.verifying_key.gamma_g2,
            delta_g2: header.verifying_key.delta_g2,
            gamma_abc_g1: ic,
        };

        Ok(ProvingKey::<Bn254> {
            vk,
            beta_g1: header.verifying_key.beta_g1,
            delta_g1: header.verifying_key.delta_g1,
            a_query,
            b_g1_query,
            b_g2_query,
            h_query,
            l_query,
        })
    }

    /// Reads section 4 (Coefs) into arkworks' `ConstraintMatrices` shape:
    /// a sparse `(value, signal)` list per constraint, for the A and B
    /// QAP matrices only — snarkjs's reduction (and `ark-groth16`'s
    /// matching `LibsnarkReduction`) never materializes a C matrix.
    fn matrices(&mut self) -> Result<ConstraintMatrices<Fr>, ZkeyError> {
        let header = self.groth_header()?;
        self.seek_section(4)?;
        let num_coeffs = read_u32(&mut self.cursor)?;

        let mut matrices = vec![vec![Vec::new(); header.domain_size as usize]; 2];
        let mut max_constraint_index = 0u32;
        for _ in 0..num_coeffs {
            let matrix = read_u32(&mut self.cursor)?;
            let constraint = read_u32(&mut self.cursor)?;
            let signal = read_u32(&mut self.cursor)?;
            let value = deserialize_field_fr(&mut self.cursor)?;
            max_constraint_index = max_constraint_index.max(constraint);
            matrices[matrix as usize][constraint as usize].push((value, signal as usize));
        }

        let num_constraints = max_constraint_index as usize - header.n_public;
        for m in &mut matrices {
            m.truncate(num_constraints);
        }
        let b = matrices.pop().unwrap();
        let a = matrices.pop().unwrap();
        let a_num_non_zero: usize = a.iter().map(Vec::len).sum();
        let b_num_non_zero: usize = b.iter().map(Vec::len).sum();

        Ok(ConstraintMatrices {
            num_instance_variables: header.n_public + 1,
            num_witness_variables: header.n_vars - header.n_public,
            num_constraints,
            a_num_non_zero,
            b_num_non_zero,
            c_num_non_zero: 0,
            a,
            b,
            c: Vec::new(),
        })
    }
}

/// Parses a snarkjs Groth16 `.zkey`'s bytes into an arkworks
/// `ProvingKey<Bn254>` + `ConstraintMatrices<Fr>`.
pub fn read_zkey(bytes: &[u8]) -> Result<(ProvingKey<Bn254>, ConstraintMatrices<Fr>), ZkeyError> {
    let mut bin = BinFile::new(bytes)?;
    let proving_key = bin.proving_key()?;
    let matrices = bin.matrices()?;
    Ok((proving_key, matrices))
}
