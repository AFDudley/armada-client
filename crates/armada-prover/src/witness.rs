//! Real Circom 2 wasm witness calculation via `wasmi`.
//!
//! `armada-circuits` compiles each shape's `main_<shape>.wasm` with
//! Circom 2's own wasm witness-calculator codegen (the same artifact
//! `circom_runtime`/snarkjs's JS `witness_calculator.js` drives). That
//! codegen exposes a fixed export surface —
//! `getFieldNumLen32`/`getRawPrime`/`init`/`setInputSignal`/
//! `getWitnessSize`/`getWitness`/`readSharedRWMemory`/
//! `writeSharedRWMemory` — and imports exactly four debug/error-reporting
//! host functions under module `"runtime"`. Every value crosses the
//! host/wasm boundary as a sequence of `n32` 32-bit words over those
//! exported functions (there is no raw linear-memory read/write in this
//! interface), least-significant word first, which this module turns
//! into/from `ruint::aliases::U256` by splitting/packing its four 64-bit
//! limbs. This module runs the real compiled circuit; it does not
//! reimplement circuit semantics.
//!
//! Input signal names are addressed the same way circom's own runtime
//! addresses them: the 64-bit FNV-1a hash of the signal's name, split
//! into (msb, lsb) `u32` halves — see `fnv1a64` below.

use std::collections::HashMap;

use ark_bn254::Fr;
use ruint::aliases::U256;
use wasmi::{Caller, Engine, Linker, Module, Store, TypedFunc};

/// Typed circuit inputs: a named signal maps to one or more field-element
/// values (an array signal supplies more than one value, in index
/// order — `pos` 0, 1, 2, ...).
pub type CircuitInputs = HashMap<String, Vec<U256>>;

/// The BN254 scalar field modulus, matched against the compiled circuit's
/// own `getRawPrime` export so a wasm module compiled for a different
/// curve is refused rather than silently misinterpreted.
const BN254_FR_MODULUS: U256 = U256::from_limbs([
    0x43e1_f593_f000_0001,
    0x2833_e848_79b9_7091,
    0xb850_45b6_8181_585d,
    0x3064_4e72_e131_a029,
]);

/// 64-bit FNV-1a, split into (msb, lsb) `u32` halves — the exact hash
/// circom's own wasm runtime (`circom_runtime`'s `fnvHash`) uses to
/// address an input signal by name.
fn fnv1a64(name: &str) -> (u32, u32) {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in name.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    ((hash >> 32) as u32, hash as u32)
}

/// Why witness calculation failed.
#[derive(Debug)]
pub enum WitnessError {
    /// Loading/instantiating/calling the wasm module failed.
    Wasm(String),
    /// `getFieldNumLen32` reported a word count this module cannot
    /// represent in a 256-bit field element (expects 1..=8).
    UnsupportedFieldWordCount(u32),
    /// `getRawPrime` reported a field modulus other than BN254's scalar
    /// field — this wasm module was not compiled for BN254.
    UnexpectedCurve { observed: U256 },
    /// A witness element the circuit computed is not a canonical BN254
    /// scalar-field element (`>= r`) — the compiled circuit or this
    /// reader disagrees with BN254 arithmetic.
    NonCanonicalWitnessElement { index: usize },
}

impl std::fmt::Display for WitnessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WitnessError::Wasm(msg) => write!(f, "circom wasm witness calculator: {msg}"),
            WitnessError::UnsupportedFieldWordCount(n) => {
                write!(f, "circuit field element needs {n} 32-bit words (expected 1..=8)")
            }
            WitnessError::UnexpectedCurve { observed } => {
                write!(f, "circuit wasm module's field modulus {observed} is not BN254's scalar field")
            }
            WitnessError::NonCanonicalWitnessElement { index } => {
                write!(f, "witness element {index} is not a canonical BN254 scalar-field element")
            }
        }
    }
}

impl std::error::Error for WitnessError {}

#[derive(Default)]
struct HostState {
    last_exception_code: Option<i32>,
}

struct CircomWasm {
    store: Store<HostState>,
    read_shared_rw_memory: TypedFunc<i32, i32>,
    write_shared_rw_memory: TypedFunc<(i32, i32), ()>,
    set_input_signal: TypedFunc<(i32, i32, i32), ()>,
    get_witness: TypedFunc<i32, ()>,
    get_witness_size: TypedFunc<(), i32>,
    init: TypedFunc<i32, ()>,
    n32: u32,
}

fn describe_trap(wasm: &Store<HostState>, trap: wasmi::core::Trap) -> String {
    match wasm.data().last_exception_code {
        Some(code) => format!("{trap} (circuit exceptionHandler code {code})"),
        None => trap.to_string(),
    }
}

fn typed_export<Params, Results>(
    instance: &wasmi::Instance,
    store: &Store<HostState>,
    name: &str,
) -> Result<TypedFunc<Params, Results>, WitnessError>
where
    Params: wasmi::WasmParams,
    Results: wasmi::WasmResults,
{
    instance
        .get_typed_func(store, name)
        .map_err(|e| WitnessError::Wasm(format!("export {name}: {e}")))
}

impl CircomWasm {
    fn load(wasm_bytes: &[u8]) -> Result<Self, WitnessError> {
        let engine = Engine::default();
        let module = Module::new(&engine, wasm_bytes).map_err(|e| WitnessError::Wasm(e.to_string()))?;
        let mut store = Store::new(&engine, HostState::default());
        let mut linker = Linker::new(&engine);
        linker
            .func_wrap("runtime", "exceptionHandler", |mut caller: Caller<'_, HostState>, code: i32| {
                caller.data_mut().last_exception_code = Some(code);
            })
            .and_then(|l| l.func_wrap("runtime", "printErrorMessage", |_: Caller<'_, HostState>| {}))
            .and_then(|l| l.func_wrap("runtime", "writeBufferMessage", |_: Caller<'_, HostState>| {}))
            .and_then(|l| l.func_wrap("runtime", "showSharedRWMemory", |_: Caller<'_, HostState>| {}))
            .map_err(|e| WitnessError::Wasm(e.to_string()))?;

        let instance = linker
            .instantiate(&mut store, &module)
            .and_then(|pre| pre.start(&mut store))
            .map_err(|e| WitnessError::Wasm(e.to_string()))?;

        let get_field_num_len32: TypedFunc<(), i32> = typed_export(&instance, &store, "getFieldNumLen32")?;
        let get_raw_prime: TypedFunc<(), ()> = typed_export(&instance, &store, "getRawPrime")?;
        let read_shared_rw_memory: TypedFunc<i32, i32> =
            typed_export(&instance, &store, "readSharedRWMemory")?;
        let write_shared_rw_memory: TypedFunc<(i32, i32), ()> =
            typed_export(&instance, &store, "writeSharedRWMemory")?;
        let set_input_signal: TypedFunc<(i32, i32, i32), ()> =
            typed_export(&instance, &store, "setInputSignal")?;
        let get_witness: TypedFunc<i32, ()> = typed_export(&instance, &store, "getWitness")?;
        let get_witness_size: TypedFunc<(), i32> =
            typed_export(&instance, &store, "getWitnessSize")?;
        let init: TypedFunc<i32, ()> = typed_export(&instance, &store, "init")?;

        let n32 = get_field_num_len32
            .call(&mut store, ())
            .map_err(|t| WitnessError::Wasm(describe_trap(&store, t)))? as u32;
        if n32 == 0 || n32 > 8 {
            return Err(WitnessError::UnsupportedFieldWordCount(n32));
        }

        let mut wasm = CircomWasm {
            store,
            read_shared_rw_memory,
            write_shared_rw_memory,
            set_input_signal,
            get_witness,
            get_witness_size,
            init,
            n32,
        };

        get_raw_prime
            .call(&mut wasm.store, ())
            .map_err(|t| WitnessError::Wasm(describe_trap(&wasm.store, t)))?;
        let prime = wasm.read_field()?;
        if prime != BN254_FR_MODULUS {
            return Err(WitnessError::UnexpectedCurve { observed: prime });
        }

        Ok(wasm)
    }

    /// Reads `n32` shared-memory words (least-significant word first) and
    /// packs them into a `U256` (4 little-endian 64-bit limbs).
    fn read_field(&mut self) -> Result<U256, WitnessError> {
        let mut limbs = [0u64; 4];
        for j in 0..self.n32 {
            let word = self
                .read_shared_rw_memory
                .call(&mut self.store, j as i32)
                .map_err(|t| WitnessError::Wasm(describe_trap(&self.store, t)))? as u32;
            limbs[(j / 2) as usize] |= u64::from(word) << (32 * (j % 2));
        }
        Ok(U256::from_limbs(limbs))
    }

    /// Splits `value`'s 4 little-endian 64-bit limbs into `n32`
    /// shared-memory words (least-significant word first) and writes
    /// them.
    fn write_field(&mut self, value: &U256) -> Result<(), WitnessError> {
        let limbs = value.as_limbs();
        for j in 0..self.n32 {
            let word = ((limbs[(j / 2) as usize] >> (32 * (j % 2))) & 0xFFFF_FFFF) as i32;
            self.write_shared_rw_memory
                .call(&mut self.store, (j as i32, word))
                .map_err(|t| WitnessError::Wasm(describe_trap(&self.store, t)))?;
        }
        Ok(())
    }
}

/// Runs the real compiled `main_<shape>.wasm` witness calculator over
/// `inputs` and returns the full witness vector (`witness[0]` is always
/// the constant `1`, matching R1CS convention).
pub fn calculate_witness(
    wasm_bytes: &[u8],
    inputs: &CircuitInputs,
    sanity_check: bool,
) -> Result<Vec<Fr>, WitnessError> {
    let mut wasm = CircomWasm::load(wasm_bytes)?;
    wasm.init
        .call(&mut wasm.store, sanity_check as i32)
        .map_err(|t| WitnessError::Wasm(describe_trap(&wasm.store, t)))?;

    for (name, values) in inputs {
        let (hmsb, hlsb) = fnv1a64(name);
        for (pos, value) in values.iter().enumerate() {
            wasm.write_field(value)?;
            wasm.set_input_signal
                .call(&mut wasm.store, (hmsb as i32, hlsb as i32, pos as i32))
                .map_err(|t| WitnessError::Wasm(describe_trap(&wasm.store, t)))?;
        }
    }

    let witness_size = wasm
        .get_witness_size
        .call(&mut wasm.store, ())
        .map_err(|t| WitnessError::Wasm(describe_trap(&wasm.store, t)))? as u32;

    let mut witness = Vec::with_capacity(witness_size as usize);
    for i in 0..witness_size {
        wasm.get_witness
            .call(&mut wasm.store, i as i32)
            .map_err(|t| WitnessError::Wasm(describe_trap(&wasm.store, t)))?;
        let word = wasm.read_field()?;
        let fr = Fr::try_from(word)
            .map_err(|_| WitnessError::NonCanonicalWitnessElement { index: i as usize })?;
        witness.push(fr);
    }

    Ok(witness)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv1a64_matches_the_published_fnv1a_64_reference_vectors() {
        // Published FNV-1a-64 test vectors (http://www.isthe.com/chongo/
        // tech/comp/fnv/#fnv_param, the reference this algorithm's own
        // spec defines "right" against — not a value this crate's author
        // invented).
        let combined = |name: &str| {
            let (msb, lsb) = fnv1a64(name);
            (u64::from(msb) << 32) | u64::from(lsb)
        };
        assert_eq!(combined(""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(combined("a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(combined("foobar"), 0x8594_4171_f739_67e8);
    }
}
