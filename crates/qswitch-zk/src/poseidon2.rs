use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use ark_r1cs_std::{
    alloc::AllocVar,
    fields::{fp::FpVar, FieldVar},
    GR1CSVar,
};
use ark_relations::gr1cs::SynthesisError;

use crate::poseidon2_constants::RC_BN254_T3;

pub const POSEIDON2_T: usize = 3;
pub const POSEIDON2_ROUNDS_F: usize = 8;
pub const POSEIDON2_ROUNDS_P: usize = 56;
pub const POSEIDON2_IV_LEN_2: u128 = 2u128 << 64;

pub fn fr_from_be_hex(hex_str: &str) -> Fr {
    let bytes = hex::decode(hex_str).expect("valid 32-byte hex");
    assert_eq!(bytes.len(), 32);
    Fr::from_be_bytes_mod_order(&bytes)
}

pub fn round_constants() -> [[Fr; 3]; 64] {
    let mut rc = [[Fr::from(0u64); 3]; 64];
    for r in 0..64 {
        for c in 0..3 {
            rc[r][c] = fr_from_be_hex(RC_BN254_T3[r][c]);
        }
    }
    rc
}

#[inline]
fn sbox_native(x: Fr) -> Fr {
    let x2 = x * x;
    let x4 = x2 * x2;
    x4 * x
}

#[inline]
fn external_matmul_native(s: &mut [Fr; 3]) {
    let sum = s[0] + s[1] + s[2];
    s[0] += sum;
    s[1] += sum;
    s[2] += sum;
}

#[inline]
fn internal_matmul_native(s: &mut [Fr; 3]) {
    // Internal matrix for BN254 t=3: diag_m_1 = [1, 1, 2] -> [[2,1,1],[1,2,1],[1,1,3]]
    let sum = s[0] + s[1] + s[2];
    s[0] += sum;
    s[1] += sum;
    s[2] = s[2] + s[2] + sum;
}

/// Exact native match for `soroban_poseidon::poseidon2_hash::<3, Bn254Fr>` on 2 inputs.
pub fn poseidon2_t3_hash_2(a: Fr, b: Fr) -> Fr {
    let rc = round_constants();
    let mut s = [a, b, Fr::from(POSEIDON2_IV_LEN_2)];

    // Initial linear layer (Soroban host `poseidon2.rs` L34)
    external_matmul_native(&mut s);

    let half_f = POSEIDON2_ROUNDS_F / 2;
    // Beginning full rounds (0..4)
    for r in 0..half_f {
        for i in 0..3 {
            s[i] = sbox_native(s[i] + rc[r][i]);
        }
        external_matmul_native(&mut s);
    }

    // Partial rounds (4..60)
    let p_end = half_f + POSEIDON2_ROUNDS_P;
    for r in half_f..p_end {
        s[0] = sbox_native(s[0] + rc[r][0]);
        internal_matmul_native(&mut s);
    }

    // Ending full rounds (60..64)
    for r in p_end..(POSEIDON2_ROUNDS_F + POSEIDON2_ROUNDS_P) {
        for i in 0..3 {
            s[i] = sbox_native(s[i] + rc[r][i]);
        }
        external_matmul_native(&mut s);
    }

    s[0]
}

pub fn fr_to_be_bytes(f: Fr) -> [u8; 32] {
    let be = f.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    out[32 - be.len()..].copy_from_slice(&be);
    out
}

pub fn fr_from_be_bytes_strict(bytes: &[u8; 32]) -> Result<Fr, &'static str> {
    // Reject non-canonical values >= r_BN254
    let f = Fr::from_be_bytes_mod_order(bytes);
    if fr_to_be_bytes(f) != *bytes {
        return Err("non-canonical BN254 Fr scalar");
    }
    Ok(f)
}

#[inline]
fn sbox_r1cs(x: &FpVar<Fr>) -> Result<FpVar<Fr>, SynthesisError> {
    let x2 = x.square()?;
    let x4 = x2.square()?;
    Ok(&x4 * x)
}

#[inline]
fn external_matmul_r1cs(s: &mut [FpVar<Fr>; 3]) -> Result<(), SynthesisError> {
    let sum = &s[0] + &s[1] + &s[2];
    s[0] = &s[0] + &sum;
    s[1] = &s[1] + &sum;
    s[2] = &s[2] + &sum;
    Ok(())
}

#[inline]
fn internal_matmul_r1cs(s: &mut [FpVar<Fr>; 3]) -> Result<(), SynthesisError> {
    let sum = &s[0] + &s[1] + &s[2];
    s[0] = &s[0] + &sum;
    s[1] = &s[1] + &sum;
    let s2_dbl = s[2].double()?;
    s[2] = &s2_dbl + &sum;
    Ok(())
}

/// R1CS gadget matching `poseidon2_t3_hash_2` and `soroban_poseidon::Poseidon2Sponge::<3, Bn254Fr>` identically.
pub fn poseidon2_t3_hash_2_r1cs(
    a: &FpVar<Fr>,
    b: &FpVar<Fr>,
) -> Result<FpVar<Fr>, SynthesisError> {
    let rc = round_constants();
    let cs = a.cs().or(b.cs());
    let iv = FpVar::<Fr>::new_constant(cs, Fr::from(POSEIDON2_IV_LEN_2))?;

    let mut s = [a.clone(), b.clone(), iv];
    external_matmul_r1cs(&mut s)?;

    let half_f = POSEIDON2_ROUNDS_F / 2;
    for r in 0..half_f {
        for i in 0..3 {
            let shifted = &s[i] + rc[r][i];
            s[i] = sbox_r1cs(&shifted)?;
        }
        external_matmul_r1cs(&mut s)?;
    }

    let p_end = half_f + POSEIDON2_ROUNDS_P;
    for r in half_f..p_end {
        let shifted = &s[0] + rc[r][0];
        s[0] = sbox_r1cs(&shifted)?;
        internal_matmul_r1cs(&mut s)?;
    }

    for r in p_end..(POSEIDON2_ROUNDS_F + POSEIDON2_ROUNDS_P) {
        for i in 0..3 {
            let shifted = &s[i] + rc[r][i];
            s[i] = sbox_r1cs(&shifted)?;
        }
        external_matmul_r1cs(&mut s)?;
    }

    Ok(s[0].clone())
}
