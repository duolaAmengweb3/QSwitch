#![no_std]

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype,
    crypto::bn254::{Bn254Fr, Bn254G1Affine, Bn254G2Affine},
    vec, BytesN, Env, Vec, U256,
};

/// Minimal BN254 Groth16 verifier with zero `ark-*` dependencies.
/// All heavy arithmetic runs natively in Protocol 25/26 Soroban host functions.
///
/// Serialization convention (matching `soroban-env-host 30.0.1`):
/// - `Fr`  (32 B): canonical big-endian `< r_BN254`
/// - `G1`  (64 B): `x_be (32 B) || y_be (32 B)`
/// - `G2` (128 B): `x.c1_be (32 B) || x.c0_be (32 B) || y.c1_be (32 B) || y.c0_be (32 B)`
/// - `neg_beta_g2`, `neg_gamma_g2`, `neg_delta_g2` are pre-negated off-chain.

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum VerifierError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    InvalidVk = 3,
    PublicInputLengthMismatch = 4,
    InvalidPoint = 5,
    InvalidScalar = 6,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Groth16Proof {
    pub a: BytesN<64>,
    pub b: BytesN<128>,
    pub c: BytesN<64>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerificationKey {
    pub alpha_g1: BytesN<64>,
    pub neg_beta_g2: BytesN<128>,
    pub neg_gamma_g2: BytesN<128>,
    pub neg_delta_g2: BytesN<128>,
    pub ic: Vec<BytesN<64>>,
}

#[contracttype]
pub enum DataKey {
    Vk,
}

fn bn254_fr_modulus(env: &Env) -> U256 {
    U256::from_be_bytes(
        env,
        &soroban_sdk::bytesn!(
            env,
            0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001
        )
        .into(),
    )
}

#[contract]
pub struct Groth16Verifier;

#[contractimpl]
impl Groth16Verifier {
    pub fn __constructor(env: Env, vk: VerificationKey) -> Result<(), VerifierError> {
        if vk.ic.len() < 2 {
            return Err(VerifierError::InvalidVk);
        }
        let bn254 = env.crypto().bn254();
        let alpha = Bn254G1Affine::from_bytes(vk.alpha_g1.clone());
        if !bn254.g1_is_on_curve(&alpha) {
            return Err(VerifierError::InvalidVk);
        }
        for pt in vk.ic.iter() {
            let p = Bn254G1Affine::from_bytes(pt);
            if !bn254.g1_is_on_curve(&p) {
                return Err(VerifierError::InvalidVk);
            }
        }
        env.storage().instance().set(&DataKey::Vk, &vk);
        Ok(())
    }

    pub fn get_vk(env: Env) -> Result<VerificationKey, VerifierError> {
        env.storage()
            .instance()
            .get(&DataKey::Vk)
            .ok_or(VerifierError::NotInitialized)
    }

    /// Verifies `e(A, B) * e(alpha, -beta) * e(vk_x, -gamma) * e(C, -delta) == 1`.
    pub fn verify(
        env: Env,
        proof: Groth16Proof,
        pub_inputs: Vec<BytesN<32>>,
    ) -> Result<bool, VerifierError> {
        let vk: VerificationKey = env
            .storage()
            .instance()
            .get(&DataKey::Vk)
            .ok_or(VerifierError::NotInitialized)?;

        if pub_inputs.len() + 1 != vk.ic.len() {
            return Err(VerifierError::PublicInputLengthMismatch);
        }

        let bn254 = env.crypto().bn254();
        let modulus = bn254_fr_modulus(&env);

        let a = Bn254G1Affine::from_bytes(proof.a);
        let c = Bn254G1Affine::from_bytes(proof.c);
        if !bn254.g1_is_on_curve(&a) || !bn254.g1_is_on_curve(&c) {
            return Err(VerifierError::InvalidPoint);
        }
        let b = Bn254G2Affine::from_bytes(proof.b);

        let mut points: Vec<Bn254G1Affine> = vec![&env];
        let mut scalars: Vec<Bn254Fr> = vec![&env];
        for i in 0..pub_inputs.len() {
            let raw = pub_inputs.get_unchecked(i);
            let u = U256::from_be_bytes(&env, &raw.clone().into());
            if u >= modulus {
                return Err(VerifierError::InvalidScalar);
            }
            points.push_back(Bn254G1Affine::from_bytes(vk.ic.get_unchecked(i + 1)));
            scalars.push_back(Bn254Fr::from_bytes(raw));
        }

        let ic0 = Bn254G1Affine::from_bytes(vk.ic.get_unchecked(0));
        let acc = bn254.g1_msm(points, scalars);
        let vk_x = bn254.g1_add(&ic0, &acc);

        let vp1 = vec![
            &env,
            a,
            Bn254G1Affine::from_bytes(vk.alpha_g1),
            vk_x,
            c,
        ];
        let vp2 = vec![
            &env,
            b,
            Bn254G2Affine::from_bytes(vk.neg_beta_g2),
            Bn254G2Affine::from_bytes(vk.neg_gamma_g2),
            Bn254G2Affine::from_bytes(vk.neg_delta_g2),
        ];

        Ok(bn254.pairing_check(vp1, vp2))
    }
}
