use ark_bn254::{Bn254, Fr, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_ff::PrimeField;
use ark_groth16::{Groth16, Proof, ProvingKey, VerifyingKey};
use ark_r1cs_std::{
    alloc::AllocVar,
    eq::EqGadget,
    fields::fp::FpVar,
};
use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::poseidon2::{fr_to_be_bytes, poseidon2_t3_hash_2, poseidon2_t3_hash_2_r1cs};

/// Domain separator for `seed_commitment = Poseidon2_t3(seed, DOMAIN_SEED)`.
/// ASCII "QSWITCH_SEED" in big-endian u128.
pub const DOMAIN_SEED: u128 = 0x5153_5749_5443_485f_5345_4544;

/// Compute canonical BN254 `Fr` from vault_id for per-vault nullifier domain separation.
pub fn vault_domain_fr(vault_id: u64) -> Fr {
    let mut hasher = Sha256::new();
    hasher.update(b"QSWITCH-NULL-V1");
    hasher.update(vault_id.to_be_bytes());
    let digest = hasher.finalize();
    Fr::from_be_bytes_mod_order(&digest)
}

/// Compute `pq_pk_commitment = Poseidon2_t3(hi128(sha256(pk)), lo128(sha256(pk)))`.
/// Matches `qswitch_vault_v1::compute_pq_commitment` byte-for-byte.
pub fn pq_pk_commitment_fr(pk_mldsa65: &[u8]) -> Fr {
    assert_eq!(pk_mldsa65.len(), 1952, "ML-DSA-65 public key must be 1952 bytes");
    let mut hasher = Sha256::new();
    hasher.update(pk_mldsa65);
    let digest = hasher.finalize();
    let mut hi_bytes = [0u8; 16];
    let mut lo_bytes = [0u8; 16];
    hi_bytes.copy_from_slice(&digest[0..16]);
    lo_bytes.copy_from_slice(&digest[16..32]);
    let hi = u128::from_be_bytes(hi_bytes);
    let lo = u128::from_be_bytes(lo_bytes);
    poseidon2_t3_hash_2(Fr::from(hi), Fr::from(lo))
}

pub fn seed_commitment_fr(seed: Fr) -> Fr {
    poseidon2_t3_hash_2(seed, Fr::from(DOMAIN_SEED))
}

pub fn nullifier_fr(seed: Fr, vault_id: u64) -> Fr {
    poseidon2_t3_hash_2(seed, vault_domain_fr(vault_id))
}

pub fn bind_hash_fr(new_pk_hash: Fr, salt: Fr) -> Fr {
    poseidon2_t3_hash_2(new_pk_hash, salt)
}

/// SDF Stage-3 Post-Quantum Recovery Circuit (BN254 Groth16).
///
/// Proves knowledge of master `seed` and commit-reveal `salt` such that:
/// 1. `seed_commitment == Poseidon2_t3(seed, DOMAIN_SEED)`
/// 2. `nullifier       == Poseidon2_t3(seed, vault_domain_fr)`
/// 3. `bind_hash       == Poseidon2_t3(new_pk_hash, salt)`
///
/// Public inputs (exact order matching `groth16_verifier` `IC[1..5]`):
///   `[seed_commitment, nullifier, new_pk_hash, bind_hash]`
#[derive(Clone)]
pub struct Stage3RecoveryCircuit {
    // Public inputs
    pub seed_commitment: Fr,
    pub nullifier: Fr,
    pub new_pk_hash: Fr,
    pub bind_hash: Fr,
    // Fixed public constant domain per vault (baked into witness check; derived via vault_id in contract)
    pub vault_domain: Fr,
    // Private witnesses
    pub seed: Option<Fr>,
    pub salt: Option<Fr>,
}

impl Stage3RecoveryCircuit {
    pub fn new(seed: Fr, salt: Fr, vault_id: u64, new_pk_hash: Fr) -> Self {
        let vault_domain = vault_domain_fr(vault_id);
        Self {
            seed_commitment: seed_commitment_fr(seed),
            nullifier: poseidon2_t3_hash_2(seed, vault_domain),
            new_pk_hash,
            bind_hash: bind_hash_fr(new_pk_hash, salt),
            vault_domain,
            seed: Some(seed),
            salt: Some(salt),
        }
    }

    pub fn dummy() -> Self {
        Self::new(Fr::from(1u64), Fr::from(2u64), 0, Fr::from(3u64))
    }
}

impl ConstraintSynthesizer<Fr> for Stage3RecoveryCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        // NOTE: Public inputs allocated in EXACT positional order:
        // [0] seed_commitment, [1] nullifier, [2] new_pk_hash, [3] bind_hash, [4] vault_domain
        let pub_seed_commit = FpVar::new_input(cs.clone(), || Ok(self.seed_commitment))?;
        let pub_nullifier = FpVar::new_input(cs.clone(), || Ok(self.nullifier))?;
        let pub_new_pk_hash = FpVar::new_input(cs.clone(), || Ok(self.new_pk_hash))?;
        let pub_bind_hash = FpVar::new_input(cs.clone(), || Ok(self.bind_hash))?;
        let pub_vault_domain = FpVar::new_input(cs.clone(), || Ok(self.vault_domain))?;

        let wit_seed = FpVar::new_witness(cs.clone(), || {
            self.seed.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let wit_salt = FpVar::new_witness(cs.clone(), || {
            self.salt.ok_or(SynthesisError::AssignmentMissing)
        })?;

        let domain_seed_var = FpVar::new_constant(cs, Fr::from(DOMAIN_SEED))?;

        let computed_seed_commit = poseidon2_t3_hash_2_r1cs(&wit_seed, &domain_seed_var)?;
        computed_seed_commit.enforce_equal(&pub_seed_commit)?;

        let computed_nullifier = poseidon2_t3_hash_2_r1cs(&wit_seed, &pub_vault_domain)?;
        computed_nullifier.enforce_equal(&pub_nullifier)?;

        let computed_bind_hash = poseidon2_t3_hash_2_r1cs(&pub_new_pk_hash, &wit_salt)?;
        computed_bind_hash.enforce_equal(&pub_bind_hash)?;

        Ok(())
    }
}

// =========================================================================
// Soroban Host BN254 Serialization (verified in soroban-env-host 30.0.1)
//   - Fr  (32 B): big-endian
//   - G1  (64 B): x_be(32) || y_be(32)
//   - G2 (128 B): x.c1_be(32) || x.c0_be(32) || y.c1_be(32) || y.c0_be(32)
// =========================================================================

pub fn fq_to_be_32(x: ark_bn254::Fq) -> [u8; 32] {
    let mut le = Vec::new();
    x.serialize_uncompressed(&mut le).expect("fq serialize");
    assert_eq!(le.len(), 32);
    le.reverse();
    let mut out = [0u8; 32];
    out.copy_from_slice(&le);
    out
}

pub fn g1_to_soroban_bytes(p: &G1Affine) -> [u8; 64] {
    if p.is_zero() {
        return [0u8; 64];
    }
    let mut out = [0u8; 64];
    out[0..32].copy_from_slice(&fq_to_be_32(p.x));
    out[32..64].copy_from_slice(&fq_to_be_32(p.y));
    out
}

pub fn g2_to_soroban_bytes(p: &G2Affine) -> [u8; 128] {
    if p.is_zero() {
        return [0u8; 128];
    }
    let mut out = [0u8; 128];
    // Soroban reverses the entire 64B Fp2 chunk before arkworks LE deserialize (c0_le || c1_le),
    // so BE layout is c1_be || c0_be.
    out[0..32].copy_from_slice(&fq_to_be_32(p.x.c1));
    out[32..64].copy_from_slice(&fq_to_be_32(p.x.c0));
    out[64..96].copy_from_slice(&fq_to_be_32(p.y.c1));
    out[96..128].copy_from_slice(&fq_to_be_32(p.y.c0));
    out
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SorobanVkJson {
    pub alpha_g1: String,
    pub neg_beta_g2: String,
    pub neg_gamma_g2: String,
    pub neg_delta_g2: String,
    pub ic: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SorobanProofJson {
    pub a: String,
    pub b: String,
    pub c: String,
}

pub fn vk_to_soroban_json(vk: &VerifyingKey<Bn254>) -> SorobanVkJson {
    SorobanVkJson {
        alpha_g1: hex::encode(g1_to_soroban_bytes(&vk.alpha_g1)),
        neg_beta_g2: hex::encode(g2_to_soroban_bytes(&(-vk.beta_g2))),
        neg_gamma_g2: hex::encode(g2_to_soroban_bytes(&(-vk.gamma_g2))),
        neg_delta_g2: hex::encode(g2_to_soroban_bytes(&(-vk.delta_g2))),
        ic: vk
            .gamma_abc_g1
            .iter()
            .map(|p| hex::encode(g1_to_soroban_bytes(p)))
            .collect(),
    }
}

pub fn proof_to_soroban_json(proof: &Proof<Bn254>) -> SorobanProofJson {
    SorobanProofJson {
        a: hex::encode(g1_to_soroban_bytes(&proof.a)),
        b: hex::encode(g2_to_soroban_bytes(&proof.b)),
        c: hex::encode(g1_to_soroban_bytes(&proof.c)),
    }
}

pub fn public_inputs_be_hex(c: &Stage3RecoveryCircuit) -> Vec<String> {
    vec![
        hex::encode(fr_to_be_bytes(c.seed_commitment)),
        hex::encode(fr_to_be_bytes(c.nullifier)),
        hex::encode(fr_to_be_bytes(c.new_pk_hash)),
        hex::encode(fr_to_be_bytes(c.bind_hash)),
        hex::encode(fr_to_be_bytes(c.vault_domain)),
    ]
}

pub fn save_pk_vk(pk: &ProvingKey<Bn254>, vk: &VerifyingKey<Bn254>, pk_path: &str, vk_bin_path: &str, vk_json_path: &str) {
    let mut pk_bytes = Vec::new();
    pk.serialize_compressed(&mut pk_bytes).expect("pk serialize");
    std::fs::write(pk_path, pk_bytes).expect("write pk");

    let mut vk_bytes = Vec::new();
    vk.serialize_compressed(&mut vk_bytes).expect("vk serialize");
    std::fs::write(vk_bin_path, vk_bytes).expect("write vk bin");

    let vk_json = vk_to_soroban_json(vk);
    std::fs::write(vk_json_path, serde_json::to_string_pretty(&vk_json).unwrap()).expect("write vk json");
}

pub fn load_pk(pk_path: &str) -> ProvingKey<Bn254> {
    let bytes = std::fs::read(pk_path).expect("read pk");
    ProvingKey::<Bn254>::deserialize_compressed(&bytes[..]).expect("pk deserialize")
}

pub fn groth16_setup<R: rand::RngCore + rand::CryptoRng>(
    rng: &mut R,
) -> (ProvingKey<Bn254>, VerifyingKey<Bn254>) {
    use ark_snark::SNARK;
    Groth16::<Bn254>::circuit_specific_setup(Stage3RecoveryCircuit::dummy(), rng)
        .expect("groth16 setup")
}

pub fn groth16_prove<R: rand::RngCore + rand::CryptoRng>(
    pk: &ProvingKey<Bn254>,
    circuit: Stage3RecoveryCircuit,
    rng: &mut R,
) -> Proof<Bn254> {
    use ark_snark::SNARK;
    Groth16::<Bn254>::prove(pk, circuit, rng).expect("groth16 prove")
}
