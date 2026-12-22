pub mod circuit;
pub mod poseidon2;
pub mod poseidon2_constants;

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use ark_bn254::{Bn254, Fr};
    use ark_ec::pairing::Pairing;
    use ark_ec::CurveGroup;
    use ark_ff::{One, PrimeField};
    use ark_groth16::Groth16;
    use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystem};
    use ark_snark::SNARK;
    use rand::rngs::StdRng;
    use rand::SeedableRng;
    use soroban_sdk::{crypto::bn254::Bn254Fr, Env, U256};

    use crate::circuit::{
        bind_hash_fr, groth16_prove, groth16_setup, pq_pk_commitment_fr, proof_to_soroban_json,
        seed_commitment_fr, vault_domain_fr, vk_to_soroban_json, Stage3RecoveryCircuit,
    };
    use crate::poseidon2::{fr_to_be_bytes, poseidon2_t3_hash_2};

    fn soroban_poseidon2_t3(env: &Env, a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
        let ua = U256::from_be_bytes(env, &soroban_sdk::Bytes::from_array(env, a));
        let ub = U256::from_be_bytes(env, &soroban_sdk::Bytes::from_array(env, b));
        let inputs = soroban_sdk::vec![env, ua, ub];
        let out = soroban_poseidon::poseidon2_hash::<3, Bn254Fr>(env, &inputs);
        let be = out.to_be_bytes();
        let mut res = [0u8; 32];
        be.copy_into_slice(&mut res);
        res
    }

    #[test]
    fn gate_a_poseidon2_t3_exact_parity_with_soroban_host() {
        let env = Env::default();
        let pairs: std::vec::Vec<(Fr, Fr)> = std::vec![
            (Fr::from(0u64), Fr::from(0u64)),
            (Fr::from(1u64), Fr::from(2u64)),
            (Fr::from(42u64), Fr::from(crate::circuit::DOMAIN_SEED)),
            (Fr::from(999999999u64), vault_domain_fr(0)),
            (
                Fr::from_be_bytes_mod_order(&[0xab; 32]),
                Fr::from_be_bytes_mod_order(&[0xcd; 32]),
            ),
            (
                seed_commitment_fr(Fr::from(12345u64)),
                bind_hash_fr(Fr::from(67890u64), Fr::from(11111u64)),
            ),
        ];

        for (i, (a, b)) in pairs.iter().enumerate() {
            let a_be = fr_to_be_bytes(*a);
            let b_be = fr_to_be_bytes(*b);
            let native = fr_to_be_bytes(poseidon2_t3_hash_2(*a, *b));
            let host = soroban_poseidon2_t3(&env, &a_be, &b_be);
            assert_eq!(
                native, host,
                "Poseidon2 t=3 mismatch on vector {i}: native={}, host={}",
                hex::encode(native),
                hex::encode(host)
            );
        }
        println!("GATE A Poseidon2 parity: {}/{} vectors IDENTICAL byte-for-byte!", pairs.len(), pairs.len());
    }

    #[test]
    fn gate_a_stage3_circuit_constraints_and_prover_timing() {
        let mut rng = StdRng::seed_from_u64(0x5153_5749_5443_4831);
        let seed = Fr::from_be_bytes_mod_order(b"qswitch-master-seed-demo-vector!");
        let salt = Fr::from(0xdead_beef_cafe_babe_u64);
        let pk_hash = pq_pk_commitment_fr(&[0x42u8; 1952]);
        let circuit = Stage3RecoveryCircuit::new(seed, salt, 2, pk_hash);

        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.clone().generate_constraints(cs.clone()).unwrap();
        assert!(cs.is_satisfied().unwrap(), "R1CS constraints not satisfied!");
        let n_constraints = cs.num_constraints();
        let n_pub = cs.num_instance_variables() - 1;
        println!("Stage3RecoveryCircuit: {n_constraints} constraints, {n_pub} public inputs");

        let t0 = Instant::now();
        let (pk, vk) = groth16_setup(&mut rng);
        let setup_ms = t0.elapsed().as_millis();

        let t1 = Instant::now();
        let proof = groth16_prove(&pk, circuit.clone(), &mut rng);
        let prove_ms = t1.elapsed().as_millis();

        let pub_inputs = std::vec![
            circuit.seed_commitment,
            circuit.nullifier,
            circuit.new_pk_hash,
            circuit.bind_hash,
            circuit.vault_domain,
        ];
        let pvk = ark_groth16::prepare_verifying_key(&vk);
        let ok = Groth16::<Bn254>::verify_with_processed_vk(&pvk, &pub_inputs, &proof).unwrap();
        assert!(ok, "ark-groth16 verification failed");

        // Double-check Soroban pairing equation with pre-negated G2:
        let mut vk_x = vk.gamma_abc_g1[0];
        for (ic, inp) in vk.gamma_abc_g1[1..].iter().zip(pub_inputs.iter()) {
            vk_x = (vk_x + (*ic * *inp)).into_affine();
        }
        let check = Bn254::multi_pairing(
            [proof.a, vk.alpha_g1, vk_x, proof.c],
            [proof.b, -vk.beta_g2, -vk.gamma_g2, -vk.delta_g2],
        );
        assert!(check.0.is_one(), "pre-negated 4-pair equation failed");

        // Emit serialized sample JSONs for cross-checking groth16_verifier
        let _vk_json = vk_to_soroban_json(&vk);
        let _pf_json = proof_to_soroban_json(&proof);
        assert_eq!(_vk_json.ic.len(), 6);
        println!("GATE A Groth16: setup={setup_ms}ms, prove={prove_ms}ms, constraints={n_constraints}, pub_inputs={n_pub}");
    }
}
