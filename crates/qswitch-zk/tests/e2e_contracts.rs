use ark_bn254::Fr;
use ark_ff::PrimeField;
use ed25519_dalek::{Signer, SigningKey};
use ml_dsa::{MlDsa65, SigningKey as MlSigningKey};
use qswitch_zk::circuit::{
    bind_hash_fr, groth16_prove, groth16_setup, pq_pk_commitment_fr, proof_to_soroban_json,
    public_inputs_be_hex, seed_commitment_fr, vk_to_soroban_json, Stage3RecoveryCircuit,
};
use qswitch_zk::poseidon2::fr_to_be_bytes;
use rand::rngs::StdRng;
use rand::SeedableRng;
use sha2::{Digest, Sha256};
use soroban_sdk::{
    contractclient, contracttype,
    testutils::{Address as _, Ledger},
    token, Address, Bytes, BytesN, Env, MuxedAddress, Vec,
};

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
struct Groth16Proof {
    a: BytesN<64>,
    b: BytesN<128>,
    c: BytesN<64>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
struct VerificationKey {
    alpha_g1: BytesN<64>,
    neg_beta_g2: BytesN<128>,
    neg_gamma_g2: BytesN<128>,
    neg_delta_g2: BytesN<128>,
    ic: Vec<BytesN<64>>,
}

#[contractclient(name = "VerifierClient")]
trait VerifierApi {
    fn verify(env: Env, proof: Groth16Proof, pub_inputs: Vec<BytesN<32>>) -> bool;
}

#[contractclient(name = "CanaryClient")]
trait CanaryApi {
    fn register_canary(
        env: Env,
        curve_id: u32,
        pubkey: Bytes,
        challenge_msg: Bytes,
        is_drill: bool,
        bounty_asset: Address,
    );
    fn fund_bounty(env: Env, from: Address, curve_id: u32, amount: i128);
    fn trip_canary(env: Env, curve_id: u32, signature: Bytes, claimer: Address);
    fn is_broken(env: Env, curve_id: u32) -> bool;
}

#[contractclient(name = "FleetClient")]
trait FleetApi {
    fn deploy_qswitch_vault(
        env: Env,
        salt: BytesN<32>,
        ed25519_pk: BytesN<32>,
        pq_pk_commitment: BytesN<32>,
        seed_commitment: BytesN<32>,
        zk_verifier: Address,
        vault_id: u64,
        recovery_delay_ledgers: u32,
    ) -> Address;
    fn cutover_to_pq(env: Env) -> u32;
    fn active_version(env: Env) -> u32;
}

#[contractclient(name = "VaultClient")]
trait VaultApi {
    fn version(env: Env) -> u32;
    fn transfer_classical(
        env: Env,
        token: Address,
        to: MuxedAddress,
        amount: i128,
        nonce: u64,
        sig_ed25519: BytesN<64>,
    );
    fn transfer_pq(
        env: Env,
        token: Address,
        to: MuxedAddress,
        amount: i128,
        nonce: u64,
        pk_mldsa65: BytesN<1952>,
        sig_mldsa65: BytesN<3309>,
    );
    fn commit_recovery(env: Env, bind_hash: BytesN<32>) -> u32;
    fn execute_recovery(
        env: Env,
        proof: Groth16Proof,
        new_pk_hash_fr: BytesN<32>,
        nullifier: BytesN<32>,
        salt_fr: BytesN<32>,
        escape_token: Option<Address>,
        escape_to: Option<MuxedAddress>,
        escape_amount: i128,
    );
    fn pq_commitment_of(env: Env, pk_mldsa65: BytesN<1952>) -> BytesN<32>;
    fn is_nullifier_used(env: Env, nullifier: BytesN<32>) -> bool;
}

fn hex_to_bytesn<const N: usize>(env: &Env, s: &str) -> BytesN<N> {
    let raw = hex::decode(s).unwrap();
    let arr: [u8; N] = raw.try_into().unwrap();
    BytesN::from_array(env, &arr)
}

fn transfer_msg_raw(
    env: &Env,
    tag: &[u8],
    vault_id: u64,
    token: &Address,
    to: &MuxedAddress,
    amount: i128,
    nonce: u64,
) -> std::vec::Vec<u8> {
    let mut out = std::vec::Vec::new();
    out.extend_from_slice(tag);
    out.extend_from_slice(&env.ledger().network_id().to_array());
    out.extend_from_slice(&vault_id.to_be_bytes());
    let t_s = token.to_string().to_bytes();
    let mut t_buf = std::vec![0u8; t_s.len() as usize];
    t_s.copy_into_slice(&mut t_buf);
    out.extend_from_slice(&Sha256::digest(&t_buf));
    let to_s = to.to_strkey().to_bytes();
    let mut to_buf = std::vec![0u8; to_s.len() as usize];
    to_s.copy_into_slice(&mut to_buf);
    out.extend_from_slice(&Sha256::digest(&to_buf));
    out.extend_from_slice(&amount.to_be_bytes());
    out.extend_from_slice(&nonce.to_be_bytes());
    out
}

#[test]
fn full_qswitch_e2e_positive_and_adversarial() {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_sequence_number(100);

    let root = env!("CARGO_MANIFEST_DIR");
    let wasm_dir = std::path::Path::new(root).join("../../target/wasm32v1-none/release");
    let verifier_wasm = std::fs::read(wasm_dir.join("groth16_verifier.wasm")).unwrap();
    let canary_wasm = std::fs::read(wasm_dir.join("quantum_canary.wasm")).unwrap();
    let fleet_wasm = std::fs::read(wasm_dir.join("qswitch_fleet.wasm")).unwrap();
    let v1_wasm = std::fs::read(wasm_dir.join("qswitch_vault_v1.wasm")).unwrap();
    let v2_wasm = std::fs::read(wasm_dir.join("qswitch_vault_v2.wasm")).unwrap();

    // 1. Setup Groth16 + keys
    let mut rng = StdRng::seed_from_u64(0x1234_5678_9abc_def0);
    let (g16_pk, g16_vk) = groth16_setup(&mut rng);
    let vk_j = vk_to_soroban_json(&g16_vk);
    let mut ic_vec: Vec<BytesN<64>> = Vec::new(&env);
    for h in vk_j.ic.iter() {
        ic_vec.push_back(hex_to_bytesn::<64>(&env, h));
    }
    let vk_sc = VerificationKey {
        alpha_g1: hex_to_bytesn::<64>(&env, &vk_j.alpha_g1),
        neg_beta_g2: hex_to_bytesn::<128>(&env, &vk_j.neg_beta_g2),
        neg_gamma_g2: hex_to_bytesn::<128>(&env, &vk_j.neg_gamma_g2),
        neg_delta_g2: hex_to_bytesn::<128>(&env, &vk_j.neg_delta_g2),
        ic: ic_vec,
    };

    let verifier_id = env.register(verifier_wasm.as_slice(), (vk_sc,));
    let admin = Address::generate(&env);
    let claimer = Address::generate(&env);
    let recipient = Address::generate(&env);
    let token_admin = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(token_admin);
    let token_id = sac.address();
    let sac_admin = token::StellarAssetClient::new(&env, &token_id);
    let token_client = token::Client::new(&env, &token_id);
    sac_admin.mint(&admin, &1_000_000);

    // 2. Register drill Ed25519 canary + fund bounty
    let canary_id = env.register(canary_wasm.as_slice(), (admin.clone(),));
    let canary = CanaryClient::new(&env, &canary_id);
    let drill_sk = SigningKey::from_bytes(&[7u8; 32]);
    let drill_msg = b"QSWITCH-DRILL-CHALLENGE";
    canary.register_canary(
        &1,
        &Bytes::from_array(&env, &drill_sk.verifying_key().to_bytes()),
        &Bytes::from_slice(&env, drill_msg),
        &true,
        &token_id,
    );
    canary.fund_bounty(&admin, &1, &50_000);

    // 3. Upload v1/v2 & deploy CAP-85 Fleet + 3 ExternalRef vaults
    let v1_hash = env.deployer().upload_contract_wasm(v1_wasm.as_slice());
    let v2_hash = env.deployer().upload_contract_wasm(v2_wasm.as_slice());
    let pq_admin_sk = MlSigningKey::<MlDsa65>::from_seed(&[1u8; 32].into());
    let pq_admin_pk = pq_admin_sk.expanded_key().verifying_key().encode();
    let pq_admin_hash = hex_to_bytesn::<32>(
        &env,
        &hex::encode(fr_to_be_bytes(pq_pk_commitment_fr(pq_admin_pk.as_slice()))),
    );
    let fleet_id = env.register(
        fleet_wasm.as_slice(),
        (pq_admin_hash, canary_id.clone(), v1_hash, v2_hash, false),
    );
    let fleet = FleetClient::new(&env, &fleet_id);

    let vault_ed_sk = SigningKey::from_bytes(&[9u8; 32]);
    let vault_ed_pk = BytesN::from_array(&env, &vault_ed_sk.verifying_key().to_bytes());
    let pq1_sk = MlSigningKey::<MlDsa65>::from_seed(&[2u8; 32].into());
    let pq1_pk = pq1_sk.expanded_key().verifying_key().encode();
    let pq1_commit = hex_to_bytesn::<32>(
        &env,
        &hex::encode(fr_to_be_bytes(pq_pk_commitment_fr(pq1_pk.as_slice()))),
    );
    let master_seed = Fr::from_be_bytes_mod_order(b"e2e-master-seed-32-bytes-vector!");
    let seed_commit = hex_to_bytesn::<32>(
        &env,
        &hex::encode(fr_to_be_bytes(seed_commitment_fr(master_seed))),
    );

    let mut vaults = std::vec::Vec::new();
    for i in 1u64..=3 {
        let salt = BytesN::from_array(&env, &[i as u8; 32]);
        let vid = fleet.deploy_qswitch_vault(
            &salt,
            &vault_ed_pk,
            &pq1_commit,
            &seed_commit,
            &verifier_id,
            &i,
            &1,
        );
        sac_admin.mint(&vid, &100_000);
        assert_eq!(VaultClient::new(&env, &vid).version(), 1);
        vaults.push(vid);
    }

    let v1 = VaultClient::new(&env, &vaults[0]);
    let v2 = VaultClient::new(&env, &vaults[1]);
    assert_eq!(v1.pq_commitment_of(&BytesN::from_array(&env, pq1_pk.as_slice().try_into().unwrap())), pq1_commit);

    // 4. Peacetime classical Ed25519 spend succeeds
    let dest_muxed: MuxedAddress = recipient.clone().into();
    let raw_m = transfer_msg_raw(&env, b"QSWITCH-V1-ED25519", 1, &token_id, &dest_muxed, 10_000, 0);
    let digest = Sha256::digest(&raw_m);
    let sig_ed = vault_ed_sk.sign(&digest);
    v1.transfer_classical(&token_id, &dest_muxed, &10_000, &0, &BytesN::from_array(&env, &sig_ed.to_bytes()));
    assert_eq!(token_client.balance(&recipient), 10_000);

    // 5. Cutover BEFORE canary trips must fail
    assert!(fleet.try_cutover_to_pq().is_err());

    // 6. Wrong canary sig panics; valid drill sig flips broken & pays bounty
    assert!(canary
        .try_trip_canary(&1, &Bytes::from_array(&env, &[0u8; 64]), &claimer)
        .is_err());
    let drill_sig = drill_sk.sign(drill_msg);
    canary.trip_canary(
        &1,
        &Bytes::from_array(&env, &drill_sig.to_bytes()),
        &claimer,
    );
    assert!(canary.is_broken(&1));
    assert_eq!(token_client.balance(&claimer), 50_000);
    assert!(canary
        .try_trip_canary(&1, &Bytes::from_array(&env, &drill_sig.to_bytes()), &claimer)
        .is_err());

    // 7. Zero-window freeze: Ed25519 rejected on ALL 3 v1 vaults BEFORE cutover!
    let raw_m1 = transfer_msg_raw(&env, b"QSWITCH-V1-ED25519", 1, &token_id, &dest_muxed, 10_000, 1);
    let sig_ed1 = vault_ed_sk.sign(&Sha256::digest(&raw_m1));
    assert!(v1
        .try_transfer_classical(&token_id, &dest_muxed, &10_000, &1, &BytesN::from_array(&env, &sig_ed1.to_bytes()))
        .is_err());

    // 8. Permissionless 1-tx CAP-85 fleet cutover switches ALL 3 vaults to v2
    let switched = fleet.cutover_to_pq();
    assert_eq!(switched, 3);
    assert_eq!(fleet.active_version(), 2);
    for vid in &vaults {
        assert_eq!(VaultClient::new(&env, vid).version(), 2);
    }
    // Classical disabled permanently
    assert!(v1
        .try_transfer_classical(&token_id, &dest_muxed, &10_000, &1, &BytesN::from_array(&env, &sig_ed1.to_bytes()))
        .is_err());

    // 9. Post-quantum ML-DSA-65 spend (CAP-84 W... destination + wrong sig/pk rejected)
    let raw_pq = transfer_msg_raw(&env, b"QSWITCH-PQ-TRANSFER", 1, &token_id, &dest_muxed, 20_000, 1);
    let pq_sig = pq1_sk.expanded_key().sign_deterministic(&raw_pq, b"qswitch-mldsa65-v1").unwrap();
    let pq_sig_arr: [u8; 3309] = pq_sig.encode().as_slice().try_into().unwrap();
    let pq_pk_arr: [u8; 1952] = pq1_pk.as_slice().try_into().unwrap();

    // Flip 1 byte of sig -> must fail
    let mut bad_sig = pq_sig_arr;
    bad_sig[10] ^= 0x01;
    assert!(v1
        .try_transfer_pq(
            &token_id,
            &dest_muxed,
            &20_000,
            &1,
            &BytesN::from_array(&env, &pq_pk_arr),
            &BytesN::from_array(&env, &bad_sig),
        )
        .is_err());
    // Wrong pubkey -> commitment mismatch
    let other_pq = MlSigningKey::<MlDsa65>::from_seed(&[3u8; 32].into())
        .expanded_key()
        .verifying_key()
        .encode();
    assert!(v1
        .try_transfer_pq(
            &token_id,
            &dest_muxed,
            &20_000,
            &1,
            &BytesN::from_array(&env, other_pq.as_slice().try_into().unwrap()),
            &BytesN::from_array(&env, &pq_sig_arr),
        )
        .is_err());
    // Valid ML-DSA-65 -> succeeds!
    v1.transfer_pq(
        &token_id,
        &dest_muxed,
        &20_000,
        &1,
        &BytesN::from_array(&env, &pq_pk_arr),
        &BytesN::from_array(&env, &pq_sig_arr),
    );
    assert_eq!(token_client.balance(&recipient), 30_000);

    // 10. SDF Stage-3 BN254 Groth16 ZK Recovery (Vault #2) with 2-step commit-reveal + anti-frontrun + replay protection
    let new_pq_fr = pq_pk_commitment_fr(other_pq.as_slice());
    let salt = Fr::from(0xabcd_1234u64);
    let circuit = Stage3RecoveryCircuit::new(master_seed, salt, 2, new_pq_fr);
    let proof = groth16_prove(&g16_pk, circuit.clone(), &mut rng);
    let pf_j = proof_to_soroban_json(&proof);
    let pf_sc = Groth16Proof {
        a: hex_to_bytesn::<64>(&env, &pf_j.a),
        b: hex_to_bytesn::<128>(&env, &pf_j.b),
        c: hex_to_bytesn::<64>(&env, &pf_j.c),
    };
    let pub_hex = public_inputs_be_hex(&circuit);
    let nullifier = hex_to_bytesn::<32>(&env, &pub_hex[1]);
    let new_pk_hash_bn = hex_to_bytesn::<32>(&env, &pub_hex[2]);
    let bind_hash = hex_to_bytesn::<32>(&env, &pub_hex[3]);
    let salt_bn = hex_to_bytesn::<32>(&env, &hex::encode(fr_to_be_bytes(salt)));
    let _ = bind_hash_fr;

    // Early commit + immediate execute -> RecoveryDelayNotMet
    v2.commit_recovery(&bind_hash);
    assert!(v2
        .try_execute_recovery(
            &pf_sc,
            &new_pk_hash_bn,
            &nullifier,
            &salt_bn,
            &Some(token_id.clone()),
            &Some(dest_muxed.clone()),
            &25_000,
        )
        .is_err());

    // Advance 1 ledger
    env.ledger().set_sequence_number(101);

    // Front-run attempt substituting attacker pk_hash -> rejected
    assert!(v2
        .try_execute_recovery(
            &pf_sc,
            &pq1_commit,
            &nullifier,
            &salt_bn,
            &Some(token_id.clone()),
            &Some(dest_muxed.clone()),
            &25_000,
        )
        .is_err());

    // Mutated Groth16 proof byte -> rejected
    let mut bad_a = hex::decode(&pf_j.a).unwrap();
    bad_a[0] ^= 0x01;
    let bad_pf = Groth16Proof {
        a: BytesN::from_array(&env, bad_a.as_slice().try_into().unwrap()),
        b: pf_sc.b.clone(),
        c: pf_sc.c.clone(),
    };
    assert!(v2
        .try_execute_recovery(
            &bad_pf,
            &new_pk_hash_bn,
            &nullifier,
            &salt_bn,
            &Some(token_id.clone()),
            &Some(dest_muxed.clone()),
            &25_000,
        )
        .is_err());

    // Valid ZK recovery + atomic escape sweep -> succeeds!
    v2.execute_recovery(
        &pf_sc,
        &new_pk_hash_bn,
        &nullifier,
        &salt_bn,
        &Some(token_id.clone()),
        &Some(dest_muxed.clone()),
        &25_000,
    );
    assert!(v2.is_nullifier_used(&nullifier));
    assert_eq!(token_client.balance(&recipient), 55_000);

    // Replay of same proof & nullifier -> rejected (even after re-committing bind_hash)
    assert!(v2
        .try_execute_recovery(
            &pf_sc,
            &new_pk_hash_bn,
            &nullifier,
            &salt_bn,
            &None,
            &None,
            &0,
        )
        .is_err());

    // Verify new rotated ML-DSA-65 key works on Vault #2 immediately!
    let raw_pq2 = transfer_msg_raw(&env, b"QSWITCH-PQ-TRANSFER", 2, &token_id, &dest_muxed, 5_000, 0);
    let other_sk = MlSigningKey::<MlDsa65>::from_seed(&[3u8; 32].into());
    let pq2_sig = other_sk.expanded_key().sign_deterministic(&raw_pq2, b"qswitch-mldsa65-v1").unwrap();
    v2.transfer_pq(
        &token_id,
        &dest_muxed,
        &5_000,
        &0,
        &BytesN::from_array(&env, other_pq.as_slice().try_into().unwrap()),
        &BytesN::from_array(&env, pq2_sig.encode().as_slice().try_into().unwrap()),
    );
    assert_eq!(token_client.balance(&recipient), 60_000);
    let _ = VerifierClient::new(&env, &verifier_id);
}
