use ark_bn254::Fr;
use ark_ff::PrimeField;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signer, SigningKey};
use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature as P256Sig, SigningKey as P256SigningKey};
use qswitch_zk::circuit::{
    groth16_prove, groth16_setup, proof_to_soroban_json, public_inputs_be_hex, seed_commitment_fr,
    Stage3RecoveryCircuit,
};
use qswitch_zk::poseidon2::{fr_to_be_bytes, poseidon2_t3_hash_2};
use rand::rngs::StdRng;
use rand::SeedableRng;
use sha2::{Digest, Sha256};
use soroban_sdk::{
    contractclient, contracttype,
    testutils::{Address as _, Ledger},
    token, Address, Bytes, BytesN, Env, Error, MuxedAddress, Vec,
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

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
enum DeviceKey {
    Ed25519(BytesN<32>),
    Secp256r1(BytesN<65>),
}

#[contractclient(name = "RecovClient")]
#[allow(dead_code)]
trait RecovApi {
    fn device_pk_fr(env: Env, dk: DeviceKey) -> BytesN<32>;
    fn is_device_revoked(env: Env, dk: DeviceKey) -> bool;
    fn pay_device(
        env: Env,
        token: Address,
        to: MuxedAddress,
        amount: i128,
        nonce: u64,
        signer_pk: DeviceKey,
        sig: BytesN<64>,
    );
    fn pay_challenge(
        env: Env,
        token: Address,
        to: MuxedAddress,
        amount: i128,
        nonce: u64,
    ) -> BytesN<32>;
    fn pay_webauthn(
        env: Env,
        token: Address,
        to: MuxedAddress,
        amount: i128,
        nonce: u64,
        signer_pk: DeviceKey,
        authenticator_data: Bytes,
        client_data_json: Bytes,
        sig: BytesN<64>,
    );
    fn initiate_recovery(env: Env, new_device_pk: DeviceKey, bind_hash: BytesN<32>) -> u32;
    fn approve_recovery(env: Env, guardian_idx: u32, guardian_sig: BytesN<64>) -> u32;
    fn finalize_recovery(
        env: Env,
        proof: Groth16Proof,
        nullifier: BytesN<32>,
        salt_fr: BytesN<32>,
    );
    fn is_nullifier_used(env: Env, nullifier: BytesN<32>) -> bool;
}

fn hex_bn<const N: usize>(env: &Env, s: &str) -> BytesN<N> {
    let raw = hex::decode(s).unwrap();
    BytesN::from_array(env, &raw.try_into().unwrap())
}

fn str_bytes(s: &soroban_sdk::String) -> std::vec::Vec<u8> {
    let b = s.to_bytes();
    let mut out = std::vec![0u8; b.len() as usize];
    b.copy_into_slice(&mut out);
    out
}

fn pay_digest(
    env: &Env,
    wallet_id: u64,
    token: &Address,
    to: &MuxedAddress,
    amount: i128,
    nonce: u64,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"QSWITCH-RECOV-PAY");
    h.update(env.ledger().network_id().to_array());
    h.update(wallet_id.to_be_bytes());
    h.update(Sha256::digest(&str_bytes(&token.to_string())));
    h.update(Sha256::digest(&str_bytes(&to.to_strkey())));
    h.update(amount.to_be_bytes());
    h.update(nonce.to_be_bytes());
    h.finalize().into()
}

fn guardian_digest(
    env: &Env,
    wallet_id: u64,
    bind_hash: &[u8; 32],
    new_pk_fr: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"QSWITCH-RECOV-GUARDIAN");
    h.update(env.ledger().network_id().to_array());
    h.update(wallet_id.to_be_bytes());
    h.update(bind_hash);
    h.update(new_pk_fr);
    h.finalize().into()
}

#[test]
fn track2_same_address_recovery_and_adversarial() {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_sequence_number(200);

    let root = env!("CARGO_MANIFEST_DIR");
    let wasm_dir = std::path::Path::new(root).join("../../target/wasm32v1-none/release");
    let verifier_wasm = std::fs::read(wasm_dir.join("groth16_verifier.wasm")).unwrap();
    let recov_wasm = std::fs::read(wasm_dir.join("qswitch_recoverable_wallet.wasm")).unwrap();

    let mut rng = StdRng::seed_from_u64(0x2222_3333_4444_5555);
    let (pk, vk) = groth16_setup(&mut rng);
    let vk_j = qswitch_zk::circuit::vk_to_soroban_json(&vk);
    let mut ic: Vec<BytesN<64>> = Vec::new(&env);
    for h in &vk_j.ic {
        ic.push_back(hex_bn::<64>(&env, h));
    }
    let verifier_id = env.register(
        verifier_wasm.as_slice(),
        (VerificationKey {
            alpha_g1: hex_bn::<64>(&env, &vk_j.alpha_g1),
            neg_beta_g2: hex_bn::<128>(&env, &vk_j.neg_beta_g2),
            neg_gamma_g2: hex_bn::<128>(&env, &vk_j.neg_gamma_g2),
            neg_delta_g2: hex_bn::<128>(&env, &vk_j.neg_delta_g2),
            ic,
        },),
    );

    let token_admin = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(token_admin);
    let token_id = sac.address();
    let sac_admin = token::StellarAssetClient::new(&env, &token_id);
    let token_client = token::Client::new(&env, &token_id);
    let merchant: MuxedAddress = Address::generate(&env).into();

    let dev_a_sk = SigningKey::from_bytes(&[1u8; 32]);
    let dev_b_sk = SigningKey::from_bytes(&[2u8; 32]);
    let dev_a = DeviceKey::Ed25519(BytesN::from_array(&env, &dev_a_sk.verifying_key().to_bytes()));
    let dev_b = DeviceKey::Ed25519(BytesN::from_array(&env, &dev_b_sk.verifying_key().to_bytes()));

    let g_sks: [SigningKey; 3] = [
        SigningKey::from_bytes(&[10u8; 32]),
        SigningKey::from_bytes(&[11u8; 32]),
        SigningKey::from_bytes(&[12u8; 32]),
    ];
    let mut g_vec: Vec<BytesN<32>> = Vec::new(&env);
    for g in &g_sks {
        g_vec.push_back(BytesN::from_array(&env, &g.verifying_key().to_bytes()));
    }

    let seed = Fr::from_be_bytes_mod_order(b"track2-recovery-master-seed-32b!");
    let seed_commit = hex_bn::<32>(&env, &hex::encode(fr_to_be_bytes(seed_commitment_fr(seed))));

    let wallet_id = env.register(
        recov_wasm.as_slice(),
        (dev_a.clone(), g_vec, 2u32, seed_commit, verifier_id, 42u64, 3u32),
    );
    let w = RecovClient::new(&env, &wallet_id);
    sac_admin.mint(&wallet_id, &500_000);

    // Device A pays 100_000
    let d0 = pay_digest(&env, 42, &token_id, &merchant, 100_000, 0);
    let s0 = dev_a_sk.sign(&d0);
    w.pay_device(&token_id, &merchant, &100_000, &0, &dev_a, &BytesN::from_array(&env, &s0.to_bytes()));
    assert_eq!(token_client.balance(&wallet_id), 400_000);

    // Off-chain device_b Fr matching contract device_key_fr
    let mut b_buf = std::vec![0u8];
    b_buf.extend_from_slice(&dev_b_sk.verifying_key().to_bytes());
    let b_sha = Sha256::digest(&b_buf);
    let mut hi = [0u8; 32];
    let mut lo = [0u8; 32];
    hi[16..].copy_from_slice(&b_sha[..16]);
    lo[16..].copy_from_slice(&b_sha[16..]);
    let dev_b_fr = poseidon2_t3_hash_2(Fr::from_be_bytes_mod_order(&hi), Fr::from_be_bytes_mod_order(&lo));
    let dev_b_fr_bytes = fr_to_be_bytes(dev_b_fr);
    assert_eq!(w.device_pk_fr(&dev_b), BytesN::from_array(&env, &dev_b_fr_bytes));

    let salt = Fr::from(0x5566_7788u64);
    let circuit = Stage3RecoveryCircuit::new(seed, salt, 42, dev_b_fr);
    let proof = groth16_prove(&pk, circuit.clone(), &mut rng);
    let pf_j = proof_to_soroban_json(&proof);
    let pf_sc = Groth16Proof {
        a: hex_bn::<64>(&env, &pf_j.a),
        b: hex_bn::<128>(&env, &pf_j.b),
        c: hex_bn::<64>(&env, &pf_j.c),
    };
    let pub_hex = public_inputs_be_hex(&circuit);
    let nullifier = hex_bn::<32>(&env, &pub_hex[1]);
    let bind_hash_bytes: [u8; 32] = hex::decode(&pub_hex[3]).unwrap().try_into().unwrap();
    let salt_bn = hex_bn::<32>(&env, &hex::encode(fr_to_be_bytes(salt)));

    // Device A lost (offline); Device B initiates recovery
    w.initiate_recovery(&dev_b, &BytesN::from_array(&env, &bind_hash_bytes));

    // 1-of-3 guardian approval -> InsufficientApprovals
    let g_dig = guardian_digest(&env, 42, &bind_hash_bytes, &dev_b_fr_bytes);
    w.approve_recovery(&0, &BytesN::from_array(&env, &g_sks[0].sign(&g_dig).to_bytes()));
    env.ledger().set_sequence_number(205);
    assert!(w.try_finalize_recovery(&pf_sc, &nullifier, &salt_bn).is_err());

    // Duplicate guardian #0 -> rejected
    assert!(w.try_approve_recovery(&0, &BytesN::from_array(&env, &g_sks[0].sign(&g_dig).to_bytes())).is_err());

    // Wrong guardian signature -> rejected
    assert!(w.try_approve_recovery(&1, &BytesN::from_array(&env, &g_sks[2].sign(&g_dig).to_bytes())).is_err());

    // Valid 2nd guardian approval (#1) -> quorum 2/3 reached
    w.approve_recovery(&1, &BytesN::from_array(&env, &g_sks[1].sign(&g_dig).to_bytes()));

    // Wrong salt/credential -> rejected
    let bad_salt = hex_bn::<32>(&env, &hex::encode(fr_to_be_bytes(Fr::from(999u64))));
    assert!(w.try_finalize_recovery(&pf_sc, &nullifier, &bad_salt).is_err());

    // Valid finalize -> SAME address, balance 400_000 continuous, old device revoked!
    w.finalize_recovery(&pf_sc, &nullifier, &salt_bn);
    assert!(w.is_device_revoked(&dev_a));
    assert!(w.is_nullifier_used(&nullifier));
    assert_eq!(token_client.balance(&wallet_id), 400_000);

    // Duplicate recovery rejected
    assert!(w.try_initiate_recovery(&dev_a, &BytesN::from_array(&env, &bind_hash_bytes)).is_err());
    assert!(w.try_finalize_recovery(&pf_sc, &nullifier, &salt_bn).is_err());

    // Device A comes back online -> CANNOT pay or re-add itself
    let d1 = pay_digest(&env, 42, &token_id, &merchant, 50_000, 1);
    assert!(w.try_pay_device(&token_id, &merchant, &50_000, &1, &dev_a, &BytesN::from_array(&env, &dev_a_sk.sign(&d1).to_bytes())).is_err());

    // Device B pays immediately on SAME wallet address
    w.pay_device(&token_id, &merchant, &50_000, &1, &dev_b, &BytesN::from_array(&env, &dev_b_sk.sign(&d1).to_bytes()));
    assert_eq!(token_client.balance(&wallet_id), 350_000);
}

fn build_webauthn_assertion(
    sk: &P256SigningKey,
    challenge: &[u8; 32],
    flags: u8,
) -> (std::vec::Vec<u8>, std::vec::Vec<u8>, [u8; 64]) {
    let mut auth_data = std::vec![0u8; 37];
    let rp_hash: [u8; 32] = Sha256::digest(b"localhost").into();
    auth_data[..32].copy_from_slice(&rp_hash);
    auth_data[32] = flags;
    auth_data[33..37].copy_from_slice(&1u32.to_be_bytes());

    let chal_b64 = URL_SAFE_NO_PAD.encode(challenge);
    let client_json = format!(
        "{{\"type\":\"webauthn.get\",\"challenge\":\"{}\",\"origin\":\"http://localhost:8787\",\"crossOrigin\":false}}",
        chal_b64
    )
    .into_bytes();

    let client_hash: [u8; 32] = Sha256::digest(&client_json).into();
    let mut h = Sha256::new();
    h.update(&auth_data);
    h.update(&client_hash);
    let msg_hash: [u8; 32] = h.finalize().into();

    let sig: P256Sig = sk.sign_prehash(&msg_hash).unwrap();
    let low_s = sig.normalize_s().unwrap_or(sig);
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(&low_s.to_bytes());
    (auth_data, client_json, sig_bytes)
}

fn p256_uncompressed_pk(sk: &P256SigningKey) -> [u8; 65] {
    let encoded = sk.verifying_key().to_encoded_point(false);
    encoded.as_bytes().try_into().unwrap()
}

#[test]
fn track2_webauthn_passkey_pay_and_recovery() {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_sequence_number(300);

    let root = env!("CARGO_MANIFEST_DIR");
    let wasm_dir = std::path::Path::new(root).join("../../target/wasm32v1-none/release");
    let verifier_wasm = std::fs::read(wasm_dir.join("groth16_verifier.wasm")).unwrap();
    let recov_wasm = std::fs::read(wasm_dir.join("qswitch_recoverable_wallet.wasm")).unwrap();

    let mut rng = StdRng::seed_from_u64(0x7777_8888_9999_aaaa);
    let (pk, vk) = groth16_setup(&mut rng);
    let vk_j = qswitch_zk::circuit::vk_to_soroban_json(&vk);
    let mut ic: Vec<BytesN<64>> = Vec::new(&env);
    for h in &vk_j.ic {
        ic.push_back(hex_bn::<64>(&env, h));
    }
    let verifier_id = env.register(
        verifier_wasm.as_slice(),
        (VerificationKey {
            alpha_g1: hex_bn::<64>(&env, &vk_j.alpha_g1),
            neg_beta_g2: hex_bn::<128>(&env, &vk_j.neg_beta_g2),
            neg_gamma_g2: hex_bn::<128>(&env, &vk_j.neg_gamma_g2),
            neg_delta_g2: hex_bn::<128>(&env, &vk_j.neg_delta_g2),
            ic,
        },),
    );

    let token_admin = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(token_admin);
    let token_id = sac.address();
    let sac_admin = token::StellarAssetClient::new(&env, &token_id);
    let token_client = token::Client::new(&env, &token_id);
    let merchant: MuxedAddress = Address::generate(&env).into();

    let dev_a_sk = P256SigningKey::from_bytes(&[0x31u8; 32].into()).unwrap();
    let dev_b_sk = P256SigningKey::from_bytes(&[0x42u8; 32].into()).unwrap();
    let dev_a_raw = p256_uncompressed_pk(&dev_a_sk);
    let dev_b_raw = p256_uncompressed_pk(&dev_b_sk);
    let dev_a = DeviceKey::Secp256r1(BytesN::from_array(&env, &dev_a_raw));
    let dev_b = DeviceKey::Secp256r1(BytesN::from_array(&env, &dev_b_raw));

    let g_sks: [SigningKey; 3] = [
        SigningKey::from_bytes(&[20u8; 32]),
        SigningKey::from_bytes(&[21u8; 32]),
        SigningKey::from_bytes(&[22u8; 32]),
    ];
    let mut g_vec: Vec<BytesN<32>> = Vec::new(&env);
    for g in &g_sks {
        g_vec.push_back(BytesN::from_array(&env, &g.verifying_key().to_bytes()));
    }

    let seed = Fr::from_be_bytes_mod_order(b"track2-webauthn-master-seed-32b!");
    let seed_commit = hex_bn::<32>(&env, &hex::encode(fr_to_be_bytes(seed_commitment_fr(seed))));
    let wallet_id = env.register(
        recov_wasm.as_slice(),
        (dev_a.clone(), g_vec, 2u32, seed_commit, verifier_id, 77u64, 2u32),
    );
    let w = RecovClient::new(&env, &wallet_id);
    sac_admin.mint(&wallet_id, &1_000_000);

    // 1. Verify read-only pay_challenge matches canonical pay_digest
    let expected_c0 = pay_digest(&env, 77, &token_id, &merchant, 250_000, 0);
    let got_c0 = w.pay_challenge(&token_id, &merchant, &250_000, &0);
    assert_eq!(got_c0.to_array(), expected_c0);

    // 2. Negative: wrong challenge -> #16 InvalidWebAuthnClientData
    let wrong_c = [0x99u8; 32];
    let (ad_bad_c, cd_bad_c, sig_bad_c) = build_webauthn_assertion(&dev_a_sk, &wrong_c, 0x05);
    assert_eq!(
        w.try_pay_webauthn(
            &token_id,
            &merchant,
            &250_000,
            &0,
            &dev_a,
            &Bytes::from_slice(&env, &ad_bad_c),
            &Bytes::from_slice(&env, &cd_bad_c),
            &BytesN::from_array(&env, &sig_bad_c),
        ),
        Err(Ok(Error::from_contract_error(16)))
    );

    // 3. Negative: missing UV flag (flags=0x01) -> #15 InvalidWebAuthnAuthData
    let (ad_no_uv, cd_no_uv, sig_no_uv) = build_webauthn_assertion(&dev_a_sk, &expected_c0, 0x01);
    assert_eq!(
        w.try_pay_webauthn(
            &token_id,
            &merchant,
            &250_000,
            &0,
            &dev_a,
            &Bytes::from_slice(&env, &ad_no_uv),
            &Bytes::from_slice(&env, &cd_no_uv),
            &BytesN::from_array(&env, &sig_no_uv),
        ),
        Err(Ok(Error::from_contract_error(15)))
    );

    // 4. Negative: short authenticatorData (<37B) -> #15
    assert_eq!(
        w.try_pay_webauthn(
            &token_id,
            &merchant,
            &250_000,
            &0,
            &dev_a,
            &Bytes::from_slice(&env, &ad_no_uv[..36]),
            &Bytes::from_slice(&env, &cd_no_uv),
            &BytesN::from_array(&env, &sig_no_uv),
        ),
        Err(Ok(Error::from_contract_error(15)))
    );

    // 5. Positive Device A WebAuthn payment: 1_000_000 -> 750_000
    let (ad0, cd0, sig0) = build_webauthn_assertion(&dev_a_sk, &expected_c0, 0x05);
    w.pay_webauthn(
        &token_id,
        &merchant,
        &250_000,
        &0,
        &dev_a,
        &Bytes::from_slice(&env, &ad0),
        &Bytes::from_slice(&env, &cd0),
        &BytesN::from_array(&env, &sig0),
    );
    assert_eq!(token_client.balance(&wallet_id), 750_000);

    // 6. Recover to Device B (Secp256r1 prefix byte 1u8!)
    let mut b_buf = std::vec![1u8];
    b_buf.extend_from_slice(&dev_b_raw);
    let b_sha = Sha256::digest(&b_buf);
    let mut hi = [0u8; 32];
    let mut lo = [0u8; 32];
    hi[16..].copy_from_slice(&b_sha[..16]);
    lo[16..].copy_from_slice(&b_sha[16..]);
    let dev_b_fr = poseidon2_t3_hash_2(Fr::from_be_bytes_mod_order(&hi), Fr::from_be_bytes_mod_order(&lo));
    let dev_b_fr_bytes = fr_to_be_bytes(dev_b_fr);
    assert_eq!(w.device_pk_fr(&dev_b), BytesN::from_array(&env, &dev_b_fr_bytes));

    let salt = Fr::from(0xabcd_1234u64);
    let circuit = Stage3RecoveryCircuit::new(seed, salt, 77, dev_b_fr);
    let proof = groth16_prove(&pk, circuit.clone(), &mut rng);
    let pf_j = proof_to_soroban_json(&proof);
    let pf_sc = Groth16Proof {
        a: hex_bn::<64>(&env, &pf_j.a),
        b: hex_bn::<128>(&env, &pf_j.b),
        c: hex_bn::<64>(&env, &pf_j.c),
    };
    let pub_hex = public_inputs_be_hex(&circuit);
    let nullifier = hex_bn::<32>(&env, &pub_hex[1]);
    let bind_hash_bytes: [u8; 32] = hex::decode(&pub_hex[3]).unwrap().try_into().unwrap();
    let salt_bn = hex_bn::<32>(&env, &hex::encode(fr_to_be_bytes(salt)));

    w.initiate_recovery(&dev_b, &BytesN::from_array(&env, &bind_hash_bytes));
    let g_dig = guardian_digest(&env, 77, &bind_hash_bytes, &dev_b_fr_bytes);
    w.approve_recovery(&0, &BytesN::from_array(&env, &g_sks[0].sign(&g_dig).to_bytes()));
    w.approve_recovery(&1, &BytesN::from_array(&env, &g_sks[1].sign(&g_dig).to_bytes()));
    env.ledger().set_sequence_number(303);
    w.finalize_recovery(&pf_sc, &nullifier, &salt_bn);
    assert!(w.is_device_revoked(&dev_a));

    // 7. Old Device A WebAuthn passkey rejected (#3 DeviceKeyRevoked) & re-recovery rejected (#13 NewKeyRevoked)
    let c1 = w.pay_challenge(&token_id, &merchant, &150_000, &1).to_array();
    let (ad1_old, cd1_old, sig1_old) = build_webauthn_assertion(&dev_a_sk, &c1, 0x05);
    assert_eq!(
        w.try_pay_webauthn(
            &token_id,
            &merchant,
            &150_000,
            &1,
            &dev_a,
            &Bytes::from_slice(&env, &ad1_old),
            &Bytes::from_slice(&env, &cd1_old),
            &BytesN::from_array(&env, &sig1_old),
        ),
        Err(Ok(Error::from_contract_error(3)))
    );
    assert_eq!(
        w.try_initiate_recovery(&dev_a, &BytesN::from_array(&env, &bind_hash_bytes)),
        Err(Ok(Error::from_contract_error(13)))
    );

    // 8. New Device B WebAuthn passkey pays on SAME wallet address: 750_000 -> 600_000
    let (ad1_new, cd1_new, sig1_new) = build_webauthn_assertion(&dev_b_sk, &c1, 0x05);
    w.pay_webauthn(
        &token_id,
        &merchant,
        &150_000,
        &1,
        &dev_b,
        &Bytes::from_slice(&env, &ad1_new),
        &Bytes::from_slice(&env, &cd1_new),
        &BytesN::from_array(&env, &sig1_new),
    );
    assert_eq!(token_client.balance(&wallet_id), 600_000);
}
