use ed25519_dalek::{Signer, SigningKey};
use ml_dsa::{MlDsa65, SigningKey as MlSigningKey};
use qswitch_zk::circuit::pq_pk_commitment_fr;
use qswitch_zk::poseidon2::fr_to_be_bytes;
use sha2::{Digest, Sha256};
use soroban_sdk::{
    contractclient, contracttype,
    testutils::{Address as _, Ledger},
    token, Address, Bytes, BytesN, Env, MuxedAddress, Vec,
};

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
struct SettlementRecord {
    ledger: u32,
    mode: u32,
    amount: i128,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
struct ManifestStatus {
    manifest_id: BytesN<32>,
    manifest_root: BytesN<32>,
    total_count: u32,
    total_amount: i128,
    settled_count: u32,
    settled_amount: i128,
    pre_cutover_count: u32,
    post_cutover_count: u32,
    cutover_active: bool,
    cutover_ledger: u32,
    backup_available: bool,
    canary_broken: bool,
}

#[contractclient(name = "CanaryClient")]
#[allow(dead_code)]
trait CanaryApi {
    fn register_canary(
        env: Env,
        curve_id: u32,
        pubkey: Bytes,
        challenge_msg: Bytes,
        is_drill: bool,
        bounty_asset: Address,
    );
    fn trip_canary(env: Env, curve_id: u32, signature: Bytes, claimer: Address);
}

#[contractclient(name = "DisbClient")]
#[allow(dead_code)]
trait DisbApi {
    fn pay_classical(
        env: Env,
        payout_id: u32,
        recipient: MuxedAddress,
        amount: i128,
        proof: Vec<BytesN<32>>,
        sig_ed25519: BytesN<64>,
    ) -> u32;
    fn cutover_to_pq(env: Env) -> u32;
    fn set_backup_available(
        env: Env,
        available: bool,
        pk_mldsa65: BytesN<1952>,
        sig_mldsa65: BytesN<3309>,
    );
    fn pay_pq(
        env: Env,
        payout_id: u32,
        recipient: MuxedAddress,
        amount: i128,
        proof: Vec<BytesN<32>>,
        pk_mldsa65: BytesN<1952>,
        sig_mldsa65: BytesN<3309>,
    ) -> u32;
    fn is_settled(env: Env, payout_id: u32) -> bool;
    fn get_settlement(env: Env, payout_id: u32) -> Option<SettlementRecord>;
    fn get_manifest_status(env: Env) -> ManifestStatus;
}

fn sha256_arr(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn build_merkle(leaves: &[[u8; 32]]) -> ([u8; 32], std::vec::Vec<std::vec::Vec<[u8; 32]>>) {
    let n = leaves.len();
    let mut size = 1;
    while size < n {
        size <<= 1;
    }
    let mut layer = leaves.to_vec();
    layer.resize(size, [0u8; 32]);
    let mut proofs = std::vec![std::vec::Vec::new(); n];
    let mut levels = std::vec![layer.clone()];
    while levels.last().unwrap().len() > 1 {
        let cur = levels.last().unwrap();
        let mut next = std::vec::Vec::with_capacity(cur.len() / 2);
        for i in (0..cur.len()).step_by(2) {
            let mut h = Sha256::new();
            h.update(cur[i]);
            h.update(cur[i + 1]);
            next.push(h.finalize().into());
        }
        levels.push(next);
    }
    for idx in 0..n {
        let mut cur_idx = idx;
        for lvl in 0..(levels.len() - 1) {
            proofs[idx].push(levels[lvl][cur_idx ^ 1]);
            cur_idx >>= 1;
        }
    }
    (levels.last().unwrap()[0], proofs)
}

fn str_bytes(s: &soroban_sdk::String) -> std::vec::Vec<u8> {
    let b = s.to_bytes();
    let mut out = std::vec![0u8; b.len() as usize];
    b.copy_into_slice(&mut out);
    out
}

fn payout_leaf(manifest_id: &[u8; 32], payout_id: u32, recipient: &MuxedAddress, amount: i128) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"QSWITCH-PAYOUT-V1");
    h.update(manifest_id);
    h.update(payout_id.to_be_bytes());
    h.update(sha256_arr(&str_bytes(&recipient.to_strkey())));
    h.update(amount.to_be_bytes());
    h.finalize().into()
}

fn sig_msg(
    env: &Env,
    tag: &[u8],
    manifest_id: &[u8; 32],
    payout_id: u32,
    token: &Address,
    recipient: &MuxedAddress,
    amount: i128,
) -> std::vec::Vec<u8> {
    let mut out = std::vec::Vec::new();
    out.extend_from_slice(tag);
    out.extend_from_slice(&env.ledger().network_id().to_array());
    out.extend_from_slice(manifest_id);
    out.extend_from_slice(&payout_id.to_be_bytes());
    out.extend_from_slice(&sha256_arr(&str_bytes(&token.to_string())));
    out.extend_from_slice(&sha256_arr(&str_bytes(&recipient.to_strkey())));
    out.extend_from_slice(&amount.to_be_bytes());
    out
}

#[test]
fn track1_disbursement_incident_continuation() {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_sequence_number(500);

    let root_dir = env!("CARGO_MANIFEST_DIR");
    let wasm_dir = std::path::Path::new(root_dir).join("../../target/wasm32v1-none/release");
    let canary_wasm = std::fs::read(wasm_dir.join("quantum_canary.wasm")).unwrap();
    let disb_wasm = std::fs::read(wasm_dir.join("qswitch_disbursement.wasm")).unwrap();

    let admin = Address::generate(&env);
    let claimer = Address::generate(&env);
    let token_admin = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(token_admin);
    let token_id = sac.address();
    let sac_admin = token::StellarAssetClient::new(&env, &token_id);
    let token_client = token::Client::new(&env, &token_id);

    let canary_id = env.register(canary_wasm.as_slice(), (admin.clone(),));
    let canary = CanaryClient::new(&env, &canary_id);
    let drill_sk = SigningKey::from_bytes(&[11u8; 32]);
    let drill_msg = b"TRACK1-DRILL";
    canary.register_canary(
        &1,
        &Bytes::from_array(&env, &drill_sk.verifying_key().to_bytes()),
        &Bytes::from_slice(&env, drill_msg),
        &true,
        &token_id,
    );

    let manifest_id = sha256_arr(b"TRACK1-MANIFEST-10");
    let recipients: std::vec::Vec<MuxedAddress> = (0..10)
        .map(|_| Address::generate(&env).into())
        .collect();
    let amounts: [i128; 10] = [100, 150, 200, 100, 250, 150, 100, 200, 150, 150];
    let total_amount: i128 = amounts.iter().sum();

    let leaves: std::vec::Vec<[u8; 32]> = (0..10u32)
        .map(|i| payout_leaf(&manifest_id, i, &recipients[i as usize], amounts[i as usize]))
        .collect();
    let (merkle_root, proofs) = build_merkle(&leaves);

    let ed_sk = SigningKey::from_bytes(&[22u8; 32]);
    let pq_sk = MlSigningKey::<MlDsa65>::from_seed(&[33u8; 32].into());
    let pq_pk = pq_sk.expanded_key().verifying_key().encode();
    let pq_pk_arr: [u8; 1952] = pq_pk.as_slice().try_into().unwrap();
    let pq_commit = fr_to_be_bytes(pq_pk_commitment_fr(pq_pk.as_slice()));

    let disb_id = env.register(
        disb_wasm.as_slice(),
        (
            BytesN::from_array(&env, &manifest_id),
            BytesN::from_array(&env, &merkle_root),
            10u32,
            total_amount,
            token_id.clone(),
            BytesN::from_array(&env, &ed_sk.verifying_key().to_bytes()),
            BytesN::from_array(&env, &pq_commit),
            canary_id.clone(),
        ),
    );
    let disb = DisbClient::new(&env, &disb_id);
    sac_admin.mint(&disb_id, &total_amount);

    let make_proof = |i: usize| {
        let mut v: Vec<BytesN<32>> = Vec::new(&env);
        for p in &proofs[i] {
            v.push_back(BytesN::from_array(&env, p));
        }
        v
    };

    // Pre-cutover payouts 0..=4
    for i in 0..5u32 {
        env.ledger().set_sequence_number(500 + i);
        let msg = sig_msg(&env, b"QSWITCH-DISB-ED25519", &manifest_id, i, &token_id, &recipients[i as usize], amounts[i as usize]);
        let sig = ed_sk.sign(&sha256_arr(&msg));
        disb.pay_classical(&i, &recipients[i as usize], &amounts[i as usize], &make_proof(i as usize), &BytesN::from_array(&env, &sig.to_bytes()));
    }

    // Trip canary & activate cutover at ledger 510
    env.ledger().set_sequence_number(510);
    let dsig = drill_sk.sign(drill_msg);
    canary.trip_canary(&1, &Bytes::from_array(&env, &dsig.to_bytes()), &claimer);
    let cutover_ledger = disb.cutover_to_pq();
    assert_eq!(cutover_ledger, 510);

    // Post-cutover old key MUST fail (0 allowed)
    let old_msg = sig_msg(&env, b"QSWITCH-DISB-ED25519", &manifest_id, 5, &token_id, &recipients[5], amounts[5]);
    let old_sig = ed_sk.sign(&sha256_arr(&old_msg));
    assert!(disb
        .try_pay_classical(&5, &recipients[5], &amounts[5], &make_proof(5), &BytesN::from_array(&env, &old_sig.to_bytes()))
        .is_err());

    // Simulate backup signer unavailable -> pause explicitly (#11), then restore
    let mut pause_msg = std::vec::Vec::from(&b"QSWITCH-DISB-BACKUP-STATE"[..]);
    pause_msg.extend_from_slice(&env.ledger().network_id().to_array());
    pause_msg.extend_from_slice(&manifest_id);
    pause_msg.push(0u8);
    let pause_sig = pq_sk.expanded_key().sign_deterministic(&pause_msg, b"qswitch-disb-mldsa65-v1").unwrap();
    disb.set_backup_available(&false, &BytesN::from_array(&env, &pq_pk_arr), &BytesN::from_array(&env, pause_sig.encode().as_slice().try_into().unwrap()));

    let p5_msg = sig_msg(&env, b"QSWITCH-DISB-PQ", &manifest_id, 5, &token_id, &recipients[5], amounts[5]);
    let p5_sig = pq_sk.expanded_key().sign_deterministic(&p5_msg, b"qswitch-disb-mldsa65-v1").unwrap();
    assert!(disb
        .try_pay_pq(&5, &recipients[5], &amounts[5], &make_proof(5), &BytesN::from_array(&env, &pq_pk_arr), &BytesN::from_array(&env, p5_sig.encode().as_slice().try_into().unwrap()))
        .is_err());

    let mut resume_msg = std::vec::Vec::from(&b"QSWITCH-DISB-BACKUP-STATE"[..]);
    resume_msg.extend_from_slice(&env.ledger().network_id().to_array());
    resume_msg.extend_from_slice(&manifest_id);
    resume_msg.push(1u8);
    let resume_sig = pq_sk.expanded_key().sign_deterministic(&resume_msg, b"qswitch-disb-mldsa65-v1").unwrap();
    disb.set_backup_available(&true, &BytesN::from_array(&env, &pq_pk_arr), &BytesN::from_array(&env, resume_sig.encode().as_slice().try_into().unwrap()));

    // Receipt-loss retry on already-settled payout #3 -> MUST fail (no double pay)
    let p3_msg = sig_msg(&env, b"QSWITCH-DISB-PQ", &manifest_id, 3, &token_id, &recipients[3], amounts[3]);
    let p3_sig = pq_sk.expanded_key().sign_deterministic(&p3_msg, b"qswitch-disb-mldsa65-v1").unwrap();
    assert!(disb
        .try_pay_pq(&3, &recipients[3], &amounts[3], &make_proof(3), &BytesN::from_array(&env, &pq_pk_arr), &BytesN::from_array(&env, p3_sig.encode().as_slice().try_into().unwrap()))
        .is_err());

    // Tampered amount / tampered recipient / unapproved payout_id -> MUST all fail
    let bad_amt_msg = sig_msg(&env, b"QSWITCH-DISB-PQ", &manifest_id, 5, &token_id, &recipients[5], amounts[5] + 1);
    let bad_amt_sig = pq_sk.expanded_key().sign_deterministic(&bad_amt_msg, b"qswitch-disb-mldsa65-v1").unwrap();
    assert!(disb
        .try_pay_pq(&5, &recipients[5], &(amounts[5] + 1), &make_proof(5), &BytesN::from_array(&env, &pq_pk_arr), &BytesN::from_array(&env, bad_amt_sig.encode().as_slice().try_into().unwrap()))
        .is_err());

    let attacker: MuxedAddress = Address::generate(&env).into();
    let bad_rcp_msg = sig_msg(&env, b"QSWITCH-DISB-PQ", &manifest_id, 5, &token_id, &attacker, amounts[5]);
    let bad_rcp_sig = pq_sk.expanded_key().sign_deterministic(&bad_rcp_msg, b"qswitch-disb-mldsa65-v1").unwrap();
    assert!(disb
        .try_pay_pq(&5, &attacker, &amounts[5], &make_proof(5), &BytesN::from_array(&env, &pq_pk_arr), &BytesN::from_array(&env, bad_rcp_sig.encode().as_slice().try_into().unwrap()))
        .is_err());

    let unapp_msg = sig_msg(&env, b"QSWITCH-DISB-PQ", &manifest_id, 10, &token_id, &attacker, 10);
    let unapp_sig = pq_sk.expanded_key().sign_deterministic(&unapp_msg, b"qswitch-disb-mldsa65-v1").unwrap();
    assert!(disb
        .try_pay_pq(&10, &attacker, &10, &make_proof(0), &BytesN::from_array(&env, &pq_pk_arr), &BytesN::from_array(&env, unapp_sig.encode().as_slice().try_into().unwrap()))
        .is_err());

    // Execute remaining approved payouts 5..=9 with backup ML-DSA-65
    for i in 5..10u32 {
        env.ledger().set_sequence_number(511 + i);
        let msg = sig_msg(&env, b"QSWITCH-DISB-PQ", &manifest_id, i, &token_id, &recipients[i as usize], amounts[i as usize]);
        let sig = pq_sk.expanded_key().sign_deterministic(&msg, b"qswitch-disb-mldsa65-v1").unwrap();
        disb.pay_pq(&i, &recipients[i as usize], &amounts[i as usize], &make_proof(i as usize), &BytesN::from_array(&env, &pq_pk_arr), &BytesN::from_array(&env, sig.encode().as_slice().try_into().unwrap()));
    }

    // Exact reconciliation: 0 delta, 5 pre-cutover, 5 post-cutover, every payout settled once
    let st = disb.get_manifest_status();
    assert_eq!(st.settled_count, 10);
    assert_eq!(st.settled_amount, total_amount);
    assert_eq!(st.pre_cutover_count, 5);
    assert_eq!(st.post_cutover_count, 5);
    assert_eq!(token_client.balance(&disb_id), 0);
}
