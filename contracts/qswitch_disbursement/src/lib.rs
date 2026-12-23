#![no_std]

use soroban_poseidon::poseidon2_hash;
use soroban_sdk::{
    contract, contractclient, contracterror, contractevent, contractimpl, contracttype,
    crypto::bn254::Bn254Fr, token, vec, Address, Bytes, BytesN, Env, MuxedAddress, Vec, U256,
};

pub const CURVE_ED25519: u32 = 1;
pub const PQ_CONTEXT: &[u8] = b"qswitch-disb-mldsa65-v1";
const TTL_THRESHOLD: u32 = 50_000;
const TTL_EXTEND_TO: u32 = 500_000;

#[contractclient(name = "CanaryClient")]
pub trait CanaryTrait {
    fn is_broken(env: Env, curve_id: u32) -> bool;
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum DisbError {
    CurveBroken = 1,
    ClassicalDisabled = 2,
    InvalidMerkleProof = 3,
    PqCommitmentMismatch = 4,
    InvalidAmount = 5,
    AlreadySettled = 6,
    NotYetCutover = 7,
    BackupSignerUnavailable = 11,
    InvalidPayoutId = 12,
    AlreadyCutover = 13,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SettlementRecord {
    pub ledger: u32,
    pub mode: u32, // 1 = classical Ed25519, 2 = backup PQ ML-DSA-65
    pub amount: i128,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManifestStatus {
    pub manifest_id: BytesN<32>,
    pub manifest_root: BytesN<32>,
    pub total_count: u32,
    pub total_amount: i128,
    pub settled_count: u32,
    pub settled_amount: i128,
    pub pre_cutover_count: u32,
    pub post_cutover_count: u32,
    pub cutover_active: bool,
    pub cutover_ledger: u32,
    pub backup_available: bool,
    pub canary_broken: bool,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PayoutSettled {
    #[topic]
    pub payout_id: u32,
    pub mode: u32,
    pub amount: i128,
    pub ledger: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CutoverActivated {
    #[topic]
    pub manifest_id: BytesN<32>,
    pub cutover_ledger: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BackupStateChanged {
    #[topic]
    pub manifest_id: BytesN<32>,
    pub available: bool,
    pub ledger: u32,
}

#[contracttype]
pub enum DataKey {
    ManifestId,
    ManifestRoot,
    TotalCount,
    TotalAmount,
    Token,
    Ed25519Pk,
    PqPkCommitment,
    Canary,
    CutoverActive,
    CutoverLedger,
    BackupAvailable,
    SettledCount,
    SettledAmount,
    PreCutoverCount,
    PostCutoverCount,
    Settled(u32),
}

fn u256_to_be32(u: &U256) -> BytesN<32> {
    let be = u.to_be_bytes();
    let mut out = [0u8; 32];
    be.copy_into_slice(&mut out);
    BytesN::from_array(u.env(), &out)
}

pub fn compute_pq_commitment(env: &Env, pk_mldsa65: &BytesN<1952>) -> BytesN<32> {
    let raw: Bytes = pk_mldsa65.clone().into();
    let digest = env.crypto().sha256(&raw).to_bytes();
    let mut hi_arr = [0u8; 32];
    let mut lo_arr = [0u8; 32];
    for i in 0..16 {
        hi_arr[16 + i] = digest.get_unchecked(i as u32);
        lo_arr[16 + i] = digest.get_unchecked((16 + i) as u32);
    }
    let hi = U256::from_be_bytes(env, &Bytes::from_array(env, &hi_arr));
    let lo = U256::from_be_bytes(env, &Bytes::from_array(env, &lo_arr));
    let out = poseidon2_hash::<3, Bn254Fr>(env, &vec![env, hi, lo]);
    u256_to_be32(&out)
}

fn payout_leaf(
    env: &Env,
    manifest_id: &BytesN<32>,
    payout_id: u32,
    recipient: &MuxedAddress,
    amount: i128,
) -> BytesN<32> {
    let mut buf = Bytes::from_slice(env, b"QSWITCH-PAYOUT-V1");
    buf.append(&manifest_id.clone().into());
    buf.append(&Bytes::from_array(env, &payout_id.to_be_bytes()));
    let to_hash = env.crypto().sha256(&recipient.to_strkey().to_bytes()).to_bytes();
    buf.append(&to_hash.into());
    buf.append(&Bytes::from_array(env, &amount.to_be_bytes()));
    env.crypto().sha256(&buf).to_bytes()
}

fn verify_merkle(
    env: &Env,
    root: &BytesN<32>,
    leaf: BytesN<32>,
    payout_id: u32,
    proof: &Vec<BytesN<32>>,
) -> bool {
    let mut cur = leaf;
    let mut idx = payout_id;
    for sib in proof.iter() {
        let mut buf = Bytes::new(env);
        if (idx & 1) == 0 {
            buf.append(&cur.into());
            buf.append(&sib.into());
        } else {
            buf.append(&sib.into());
            buf.append(&cur.into());
        }
        cur = env.crypto().sha256(&buf).to_bytes();
        idx >>= 1;
    }
    cur == *root
}

fn payout_sig_msg(
    env: &Env,
    tag: &[u8],
    manifest_id: &BytesN<32>,
    payout_id: u32,
    token: &Address,
    recipient: &MuxedAddress,
    amount: i128,
) -> Bytes {
    let mut msg = Bytes::from_slice(env, tag);
    msg.append(&Bytes::from_array(env, &env.ledger().network_id().to_array()));
    msg.append(&manifest_id.clone().into());
    msg.append(&Bytes::from_array(env, &payout_id.to_be_bytes()));
    msg.append(&env.crypto().sha256(&token.to_string().to_bytes()).to_bytes().into());
    msg.append(&env.crypto().sha256(&recipient.to_strkey().to_bytes()).to_bytes().into());
    msg.append(&Bytes::from_array(env, &amount.to_be_bytes()));
    msg
}

#[contract]
pub struct QSwitchDisbursement;

#[contractimpl]
impl QSwitchDisbursement {
    #[allow(clippy::too_many_arguments)]
    pub fn __constructor(
        env: Env,
        manifest_id: BytesN<32>,
        manifest_root: BytesN<32>,
        total_count: u32,
        total_amount: i128,
        token: Address,
        ed25519_pk: BytesN<32>,
        pq_pk_commitment: BytesN<32>,
        canary: Address,
    ) {
        let inst = env.storage().instance();
        inst.set(&DataKey::ManifestId, &manifest_id);
        inst.set(&DataKey::ManifestRoot, &manifest_root);
        inst.set(&DataKey::TotalCount, &total_count);
        inst.set(&DataKey::TotalAmount, &total_amount);
        inst.set(&DataKey::Token, &token);
        inst.set(&DataKey::Ed25519Pk, &ed25519_pk);
        inst.set(&DataKey::PqPkCommitment, &pq_pk_commitment);
        inst.set(&DataKey::Canary, &canary);
        inst.set(&DataKey::CutoverActive, &false);
        inst.set(&DataKey::CutoverLedger, &0u32);
        inst.set(&DataKey::BackupAvailable, &true);
        inst.set(&DataKey::SettledCount, &0u32);
        inst.set(&DataKey::SettledAmount, &0i128);
        inst.set(&DataKey::PreCutoverCount, &0u32);
        inst.set(&DataKey::PostCutoverCount, &0u32);
        inst.extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
    }

    pub fn pay_classical(
        env: Env,
        payout_id: u32,
        recipient: MuxedAddress,
        amount: i128,
        proof: Vec<BytesN<32>>,
        sig_ed25519: BytesN<64>,
    ) -> Result<u32, DisbError> {
        let inst = env.storage().instance();
        if inst.get::<_, bool>(&DataKey::CutoverActive).unwrap_or(false) {
            return Err(DisbError::ClassicalDisabled);
        }
        let canary: Address = inst.get(&DataKey::Canary).unwrap();
        if CanaryClient::new(&env, &canary).is_broken(&CURVE_ED25519) {
            return Err(DisbError::CurveBroken);
        }
        let total_count: u32 = inst.get(&DataKey::TotalCount).unwrap();
        if payout_id >= total_count {
            return Err(DisbError::InvalidPayoutId);
        }
        if amount <= 0 {
            return Err(DisbError::InvalidAmount);
        }
        let s_key = DataKey::Settled(payout_id);
        if env.storage().persistent().has(&s_key) {
            return Err(DisbError::AlreadySettled);
        }

        let manifest_id: BytesN<32> = inst.get(&DataKey::ManifestId).unwrap();
        let manifest_root: BytesN<32> = inst.get(&DataKey::ManifestRoot).unwrap();
        let leaf = payout_leaf(&env, &manifest_id, payout_id, &recipient, amount);
        if !verify_merkle(&env, &manifest_root, leaf, payout_id, &proof) {
            return Err(DisbError::InvalidMerkleProof);
        }

        let token: Address = inst.get(&DataKey::Token).unwrap();
        let ed_pk: BytesN<32> = inst.get(&DataKey::Ed25519Pk).unwrap();
        let msg = payout_sig_msg(
            &env,
            b"QSWITCH-DISB-ED25519",
            &manifest_id,
            payout_id,
            &token,
            &recipient,
            amount,
        );
        let digest = env.crypto().sha256(&msg).to_bytes();
        env.crypto()
            .ed25519_verify(&ed_pk, &digest.into(), &sig_ed25519);

        let ledger = env.ledger().sequence();
        let rec = SettlementRecord {
            ledger,
            mode: 1,
            amount,
        };
        env.storage().persistent().set(&s_key, &rec);
        env.storage()
            .persistent()
            .extend_ttl(&s_key, TTL_THRESHOLD, TTL_EXTEND_TO);

        let sc: u32 = inst.get(&DataKey::SettledCount).unwrap();
        let sa: i128 = inst.get(&DataKey::SettledAmount).unwrap();
        let pc: u32 = inst.get(&DataKey::PreCutoverCount).unwrap();
        inst.set(&DataKey::SettledCount, &(sc + 1));
        inst.set(&DataKey::SettledAmount, &(sa + amount));
        inst.set(&DataKey::PreCutoverCount, &(pc + 1));
        inst.extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);

        token::Client::new(&env, &token).transfer(
            &env.current_contract_address(),
            &recipient,
            &amount,
        );

        PayoutSettled {
            payout_id,
            mode: 1,
            amount,
            ledger,
        }
        .publish(&env);
        Ok(ledger)
    }

    pub fn cutover_to_pq(env: Env) -> Result<u32, DisbError> {
        let inst = env.storage().instance();
        if inst.get::<_, bool>(&DataKey::CutoverActive).unwrap_or(false) {
            return Err(DisbError::AlreadyCutover);
        }
        let canary: Address = inst.get(&DataKey::Canary).unwrap();
        if !CanaryClient::new(&env, &canary).is_broken(&CURVE_ED25519) {
            return Err(DisbError::NotYetCutover);
        }
        let ledger = env.ledger().sequence();
        let manifest_id: BytesN<32> = inst.get(&DataKey::ManifestId).unwrap();
        inst.set(&DataKey::CutoverActive, &true);
        inst.set(&DataKey::CutoverLedger, &ledger);
        inst.extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
        CutoverActivated {
            manifest_id,
            cutover_ledger: ledger,
        }
        .publish(&env);
        Ok(ledger)
    }

    pub fn set_backup_available(
        env: Env,
        available: bool,
        pk_mldsa65: BytesN<1952>,
        sig_mldsa65: BytesN<3309>,
    ) -> Result<(), DisbError> {
        let inst = env.storage().instance();
        let stored_commit: BytesN<32> = inst.get(&DataKey::PqPkCommitment).unwrap();
        if compute_pq_commitment(&env, &pk_mldsa65) != stored_commit {
            return Err(DisbError::PqCommitmentMismatch);
        }
        let manifest_id: BytesN<32> = inst.get(&DataKey::ManifestId).unwrap();
        let mut msg = Bytes::from_slice(&env, b"QSWITCH-DISB-BACKUP-STATE");
        msg.append(&Bytes::from_array(&env, &env.ledger().network_id().to_array()));
        msg.append(&manifest_id.clone().into());
        msg.append(&Bytes::from_array(&env, &[if available { 1u8 } else { 0u8 }]));
        let ctx = Bytes::from_slice(&env, PQ_CONTEXT);
        env.crypto()
            .ml_dsa_65_verify(&pk_mldsa65, &msg, &sig_mldsa65, &ctx);

        inst.set(&DataKey::BackupAvailable, &available);
        inst.extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
        BackupStateChanged {
            manifest_id,
            available,
            ledger: env.ledger().sequence(),
        }
        .publish(&env);
        Ok(())
    }

    pub fn pay_pq(
        env: Env,
        payout_id: u32,
        recipient: MuxedAddress,
        amount: i128,
        proof: Vec<BytesN<32>>,
        pk_mldsa65: BytesN<1952>,
        sig_mldsa65: BytesN<3309>,
    ) -> Result<u32, DisbError> {
        let inst = env.storage().instance();
        let active = inst.get::<_, bool>(&DataKey::CutoverActive).unwrap_or(false);
        let canary: Address = inst.get(&DataKey::Canary).unwrap();
        let broken = CanaryClient::new(&env, &canary).is_broken(&CURVE_ED25519);
        if !active && !broken {
            return Err(DisbError::NotYetCutover);
        }
        if !inst.get::<_, bool>(&DataKey::BackupAvailable).unwrap_or(false) {
            return Err(DisbError::BackupSignerUnavailable);
        }
        let total_count: u32 = inst.get(&DataKey::TotalCount).unwrap();
        if payout_id >= total_count {
            return Err(DisbError::InvalidPayoutId);
        }
        if amount <= 0 {
            return Err(DisbError::InvalidAmount);
        }
        let s_key = DataKey::Settled(payout_id);
        if env.storage().persistent().has(&s_key) {
            return Err(DisbError::AlreadySettled);
        }

        let stored_commit: BytesN<32> = inst.get(&DataKey::PqPkCommitment).unwrap();
        if compute_pq_commitment(&env, &pk_mldsa65) != stored_commit {
            return Err(DisbError::PqCommitmentMismatch);
        }

        let manifest_id: BytesN<32> = inst.get(&DataKey::ManifestId).unwrap();
        let manifest_root: BytesN<32> = inst.get(&DataKey::ManifestRoot).unwrap();
        let leaf = payout_leaf(&env, &manifest_id, payout_id, &recipient, amount);
        if !verify_merkle(&env, &manifest_root, leaf, payout_id, &proof) {
            return Err(DisbError::InvalidMerkleProof);
        }

        let token: Address = inst.get(&DataKey::Token).unwrap();
        let msg = payout_sig_msg(
            &env,
            b"QSWITCH-DISB-PQ",
            &manifest_id,
            payout_id,
            &token,
            &recipient,
            amount,
        );
        let ctx = Bytes::from_slice(&env, PQ_CONTEXT);
        env.crypto()
            .ml_dsa_65_verify(&pk_mldsa65, &msg, &sig_mldsa65, &ctx);

        let ledger = env.ledger().sequence();
        let rec = SettlementRecord {
            ledger,
            mode: 2,
            amount,
        };
        env.storage().persistent().set(&s_key, &rec);
        env.storage()
            .persistent()
            .extend_ttl(&s_key, TTL_THRESHOLD, TTL_EXTEND_TO);

        let sc: u32 = inst.get(&DataKey::SettledCount).unwrap();
        let sa: i128 = inst.get(&DataKey::SettledAmount).unwrap();
        let pc: u32 = inst.get(&DataKey::PostCutoverCount).unwrap();
        inst.set(&DataKey::SettledCount, &(sc + 1));
        inst.set(&DataKey::SettledAmount, &(sa + amount));
        inst.set(&DataKey::PostCutoverCount, &(pc + 1));
        inst.extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);

        token::Client::new(&env, &token).transfer(
            &env.current_contract_address(),
            &recipient,
            &amount,
        );

        PayoutSettled {
            payout_id,
            mode: 2,
            amount,
            ledger,
        }
        .publish(&env);
        Ok(ledger)
    }

    pub fn is_settled(env: Env, payout_id: u32) -> bool {
        env.storage().persistent().has(&DataKey::Settled(payout_id))
    }

    pub fn get_settlement(env: Env, payout_id: u32) -> Option<SettlementRecord> {
        env.storage().persistent().get(&DataKey::Settled(payout_id))
    }

    pub fn pq_commitment_of(env: Env, pk_mldsa65: BytesN<1952>) -> BytesN<32> {
        compute_pq_commitment(&env, &pk_mldsa65)
    }

    pub fn get_manifest_status(env: Env) -> ManifestStatus {
        let inst = env.storage().instance();
        let canary: Address = inst.get(&DataKey::Canary).unwrap();
        let canary_broken = CanaryClient::new(&env, &canary).is_broken(&CURVE_ED25519);
        ManifestStatus {
            manifest_id: inst.get(&DataKey::ManifestId).unwrap(),
            manifest_root: inst.get(&DataKey::ManifestRoot).unwrap(),
            total_count: inst.get(&DataKey::TotalCount).unwrap(),
            total_amount: inst.get(&DataKey::TotalAmount).unwrap(),
            settled_count: inst.get(&DataKey::SettledCount).unwrap(),
            settled_amount: inst.get(&DataKey::SettledAmount).unwrap(),
            pre_cutover_count: inst.get(&DataKey::PreCutoverCount).unwrap(),
            post_cutover_count: inst.get(&DataKey::PostCutoverCount).unwrap(),
            cutover_active: inst.get(&DataKey::CutoverActive).unwrap(),
            cutover_ledger: inst.get(&DataKey::CutoverLedger).unwrap(),
            backup_available: inst.get(&DataKey::BackupAvailable).unwrap(),
            canary_broken,
        }
    }
}
