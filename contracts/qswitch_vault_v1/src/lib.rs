#![no_std]

use soroban_poseidon::poseidon2_hash;
use soroban_sdk::{
    contract, contractclient, contracterror, contractevent, contractimpl, contracttype,
    crypto::bn254::Bn254Fr, token, vec, Address, Bytes, BytesN, Env, MuxedAddress, Vec, U256,
};

pub const CURVE_ED25519: u32 = 1;
pub const PQ_CONTEXT: &[u8] = b"qswitch-mldsa65-v1";
pub const DOMAIN_SEED: u128 = 0x5153_5749_5443_485f_5345_4544;
const TTL_THRESHOLD: u32 = 50_000;
const TTL_EXTEND_TO: u32 = 500_000;

#[contractclient(name = "CanaryClient")]
pub trait CanaryTrait {
    fn is_broken(env: Env, curve_id: u32) -> bool;
}

#[contractclient(name = "FleetClient")]
pub trait FleetTrait {
    fn active_version(env: Env) -> u32;
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Groth16Proof {
    pub a: BytesN<64>,
    pub b: BytesN<128>,
    pub c: BytesN<64>,
}

#[contractclient(name = "VerifierClient")]
pub trait VerifierTrait {
    fn verify(env: Env, proof: Groth16Proof, pub_inputs: Vec<BytesN<32>>) -> bool;
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum VaultError {
    CurveBroken = 1,
    ClassicalDisabled = 2,
    InvalidNonce = 3,
    PqCommitmentMismatch = 4,
    InvalidAmount = 5,
    CommitNotFound = 6,
    RecoveryDelayNotMet = 7,
    NullifierAlreadyUsed = 8,
    InvalidZkProof = 9,
    CommitAlreadyExists = 10,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultState {
    pub version: u32,
    pub vault_id: u64,
    pub ed25519_pk: BytesN<32>,
    pub pq_pk_commitment: BytesN<32>,
    pub seed_commitment: BytesN<32>,
    pub canary: Address,
    pub zk_verifier: Address,
    pub fleet: Address,
    pub nonce: u64,
    pub recovery_delay_ledgers: u32,
    pub canary_broken: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StorageReport {
    pub stored_pq_bytes: u32,
    pub raw_mldsa65_pk_bytes: u32,
    pub bytes_saved: u32,
    pub reduction_bps: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpendExecuted {
    #[topic]
    pub mode: u32, // 1 = Ed25519, 2 = ML-DSA-65, 3 = ZK-Escape
    pub vault_id: u64,
    pub token: Address,
    pub amount: i128,
    pub nonce: u64,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryCommitted {
    #[topic]
    pub bind_hash: BytesN<32>,
    pub commit_ledger: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryExecuted {
    #[topic]
    pub nullifier: BytesN<32>,
    pub new_pq_commitment: BytesN<32>,
    pub swept_amount: i128,
}

#[contracttype]
pub enum DataKey {
    Ed25519Pk,
    PqPkCommitment,
    SeedCommitment,
    Canary,
    ZkVerifier,
    Fleet,
    VaultId,
    Nonce,
    RecoveryDelayLedgers,
    Commit(BytesN<32>),
    NullifierUsed(BytesN<32>),
}

fn u256_to_be32(u: &U256) -> BytesN<32> {
    let be = u.to_be_bytes();
    let mut out = [0u8; 32];
    be.copy_into_slice(&mut out);
    BytesN::from_array(u.env(), &out)
}

pub fn poseidon2_pair(env: &Env, a: &BytesN<32>, b: &BytesN<32>) -> BytesN<32> {
    let ua = U256::from_be_bytes(env, &a.clone().into());
    let ub = U256::from_be_bytes(env, &b.clone().into());
    let out = poseidon2_hash::<3, Bn254Fr>(env, &vec![env, ua, ub]);
    u256_to_be32(&out)
}

/// Exact match to `qswitch-zk::circuit::pq_pk_commitment_fr`:
/// `Poseidon2_t3(hi128(sha256(pk)), lo128(sha256(pk)))`.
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

pub fn compute_vault_domain_fr(env: &Env, vault_id: u64) -> BytesN<32> {
    let mut buf = Bytes::from_slice(env, b"QSWITCH-NULL-V1");
    buf.append(&Bytes::from_array(env, &vault_id.to_be_bytes()));
    let digest = env.crypto().sha256(&buf).to_bytes();
    // Match ark_bn254::Fr::from_be_bytes_mod_order(&digest)
    let raw = U256::from_be_bytes(env, &digest.into());
    let fr = Bn254Fr::from_u256(raw);
    u256_to_be32(&fr.to_u256())
}

fn transfer_payload_bytes(
    env: &Env,
    tag: &[u8],
    vault_id: u64,
    token: &Address,
    to: &MuxedAddress,
    amount: i128,
    nonce: u64,
) -> Bytes {
    let mut msg = Bytes::from_slice(env, tag);
    msg.append(&Bytes::from_array(env, &env.ledger().network_id().to_array()));
    msg.append(&Bytes::from_array(env, &vault_id.to_be_bytes()));
    let token_hash = env.crypto().sha256(&token.to_string().to_bytes()).to_bytes();
    let to_hash = env.crypto().sha256(&to.to_strkey().to_bytes()).to_bytes();
    msg.append(&token_hash.into());
    msg.append(&to_hash.into());
    msg.append(&Bytes::from_array(env, &amount.to_be_bytes()));
    msg.append(&Bytes::from_array(env, &nonce.to_be_bytes()));
    msg
}

#[contract]
pub struct QSwitchVaultV1;

#[contractimpl]
impl QSwitchVaultV1 {
    #[allow(clippy::too_many_arguments)]
    pub fn __constructor(
        env: Env,
        ed25519_pk: BytesN<32>,
        pq_pk_commitment: BytesN<32>,
        seed_commitment: BytesN<32>,
        canary: Address,
        zk_verifier: Address,
        fleet: Address,
        vault_id: u64,
        recovery_delay_ledgers: u32,
    ) {
        let inst = env.storage().instance();
        inst.set(&DataKey::Ed25519Pk, &ed25519_pk);
        inst.set(&DataKey::PqPkCommitment, &pq_pk_commitment);
        inst.set(&DataKey::SeedCommitment, &seed_commitment);
        inst.set(&DataKey::Canary, &canary);
        inst.set(&DataKey::ZkVerifier, &zk_verifier);
        inst.set(&DataKey::Fleet, &fleet);
        inst.set(&DataKey::VaultId, &vault_id);
        inst.set(&DataKey::Nonce, &0u64);
        inst.set(&DataKey::RecoveryDelayLedgers, &recovery_delay_ledgers);
        inst.extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
    }

    pub fn version(_env: Env) -> u32 {
        1
    }

    /// Peacetime classical Ed25519 spend.
    /// Automatically freezes with `CurveBroken` the exact ledger `QuantumCanary` trips,
    /// even before the CAP-85 fleet cutover executes.
    pub fn transfer_classical(
        env: Env,
        token: Address,
        to: MuxedAddress,
        amount: i128,
        nonce: u64,
        sig_ed25519: BytesN<64>,
    ) -> Result<(), VaultError> {
        if amount <= 0 {
            return Err(VaultError::InvalidAmount);
        }
        let inst = env.storage().instance();
        let fleet_addr: Address = inst.get(&DataKey::Fleet).unwrap();
        if FleetClient::new(&env, &fleet_addr).active_version() >= 2 {
            return Err(VaultError::ClassicalDisabled);
        }
        let canary_addr: Address = inst.get(&DataKey::Canary).unwrap();
        if CanaryClient::new(&env, &canary_addr).is_broken(&CURVE_ED25519) {
            return Err(VaultError::CurveBroken);
        }
        let cur_nonce: u64 = inst.get(&DataKey::Nonce).unwrap();
        if nonce != cur_nonce {
            return Err(VaultError::InvalidNonce);
        }
        let pk: BytesN<32> = inst.get(&DataKey::Ed25519Pk).unwrap();
        let vault_id: u64 = inst.get(&DataKey::VaultId).unwrap();
        let msg = transfer_payload_bytes(
            &env,
            b"QSWITCH-V1-ED25519",
            vault_id,
            &token,
            &to,
            amount,
            nonce,
        );
        let digest: Bytes = env.crypto().sha256(&msg).to_bytes().into();
        env.crypto().ed25519_verify(&pk, &digest, &sig_ed25519);

        inst.set(&DataKey::Nonce, &(cur_nonce + 1));
        inst.extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
        token::Client::new(&env, &token).transfer(&env.current_contract_address(), &to, &amount);

        SpendExecuted {
            mode: 1,
            vault_id,
            token,
            amount,
            nonce,
        }
        .publish(&env);
        Ok(())
    }

    /// Post-quantum FIPS-204 ML-DSA-65 spend.
    /// Verifies the full 1,952B pubkey matches the stored 32B Poseidon2 commitment (-98.4% rent),
    /// then invokes native Protocol 30 CAP-87 `ml_dsa_65_verify`.
    pub fn transfer_pq(
        env: Env,
        token: Address,
        to: MuxedAddress,
        amount: i128,
        nonce: u64,
        pk_mldsa65: BytesN<1952>,
        sig_mldsa65: BytesN<3309>,
    ) -> Result<(), VaultError> {
        if amount <= 0 {
            return Err(VaultError::InvalidAmount);
        }
        let inst = env.storage().instance();
        let cur_nonce: u64 = inst.get(&DataKey::Nonce).unwrap();
        if nonce != cur_nonce {
            return Err(VaultError::InvalidNonce);
        }
        let stored_commit: BytesN<32> = inst.get(&DataKey::PqPkCommitment).unwrap();
        if compute_pq_commitment(&env, &pk_mldsa65) != stored_commit {
            return Err(VaultError::PqCommitmentMismatch);
        }
        let vault_id: u64 = inst.get(&DataKey::VaultId).unwrap();
        let msg = transfer_payload_bytes(
            &env,
            b"QSWITCH-PQ-TRANSFER",
            vault_id,
            &token,
            &to,
            amount,
            nonce,
        );
        let ctx = Bytes::from_slice(&env, PQ_CONTEXT);
        env.crypto()
            .ml_dsa_65_verify(&pk_mldsa65, &msg, &sig_mldsa65, &ctx);

        inst.set(&DataKey::Nonce, &(cur_nonce + 1));
        inst.extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
        token::Client::new(&env, &token).transfer(&env.current_contract_address(), &to, &amount);

        SpendExecuted {
            mode: 2,
            vault_id,
            token,
            amount,
            nonce,
        }
        .publish(&env);
        Ok(())
    }

    /// Step 1 of anti-frontrunning SDF Stage-3 ZK recovery.
    /// Keyed by `bind_hash` so an attacker cannot overwrite an honest pending commit.
    pub fn commit_recovery(env: Env, bind_hash: BytesN<32>) -> Result<u32, VaultError> {
        let key = DataKey::Commit(bind_hash.clone());
        if env.storage().persistent().has(&key) {
            return Err(VaultError::CommitAlreadyExists);
        }
        let ledger = env.ledger().sequence();
        env.storage().persistent().set(&key, &ledger);
        env.storage()
            .persistent()
            .extend_ttl(&key, TTL_THRESHOLD, TTL_EXTEND_TO);
        RecoveryCommitted {
            bind_hash,
            commit_ledger: ledger,
        }
        .publish(&env);
        Ok(ledger)
    }

    /// Step 2 of SDF Stage-3 ZK recovery: verifies BN254 Groth16 proof via `groth16_verifier`,
    /// checks commit-reveal delay (using `env.ledger().sequence()`, never ms-timestamp assumption),
    /// rotates `PqPkCommitment` to `new_pk_hash_fr`, marks `nullifier` used, and optionally
    /// atomically sweeps funds to a CAP-84 `W...` escape address.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_recovery(
        env: Env,
        proof: Groth16Proof,
        new_pk_hash_fr: BytesN<32>,
        nullifier: BytesN<32>,
        salt_fr: BytesN<32>,
        escape_token: Option<Address>,
        escape_to: Option<MuxedAddress>,
        escape_amount: i128,
    ) -> Result<(), VaultError> {
        let inst = env.storage().instance();
        let bind_hash = poseidon2_pair(&env, &new_pk_hash_fr, &salt_fr);
        let commit_key = DataKey::Commit(bind_hash.clone());
        let commit_ledger: u32 = env
            .storage()
            .persistent()
            .get(&commit_key)
            .ok_or(VaultError::CommitNotFound)?;

        let delay: u32 = inst.get(&DataKey::RecoveryDelayLedgers).unwrap();
        if env.ledger().sequence() < commit_ledger.saturating_add(delay) {
            return Err(VaultError::RecoveryDelayNotMet);
        }

        let null_key = DataKey::NullifierUsed(nullifier.clone());
        if env.storage().persistent().has(&null_key) {
            return Err(VaultError::NullifierAlreadyUsed);
        }

        let seed_commit: BytesN<32> = inst.get(&DataKey::SeedCommitment).unwrap();
        let vault_id: u64 = inst.get(&DataKey::VaultId).unwrap();
        let vault_domain = compute_vault_domain_fr(&env, vault_id);
        let verifier: Address = inst.get(&DataKey::ZkVerifier).unwrap();

        let pub_inputs = vec![
            &env,
            seed_commit,
            nullifier.clone(),
            new_pk_hash_fr.clone(),
            bind_hash,
            vault_domain,
        ];
        let ok = VerifierClient::new(&env, &verifier).verify(&proof, &pub_inputs);
        if !ok {
            return Err(VaultError::InvalidZkProof);
        }

        // State updates before external token call
        env.storage().persistent().set(&null_key, &true);
        env.storage()
            .persistent()
            .extend_ttl(&null_key, TTL_THRESHOLD, TTL_EXTEND_TO);
        env.storage().persistent().remove(&commit_key);
        inst.set(&DataKey::PqPkCommitment, &new_pk_hash_fr);
        inst.extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);

        let mut swept = 0i128;
        if let (Some(token), Some(to)) = (escape_token, escape_to) {
            if escape_amount > 0 {
                token::Client::new(&env, &token).transfer(
                    &env.current_contract_address(),
                    &to,
                    &escape_amount,
                );
                swept = escape_amount;
            }
        }

        RecoveryExecuted {
            nullifier,
            new_pq_commitment: new_pk_hash_fr,
            swept_amount: swept,
        }
        .publish(&env);
        Ok(())
    }

    pub fn pq_commitment_of(env: Env, pk_mldsa65: BytesN<1952>) -> BytesN<32> {
        compute_pq_commitment(&env, &pk_mldsa65)
    }

    pub fn get_commit_ledger(env: Env, bind_hash: BytesN<32>) -> Option<u32> {
        env.storage().persistent().get(&DataKey::Commit(bind_hash))
    }

    pub fn is_nullifier_used(env: Env, nullifier: BytesN<32>) -> bool {
        env.storage()
            .persistent()
            .has(&DataKey::NullifierUsed(nullifier))
    }

    pub fn get_storage_footprint(_env: Env) -> StorageReport {
        // 32B Poseidon2 commitment vs 1,952B raw FIPS-204 ML-DSA-65 public key
        StorageReport {
            stored_pq_bytes: 32,
            raw_mldsa65_pk_bytes: 1952,
            bytes_saved: 1920,
            reduction_bps: 9836, // 98.36% exact
        }
    }

    pub fn get_state(env: Env) -> VaultState {
        let inst = env.storage().instance();
        let canary: Address = inst.get(&DataKey::Canary).unwrap();
        let canary_broken = CanaryClient::new(&env, &canary).is_broken(&CURVE_ED25519);
        VaultState {
            version: 1,
            vault_id: inst.get(&DataKey::VaultId).unwrap(),
            ed25519_pk: inst.get(&DataKey::Ed25519Pk).unwrap(),
            pq_pk_commitment: inst.get(&DataKey::PqPkCommitment).unwrap(),
            seed_commitment: inst.get(&DataKey::SeedCommitment).unwrap(),
            canary,
            zk_verifier: inst.get(&DataKey::ZkVerifier).unwrap(),
            fleet: inst.get(&DataKey::Fleet).unwrap(),
            nonce: inst.get(&DataKey::Nonce).unwrap(),
            recovery_delay_ledgers: inst.get(&DataKey::RecoveryDelayLedgers).unwrap(),
            canary_broken,
        }
    }
}
