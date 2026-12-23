#![no_std]

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, token, Address, Bytes, BytesN, Env,
    MuxedAddress,
};

pub const PQ_CONTEXT: &[u8] = b"fp-vault-mldsa65-v1";
const TTL_THRESHOLD: u32 = 50_000;
const TTL_EXTEND_TO: u32 = 500_000;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum FpError {
    InvalidNonce = 1,
    InvalidAmount = 2,
    ClassicalDisabled = 3,
    PqCommitmentMismatch = 4,
}

#[contracttype]
pub enum DataKey {
    Ed25519Pk,
    PqSha256Hash,
    VaultId,
    Nonce,
}

fn transfer_msg(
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
    msg.append(&env.crypto().sha256(&token.to_string().to_bytes()).to_bytes().into());
    msg.append(&env.crypto().sha256(&to.to_strkey().to_bytes()).to_bytes().into());
    msg.append(&Bytes::from_array(env, &amount.to_be_bytes()));
    msg.append(&Bytes::from_array(env, &nonce.to_be_bytes()));
    msg
}

/// Standalone SHA-256(pk) Pubkey-Fingerprint Vault v2 (PQ-only, classical permanently disabled).
#[contract]
pub struct FingerprintVaultV2;

#[contractimpl]
impl FingerprintVaultV2 {
    pub fn __constructor(env: Env, ed25519_pk: BytesN<32>, pq_sha256_hash: BytesN<32>, vault_id: u64) {
        let inst = env.storage().instance();
        inst.set(&DataKey::Ed25519Pk, &ed25519_pk);
        inst.set(&DataKey::PqSha256Hash, &pq_sha256_hash);
        inst.set(&DataKey::VaultId, &vault_id);
        inst.set(&DataKey::Nonce, &0u64);
        inst.extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
    }

    pub fn version(_env: Env) -> u32 {
        2
    }

    pub fn transfer_classical(
        _env: Env,
        _token: Address,
        _to: MuxedAddress,
        _amount: i128,
        _nonce: u64,
        _sig_ed25519: BytesN<64>,
    ) -> Result<(), FpError> {
        Err(FpError::ClassicalDisabled)
    }

    pub fn transfer_pq(
        env: Env,
        token: Address,
        to: MuxedAddress,
        amount: i128,
        nonce: u64,
        pk_mldsa65: BytesN<1952>,
        sig_mldsa65: BytesN<3309>,
    ) -> Result<(), FpError> {
        if amount <= 0 {
            return Err(FpError::InvalidAmount);
        }
        let inst = env.storage().instance();
        let cur: u64 = inst.get(&DataKey::Nonce).unwrap();
        if nonce != cur {
            return Err(FpError::InvalidNonce);
        }
        let stored_hash: BytesN<32> = inst.get(&DataKey::PqSha256Hash).unwrap();
        let actual_hash = env.crypto().sha256(&pk_mldsa65.clone().into()).to_bytes();
        if actual_hash != stored_hash {
            return Err(FpError::PqCommitmentMismatch);
        }
        let vid: u64 = inst.get(&DataKey::VaultId).unwrap();
        let msg = transfer_msg(&env, b"FP-VAULT-PQ", vid, &token, &to, amount, nonce);
        let ctx = Bytes::from_slice(&env, PQ_CONTEXT);
        env.crypto()
            .ml_dsa_65_verify(&pk_mldsa65, &msg, &sig_mldsa65, &ctx);

        inst.set(&DataKey::Nonce, &(cur + 1));
        inst.extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
        token::Client::new(&env, &token).transfer(&env.current_contract_address(), &to, &amount);
        Ok(())
    }

    /// Classical re-key / rollback disabled permanently.
    pub fn upgrade_to_pq(_env: Env, _new_wasm_hash: BytesN<32>, _sig_ed25519: BytesN<64>) -> Result<(), FpError> {
        Err(FpError::ClassicalDisabled)
    }

    pub fn extend_ttl(env: Env) {
        env.storage().instance().extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
    }
}
