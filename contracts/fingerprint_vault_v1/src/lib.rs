#![no_std]

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, token, Address, Bytes, BytesN, Env,
    MuxedAddress,
};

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

/// Standalone SHA-256(pk) Pubkey-Fingerprint Vault v1 (baseline without CAP-85 or Groth16).
/// Upgrades individually via native `update_current_contract_wasm` signed by the vault's Ed25519 key.
#[contract]
pub struct FingerprintVaultV1;

#[contractimpl]
impl FingerprintVaultV1 {
    pub fn __constructor(env: Env, ed25519_pk: BytesN<32>, pq_sha256_hash: BytesN<32>, vault_id: u64) {
        let inst = env.storage().instance();
        inst.set(&DataKey::Ed25519Pk, &ed25519_pk);
        inst.set(&DataKey::PqSha256Hash, &pq_sha256_hash);
        inst.set(&DataKey::VaultId, &vault_id);
        inst.set(&DataKey::Nonce, &0u64);
        inst.extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
    }

    pub fn version(_env: Env) -> u32 {
        1
    }

    pub fn transfer_classical(
        env: Env,
        token: Address,
        to: MuxedAddress,
        amount: i128,
        nonce: u64,
        sig_ed25519: BytesN<64>,
    ) -> Result<(), FpError> {
        if amount <= 0 {
            return Err(FpError::InvalidAmount);
        }
        let inst = env.storage().instance();
        let cur: u64 = inst.get(&DataKey::Nonce).unwrap();
        if nonce != cur {
            return Err(FpError::InvalidNonce);
        }
        let pk: BytesN<32> = inst.get(&DataKey::Ed25519Pk).unwrap();
        let vid: u64 = inst.get(&DataKey::VaultId).unwrap();
        let digest = env
            .crypto()
            .sha256(&transfer_msg(&env, b"FP-VAULT-ED25519", vid, &token, &to, amount, nonce))
            .to_bytes();
        env.crypto().ed25519_verify(&pk, &digest.into(), &sig_ed25519);
        inst.set(&DataKey::Nonce, &(cur + 1));
        inst.extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
        token::Client::new(&env, &token).transfer(&env.current_contract_address(), &to, &amount);
        Ok(())
    }

    /// Per-instance native WASM upgrade (non-CAP-85 baseline).
    pub fn upgrade_to_pq(env: Env, new_wasm_hash: BytesN<32>, sig_ed25519: BytesN<64>) {
        let inst = env.storage().instance();
        let pk: BytesN<32> = inst.get(&DataKey::Ed25519Pk).unwrap();
        let vid: u64 = inst.get(&DataKey::VaultId).unwrap();
        let mut msg = Bytes::from_slice(&env, b"FP-VAULT-UPGRADE");
        msg.append(&Bytes::from_array(&env, &env.ledger().network_id().to_array()));
        msg.append(&Bytes::from_array(&env, &vid.to_be_bytes()));
        msg.append(&new_wasm_hash.clone().into());
        let digest = env.crypto().sha256(&msg).to_bytes();
        env.crypto().ed25519_verify(&pk, &digest.into(), &sig_ed25519);
        inst.extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
        env.deployer().update_current_contract_wasm(new_wasm_hash);
    }

    pub fn extend_ttl(env: Env) {
        env.storage().instance().extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
    }
}
