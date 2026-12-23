#![no_std]

use soroban_poseidon::poseidon2_hash;
use soroban_sdk::{
    contract, contractclient, contracterror, contractevent, contractimpl, contracttype,
    crypto::bn254::Bn254Fr, token, vec, Address, Bytes, BytesN, Env, MuxedAddress, Vec, U256,
};

const TTL_THRESHOLD: u32 = 50_000;
const TTL_EXTEND_TO: u32 = 500_000;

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

/// Device key type: supports both WebAuthn/Passkey `secp256r1` (65-byte SEC-1 uncompressed)
/// and Ed25519 (32-byte) device keys on the same contract address.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DeviceKey {
    Ed25519(BytesN<32>),
    Secp256r1(BytesN<65>),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryProposal {
    pub new_device_pk: DeviceKey,
    pub new_pk_hash_fr: BytesN<32>,
    pub bind_hash: BytesN<32>,
    pub initiated_ledger: u32,
    pub approvals: Vec<u32>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WalletState {
    pub wallet_id: u64,
    pub active_device: DeviceKey,
    pub guardian_count: u32,
    pub threshold: u32,
    pub nonce: u64,
    pub recovery_count: u32,
    pub recovery_delay_ledgers: u32,
    pub has_active_proposal: bool,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum RecovError {
    InvalidAmount = 1,
    InvalidNonce = 2,
    DeviceKeyRevoked = 3,
    DeviceKeyMismatch = 4,
    InvalidThreshold = 5,
    ProposalNotFound = 6,
    InvalidGuardianIndex = 7,
    GuardianAlreadyApproved = 8,
    InsufficientApprovals = 9,
    RecoveryDelayNotMet = 10,
    NullifierAlreadyUsed = 11,
    InvalidZkProof = 12,
    NewKeyRevoked = 13,
    InvalidBindHash = 14,
    InvalidWebAuthnAuthData = 15,
    InvalidWebAuthnClientData = 16,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DevicePayment {
    #[topic]
    pub nonce: u64,
    pub token: Address,
    pub amount: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryFinalized {
    #[topic]
    pub nullifier: BytesN<32>,
    pub recovery_count: u32,
    pub ledger: u32,
}

#[contracttype]
pub enum DataKey {
    WalletId,
    ActiveDevice,
    Guardians,
    Threshold,
    SeedCommitment,
    ZkVerifier,
    Nonce,
    RecoveryCount,
    RecoveryDelayLedgers,
    ActiveProposal,
    RevokedDevice(BytesN<32>),
    NullifierUsed(BytesN<32>),
}

fn u256_to_be32(u: &U256) -> BytesN<32> {
    let be = u.to_be_bytes();
    let mut out = [0u8; 32];
    be.copy_into_slice(&mut out);
    BytesN::from_array(u.env(), &out)
}

fn poseidon2_pair(env: &Env, a: &BytesN<32>, b: &BytesN<32>) -> BytesN<32> {
    let ua = U256::from_be_bytes(env, &a.clone().into());
    let ub = U256::from_be_bytes(env, &b.clone().into());
    let out = poseidon2_hash::<3, Bn254Fr>(env, &vec![env, ua, ub]);
    u256_to_be32(&out)
}

fn device_key_raw_hash(env: &Env, dk: &DeviceKey) -> BytesN<32> {
    let mut b = Bytes::new(env);
    match dk {
        DeviceKey::Ed25519(pk) => {
            b.push_back(0);
            b.append(&pk.clone().into());
        }
        DeviceKey::Secp256r1(pk) => {
            b.push_back(1);
            b.append(&pk.clone().into());
        }
    }
    env.crypto().sha256(&b).to_bytes()
}

pub fn device_key_fr(env: &Env, dk: &DeviceKey) -> BytesN<32> {
    let digest = device_key_raw_hash(env, dk);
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

fn compute_vault_domain_fr(env: &Env, vault_id: u64) -> BytesN<32> {
    let mut buf = Bytes::from_slice(env, b"QSWITCH-NULL-V1");
    buf.append(&Bytes::from_array(env, &vault_id.to_be_bytes()));
    let digest = env.crypto().sha256(&buf).to_bytes();
    let raw = U256::from_be_bytes(env, &digest.into());
    let fr = Bn254Fr::from_u256(raw);
    u256_to_be32(&fr.to_u256())
}

fn compute_pay_digest(
    env: &Env,
    wallet_id: u64,
    token: &Address,
    to: &MuxedAddress,
    amount: i128,
    nonce: u64,
) -> BytesN<32> {
    let mut msg = Bytes::from_slice(env, b"QSWITCH-RECOV-PAY");
    msg.append(&Bytes::from_array(env, &env.ledger().network_id().to_array()));
    msg.append(&Bytes::from_array(env, &wallet_id.to_be_bytes()));
    msg.append(&env.crypto().sha256(&token.to_string().to_bytes()).to_bytes().into());
    msg.append(&env.crypto().sha256(&to.to_strkey().to_bytes()).to_bytes().into());
    msg.append(&Bytes::from_array(env, &amount.to_be_bytes()));
    msg.append(&Bytes::from_array(env, &nonce.to_be_bytes()));
    env.crypto().sha256(&msg).to_bytes()
}

fn encode_base64url_32(input: &[u8; 32]) -> [u8; 43] {
    const ALPH: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = [0u8; 43];
    let mut i = 0;
    let mut o = 0;
    while i < 30 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out[o] = ALPH[((n >> 18) & 0x3f) as usize];
        out[o + 1] = ALPH[((n >> 12) & 0x3f) as usize];
        out[o + 2] = ALPH[((n >> 6) & 0x3f) as usize];
        out[o + 3] = ALPH[(n & 0x3f) as usize];
        i += 3;
        o += 4;
    }
    let n = ((input[30] as u32) << 16) | ((input[31] as u32) << 8);
    out[40] = ALPH[((n >> 18) & 0x3f) as usize];
    out[41] = ALPH[((n >> 12) & 0x3f) as usize];
    out[42] = ALPH[((n >> 6) & 0x3f) as usize];
    out
}

fn bytes_contains(haystack: &Bytes, needle: &[u8]) -> bool {
    let h_len = haystack.len();
    let n_len = needle.len() as u32;
    if n_len == 0 {
        return true;
    }
    if h_len < n_len {
        return false;
    }
    let max_start = h_len - n_len;
    let mut i = 0u32;
    while i <= max_start {
        let mut matched = true;
        let mut j = 0u32;
        while j < n_len {
            if haystack.get_unchecked(i + j) != needle[j as usize] {
                matched = false;
                break;
            }
            j += 1;
        }
        if matched {
            return true;
        }
        i += 1;
    }
    false
}

fn verify_device_sig(env: &Env, dk: &DeviceKey, digest: &BytesN<32>, sig: &BytesN<64>) {
    match dk {
        DeviceKey::Ed25519(pk) => {
            env.crypto()
                .ed25519_verify(pk, &digest.clone().into(), sig);
        }
        DeviceKey::Secp256r1(pk) => {
            let h = env.crypto().sha256(&digest.clone().into());
            env.crypto().secp256r1_verify(pk, &h, sig);
        }
    }
}

/// Same-address lost-phone recoverable smart wallet (QSwitch 2.0 Track 2).
/// Supports WebAuthn/Passkey secp256r1 and Ed25519 device keys, M-of-N guardians,
/// BN254 Groth16 seed proof, and permanent revocation of lost device keys.
#[contract]
pub struct QSwitchRecoverableWallet;

#[contractimpl]
impl QSwitchRecoverableWallet {
    #[allow(clippy::too_many_arguments)]
    pub fn __constructor(
        env: Env,
        device_pk: DeviceKey,
        guardians: Vec<BytesN<32>>,
        threshold: u32,
        seed_commitment: BytesN<32>,
        zk_verifier: Address,
        wallet_id: u64,
        recovery_delay_ledgers: u32,
    ) -> Result<(), RecovError> {
        if threshold == 0 || threshold > guardians.len() {
            return Err(RecovError::InvalidThreshold);
        }
        let inst = env.storage().instance();
        inst.set(&DataKey::WalletId, &wallet_id);
        inst.set(&DataKey::ActiveDevice, &device_pk);
        inst.set(&DataKey::Guardians, &guardians);
        inst.set(&DataKey::Threshold, &threshold);
        inst.set(&DataKey::SeedCommitment, &seed_commitment);
        inst.set(&DataKey::ZkVerifier, &zk_verifier);
        inst.set(&DataKey::Nonce, &0u64);
        inst.set(&DataKey::RecoveryCount, &0u32);
        inst.set(&DataKey::RecoveryDelayLedgers, &recovery_delay_ledgers);
        inst.extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
        Ok(())
    }

    pub fn device_pk_fr(env: Env, dk: DeviceKey) -> BytesN<32> {
        device_key_fr(&env, &dk)
    }

    pub fn is_device_revoked(env: Env, dk: DeviceKey) -> bool {
        let h = device_key_raw_hash(&env, &dk);
        env.storage().persistent().has(&DataKey::RevokedDevice(h))
    }

    pub fn pay_device(
        env: Env,
        token: Address,
        to: MuxedAddress,
        amount: i128,
        nonce: u64,
        signer_pk: DeviceKey,
        sig: BytesN<64>,
    ) -> Result<(), RecovError> {
        if amount <= 0 {
            return Err(RecovError::InvalidAmount);
        }
        let h = device_key_raw_hash(&env, &signer_pk);
        if env.storage().persistent().has(&DataKey::RevokedDevice(h)) {
            return Err(RecovError::DeviceKeyRevoked);
        }
        let inst = env.storage().instance();
        let active: DeviceKey = inst.get(&DataKey::ActiveDevice).unwrap();
        if signer_pk != active {
            return Err(RecovError::DeviceKeyMismatch);
        }
        let cur_nonce: u64 = inst.get(&DataKey::Nonce).unwrap();
        if nonce != cur_nonce {
            return Err(RecovError::InvalidNonce);
        }
        let wallet_id: u64 = inst.get(&DataKey::WalletId).unwrap();
        let digest = compute_pay_digest(&env, wallet_id, &token, &to, amount, nonce);
        verify_device_sig(&env, &signer_pk, &digest, &sig);

        inst.set(&DataKey::Nonce, &(cur_nonce + 1));
        inst.extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
        token::Client::new(&env, &token).transfer(&env.current_contract_address(), &to, &amount);

        DevicePayment {
            nonce,
            token,
            amount,
        }
        .publish(&env);
        Ok(())
    }

    /// Read-only canonical 32-byte payment challenge identical to `pay_device`.
    pub fn pay_challenge(
        env: Env,
        token: Address,
        to: MuxedAddress,
        amount: i128,
        nonce: u64,
    ) -> BytesN<32> {
        let wallet_id: u64 = env.storage().instance().get(&DataKey::WalletId).unwrap();
        compute_pay_digest(&env, wallet_id, &token, &to, amount, nonce)
    }

    /// Verify a real hardware WebAuthn/Passkey (ES256 / secp256r1) assertion and execute payment.
    /// Checks UP (0x01) + UV (0x04) flags, `webauthn.get` type, exact base64url(challenge),
    /// and native Protocol 30 `secp256r1_verify(pk, sha256(authData || sha256(clientDataJSON)), sig)`.
    #[allow(clippy::too_many_arguments)]
    pub fn pay_webauthn(
        env: Env,
        token: Address,
        to: MuxedAddress,
        amount: i128,
        nonce: u64,
        signer_pk: DeviceKey,
        authenticator_data: Bytes,
        client_data_json: Bytes,
        sig: BytesN<64>,
    ) -> Result<(), RecovError> {
        if amount <= 0 {
            return Err(RecovError::InvalidAmount);
        }
        let pk = match signer_pk {
            DeviceKey::Secp256r1(ref pk) => pk,
            _ => return Err(RecovError::DeviceKeyMismatch),
        };
        let h = device_key_raw_hash(&env, &signer_pk);
        if env.storage().persistent().has(&DataKey::RevokedDevice(h)) {
            return Err(RecovError::DeviceKeyRevoked);
        }
        let inst = env.storage().instance();
        let active: DeviceKey = inst.get(&DataKey::ActiveDevice).unwrap();
        if signer_pk != active {
            return Err(RecovError::DeviceKeyMismatch);
        }
        let cur_nonce: u64 = inst.get(&DataKey::Nonce).unwrap();
        if nonce != cur_nonce {
            return Err(RecovError::InvalidNonce);
        }
        if authenticator_data.len() < 37 || (authenticator_data.get_unchecked(32) & 0x05) != 0x05 {
            return Err(RecovError::InvalidWebAuthnAuthData);
        }
        let wallet_id: u64 = inst.get(&DataKey::WalletId).unwrap();
        let digest = compute_pay_digest(&env, wallet_id, &token, &to, amount, nonce);
        let challenge_b64 = encode_base64url_32(&digest.to_array());
        let mut challenge_needle = [0u8; 57];
        challenge_needle[..13].copy_from_slice(b"\"challenge\":\"");
        challenge_needle[13..56].copy_from_slice(&challenge_b64);
        challenge_needle[56] = b'"';
        if !bytes_contains(&client_data_json, b"\"type\":\"webauthn.get\"")
            || !bytes_contains(&client_data_json, &challenge_needle)
        {
            return Err(RecovError::InvalidWebAuthnClientData);
        }

        let client_hash = env.crypto().sha256(&client_data_json).to_bytes();
        let mut payload = authenticator_data;
        payload.append(&client_hash.into());
        let msg_hash = env.crypto().sha256(&payload);
        env.crypto().secp256r1_verify(pk, &msg_hash, &sig);

        inst.set(&DataKey::Nonce, &(cur_nonce + 1));
        inst.extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
        token::Client::new(&env, &token).transfer(&env.current_contract_address(), &to, &amount);

        DevicePayment {
            nonce,
            token,
            amount,
        }
        .publish(&env);
        Ok(())
    }

    /// Prevent revoked old device from attempting to re-authorize or modify authority.
    pub fn initiate_recovery(
        env: Env,
        new_device_pk: DeviceKey,
        bind_hash: BytesN<32>,
    ) -> Result<u32, RecovError> {
        let new_h = device_key_raw_hash(&env, &new_device_pk);
        if env.storage().persistent().has(&DataKey::RevokedDevice(new_h)) {
            return Err(RecovError::NewKeyRevoked);
        }
        let new_fr = device_key_fr(&env, &new_device_pk);
        let ledger = env.ledger().sequence();
        let prop = RecoveryProposal {
            new_device_pk,
            new_pk_hash_fr: new_fr,
            bind_hash,
            initiated_ledger: ledger,
            approvals: Vec::new(&env),
        };
        env.storage()
            .persistent()
            .set(&DataKey::ActiveProposal, &prop);
        env.storage()
            .persistent()
            .extend_ttl(&DataKey::ActiveProposal, TTL_THRESHOLD, TTL_EXTEND_TO);
        Ok(ledger)
    }

    pub fn approve_recovery(
        env: Env,
        guardian_idx: u32,
        guardian_sig: BytesN<64>,
    ) -> Result<u32, RecovError> {
        let inst = env.storage().instance();
        let guardians: Vec<BytesN<32>> = inst.get(&DataKey::Guardians).unwrap();
        if guardian_idx >= guardians.len() {
            return Err(RecovError::InvalidGuardianIndex);
        }
        let mut prop: RecoveryProposal = env
            .storage()
            .persistent()
            .get(&DataKey::ActiveProposal)
            .ok_or(RecovError::ProposalNotFound)?;
        for a in prop.approvals.iter() {
            if a == guardian_idx {
                return Err(RecovError::GuardianAlreadyApproved);
            }
        }
        let wallet_id: u64 = inst.get(&DataKey::WalletId).unwrap();
        let mut msg = Bytes::from_slice(&env, b"QSWITCH-RECOV-GUARDIAN");
        msg.append(&Bytes::from_array(&env, &env.ledger().network_id().to_array()));
        msg.append(&Bytes::from_array(&env, &wallet_id.to_be_bytes()));
        msg.append(&prop.bind_hash.clone().into());
        msg.append(&prop.new_pk_hash_fr.clone().into());
        let digest = env.crypto().sha256(&msg).to_bytes();
        let gpk = guardians.get(guardian_idx).unwrap();
        env.crypto()
            .ed25519_verify(&gpk, &digest.into(), &guardian_sig);

        prop.approvals.push_back(guardian_idx);
        let cnt = prop.approvals.len();
        env.storage()
            .persistent()
            .set(&DataKey::ActiveProposal, &prop);
        env.storage()
            .persistent()
            .extend_ttl(&DataKey::ActiveProposal, TTL_THRESHOLD, TTL_EXTEND_TO);
        Ok(cnt)
    }

    pub fn finalize_recovery(
        env: Env,
        proof: Groth16Proof,
        nullifier: BytesN<32>,
        salt_fr: BytesN<32>,
    ) -> Result<(), RecovError> {
        let inst = env.storage().instance();
        let prop: RecoveryProposal = env
            .storage()
            .persistent()
            .get(&DataKey::ActiveProposal)
            .ok_or(RecovError::ProposalNotFound)?;
        let threshold: u32 = inst.get(&DataKey::Threshold).unwrap();
        if prop.approvals.len() < threshold {
            return Err(RecovError::InsufficientApprovals);
        }
        let delay: u32 = inst.get(&DataKey::RecoveryDelayLedgers).unwrap();
        if env.ledger().sequence() < prop.initiated_ledger.saturating_add(delay) {
            return Err(RecovError::RecoveryDelayNotMet);
        }
        let null_key = DataKey::NullifierUsed(nullifier.clone());
        if env.storage().persistent().has(&null_key) {
            return Err(RecovError::NullifierAlreadyUsed);
        }
        let recomputed_bind = poseidon2_pair(&env, &prop.new_pk_hash_fr, &salt_fr);
        if recomputed_bind != prop.bind_hash {
            return Err(RecovError::InvalidBindHash);
        }
        let seed_commit: BytesN<32> = inst.get(&DataKey::SeedCommitment).unwrap();
        let wallet_id: u64 = inst.get(&DataKey::WalletId).unwrap();
        let domain = compute_vault_domain_fr(&env, wallet_id);
        let verifier: Address = inst.get(&DataKey::ZkVerifier).unwrap();

        let pub_inputs = vec![
            &env,
            seed_commit,
            nullifier.clone(),
            prop.new_pk_hash_fr.clone(),
            prop.bind_hash,
            domain,
        ];
        if !VerifierClient::new(&env, &verifier).verify(&proof, &pub_inputs) {
            return Err(RecovError::InvalidZkProof);
        }

        // Permanently revoke old device key & rotate active key on the SAME contract address!
        let old_device: DeviceKey = inst.get(&DataKey::ActiveDevice).unwrap();
        let old_h = device_key_raw_hash(&env, &old_device);
        env.storage()
            .persistent()
            .set(&DataKey::RevokedDevice(old_h.clone()), &true);
        env.storage().persistent().extend_ttl(
            &DataKey::RevokedDevice(old_h),
            TTL_THRESHOLD,
            TTL_EXTEND_TO,
        );
        env.storage().persistent().set(&null_key, &true);
        env.storage()
            .persistent()
            .extend_ttl(&null_key, TTL_THRESHOLD, TTL_EXTEND_TO);
        env.storage().persistent().remove(&DataKey::ActiveProposal);

        let r_cnt: u32 = inst.get(&DataKey::RecoveryCount).unwrap();
        inst.set(&DataKey::ActiveDevice, &prop.new_device_pk);
        inst.set(&DataKey::RecoveryCount, &(r_cnt + 1));
        inst.extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);

        RecoveryFinalized {
            nullifier,
            recovery_count: r_cnt + 1,
            ledger: env.ledger().sequence(),
        }
        .publish(&env);
        Ok(())
    }

    pub fn is_nullifier_used(env: Env, nullifier: BytesN<32>) -> bool {
        env.storage()
            .persistent()
            .has(&DataKey::NullifierUsed(nullifier))
    }

    pub fn get_state(env: Env) -> WalletState {
        let inst = env.storage().instance();
        let guardians: Vec<BytesN<32>> = inst.get(&DataKey::Guardians).unwrap();
        WalletState {
            wallet_id: inst.get(&DataKey::WalletId).unwrap(),
            active_device: inst.get(&DataKey::ActiveDevice).unwrap(),
            guardian_count: guardians.len(),
            threshold: inst.get(&DataKey::Threshold).unwrap(),
            nonce: inst.get(&DataKey::Nonce).unwrap(),
            recovery_count: inst.get(&DataKey::RecoveryCount).unwrap(),
            recovery_delay_ledgers: inst.get(&DataKey::RecoveryDelayLedgers).unwrap(),
            has_active_proposal: env.storage().persistent().has(&DataKey::ActiveProposal),
        }
    }

    pub fn get_active_proposal(env: Env) -> Option<RecoveryProposal> {
        env.storage().persistent().get(&DataKey::ActiveProposal)
    }
}
