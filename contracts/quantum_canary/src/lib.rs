#![no_std]

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, token, Address, Bytes,
    BytesN, Env,
};

pub const CURVE_ED25519: u32 = 1;
pub const CURVE_SECP256R1: u32 = 2;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum CanaryError {
    AlreadyRegistered = 1,
    NotRegistered = 2,
    AlreadyBroken = 3,
    UnsupportedCurve = 4,
    InvalidKeyLength = 5,
    InvalidSigLength = 6,
    InvalidAmount = 7,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanaryEntry {
    pub pubkey: Bytes,
    pub challenge_msg: Bytes,
    pub is_drill: bool,
    pub broken: bool,
    pub broken_ledger: u32,
    pub claimer: Option<Address>,
    pub bounty_asset: Address,
    pub bounty_amount: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanaryTripped {
    #[topic]
    pub curve_id: u32,
    pub is_drill: bool,
    pub broken_ledger: u32,
    pub claimer: Address,
    pub bounty_paid: i128,
}

#[contracttype]
pub enum DataKey {
    Admin,
    Canary(u32),
}

#[contract]
pub struct QuantumCanary;

#[contractimpl]
impl QuantumCanary {
    pub fn __constructor(env: Env, admin: Address) {
        env.storage().instance().set(&DataKey::Admin, &admin);
    }

    pub fn register_canary(
        env: Env,
        curve_id: u32,
        pubkey: Bytes,
        challenge_msg: Bytes,
        is_drill: bool,
        bounty_asset: Address,
    ) -> Result<(), CanaryError> {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();

        let key = DataKey::Canary(curve_id);
        if env.storage().persistent().has(&key) {
            return Err(CanaryError::AlreadyRegistered);
        }

        match curve_id {
            CURVE_ED25519 => {
                if pubkey.len() != 32 {
                    return Err(CanaryError::InvalidKeyLength);
                }
            }
            CURVE_SECP256R1 => {
                if pubkey.len() != 65 {
                    return Err(CanaryError::InvalidKeyLength);
                }
            }
            _ => return Err(CanaryError::UnsupportedCurve),
        }

        let entry = CanaryEntry {
            pubkey,
            challenge_msg,
            is_drill,
            broken: false,
            broken_ledger: 0,
            claimer: None,
            bounty_asset,
            bounty_amount: 0,
        };
        env.storage().persistent().set(&key, &entry);
        env.storage().persistent().extend_ttl(&key, 50_000, 500_000);
        Ok(())
    }

    pub fn fund_bounty(
        env: Env,
        from: Address,
        curve_id: u32,
        amount: i128,
    ) -> Result<(), CanaryError> {
        if amount <= 0 {
            return Err(CanaryError::InvalidAmount);
        }
        from.require_auth();
        let key = DataKey::Canary(curve_id);
        let mut entry: CanaryEntry = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(CanaryError::NotRegistered)?;
        if entry.broken {
            return Err(CanaryError::AlreadyBroken);
        }
        let client = token::Client::new(&env, &entry.bounty_asset);
        client.transfer(&from, &env.current_contract_address(), &amount);
        entry.bounty_amount = entry.bounty_amount.checked_add(amount).unwrap();
        env.storage().persistent().set(&key, &entry);
        env.storage().persistent().extend_ttl(&key, 50_000, 500_000);
        Ok(())
    }

    /// Permissionless Q-Day trip: only a mathematically valid signature over
    /// `entry.challenge_msg` for `entry.pubkey` flips `broken = true`.
    /// Note: panics inside Soroban host crypto verification if signature is invalid.
    pub fn trip_canary(
        env: Env,
        curve_id: u32,
        signature: Bytes,
        claimer: Address,
    ) -> Result<(), CanaryError> {
        let key = DataKey::Canary(curve_id);
        let mut entry: CanaryEntry = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(CanaryError::NotRegistered)?;
        if entry.broken {
            return Err(CanaryError::AlreadyBroken);
        }

        match curve_id {
            CURVE_ED25519 => {
                if signature.len() != 64 {
                    return Err(CanaryError::InvalidSigLength);
                }
                let pk: BytesN<32> = entry.pubkey.clone().try_into().unwrap();
                let sig: BytesN<64> = signature.try_into().unwrap();
                env.crypto()
                    .ed25519_verify(&pk, &entry.challenge_msg, &sig);
            }
            CURVE_SECP256R1 => {
                if signature.len() != 64 {
                    return Err(CanaryError::InvalidSigLength);
                }
                let pk: BytesN<65> = entry.pubkey.clone().try_into().unwrap();
                let sig: BytesN<64> = signature.try_into().unwrap();
                let digest = env.crypto().sha256(&entry.challenge_msg);
                env.crypto().secp256r1_verify(&pk, &digest, &sig);
            }
            _ => return Err(CanaryError::UnsupportedCurve),
        }

        let ledger = env.ledger().sequence();
        let paid = entry.bounty_amount;
        entry.broken = true;
        entry.broken_ledger = ledger;
        entry.claimer = Some(claimer.clone());
        entry.bounty_amount = 0;

        env.storage().persistent().set(&key, &entry);
        env.storage().persistent().extend_ttl(&key, 50_000, 500_000);

        if paid > 0 {
            let client = token::Client::new(&env, &entry.bounty_asset);
            client.transfer(&env.current_contract_address(), &claimer, &paid);
        }

        CanaryTripped {
            curve_id,
            is_drill: entry.is_drill,
            broken_ledger: ledger,
            claimer,
            bounty_paid: paid,
        }
        .publish(&env);

        Ok(())
    }

    pub fn is_broken(env: Env, curve_id: u32) -> bool {
        let key = DataKey::Canary(curve_id);
        match env.storage().persistent().get::<DataKey, CanaryEntry>(&key) {
            Some(entry) => entry.broken,
            None => false,
        }
    }

    pub fn get_canary(env: Env, curve_id: u32) -> Result<CanaryEntry, CanaryError> {
        let key = DataKey::Canary(curve_id);
        env.storage()
            .persistent()
            .get(&key)
            .ok_or(CanaryError::NotRegistered)
    }
}
