#![no_std]

use soroban_poseidon::poseidon2_hash;
use soroban_sdk::{
    contract, contractclient, contracterror, contractevent, contractimpl, contracttype,
    crypto::bn254::Bn254Fr, vec, Address, Bytes, BytesN, ContractExecutable,
    ContractExecutableRef, Env, IntoVal, String, Val, Vec, U256,
};

pub const CURVE_ED25519: u32 = 1;
pub const DEFAULT_TAG: &str = "qswitch-vault";
pub const PQ_CONTEXT: &[u8] = b"qswitch-fleet-v1";
const TTL_THRESHOLD: u32 = 50_000;
const TTL_EXTEND_TO: u32 = 500_000;

#[contractclient(name = "CanaryClient")]
pub trait CanaryTrait {
    fn is_broken(env: Env, curve_id: u32) -> bool;
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum FleetError {
    CanaryNotBroken = 1,
    AlreadyCutover = 2,
    InvalidNonce = 3,
    PqCommitmentMismatch = 4,
    TooManyVaults = 5,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FleetStatus {
    pub tag: String,
    pub v1_wasm: BytesN<32>,
    pub v2_wasm: BytesN<32>,
    pub active_wasm: BytesN<32>,
    pub cutover_done: bool,
    pub cutover_ledger: u32,
    pub vault_count: u32,
    pub fallback_mode: bool,
    pub active_version: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultDeployed {
    #[topic]
    pub vault: Address,
    pub index: u32,
    pub tag: String,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FleetCutover {
    pub ledger: u32,
    pub v2_wasm: BytesN<32>,
    pub vault_count: u32,
    pub trigger_pq_admin: bool,
}

#[contracttype]
pub enum DataKey {
    AdminPqHash,
    Canary,
    V1Wasm,
    V2Wasm,
    RefTag,
    CutoverDone,
    CutoverLedger,
    Vaults,
    Nonce,
    FallbackMode,
}

fn compute_pq_commitment(env: &Env, pk_mldsa65: &BytesN<1952>) -> BytesN<32> {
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
    let be = out.to_be_bytes();
    let mut res = [0u8; 32];
    be.copy_into_slice(&mut res);
    BytesN::from_array(env, &res)
}

fn fleet_cutover_msg(env: &Env, nonce: u64, v2_wasm: &BytesN<32>) -> Bytes {
    let mut msg = Bytes::from_slice(env, b"QSWITCH-FLEET-CUTOVER");
    msg.append(&Bytes::from_array(env, &env.ledger().network_id().to_array()));
    msg.append(&Bytes::from_array(env, &nonce.to_be_bytes()));
    msg.append(&v2_wasm.clone().into());
    msg
}

#[contract]
pub struct QSwitchFleet;

#[contractimpl]
impl QSwitchFleet {
    pub fn __constructor(
        env: Env,
        admin_pq_hash: BytesN<32>,
        canary: Address,
        v1_wasm: BytesN<32>,
        v2_wasm: BytesN<32>,
        fallback_mode: bool,
    ) {
        let tag = String::from_str(&env, DEFAULT_TAG);
        let inst = env.storage().instance();
        inst.set(&DataKey::AdminPqHash, &admin_pq_hash);
        inst.set(&DataKey::Canary, &canary);
        inst.set(&DataKey::V1Wasm, &v1_wasm);
        inst.set(&DataKey::V2Wasm, &v2_wasm);
        inst.set(&DataKey::RefTag, &tag);
        inst.set(&DataKey::CutoverDone, &false);
        inst.set(&DataKey::CutoverLedger, &0u32);
        inst.set(&DataKey::Vaults, &Vec::<Address>::new(&env));
        inst.set(&DataKey::Nonce, &0u64);
        inst.set(&DataKey::FallbackMode, &fallback_mode);

        if !fallback_mode {
            env.executable_refs().set(&tag, &v1_wasm);
            env.executable_refs()
                .extend_ttl(&tag, TTL_THRESHOLD, TTL_EXTEND_TO);
        }
        inst.extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
    }

    /// Deploy a new vault referencing this fleet's CAP-85 `ExternalRef` tag.
    pub fn deploy_vault(env: Env, salt: BytesN<32>, init_args: Vec<Val>) -> Address {
        let inst = env.storage().instance();
        let fallback: bool = inst.get(&DataKey::FallbackMode).unwrap();
        let tag: String = inst.get(&DataKey::RefTag).unwrap();
        let cutover_done: bool = inst.get(&DataKey::CutoverDone).unwrap();

        let executable = if fallback {
            let hash_key = if cutover_done {
                DataKey::V2Wasm
            } else {
                DataKey::V1Wasm
            };
            let wasm_hash: BytesN<32> = inst.get(&hash_key).unwrap();
            ContractExecutable::Wasm(wasm_hash)
        } else {
            ContractExecutable::ExternalRef(ContractExecutableRef {
                owner: env.current_contract_address(),
                tag: tag.clone(),
            })
        };

        let vault = env
            .deployer()
            .with_current_contract(salt)
            .deploy_contract(executable, init_args);

        let mut vaults: Vec<Address> = inst.get(&DataKey::Vaults).unwrap();
        let index = vaults.len();
        vaults.push_back(vault.clone());
        inst.set(&DataKey::Vaults, &vaults);
        inst.extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);

        VaultDeployed { vault: vault.clone(), index, tag }.publish(&env);
        vault
    }

    /// Typed convenience deployer for QSwitch vaults using this fleet's CAP-85 `ExternalRef` tag.
    #[allow(clippy::too_many_arguments)]
    pub fn deploy_qswitch_vault(
        env: Env,
        salt: BytesN<32>,
        ed25519_pk: BytesN<32>,
        pq_pk_commitment: BytesN<32>,
        seed_commitment: BytesN<32>,
        zk_verifier: Address,
        vault_id: u64,
        recovery_delay_ledgers: u32,
    ) -> Address {
        let canary: Address = env.storage().instance().get(&DataKey::Canary).unwrap();
        let fleet = env.current_contract_address();
        let mut init_args: Vec<Val> = Vec::new(&env);
        init_args.push_back(ed25519_pk.into_val(&env));
        init_args.push_back(pq_pk_commitment.into_val(&env));
        init_args.push_back(seed_commitment.into_val(&env));
        init_args.push_back(canary.into_val(&env));
        init_args.push_back(zk_verifier.into_val(&env));
        init_args.push_back(fleet.into_val(&env));
        init_args.push_back(vault_id.into_val(&env));
        init_args.push_back(recovery_delay_ledgers.into_val(&env));
        Self::deploy_vault(env, salt, init_args)
    }

    /// Permissionless Q-Day fleet cutover: anyone can invoke once `QuantumCanary`
    /// proves Ed25519 is broken. Switches ALL `ExternalRef` vaults to `v2_wasm`
    /// atomically in one single transaction.
    pub fn cutover_to_pq(env: Env) -> Result<u32, FleetError> {
        let inst = env.storage().instance();
        let cutover_done: bool = inst.get(&DataKey::CutoverDone).unwrap();
        if cutover_done {
            return Err(FleetError::AlreadyCutover);
        }
        let canary_addr: Address = inst.get(&DataKey::Canary).unwrap();
        if !CanaryClient::new(&env, &canary_addr).is_broken(&CURVE_ED25519) {
            return Err(FleetError::CanaryNotBroken);
        }
        Self::apply_cutover(&env, false)
    }

    /// Proactive PQ-governance cutover using FIPS-204 ML-DSA-65 signature matching `AdminPqHash`.
    pub fn cutover_to_pq_admin(
        env: Env,
        nonce: u64,
        pk_mldsa65: BytesN<1952>,
        sig_mldsa65: BytesN<3309>,
    ) -> Result<u32, FleetError> {
        let inst = env.storage().instance();
        let cutover_done: bool = inst.get(&DataKey::CutoverDone).unwrap();
        if cutover_done {
            return Err(FleetError::AlreadyCutover);
        }
        let cur_nonce: u64 = inst.get(&DataKey::Nonce).unwrap();
        if nonce != cur_nonce {
            return Err(FleetError::InvalidNonce);
        }
        let stored_hash: BytesN<32> = inst.get(&DataKey::AdminPqHash).unwrap();
        if compute_pq_commitment(&env, &pk_mldsa65) != stored_hash {
            return Err(FleetError::PqCommitmentMismatch);
        }
        let v2_wasm: BytesN<32> = inst.get(&DataKey::V2Wasm).unwrap();
        let msg = fleet_cutover_msg(&env, nonce, &v2_wasm);
        let ctx = Bytes::from_slice(&env, PQ_CONTEXT);
        env.crypto()
            .ml_dsa_65_verify(&pk_mldsa65, &msg, &sig_mldsa65, &ctx);

        inst.set(&DataKey::Nonce, &(cur_nonce + 1));
        Self::apply_cutover(&env, true)
    }

    fn apply_cutover(env: &Env, trigger_pq_admin: bool) -> Result<u32, FleetError> {
        let inst = env.storage().instance();
        let tag: String = inst.get(&DataKey::RefTag).unwrap();
        let v2_wasm: BytesN<32> = inst.get(&DataKey::V2Wasm).unwrap();
        let fallback: bool = inst.get(&DataKey::FallbackMode).unwrap();
        let vaults: Vec<Address> = inst.get(&DataKey::Vaults).unwrap();
        let ledger = env.ledger().sequence();

        if !fallback {
            env.executable_refs().set(&tag, &v2_wasm);
            env.executable_refs()
                .extend_ttl(&tag, TTL_THRESHOLD, TTL_EXTEND_TO);
        }

        inst.set(&DataKey::CutoverDone, &true);
        inst.set(&DataKey::CutoverLedger, &ledger);
        inst.extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);

        FleetCutover {
            ledger,
            v2_wasm,
            vault_count: vaults.len(),
            trigger_pq_admin,
        }
        .publish(env);

        Ok(vaults.len())
    }

    pub fn active_version(env: Env) -> u32 {
        let cutover_done: bool = env
            .storage()
            .instance()
            .get(&DataKey::CutoverDone)
            .unwrap_or(false);
        if cutover_done { 2 } else { 1 }
    }

    pub fn extend_fleet_ttl(env: Env) {
        let inst = env.storage().instance();
        let fallback: bool = inst.get(&DataKey::FallbackMode).unwrap();
        let tag: String = inst.get(&DataKey::RefTag).unwrap();
        if !fallback {
            env.executable_refs()
                .extend_ttl(&tag, TTL_THRESHOLD, TTL_EXTEND_TO);
        }
        inst.extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
    }

    pub fn get_fleet_status(env: Env) -> FleetStatus {
        let inst = env.storage().instance();
        let tag: String = inst.get(&DataKey::RefTag).unwrap();
        let v1_wasm: BytesN<32> = inst.get(&DataKey::V1Wasm).unwrap();
        let v2_wasm: BytesN<32> = inst.get(&DataKey::V2Wasm).unwrap();
        let cutover_done: bool = inst.get(&DataKey::CutoverDone).unwrap();
        let cutover_ledger: u32 = inst.get(&DataKey::CutoverLedger).unwrap();
        let vaults: Vec<Address> = inst.get(&DataKey::Vaults).unwrap();
        let fallback_mode: bool = inst.get(&DataKey::FallbackMode).unwrap();
        let active_wasm = if cutover_done {
            v2_wasm.clone()
        } else {
            v1_wasm.clone()
        };
        FleetStatus {
            tag,
            v1_wasm,
            v2_wasm,
            active_wasm,
            cutover_done,
            cutover_ledger,
            vault_count: vaults.len(),
            fallback_mode,
            active_version: if cutover_done { 2 } else { 1 },
        }
    }

    pub fn get_vaults(env: Env) -> Vec<Address> {
        env.storage()
            .instance()
            .get(&DataKey::Vaults)
            .unwrap_or_else(|| Vec::new(&env))
    }
}
