# QSwitch — Engineering Specification (`QSWITCH-DESIGN.md`)

> **Status:** Design locked, entering Day 1 risk-gate verification (`2026-12-22`).  
> **Target Event:** Stellar Hacks: Full Orbit (`$10,000` XLM, deadline `2026-12-30 04:00 CST` / `2026-12-29 20:00 UTC`).  
> **Network:** Stellar Testnet (`Protocol 30 "Bell"`, `https://soroban-testnet.stellar.org`, passphrase `"Test SDF Network ; September 2015"`).  
> **Honest Scope:** Unaudited hackathon protocol running on Stellar Testnet with real Testnet Circle USDC SAC (`CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA`). Production NUMS `QuantumCanary` is deployed alongside a clearly labeled `DrillCanary` (`is_drill = true`, 🧪) for live end-to-end trigger verification.

---

## 0. 30-Second Summary (Cover Blade)

**Problem:** On `2026-12-05`, Anthropic and OpenAI jointly disclosed mathematical weaknesses in legacy cryptography discovered by unreleased frontier models and accelerated internal post-quantum (PQ) migrations to H1 2027. Days later, SDF accelerated Stellar's Quantum Preparedness Plan (Stage 2 pulled to Q1 2027; Stage 3 prep Q2 2027 explicitly planning **ZK proofs of secret-key ownership recovery** for unmigrated accounts). Meanwhile, two concrete realities block naive manual migration:
1. Storing raw FIPS-204 `ML-DSA-65` public keys (`1,952 B`) and signatures (`3,309 B`) inflates on-chain footprint **`55×`** over Ed25519 (`32 B + 64 B = 96 B`), creating punitive persistent storage rent for every wallet.
2. Human oversight cannot react safely in a cryptographic emergency (Anthropic Economic Index `v1.0`, Oct 2026: `claude_code` validation `1.17%`, `1p_api` validation `1.54%`; OpenAI Dec 18, 2026: `51%` researcher identification accuracy).

**Solution — `QSwitch`:** A four-contract autonomous post-quantum emergency switch combining four generations of Stellar protocol upgrades (`P25/P26` BN254 + Poseidon2, `P28` `CAP-85`, `P30` `CAP-84` + `CAP-87`):
- **Zero-false-positive Q-Day trigger (`QuantumCanary`):** Locks transparent Nothing-Up-My-Sleeve (NUMS) `Ed25519` / `secp256r1` challenge public keys + bounty. Only a mathematically valid forgery flips `CURVE_BROKEN` — no oracle, no DAO, no timelock committee.
- **`-98.4%` PQ key storage (`CompressedPQPolicy`):** Vaults store only a `32 B` `Poseidon2_t3` commitment of `sha256(pk_mldsa65_1952B)` instead of `1,952 B` raw key material (`32 B` vs `1,952 B` = **`-98.4%`**). Peacetime spends use cheap Ed25519; post-trip, Ed25519 is atomically blocked and native `CAP-87` `ml_dsa_65_verify` (`~2.54M` host CPU const — cheaper than Passkey `secp256r1` at `3.00M`!) takes over.
- **1-tx fleet atomic cutover (`QSwitchFleet` + `CAP-85`):** Uses Protocol 28 `ExecutableRefs` so a single permissionless transaction (enabled once `canary.is_broken(CURVE_ED25519) == true`) switches **every fleet vault simultaneously** from dual-stack `v1` to hardened PQ-only `v2`, closing the admin-hijack rollout window.
- **SDF Stage-3 ZK seed recovery (`Stage3ZkRecovery`):** Unmigrated vaults prove knowledge of master seed preimage via pure-Rust `ark-bn254` / `ark-groth16` verified natively on Soroban (`bn254().g1_msm()` + `bn254().pairing_check()`, `<30 KB` verifier WASM with **zero `ark-*` deps in WASM**), gated by 2-step ledger-sequence Commit-Reveal anti-frontrunning and supporting `CAP-84 W...` `MuxedAddress` emergency escape sweeps.

---

## 1. Architecture & 4-Contract Interfaces

```text
                        ┌────────────────────────────────────┐
                        │     QuantumCanary (P30 Host)       │
                        │  • Production NUMS Ed25519/P-256   │
                        │  • 🧪 DrillCanary (is_drill=true)  │
                        │  • trip_canary(curve, sig, claim)  │
                        └───────────────┬────────────────────┘
                                        │ is_broken(CURVE_ED25519)
                  ┌─────────────────────┼─────────────────────┐
                  ▼                     ▼                     ▼
  ┌─────────────────────────┐  ┌─────────────────┐  ┌────────────────────────┐
  │   QSwitchFleet (CAP-85) │  │ Vault #1..#3    │  │ groth16_verifier       │
  │ • ExecutableRefs tag:   │  │ (ExternalRef)   │  │ • Zero ark-* in WASM   │
  │   "qswitch-vault"       │─▶│ • 32B PQ commit │─▶│ • Target <30 KB WASM   │
  │ • cutover_to_pq() [1tx] │  │ • CAP-84 W...   │  │ • BN254 pairing_check  │
  │   v1 (dual) → v2 (PQ)   │  │ • Commit-Reveal │  │ • Pre-negated G2 VK    │
  └─────────────────────────┘  └─────────────────┘  └────────────────────────┘
```

### 1.1 `contracts/quantum_canary`
- **Curve IDs:** `CURVE_ED25519 = 1u32`, `CURVE_SECP256R1 = 2u32`.
- **Storage (`Persistent`):** `DataKey::Canary(u32) -> CanaryEntry`:
  ```rust
  pub struct CanaryEntry {
      pub pubkey: Bytes,           // 32B Ed25519 or 65B uncompressed secp256r1
      pub challenge_msg: Bytes,    // Fixed domain-separated challenge bytes
      pub is_drill: bool,          // false for real NUMS; true ONLY for Testnet drill
      pub broken: bool,
      pub broken_ledger: u32,
      pub claimer: Option<Address>,
      pub bounty_asset: Address,   // e.g. USDC SAC or XLM SAC
      pub bounty_amount: i128,
  }
  ```
  Plus `Instance`: `Admin` (for initial registration/funding only; **cannot** artificially trip a non-broken canary or reset a broken one), `CurveList`.
- **Entrypoints:**
  - `__constructor(env, admin: Address)`
  - `register_canary(env, curve_id: u32, pubkey: Bytes, challenge_msg: Bytes, is_drill: bool, bounty_asset: Address)` (admin only, once per `curve_id`)
  - `fund_bounty(env, from: Address, curve_id: u32, amount: i128)` (transfers `amount` from `from` to canary contract via SEP-41 `transfer`)
  - `trip_canary(env, curve_id: u32, signature: Bytes, claimer: Address)` — verifies `ed25519_verify` or `secp256r1_verify` against `entry.pubkey` and `entry.challenge_msg`. Panics if already broken or invalid sig. Otherwise sets `broken = true`, `broken_ledger = env.ledger().sequence()`, `claimer = Some(claimer)`, transfers `bounty_amount` to `claimer` (if `> 0`), emits `("CanaryTripped", curve_id)` event.
  - `is_broken(env, curve_id: u32) -> bool`
  - `get_canary(env, curve_id: u32) -> CanaryEntry`

### 1.2 `contracts/qswitch_fleet`
- **Role:** Owns the Protocol 28 `CAP-85` `ExecutableRefs` tag (`"qswitch-vault"`) and deploys fleet vault instances referencing it.
- **Storage (`Instance`):**
  - `AdminPqHash: BytesN<32>` (Poseidon2 commitment of governance `ML-DSA-65` key)
  - `Canary: Address`
  - `V1WasmHash: BytesN<32>` (initial dual-stack WASM)
  - `V2WasmHash: BytesN<32>` (pre-pinned PQ-only hardened WASM)
  - `RefTag: String` (`"qswitch-vault"`)
  - `CutoverDone: bool`, `CutoverLedger: u32`, `Vaults: Vec<Address>`, `Nonce: u64`
  - `FallbackMode: bool` (false if `CAP-85` `ExecutableRefs` works live on Testnet; true only if Gate C proves a network restriction)
- **Entrypoints:**
  - `__constructor(env, admin_pq_hash: BytesN<32>, canary: Address, v1_wasm: BytesN<32>, v2_wasm: BytesN<32>)`: stores config and calls `env.executable_refs().set(&tag, &v1_wasm)` with extended TTL.
  - `deploy_vault(env, salt: BytesN<32>, init_args: Vec<Val>) -> Address`: deploys vault via `ContractExecutable::ExternalRef(ContractExecutableRef { owner: env.current_contract_address(), tag })`, appends to `Vaults`, emits `VaultDeployed`.
  - `cutover_to_pq(env)` (**permissionless** emergency trigger!): requires `canary.is_broken(CURVE_ED25519) == true && !cutover_done`. Atomically calls `env.executable_refs().set(&tag, &v2_wasm)` — switching **ALL** deployed fleet vaults to `v2` in **1 single ledger transaction**. Emits `FleetCutover { ledger, v2_wasm, vault_count }`.
  - `cutover_to_pq_admin(env, nonce: u64, pk_mldsa65: BytesN<1952>, sig_mldsa65: BytesN<3309>)`: proactive governance cutover requiring valid `ML-DSA-65` signature matching `AdminPqHash`.
  - `extend_fleet_ttl(env)` / `get_fleet_status(env) -> FleetStatus` / `get_vaults(env) -> Vec<Address>`.
- **Gate C Fallback Clause (`CodeRegistry`):** If Testnet RPC/core rejects `ExternalRef` deploy or update, `QSwitchFleet` flips `FallbackMode = true`, maintains `ActiveMode` flag on-chain read atomically by every vault in a single cross-contract check (`fleet.active_version() == 2`), and documents the exact Testnet error verbatim in Section 6.

### 1.3 `contracts/qswitch_vault_v1` & `contracts/qswitch_vault_v2`
Both versions share identical persistent storage layout so `CAP-85` in-place executable cutover preserves 100% of vault balances, nonces, commitments, and pending recovery commits.

- **Persistent Storage (`VaultConfig` / `DataKey`):**
  - `Ed25519Pk: BytesN<32>` (classical key, `32 B`)
  - `PqPkCommitment: BytesN<32>` (**compressed `ML-DSA-65` commitment, `32 B` instead of `1,952 B` = `-98.4%`**)
  - `SeedCommitment: BytesN<32>` (BN254 `Fr` big-endian; enables SDF Stage-3 ZK recovery)
  - `Canary: Address`, `ZkVerifier: Address`, `Fleet: Address`
  - `VaultId: u64` (used to domain-separate recovery nullifiers and signing messages)
  - `Nonce: u64`
  - `RecoveryDelayLedgers: u32` (configurable; `1` ledger on Testnet for clean multi-ledger commit-reveal verification)
  - `RecoveryCommit: Option<RecoveryCommit { bind_hash: BytesN<32>, commit_ledger: u32 }>`
  - `NullifierUsed(BytesN<32>) -> bool`
- **`pq_pk_commitment` Exact Derivation (shared by host CLI & Soroban contract):**
  1. `digest = sha256(pk_mldsa65_1952B)` (32 bytes)
  2. `hi128 = U256(0..0 || digest[0..16])`, `lo128 = U256(0..0 || digest[16..32])` (both `< 2^128 << r_BN254`, guaranteed canonical field elements)
  3. `pq_pk_commitment = Poseidon2_t3(hi128, lo128).to_be_bytes()` (32 bytes)
- **Domain-Separated Signing Message:**
  - Classical (`Ed25519`): `"QSWITCH-V1-ED25519" || network_id(32) || vault_addr_str_hash(32) || token_hash(32) || to_muxed_hash(32) || amount_be(16) || nonce_be(8)` hashed with `sha256` (fixed-length `32B` digest or raw canonical bytes).
  - Post-Quantum (`ML-DSA-65`): context = `b"qswitch-mldsa65-v1"` (`<= 255 B` FIPS 204 context), message = `"QSWITCH-PQ-TRANSFER" || network_id(32) || vault_id_be(8) || token_xdr_hash(32) || to_xdr_hash(32) || amount_be(16) || nonce_be(8)`.
- **Entrypoints (`v1` & `v2` ABI-compatible):**
  - `__constructor(env, ed25519_pk, pq_pk_commitment, seed_commitment, canary, zk_verifier, fleet, vault_id, recovery_delay_ledgers)`
  - `version(env) -> u32`: returns `1` in `v1`, `2` in `v2`.
  - `transfer_classical(env, token: Address, to: MuxedAddress, amount: i128, nonce: u64, sig: BytesN<64>)`:
    - In **`v1`**: panics with `QSwitchError::CurveBroken` if `canary.is_broken(CURVE_ED25519)`. Verifies `nonce`, `ed25519_verify`, increments `nonce`, transfers via `token::Client::transfer(&self, &to, &amount)` (supports native `CAP-84 W...`!).
    - In **`v2`**: **unconditionally panics with `QSwitchError::ClassicalDisabled`**. Classical spending path is physically removed from the executable.
  - `transfer_pq(env, token: Address, to: MuxedAddress, amount: i128, nonce: u64, pk_mldsa65: BytesN<1952>, sig_mldsa65: BytesN<3309>)`:
    - Verifies `compute_pq_commitment(&env, &pk_mldsa65) == stored_pq_pk_commitment`.
    - Verifies `env.crypto().ml_dsa_65_verify(&pk_mldsa65, &msg, &sig_mldsa65, &ctx)`.
    - Increments `nonce`, executes `token::Client::transfer(&self, &to, &amount)` (supports native `CAP-84 W...`!).
  - `commit_recovery(env, bind_hash: BytesN<32>)`: stores `RecoveryCommit { bind_hash, commit_ledger: env.ledger().sequence() }`. (Permissionless commitment slot OR overwrite only after expiry — wait: to prevent griefing by an attacker overwriting a pending commit, use `DataKey::RecoveryCommit(bind_hash) -> u32` mapping each `bind_hash` to its `commit_ledger`! That makes commit-reveal grief-proof AND front-run-proof!)
  - `execute_recovery(env, proof: Groth16Proof, new_pk_hash_fr: BytesN<32>, nullifier: BytesN<32>, salt_fr: BytesN<32>, escape_token: Option<Address>, escape_to: Option<MuxedAddress>, escape_amount: i128)`:
    - Checks `commit_ledger` exists for `bind_hash = Poseidon2_t3(new_pk_hash_fr, salt_fr)` and `env.ledger().sequence() >= commit_ledger + recovery_delay_ledgers`.
    - Checks `!NullifierUsed(nullifier)`.
    - Calls `groth16_verifier.verify(proof, [seed_commitment, nullifier, new_pk_hash_fr, bind_hash]) == true`.
    - Checks `nullifier` uniqueness (`NullifierUsed(nullifier) = true`), deletes commit entry, updates `PqPkCommitment = new_pk_hash_fr`.
    - If `escape_token` & `escape_to` provided (`escape_amount > 0`), atomically sweeps funds to the `CAP-84 W...` destination.
  - Read-only views: `get_state(env) -> VaultState`, `get_storage_footprint(env) -> StorageReport`, `pq_commitment_of(env, pk: BytesN<1952>) -> BytesN<32>`, `get_commit_ledger(env, bind_hash: BytesN<32>) -> Option<u32>`.

*Key security refinement:* Mapping `RecoveryCommit` by `bind_hash` (`Map`/persistent entry `DataKey::Commit(BytesN<32>) -> u32`) avoids a single-slot DoS where an attacker repeatedly overwrites an honest user's commit before reveal! And checking `env.ledger().sequence()` (NOT `timestamp()`, respecting `CAP-88` whole-second limitation) gives deterministic ledger-based ordering.

### 1.4 `contracts/groth16_verifier`
- **Dependencies:** `soroban-sdk = "30.1.0"` ONLY. **Zero `ark-*`, zero `ml-dsa`, zero `std`.** Target optimized `.wasm` `< 30 KB` (expected ~8–15 KB).
- **Types:**
  ```rust
  pub struct Groth16Proof {
      pub a: BytesN<64>,   // G1 affine BE
      pub b: BytesN<128>,  // G2 affine BE (x.c1||x.c0||y.c1||y.c0)
      pub c: BytesN<64>,   // G1 affine BE
  }
  pub struct VerificationKey {
      pub alpha_g1: BytesN<64>,
      pub neg_beta_g2: BytesN<128>,  // pre-negated off-chain
      pub neg_gamma_g2: BytesN<128>, // pre-negated off-chain
      pub neg_delta_g2: BytesN<128>, // pre-negated off-chain
      pub ic: Vec<BytesN<64>>,       // length = num_public_inputs + 1 (6 for 5 inputs: seed_commitment, nullifier, new_pk_hash_fr, bind_hash, vault_domain)
  }
  ```
- **Verification Equation:**
  `e(A, B) · e(alpha, -beta) · e(vk_x, -gamma) · e(C, -delta) == 1`
  where `vk_x = IC[0] + Σ pub_inputs[i] * IC[i+1]` computed via `bn254.g1_msm()` + `bn254.g1_add()`.
- **Validation:** Rejects wrong `pub_inputs.len()`, rejects non-canonical field elements (`>= r_BN254`) or off-curve `A`/`C` points via `g1_is_on_curve()`. `pairing_check()` validates `B` is on curve & in G2 subgroup inside the Soroban host.

---

## 2. Exact Cryptographic & R1CS Specification

### 2.1 BN254 Byte Serialization (verified against `soroban-env-host-30.0.1/src/crypto/bn254.rs`)
- **`Fr` (`32 B`):** canonical big-endian unsigned integer `< r_BN254` (`0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001`).
- **`G1Affine` (`64 B`):** `x_be (32 B) || y_be (32 B)`; infinity is `64` zero bytes.
- **`G2Affine` (`128 B`):** `x.c1_be (32 B) || x.c0_be (32 B) || y.c1_be (32 B) || y.c0_be (32 B)`.
  *Why:* `soroban-env-host`'s `bn254_field_element_deserialize` copies the `64 B` `Fp2` slice and reverses the whole array before calling arkworks LE deserialize (`c0_le || c1_le`), so reversed = `c1_be || c0_be`.

### 2.2 Poseidon2 `t=3` BN254 Specification (verified against `soroban-poseidon 30.0.0` & `soroban-env-host-30.0.1`)
- `T = 3`, `RATE = 2`, `CAPACITY = 1`, `SBOX_D = 5`, `ROUNDS_F = 8` (`4` beginning + `4` end), `ROUNDS_P = 56`.
- `mat_internal_diag_m_1 = [1, 1, 2]`, so internal matrix is `[[2,1,1], [1,2,1], [1,1,3]]`.
- For 2 inputs `(a, b)`:
  - Initial state: `[a, b, IV]` where `IV = 2u128 << 64` (added directly into rate `[0, 0, IV]` -> `[a, b, IV]`).
  - Pre-round linear layer: `external_matmul(state)` (`circ(2,1,1)`).
  - First 4 full rounds (`r = 0..4`): add `RC[r][0..3]`, `x -> x^5` on all 3, `external_matmul`.
  - 56 partial rounds (`r = 4..60`): `state[0] += RC[r][0]`, `state[0] = state[0]^5`, `internal_matmul` (`sum = s0+s1+s2; s0+=sum; s1+=sum; s2=2*s2+sum`).
  - Last 4 full rounds (`r = 60..64`): add `RC[r][0..3]`, `x -> x^5` on all 3, `external_matmul`.
  - Output: `state[0]`.
- Round constants `RC[0..64][0..3]` copied verbatim from `soroban-poseidon 30.0.0` `get_rc_bn254_t_3`.

### 2.3 Stage-3 ZK Recovery R1CS Circuit (`crates/qswitch-zk`)
- **Private witnesses (`2` Fr):** `seed`, `salt`.
- **Public inputs (`4` Fr, exact positional order for `IC[1..5]`):**
  1. `seed_commitment` = `Poseidon2_t3(seed, DOMAIN_SEED)` (`DOMAIN_SEED = 0x5153_5749_5443_485f_5345_4544`)
  2. `nullifier` = `Poseidon2_t3(seed, vault_domain_fr)` (`vault_domain_fr = Fr(sha256("QSWITCH-NULL" || vault_id_be) mod r)` or `DOMAIN_NULL + vault_id`)
  3. `new_pk_hash_fr` (fresh `ML-DSA-65` commitment bound inside proof)
  4. `bind_hash` = `Poseidon2_t3(new_pk_hash_fr, salt)` (matches Step-1 `commit_recovery(bind_hash)`)
- **Estimated constraint count:** ~`720–900` R1CS constraints (exact number measured in Gate A).

---

## 3. 2-Step Commit-Reveal Anti-Frontrunning State Machine

```text
  [No Commit]
      │ commit_recovery(bind_hash = Poseidon2(new_pk_hash_fr, salt))
      ▼
  [Committed @ ledger L0]
      │ wait until env.ledger().sequence() >= L0 + recovery_delay_ledgers
      │ (early execute_recovery panics: RecoveryDelayNotMet)
      ▼
  [Execute Recovery]
      │ checks:
      │  1. Commit entry exists for computed bind_hash & delay elapsed
      │  2. NullifierUsed(nullifier) == false
      │  3. groth16_verifier.verify(proof, [seed_commit, nullifier, new_pk_hash_fr, bind_hash]) == true
      ▼
  [Recovered]
      • NullifierUsed(nullifier) = true (replay blocked forever)
      • Commit(bind_hash) deleted
      • PqPkCommitment = new_pk_hash_fr
      • Optional atomic USDC SAC sweep to CAP-84 W... escape address
```

Why mempool frontrunning fails: an attacker copying `proof` from Step 2 cannot swap `new_pk_hash_fr` to their own key without either (a) failing Groth16 verification (public input #3/#4 mismatch) or (b) failing Step-1 `Commit(bind_hash)` lookup & delay.

---

## 4. Testnet 6-Step Real-USDC-SAC Script (`pnpm verify:testnet`)

1. **Bootstrap & Real Testnet USDC SAC:** Generate/use throwaway Testnet keypair (via Friendbot) or configured alias; add trustline and swap `10 XLM → real Circle Testnet USDC SAC` (`CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA`) via live Horizon Testnet SDEX `pathPaymentStrictSend` (verified live liquidity `10 XLM ≈ 21.48 USDC`).
2. **Step 1 — Peacetime Dual-Stack & Storage Benchmark:** Deploy `QuantumCanary` (real NUMS Ed25519 + secp256r1) + 🧪 `DrillCanary`, `groth16_verifier`, `QSwitchFleet`, and 3 `ExternalRef` vaults (`v1`, funded with real USDC). Execute peacetime Ed25519 transfer on Vault #1; print exact storage delta (`32 B` vs `1,952 B` = **`-98.4%`**) and real host CPU.
3. **Step 2 — 🧪 Q-Day Trigger (`DrillCanary`):** Submit valid signature to the clearly labeled `is_drill = true` canary. In 1 ledger, `broken` flips `true` and bounty pays out to claimer.
4. **Step 3 — Zero-Window Ed25519 Freeze:** Immediately retry Ed25519 withdrawal on all 3 `v1` vaults (before fleet cutover) → **all 3 revert on-chain with `CurveBroken`**.
5. **Step 4 — `CAP-85` 1-tx Fleet Cutover + `ML-DSA-65` + `CAP-84 W...` Escape:** Call permissionless `cutover_to_pq()` once → **all 3 vaults flip from `version() == 1` to `version() == 2` in 1 transaction**. Execute real FIPS-204 `ML-DSA-65` transfer on Vault #1 to a `CAP-84 W...` muxed destination; confirm `transfer_classical` now reverts `ClassicalDisabled`.
6. **Step 5 — SDF Stage-3 Groth16 ZK Recovery (Unmigrated Vault #2):** Submit `commit_recovery(bind_hash)`, wait `>= 1` ledger, generate `ark-groth16` proof on host, call `execute_recovery` binding a fresh `ML-DSA-65` key and atomically sweeping real USDC SAC to a `CAP-84 W...` escape address.
7. **Step 6 — Adversarial Suite:** Verify early reveal, front-run tampered `new_pk_hash_fr`, mutated proof byte, wrong `ML-DSA-65` sig/pk, and nullifier replay **all revert on-chain**. Write canonical JSON receipt to `deployments/testnet-proof.json`.

---

## 5. Read-Only Streaming Audit Console IA (`web/`)

- **Zero wallet required** — static frontend reading `deployments/testnet-proof.json` + live read-only Soroban RPC (`https://soroban-testnet.stellar.org`).
- **Above-the-fold Hero (30s judge scan):** One-line thesis, interactive state diagram (`Peacetime → Canary Tripped → CAP-85 Cutover → ZK Recovery`), and 4 verified metric cards (`-98.4%` key storage, `ML-DSA-65` CPU vs Passkey, Groth16 CPU, `<30 KB` verifier WASM).
- **Streaming Proof Replay:** Step-by-step live ledger timeline (Steps 1–6) showing exact inputs, real CPU instruction counts, expected vs actual outcome (`PASS` / `BLOCKED AS EXPECTED`), and direct `stellar.expert/explorer/testnet` tx/contract links.
- **Live RPC Probe Button:** Queries live Testnet RPC for `QuantumCanary` (NUMS vs Drill) status and current `version()` across all 3 fleet vaults.
- **Bottom `Limitations` Drawer/Section:** Clearly aggregates all honest scope boundaries.

---

## 6. Day 1 Risk-Gate Benchmarks & Actual Measurements (All Verified Live on Stellar Testnet `2026-12-22`)

| Gate | Target | Measured Result | Testnet Contract / Tx Evidence |
| --- | --- | --- | --- |
| **Gate A** (`Poseidon2` R1CS + Groth16 + WASM `<30 KB`) | 100% parity, `<30 KB` WASM, Testnet verify PASS | **PASS** — `6/6` Poseidon2 向量与 `soroban-poseidon 30.0.0` 逐字节一致；`723` R1CS 约束（5 公开输入 / `ic_len=6`）；Apple M5 `setup=14 ms` / `prove=17 ms`；`groth16_verifier.wasm` = **`4,976 B` (`4.86 KB`)**；Testnet 实测 **`27,939,993` CPU**、`1,518,563 B` mem、资源费 `16,068` stroops；正向 `true` / 篡改公开输入 `false` | 合约 `CD424DV6D5URN4RT36NTWXUUHKN3NAN7CS55VQPA67JBFVFFLSCJ4UAO` · 验签 TX [`1d6060a9...`](https://stellar.expert/explorer/testnet/tx/1d6060a91c9cd1d3fc4a18ce97df105815263e12c6734f23c2870f23557f8b8a)（Ledger `6380791`） |
| **Gate B** (FIPS-204 `ML-DSA-65` host + Testnet) | Valid PASS, 1-bit flip PANIC, commitment parity | **PASS** — `ml-dsa 0.1.3` 真密钥（`pk=1,952 B`, `sig=3,309 B`）链上/链下 `32 B` `Poseidon2_t3` 承诺一致（`2cd4b360...`，省 `1,920 B` = **`-98.36%`**）；翻转 1 字节签名被拒；与 `CAP-85` 切换合并单笔实测 **`5,510,585` CPU**、`1,453,917 B` mem、资源费 `23,733` stroops | 实跑 TX [`e18780f3...`](https://stellar.expert/explorer/testnet/tx/e18780f38648d1c480a9d3898a8ad44aeed2cb189d5bd9826cad8f20076c72aa)（Ledger `6380803`） |
| **Gate C** (`CAP-85 ExecutableRefs` 1-tx cutover) | 3 vaults `v1 → v2` in 1 tx (or fallback) | **PASS（原生成功，无需 Fallback）** — `QSwitchFleet` 部署 3 台 `ExternalRef` 金库（切前全返回 `version=1`），**1 笔原子交易**同时将 3 台金库切至 `version=2`，切后 `transfer_classical` 被硬拒（`ClassicalDisabled`） | `QSwitchFleet` `CBAP5D2KEHX6GKALBSMKOJG4RUZGBQQWODHYZJUP64NSQLTWE7ZLTCKN` · 切换 TX [`e18780f3...`](https://stellar.expert/explorer/testnet/tx/e18780f38648d1c480a9d3898a8ad44aeed2cb189d5bd9826cad8f20076c72aa) |

---

## 7. Limitations (Honest Scope Boundaries)

1. **Testnet only, unaudited:** Contracts and the single-contributor demo Groth16 circuit have not undergone independent security audits. Do not use with real mainnet funds.
2. **NUMS `QuantumCanary` vs 🧪 `DrillCanary`:** Real Ed25519 / secp256r1 remain unbroken today, so the live Q-Day flip demonstration uses a separate `is_drill = true` canary instance with a known drill key. Production vaults point exclusively to the real NUMS canary (`is_drill = false`).
3. **Demo Groth16 SRS (Trusted Setup):** `ark-groth16` parameters are generated locally for the hackathon demo; production deployment requires a multi-party ceremony (or transparent alternative).
4. **Stage-1 Scope of `CAP-87`:** ML-DSA-65 protects Soroban custom contract authorization; classic `G...` transaction envelope fees/source accounts remain Ed25519 until SDF delivers Stage 2 (Q1 2027).
5. **Soroban Timestamps (`CAP-88`):** `env.ledger().timestamp()` stays whole-second `u64`; QSwitch uses `env.ledger().sequence()` strictly for commit-reveal ordering.
6. **CAP-85 Governance Trust:** In production, `QSwitchFleet` should remove any classical upgrade authority completely after deployment; `v1 → v2` cutover only moves to a single pre-pinned, auditable `v2_wasm_hash`.
