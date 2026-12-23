# QSwitch 2.0 Specification & Locked Acceptance Criteria

> **Branch & Isolation:** Local branch `v2.0` inside `qswitch-2.0/`, branched off frozen `v1.0-freeze` (`261cbe1ada4b72abe7eb0226ceb1650ad5545c7c`).
> **Frozen 1.0 Guarantee:** `stellar-full-orbit/` stays strictly untouched at `v1.0-freeze`. No public GitHub remote, no push, no DoraHacks submission.
> **Locked Before Code:** All sample sizes, baselines, versions, environments, primary metrics, and grading rules below are locked prior to implementing 2.0 contracts or running benchmarks.

---

## 1. Frozen Environment & Pinned Upstream Baselines

### Execution Environment
- **Host:** macOS `26.5.2` (Build `25F84`), Apple M5
- **Toolchains:** `rustc 1.96.0`, `stellar-cli 30.1.0`, `stellar-xdr 30.0.0`, `soroban-sdk 30.1.0`, `soroban-poseidon 30.0.0`, Node.js `v24.19.0`
- **Network:** Stellar Testnet Protocol 30 (`https://soroban-testnet.stellar.org`, passphrase `Test SDF Network ; September 2015`)
- **Real Test Asset:** Circle Testnet USDC SAC (`CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA`), acquired live via Friendbot + Horizon SDEX `pathPaymentStrictSend`
- **Physical Device Inventory (Verified 2026-12-22):** Single macOS M5 host; `adb devices` empty (`0` physical phones attached); `0` external human test participants. FoldPilot service is up, but **Fold5 is offline at `0%` battery** (owner plans to charge tonight) and the **second physical phone is TBD** (`未确认`). Real-device testing is paused with `未验证` preserved.

### Pinned Upstream Baselines
| Track | Baseline | Repository / Commit | Key Reference |
| :--- | :--- | :--- | :--- |
| **Track 1** | Stellar Disbursement Platform (SDP) pause-rotate-merge-reconcile-resume workflow | `stellar/stellar-disbursement-platform-backend` @ `17660115b5` (`v7.2.0`) | `cmd/distribution_account_cmd_service.go` |
| **Track 2** | Manatee Wallet (24-word recovery code + standalone offline recovery HTML + Relay account + optional ML-DSA) | `lightsail-network/manatee-wallet` (main) | `spec/derivation.md`, `spec/formats.md`, `recovery/` |
| **Track 2** | Nido / Perch (WebAuthn passkey + Perch policy + on-chain recovery controller) | `stellar-registry/perch` @ `7c635e8f9c29` | `README.md`, `docs/auth-root.md` |
| **Track 3** | Crossmint Smart Account (`v2.0.0` → `v4`, PR `#141` + `#160`) | `Crossmint/stellar-smart-account` `v2.0.0` @ `0a07c3e56e61` → `main` @ `407b7b0419dc` (PR `#160`) | **Verified upstream timeline:** PR `#141` (`3912aa5`, 2026-12-04) introduced `ML-DSA-65`/`87` in `v3.0.0` (`e97fdf7`, raw pubkey storage); PR `#160` (`407b7b0419dc`, 2026-12-21, v4) switched to 32B `SHA-256(pk)` pubkey fingerprint + pass-pubkey-per-proof. Per upstream `contracts/smart-account/README.md:622`, `v2.0.0 → v4` officially upgrades via `upgrade(v4) → migrate(MigrationData::V2ToV3)` (sets stored version directly to `4`; `V3ToV4` is only for v3 accounts). |
| **Track 3** | Same-Technique Ablation Control: Slim `SHA-256(pk)` Fingerprint Vault (`fp_v1` → `fp_v2`, per-instance `update_current_contract_wasm`, no CAP-85, no Groth16) | Local ablation contract `contracts/fingerprint_vault_v1` & `v2` | **NOT a second independent competitor.** Uses the **same** 32B `SHA-256(pk)` fingerprint technique as Crossmint PR `#160` with multisig/plugin/policy overhead stripped, solely to isolate CAP-85 fleet cutover vs per-instance upgrade. |

---

## 2. Track 1 — Incident-Resilient Payouts (`QSwitchDisbursement` vs Stellar SDP)

### Scope & Threat Model
Identical 10-item pre-approved payout manifest (`payout_id` `0..9`, total `1.55 USDC` per arm per round), identical starting balance, identical asset (`Circle Testnet USDC SAC`), identical backup-signer preparation, and identical fault injection point (compromise triggered immediately after payout #4, with payout #4 crossing/defining the cutover boundary):

- **Pre-cutover settled:** payouts `0..3` (`settled_ledger < cutover_ledger`)
- **In-flight at cutover boundary:** payout `4` (checked for exact-once settlement + simulated receipt-loss retry on already-settled payout `3`)
- **Backup unavailable drill:** backup signer marked unavailable before payout `7` → must pause with explicit `BackupSignerUnavailable` (`#11`) error, then restore and resume cleanly
- **Post-cutover backup execution:** payouts `5..9` executed exclusively by backup `ML-DSA-65` authority (`mode = 2`)
- **Negative attacks attempted post-cutover:** old `Ed25519` payout (`0` allowed), altered recipient (`0` allowed), altered amount (`0` allowed), unapproved `payout_id` (`0` allowed), duplicate `payout_id` replay (`0` allowed)

### Contract Interface (`contracts/qswitch_disbursement`)
- `__constructor(manifest_id, manifest_root, total_count, total_amount, token, ed25519_pk, pq_pk_commitment, canary)`
- `pay_classical(payout_id, recipient, amount, proof, sig_ed25519)` — rejects if `cutover_active || canary.is_broken(1)`
- `cutover_to_pq()` — requires `canary.is_broken(1)`, records `cutover_ledger = env.ledger().sequence()`
- `set_backup_available(available, pk_mldsa65, sig_mldsa65)` — explicit pause/resume drill authenticated by PQ key
- `pay_pq(payout_id, recipient, amount, proof, pk_mldsa65, sig_mldsa65)` — requires `cutover_active || canary.is_broken(1)`, `backup_available == true`, valid `Poseidon2` 32B commitment, valid `ml_dsa_65_verify`, valid Merkle proof, `!settled[payout_id]`
- `get_manifest_status()`, `is_settled(payout_id)`, `get_settlement(payout_id)` — exact per-payout reconciliation views

### Repeated Runs & Stress Test
1. **Live Stellar Testnet (`× 3` repeated rounds):** Both `QSwitchDisbursement` and SDP pause-rotate-create-fund-trustline-transfer-remove-merge-reconcile-resume baseline (`cmd/distribution_account_cmd_service.go` semantics) execute the identical 10-item real USDC SAC manifest.
2. **Equal-Volume `10,000`-Tx Bilateral Stress Test (`× 3` repeated rounds):** Local Rust host benchmark harness (`crates/qswitch-zk` binary) executing `10,000` real pre-approved payouts (`0..9999`) with Merkle proofs, Ed25519/ML-DSA-65 verification, cutover at payout `5,000`, receipt-loss retries, backup-unavailable pause/restore, and tamper attacks. **Explicitly disclosed as local host stress harness — NOT live Stellar Testnet disbursement.**

### Primary Metrics & Pass Gates
- **Functional Pass:** post-cutover old-key payouts = `0`; unapproved/altered recipient/amount payouts = `0`; exact-once delivery = `100%`; wrong/missed/duplicate/unexplained balance delta = `0` (network fees itemized separately); backup-unavailable explicitly pauses & resumes.
- **Comparison Metrics (equal correctness):** outage/recovery-to-first-resumed-payout time (`ms` / ledgers), total batch completion time (`ms`), manual operator steps, itemized transaction fees (`stroops`).
- **Artifacts:** `artifacts/track1-testnet-3rounds.json`, `artifacts/track1-reconciliation.csv`, `artifacts/track1-stress-10k-3rounds.json`.

---

## 3. Track 2 — Lost-Phone Same-Address Recovery (`QSwitchRecoverableWallet` vs Manatee / Nido)

### Eligibility, Credentials & Authority (Pre-Declared)
- **Supported Accounts:** Smart-account contracts deployed with `QSwitchRecoverableWallet` containing: active device key (`secp256r1` passkey or `Ed25519` device key), `M-of-N` (`2-of-3`) guardian public keys, `Poseidon2` `seed_commitment`, `groth16_verifier` address, and `recovery_delay_ledgers`.
- **Required Credentials to Recover:** (1) `M-of-N` guardian signatures approving `(wallet_id, new_device_pk, bind_hash)`, (2) valid BN254 Groth16 proof of master recovery seed preimage bound to `bind_hash` & `nullifier`, (3) `recovery_delay_ledgers` elapsed.
- **Address & Authority Guarantee:** Exact same `C...` contract address, continuous USDC SAC balance & transaction history; old device key permanently recorded in `RevokedDevice` storage upon finalization (rejects both payments and re-add/re-takeover attempts).
- **No Shortcuts:** No admin backdoor, no raw private-key export from Device A, no reused session cookie/login, no disabled security check.

### Contract Interface (`contracts/qswitch_recoverable_wallet`)
- `__constructor(device_pk, guardians, threshold, seed_commitment, zk_verifier, wallet_id, recovery_delay_ledgers)`
- `pay_device(token, to, amount, nonce, device_pk, sig)` (supports `Ed25519` & `secp256r1`, rejects revoked keys)
- `initiate_recovery(new_device_pk, bind_hash)`
- `approve_recovery(guardian_idx, guardian_sig)` (distinct guardian signatures bound to active proposal)
- `finalize_recovery(proof, new_device_pk, nullifier, salt_fr)` (enforces quorum `>= threshold`, delay, Groth16 proof, unused nullifier; revokes old device key forever; rotates active device key in-place)
- Negative checks: wrong credential, `1-of-3 < 2` insufficient quorum, early reveal before delay, duplicate/replay recovery, and post-recovery old-device spend or re-auth must all revert.

### Upfront Physical Blocker Declaration (2026-12-22)
- Current environment is a single macOS M5 host with `0` attached real phones (`adb devices` empty) and `0` independent human participants.
- **What Agent WILL deliver now:** Complete Soroban contract, dual-device WebAuthn static app (`web-recovery/`), **3 repeated rounds of automated live Testnet developer self-test** (`developer_self_test: true`, **strictly separated from human trials**), detailed backup/trust comparison table vs **Manatee Wallet** and **Nido / Perch**, and step-by-step owner runbook (`TRACK2-DUAL-DEVICE-RUNBOOK.md`).
- **What remains honestly BLOCKED (`未验证`):** Two physical mobile devices (airplane-mode offline Device A), sanitized dual-device screen recording, and independent real-human testing (`成功数 / 总人数`). Never simulated or fabricated.

### Artifacts
- `artifacts/track2-dev-selftest-3rounds.json`
- `TRACK2-DUAL-DEVICE-RUNBOOK.md`
- `web-recovery/` (zero-bundler static WebAuthn UI for owner dual-device testing)

---

## 4. Track 3 — Large-Scale Post-Quantum Upgrade Cost (`1 / 10 / 100` Vaults vs Crossmint + Pubkey Fingerprint)

### Fair Comparison Controls & Non-Equivalent Disclosures
- **Starting State:** All arms begin with `Ed25519` authorization on `N` independent deployed smart-account/vault instances holding real Circle Testnet USDC SAC.
- **Target Security Level:** FIPS-204 `ML-DSA-65` active signer; old `Ed25519` key permanently unable to pay or re-key.
- **Storage TTL Horizon:** `500,000` ledgers (~`28.9` days at `5s`/ledger) normalized consistently across all arms; daily spend frequencies modeled at `1`, `5`, and `30` tx/month from **live metered per-tx fees**.
- **Legacy vs Pre-Enrolled Distinction:**
  - *Arm A1 (Crossmint `v2.0.0 → v4`, PR `#141` + `#160`):* Real compiled upstream WASMs — `deploy v2`, `upgrade(v4_hash)`, `migrate(MigrationData::V2ToV3)` (sets version directly to `4` per `README.md:622`), `add_signer(ML-DSA-65)`, `update_signer(demote Ed25519)`, `revoke_signer(Ed25519)` per vault. *(Non-equivalent note: Crossmint uses 32B `SHA-256(pk)` and has no built-in BN254 Groth16 seed recovery or CAP-85 fleet cutover.)*
  - *Arm A2 (Same-Technique Ablation — Slim `SHA-256(pk)` Fingerprint Vault):* Standalone slim `fp_v1 → fp_v2` via per-instance `update_current_contract_wasm` + `activate_pq`. *(NOT a second independent competitor; uses the same 32B `SHA-256(pk)` fingerprint technique as Crossmint PR `#160` to isolate CAP-85 fleet cutover vs per-instance upgrade, with no Groth16 recovery.)*
  - *Arm B1 (QSwitch Pre-Enrolled CAP-85 Fleet):* Deployed via `QSwitchFleet` with `32 B` Poseidon2 pre-enrollment marginal cost **explicitly included**, upgraded via **1 single `cutover_to_pq` tx** across all `N` vaults.
  - *Arm B2 (QSwitch Legacy Unprepared Cohort):* Clearly labeled cohort without CAP-85 pre-enrollment; proves unprepared accounts are **never silently skipped or bricked**, fail with pinpoint contract IDs, resume cleanly, and re-run idempotently without duplicate billing.

### Target Scale & Per-Vault Proof
- **Scale Tiers:** **`N = 1`, `N = 10`, and `N = 100` independent live Testnet vaults** (`× 3` repeated rounds for `N = 1`, `N = 10`, and key cutover/spend/verification paths at `N = 100`; full `3×100` if RPC throughput allows within reasonable run time).
- **Per-Vault Verification (`100 / 100`):** New `ML-DSA-65` key executes valid spend; old `Ed25519` key fails both payment and re-keying; balance, address, and policy match expected state.
- **Fault Injection:** Mix unprepared accounts and mid-batch stop; verify exact failing IDs, resumability, zero locked accounts, and idempotent re-run (`0` duplicate billing/accounting).

### Strict Cost Accounting & `80%` Target Rule
- Track separately: deploy fee, pre-enrollment delta fee, WASM upload fee (amortized across `N`), migration tx fee, signer rotation fee, TTL rent extension fee, and daily `ML-DSA-65` vs `Ed25519` spend delta.
- Report same-period total lifecycle cost, exact `%` delta vs Crossmint and vs Fingerprint, break-even fleet size `N*` and time horizon `T*`.
- **`80%` Cost Reduction Target:** Explicitly graded **`达标`** or **`未达标`** against measured total fees — **stored key-byte compression (`-98.36%`, `1,952 B → 32 B`) is shared parity with Crossmint PR `#160` (32B Poseidon2 vs 32B SHA-256) and is FORBIDDEN as a lead claim or fee-reduction metric!**
- **1,000,000-Account Scale:** Reported **strictly** as **`模型推算`** (extrapolation from measured per-vault & fixed-cost components, never claimed as live measurement).

### Artifacts
- `artifacts/track3-scale-results.json`
- `artifacts/track3-per-vault.csv`
- `scripts/build_crossmint_baselines.sh`

---

## 5. Overall Acceptance Matrix (Filled Only From Measured Evidence)

| Track | 功能通过 (Functional Pass) | 比较胜负 (Baseline Win/Loss) | 证据完整度 (Evidence Completeness) | Target / Key Caveat |
| :--- | :--- | :--- | :--- | :--- |
| **1. 事故中继续付款** | `待测` | `待测` | `待测` | Real Testnet × 3 rounds + 10k-tx local stress harness × 3 rounds |
| **2. 丢手机恢复原钱包** | `待测` | `未验证` (缺少真机与真人样本) | `部分受阻` (缺双真机录屏与真人独立测试) | 开发者自测 × 3 轮单列；真人指标诚实标注受阻 |
| **3. 大规模抗量子升级降本** | `待测` | `待测` | `待测` | 1/10/100 独立金库实测；80% 为待测目标；百万户仅模型推算 |
