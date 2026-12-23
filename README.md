# QSwitch 2.0 — Post-Quantum Fleet Cutover, Incident-Resilient Payouts & Same-Address ZK Recovery on Stellar Protocol 30

> **One permissionless transaction flips 100 Soroban vaults to post-quantum-only code for `7,628` stroops (`0.0007628 XLM`). Pre-approved USDC payouts keep running with zero manual key rotation and `-22.2%` faster recovery to first payout. Lost-device wallets recover on the exact same `C...` address via a `4.86 KB` BN254 Groth16 verifier and native Protocol 30 WebAuthn (`pay_webauthn`).**

Built for **Stellar Hacks: Full Orbit (Protocol 30 "Bell", December 2026)**. Every benchmark, receipt, and failure mode below is backed by live Stellar Testnet transactions using **Circle Testnet USDC SAC** (`CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA`).

- **Demo Video (`≤60s`, 1080p H.264):** [`artifacts/qswitch-2.0-demo-60s.mp4`](./artifacts/qswitch-2.0-demo-60s.mp4)
- **Judge 1-Command Verification (zero keys, ~2s):** `node scripts/verify_judge.mjs`
- **Frozen 1.0 Snapshot:** [`v1.0-freeze`](https://github.com/duolaAmengweb3/QSwitch/tree/v1.0-freeze)
- **Full Acceptance & Trade-off Report:** [`QSWITCH-2.0-ACCEPTANCE.md`](./QSWITCH-2.0-ACCEPTANCE.md)

---

## Why Judges Should Care (100-Point Rubric Alignment)

| Rubric Criterion | How QSwitch 2.0 Delivers |
| :--- | :--- |
| **Working Product (30%)** | `9` Soroban WASMs + pure Rust `ark-bn254` prover + `266` live QSwitch/Ablation vaults + `34` live upstream Crossmint vaults + `60` live USDC disbursement payouts + `verify_judge.mjs` (11/11 Horizon checks in ~1.5s, zero keys required). |
| **Innovation (25%)** | Combines Protocol 30 **CAP-85 `ExecutableRefs`** atomic fleet cutover, **CAP-87 `ML-DSA-65`** PQ-only upgrades, **Poseidon2** `32 B` key commitments, a **`4,976 B` BN254 Groth16 verifier** (zero `ark-*` in WASM), and native **`secp256r1` WebAuthn (`pay_webauthn`)** on the same `C...` address. |
| **Market Fit (25%)** | Targets real treasury & institutional migration pain: (1) keeping payroll/aid disbursements alive during key compromise (benchmarked vs **Stellar SDP v7.2.0**), (2) same-address lost-device recovery (compared vs **Manatee Wallet** & **Nido/Perch**), and (3) large-scale PQ migration (benchmarked vs real upstream **Crossmint PR #141/#160**). |
| **Code Quality (20%)** | `cargo test --workspace --release` (`6/6` positive + adversarial suites), clean error codes across all contracts, zero external npm dependencies for verification/bridge scripts, zero secrets committed, and blunt disclosure of losses, rent-surge drift, and omitted manual phone testing. |

---

## Architecture & Protocol 30 Primitives

```text
  Track 3 · Fleet PQ Cutover              Track 1 · Incident Payouts           Track 2 · Same-Address Recovery
  --------------------------              --------------------------           -------------------------------
  QSwitchFleet (CAP-85)                   QSwitchDisbursement                  QSwitchRecoverableWallet
  ├─ QuantumCanary (Ed25519 trigger)      ├─ Pre-approved Merkle manifest      ├─ pay_webauthn (ES256 UP/UV)
  ├─ 1-tx ExecutableRefs v1 -> v2         ├─ Cutover stops old Ed25519 (#2)    ├─ 2-of-3 guardian approvals (#9)
  └─ 100 vaults flipped in 1 tx           └─ ML-DSA-65 finishes remaining      ├─ BN254 Groth16 seed proof (#14)
     (7,628 stroops; #2 blocks old key)      payouts (0 manual ops, 0 delta)   └─ Old device permanently revoked (#3/#13)
```

| Protocol 30 Feature | Where Used |
| :--- | :--- |
| **`CAP-85 ExecutableRefs`** | `contracts/qswitch_fleet` switches every deployed `ExternalRef` vault from `v1` (`25,677 B`) to PQ-only `v2` (`24,404 B`, Ed25519 spend path removed) in one transaction. |
| **`CAP-87` `ML-DSA-65`** | Native `env.crypto().ml_dsa_65_verify()` in `qswitch_vault_v2`, `qswitch_fleet`, and `qswitch_disbursement` (FIPS-204 post-quantum signing). |
| **BN254 + Poseidon2 Host** | `env.crypto().bn254()` powers the `4,976 B` (`4.86 KB`) `groth16_verifier` WASM; `soroban-poseidon` matches off-chain `ark-bn254` R1CS constraints byte-for-byte. |
| **Native `secp256r1` WebAuthn** | `qswitch_recoverable_wallet::pay_webauthn` verifies `authenticatorData` UP (`0x01`) + UV (`0x04`) (`#15`), `webauthn.get` + 43-char base64url challenge (`#16`), and `env.crypto().secp256r1_verify()`. |
| **`CAP-84 MuxedAddress`** | Vault transfers and Stage-3 recovery sweeps support `W...` multiplexed destination addresses. |

### Contracts & Packages
- `contracts/qswitch_fleet` (`21,320 B`) — CAP-85 fleet deployer and permissionless 1-tx cutover coordinator.
- `contracts/quantum_canary` (`6,393 B`) — Hosts production NUMS Ed25519 canary (`is_drill=false`, intact) and labeled drill canary (`is_drill=true`).
- `contracts/groth16_verifier` (`4,976 B`) — Pure Soroban BN254 Groth16 verifier (zero `ark-*` crates linked into WASM).
- `contracts/qswitch_vault_v1` (`25,677 B`) & `qswitch_vault_v2` (`24,404 B`) — Peacetime Ed25519 vault and PQ-only `v2` vault (`transfer_classical` reverts `#2`).
- `contracts/qswitch_disbursement` (`24,913 B`) — Merkle-committed payout manifest with incident cutover and pause/resume.
- `contracts/qswitch_recoverable_wallet` (`30,111 B`) — Same-address `C...` wallet with `pay_device`, `pay_challenge`, `pay_webauthn`, 2-of-3 guardians, and Groth16 recovery.
- `contracts/fingerprint_vault_v1` (`3,750 B`) & `v2` (`3,917 B`) — **Ablation control only** (same 32B `SHA-256(pk)` fingerprint technique as Crossmint PR `#160`, stripped of multisig/plugin/policy overhead to isolate CAP-85 fleet cutover vs per-instance upgrade; **not** a second independent competitor).
- `crates/qswitch-zk` — Pure Rust `ark-bn254` / `ark-groth16` prover, Poseidon2 constants, FIPS-204 `ml-dsa` tooling, and `track1_stress_10k` local harness.
- `web-recovery/index.html` + `scripts/track2_device_server.mjs` — Zero-CDN bilingual WebAuthn console and local Testnet bridge (kept for reproducible testing).

---

## Verified Stellar Testnet Receipts (Live Protocol 30)

| Track | Artifact / Contract | Representative `stellar.expert` Transaction |
| :--- | :--- | :--- |
| **Track 1 (Ed25519 payout #0)** | `CAFS6VX26ZQIG7HOO4NDKW3CY7B7MKASJBXZJLWLQ24TIMZR62C4OA5D` | [`347c3048…d589`](https://stellar.expert/explorer/testnet/tx/347c304891c7093e179e7550e68a7eb345b71de8acab14e053f9dcebd461d589) (`190,798` stroops) |
| **Track 1 (ML-DSA-65 payout #5)** | `CAFS6VX26ZQIG7HOO4NDKW3CY7B7MKASJBXZJLWLQ24TIMZR62C4OA5D` | [`33de5a85…9e4c`](https://stellar.expert/explorer/testnet/tx/33de5a859fdbb0143c75a63204b599f592539422bdbbf491566c2790d6c09e4c) (`203,323` stroops) |
| **Track 2 (Auto R1 finalize)** | `CCRPWFJPS5DFQS2MNJ3WHEVQYDT4NA5F6OSTV7HAT3V3GRDUFPS4YFEB` | [`ec53f293…91ff`](https://stellar.expert/explorer/testnet/tx/ec53f2932acd3c0cf70a585641329f2f733f9a443ebd6e2ca1ab760b41bb91ff) (USDC `1.00 → 0.75 → 0.60`) |
| **Track 2 (`pay_webauthn` A → B)**\* | `CDFLEC3XPEO7TK6FQMUZET3GSZE7K5D6HU42LWOCAXUHHQ3BT4PV55O5` | [`c0071d79…a854`](https://stellar.expert/explorer/testnet/tx/c0071d79c6b31b692aed1ea0e739fae930008d73aceca90d905c1c1fa634a854) · [`0fd6d3f3…cc9d`](https://stellar.expert/explorer/testnet/tx/0fd6d3f344eba4ce4a4ca06906cc43aedfdc897de6901803352b61168c0ecc9d) · [`caa01542…1c5f`](https://stellar.expert/explorer/testnet/tx/caa0154256a33a04a0a36c701f0c0194d63e051d83282b8a572fadaeef541c5f) |
| **Track 3 (100-Vault CAP-85 cutover)** | `CDJF6FIKB42DE7JA4RQTT4JLC2HQ7OST4XJZG3KTNXDIVPXVBIMM6JOA` | [`7da6216e…bae0`](https://stellar.expert/explorer/testnet/tx/7da6216e40658a40feadb3d950829871b039c6bd59aa140693b39b6196bfbae0) (**`7,628` stroops** for 100 vaults) |
| **Track 3 (Fault-injection v1 #1/#2)** | `CD76NZWC…ZORL` · `CBGYPG7T…2F6L` | [`23fb8b50…a094`](https://stellar.expert/explorer/testnet/tx/23fb8b5008ed533f19534c09eff8591945a7566d02a2fc1322bc215b3f89a094) · [`a478a80a…32ff`](https://stellar.expert/explorer/testnet/tx/a478a80aa36942b98c010b03047c851d00223ffa2b436752797f781429c532ff) |

\*Synthetic P-256 WebAuthn assertion test on live Testnet (not physical dual-phone interaction).

---

## Honest Benchmarks & Trade-offs

### Track 1 — Incident-Resilient Payouts (`QSwitchDisbursement` vs Stellar SDP v7.2.0)
- **Live Testnet (`3` rounds, `10` Circle USDC payouts = `1.55 USDC` / arm / round):**
  - QSwitch **won** time-to-first-recovery (`24,643 ms` vs `31,667 ms`, **`-22.2%`**) and manual operator steps (**`0` vs `5`**), with `18/18` attacks rejected (`#2`, `#3`, `#6`, `#11`, `#12`) and `0` unexplained balance delta.
  - **SDP v7.2.0 won** total batch completion (`100,412 ms` vs `169,227 ms`) and classic op fees (`1,800` vs `2,052,826` stroops).
- **Local 10,000-tx bilateral harness (`3` rounds, NOT live Testnet):**
  - QSwitch **won** TTFR (`105.67 µs` vs `182.0 µs`, **`-41.9%`**), manual ops (`0` vs `5`), and reconcile scans (`0` vs `5,000`).
  - **SDP won** local CPU total (`263.97 ms` vs `669.72 ms`) because ML-DSA-65 + 14-level Merkle verification is ~2.5× heavier per tx than rotated Ed25519.

### Track 3 — Large-Scale PQ Upgrade Cost (`1 / 10 / 100` Live Vaults)
- **Upstream Crossmint baseline provenance:** `Crossmint/stellar-smart-account` PR `#141` (`3912aa5`, 2026-12-04) added ML-DSA-65/87 in `v3.0.0` (`e97fdf7`, raw key storage); PR `#160` (`407b7b0419dc`, 2026-12-21, v4) switched to 32B `SHA-256(pk)` fingerprint + pass-pubkey-per-proof. Per upstream `contracts/smart-account/README.md:622`, `v2.0.0 → v4` migrates via `upgrade(v4) → migrate(MigrationData::V2ToV3)` (sets version directly to `4`). Executed `34` live Crossmint vaults (`N=1×3`, `N=10×3`, plus `1` smoke vault); `N=100` Crossmint skipped (`--skip-cm-100`).
- **Live Testnet `>7 GB` storage-rent surge:** During measurement, `live_soroban_state_size_window` crossed `7,000,000,000 B` (`7.009 → 7.107 GB`), spiking persistent-rent fees every 64 ledgers.
  - **Same-window `N=10` (3-round mean, apples-to-apples):** vs Crossmint pure migration **`-99.76%`** (`1,783,584` vs `734,748,366` stroops, **pass 80%**) and deploy+migration **`-80.29%`** (`354,644,341` vs `1,799,685,203` stroops, **pass 80%**). vs slim `FingerprintVault` ablation: Fingerprint **won** both migration (`41,080` vs `1,783,584`) and deploy (`15.78M` vs `31.27M`/vault).
  - **`N=100` live (`CDJF6FIK...`):** Single CAP-85 `cutover_to_pq` tx cost **`7,628` stroops** (`-98.14%` vs `FingerprintVault`'s `410,800` stroops across `100` txs and `100` manual ops). Including the surged one-time `canaryTripFee` (`2,823,561s`), total migration was `2,831,189s` (`-99.96%` vs `10× cm10` Crossmint, **pass 80%**; **`-589.19%` vs `FingerprintVault`**, break-even **`N* = 690`** under surge vs `~12–14` pre-surge `<7 GB` rent). `N=100` deploy+migration vs `10× cm10` Crossmint was **`-72.65%`** (**below 80%**, reflecting rent drift + fixed setup).
  - **Fault injection:** 2 unprepared standalone `v1` vaults returned `Error(Contract, #1)` (`CanaryNotBroken`) and remained spendable via Ed25519; already-cutover `qs100` returned `Error(Contract, #2)` (`AlreadyCutover`) with zero double billing.
  - **Byte shrink parity:** `-98.36%` stored key-byte compression (`1,952 B → 32 B`) is **parity with Crossmint PR `#160`** and is never counted as a fee reduction or competitive lead.

### Track 2 — Scope Boundaries
- Automated 3-round Testnet self-test (`developer_self_test: true`) and live Testnet synthetic P-256 `pay_webauthn` verification both pass on-chain (`1.00 → 0.75 → 0.60 USDC`, `#9`, `#14`, `#3`, `#13`).
- **Physical dual-device airplane-mode video and independent human blind trials were omitted by owner decision (`OMITTED_BY_OWNER / 未测试`, 2026-12-23)** and are not claimed as passed.

---

## Judge Quickstart (1 Command, Zero Secrets)

```bash
# Verify 11 live Stellar Testnet transactions on Horizon (~1.5s, no keys required)
node scripts/verify_judge.mjs

# Same + run full Rust unit & WASM integration suite (6/6 suites)
node scripts/verify_judge.mjs --with-tests
```

*(Behind an HTTPS proxy, prefix with `NODE_USE_ENV_PROXY=1`. Reproduce full benchmarks via `scripts/bench_track1_testnet.mjs`, `cargo run --release -p qswitch-zk --bin track1_stress_10k`, `scripts/bench_track2_dev_selftest.mjs`, and `scripts/build_crossmint_baselines.sh && node scripts/bench_track3_scale.mjs --skip-cm-100`.)*

---

## Limitations

- Testnet-only, unaudited hackathon prototype. Do not use with production funds.
- `qswitch-zk setup-zk` uses a deterministic single-contributor Groth16 SRS for reproducibility (not an MPC ceremony).
- Production NUMS canary (`is_drill=false`) remains intact (`broken=false`); live Q-Day triggers exercise a separate labeled drill canary (`is_drill=true`).
- `1,000,000`-account cost figures in `artifacts/track3-scale-results.json` are linear model extrapolations only, not live measurements.
- Track 2 physical dual-phone interaction and external human testing are `OMITTED_BY_OWNER / 未测试`.
