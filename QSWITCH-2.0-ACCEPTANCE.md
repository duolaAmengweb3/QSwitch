# QSwitch 2.0 — Acceptance & Verification Report (Local Branch `v2.0`)

- **Date:** 2026-12-22
- **Branch / Worktree:** Local branch `v2.0` in `qswitch-2.0/` (branched off frozen tag `v1.0-freeze` / `261cbe1ada4b72abe7eb0226ceb1650ad5545c7c`).
- **Frozen 1.0 Status:** Untouched (`stellar-full-orbit/`, clean `git status`, commit `261cbe1ada4b72abe7eb0226ceb1650ad5545c7c`, tag `v1.0-freeze`, zero remotes). Per DuolaLoop `L-31` (`rev 8`), QSwitch 1.0 is already published on GitHub (`https://github.com/duolaAmengweb3/QSwitch/tree/v1.0-freeze`). **QSwitch 2.0 remains strictly local (not pushed, not submitted to DoraHacks).**
- **Overall 2.0 Verdict:** **范围经主人收口（Scope Closed by Owner, 2026-12-23）** — Per owner decision on 2026-12-23, Track 2 physical dual-device airplane-mode video and external human blind trials are **`OMITTED_BY_OWNER / 未测试`** (explicitly not claimed as passed). All automated Testnet, Protocol 30 `pay_webauthn` assertion, and local 10k-tx checks are complete and honestly disclosed.

---

## 1. Executive Acceptance Matrix

| Track | 功能通过 (Functional) | 比较胜负 (Comparison Win/Loss) | 证据完整度 (Evidence Completeness) |
| :--- | :--- | :--- | :--- |
| **Track 1 — 事故中继续付款** | **通过** — 3/3 live Testnet rounds + 3/3 local 10k-tx stress rounds; `0` old-key post-cutover spends, `0` tampered/unapproved spends, `0` duplicates, `0` unexplained USDC delta, `18/18` negative reverts exact, backup-unavailable pause verified. | **分项胜出 / 分项未胜出** — QSwitch **胜** TTFR (`-22.2%` live Testnet, `-41.9%` local 10k) and manual ops (`0 vs 5`, `0 vs 5,000` inner-hash scans). **SDP v7.2.0 胜** live total batch time (`100.4s vs 169.2s`), classic op fees (`1,800 vs 2,052,826` stroops), and local 10k CPU total (`263.97 vs 669.72 ms`). | **完整** — Live Testnet JSON + 60-payout CSV + local 10k stress JSON (explicitly separated from live Testnet). |
| **Track 2 — 丢手机恢复原钱包** | **自动化与 `pay_webauthn` 断言测试通过（无物理双机手测）** — 3/3 live Testnet rounds (`developer_self_test: true`), identical `C...` address, USDC SAC continuity `1.00 → 0.75 → 0.60`, `4/4` negative reverts per round (`#9`, `#14`, `#13`, `#3`); commit `1260c06` adds native `pay_challenge` + `pay_webauthn` (Rust `6/6` + live Testnet synthetic P-256 smoke `c0071d79...`/`0fd6d3f3...`/`caa01542...`). | **未验证** — Baseline table completed vs Manatee Wallet and Nido/Perch (`7c635e8f9c29`); no external human blind trial (`成功数 / 总人数 = 0/0`). | **范围收口 / `OMITTED_BY_OWNER`** — 2026-12-23 owner confirmed omitting physical dual-device offline video and external human trials (`未测试`, never claimed as passed). |
| **Track 3 — 大规模抗量子升级降本** | **通过** — `N=1 × 3`, `N=10 × 3` (all 3 arms incl. real upstream Crossmint `v2.0.0→v4 PR #160`), `N=100` live independent vaults for QSwitch (`100/100`) and Fingerprint (`100/100`), plus fault-injection cohort (2 unprepared standalone `v1` vaults pinpointed & unlocked + `AlreadyCutover #2` idempotent). | **分项达标 / 分项未达标** (during live Testnet `>7 GB` rent surge): vs **Crossmint** pure migration **`-99.76%` (`N=10`, 达标)** / **`-99.96%` (`N=100 vs 10×cm10`, 达标)**; deploy+migration **`-80.29%` (`N=10`, 达标)** / **`-72.65%` (`N=100 vs 10×cm10`, 未达标)**. vs **Fingerprint**: total migration **`未达标`** (`-4,241.73%` at `N=10`, `-589.19%` at `N=100`, break-even `N* = 690` under surge); **`cap85CutoverFee` alone = `7,628s` (`-98.14%` vs `410,800s`, 1 tx vs 100 txs, 0 vs 100 manual ops)**; Fingerprint wins deploy fee (same-window `N=10`: `15.78M` vs `31.27M` stroops/vault). | **部分完整（边界已披露）** — 300-line CSV (1 header + 9 + 90 + 200 live vaults) + full JSON + live `live_soroban_state_size_window` rent context. Crossmint `N=100` skipped (`--skip-cm-100`; `33 + 1 smoke = 34` live Crossmint vaults executed). `1M` accounts labeled strictly `模型推算`. |

---

## 2. Track 1 — 事故中继续付款 (`QSwitchDisbursement` vs Stellar SDP v7.2.0)

- **Artifacts:**
  - `artifacts/track1-testnet-3rounds.json`
  - `artifacts/track1-reconciliation.csv` (`61` lines = 1 header + `60` exact USDC SAC payouts across 3 rounds × 2 arms × 10 payouts)
  - `artifacts/track1-stress-10k-3rounds.json` (**LOCAL HOST CPU HARNESS — NOT live Testnet**)
- **Baseline:** `stellar/stellar-disbursement-platform-backend@17660115b5` (v7.2.0 `cmd/distribution_account_cmd_service.go` pause TSS → create account → trustline → transfer remaining USDC → remove trustline → account-merge → Horizon reconcile → resume TSS).
- **Asset:** Real Circle Testnet USDC SAC (`CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA`), `10` payouts = `1.55 USDC` per arm per round.

### 2.1 Live Stellar Testnet (Protocol 30, 3 Rounds)

| Round | QSwitch Contract (`C...`) | Canary (`C...`) | Cutover Ledger | QSwitch TTFR / Total (ms) | QSwitch Fees (stroops) | SDP TTFR / Total (ms) | SDP Fees (stroops) | Manual Ops (QS / SDP) | Delta (QS / SDP) |
| :---: | :--- | :--- | ---: | :---: | ---: | :---: | ---: | :---: | :---: |
| R1 | `CAFS6VX26ZQIG7HOO4NDKW3CY7B7MKASJBXZJLWLQ24TIMZR62C4OA5D` | `CCTF4ZPKH6JN6AWGRWYCDU5F66FOG3WZ2PSQIHJSL72TRPVI2JPOQL5C` | 6381357 | 26,911 / 177,384 | 2,051,422 | 28,506 / 98,666 | 1,800 | 0 / 5 | 0 / 0 |
| R2 | `CCEKOG2TSLB4EPJPWG52FJST45CRAIT3JJ236WECHZ33K4EOQF7F5W4D` | `CACQGZZOVRLELD63Q4BZ6DA6BV6WHMTKOAYO3SLVEST2A2PXX2DLY3HK` | 6381410 | 21,955 / 140,201 | 2,052,885 | 33,460 / 96,085 | 1,800 | 0 / 5 | 0 / 0 |
| R3 | `CD5QWELBO4ADJ3YSZY5S6JBQ7ERILXGYBRQUPLRUSYXJ55QTKBHYZAIM` | `CDMQVSFQAYSG2JQ4DG6VTDOBB24LYM3SHN3PSXZJ5Q7TKHB6T2FSVRFR` | 6381468 | 25,062 / 190,096 | 2,054,171 | 33,036 / 106,485 | 1,800 | 0 / 5 | 0 / 0 |
| **Avg** | — | — | — | **24,643 / 169,227** | **2,052,826** | **31,667 / 100,412** | **1,800** | **0 / 5** | **0 / 0** |

- **Negative tests (6/6 rejected per round, 18/18 total):** `old_key_post_cutover` (`#2`), `receipt_loss_duplicate_retry_p3` (`#6`), `tampered_amount_p5` (`#3`), `tampered_recipient_p5` (`#3`), `unapproved_payout_id_10` (`#12`), `backup_unavailable_pause_p7` (`#11`).
- **SDP account retirement:** `oldDistributionRetired: true` in 3/3 rounds.
- **Honest verdict:** QSwitch won **TTFR (`-22.2%`)** and **manual ops (`0 vs 5`)**; SDP v7.2.0 won **total batch time (`100.4s vs 169.2s`)** and **classic op fees (`1,800 vs 2,052,826` stroops)**.

### 2.2 Local 10,000-Tx Bilateral Stress Harness (NOT Live Testnet)

- **Environment:** macOS 26.5.2 (Apple M5), `rustc 1.96.0` release profile, real Ed25519 + FIPS-204 ML-DSA-65 + SHA-256 Merkle verification, `10,000` payouts/round, cutover at `5,000`, `1` in-flight, `10` receipt-loss retries, `60s` deadline.
- **Averages (3 rounds):**
  - **QSwitch:** TTFR **`105.67 µs`** (`104–109 µs`), total **`669.72 ms`** (`665.48–674.60 ms`), `0` manual ops, `0` inner-hash DB scans, `100%` on-time, `0` old-key/tampered/duplicate/delta, backup-unavailable pause verified.
  - **SDP:** TTFR **`182.0 µs`** (`171–190 µs`), total **`263.97 ms`** (`255.77–272.99 ms`), `5` manual ops, `5,000` reconcile scans, `100%` on-time, `0` old-key/tampered/duplicate/delta.
- **Honest verdict:** QSwitch won TTFR (`-41.9%`), manual ops (`0 vs 5`), and reconcile scans (`0 vs 5,000`). **SDP won local CPU total time (`263.97 vs 669.72 ms`)** because ML-DSA-65 + 14-level Merkle verification is ~2.5× heavier per payout than rotated Ed25519. Network ledger latency (`5s`/ledger) is NOT included in this local harness.

---

## 3. Track 2 — 丢手机恢复原钱包 (`QSwitchRecoverableWallet`)

- **Artifacts & Docs:**
  - `artifacts/track2-dev-selftest-3rounds.json` (**strictly `developer_self_test: true`**)
  - `TRACK2-DUAL-DEVICE-RUNBOOK.md` (includes baseline matrix vs Manatee Wallet and Nido/Perch `stellar-registry/perch@7c635e8f9c29`, plus blank human-trial sheet)
  - `web-recovery/index.html` (zero-CDN WebAuthn `ES256`/`secp256r1` PWA)
- **Shared Groth16 Verifier (Testnet):** `CBIDPF5HWJDWCUDGSIPOZOGL2IFCUEAZCUYCC4BVNNW7U7VP4IRDNNYW`

| Round | Wallet (`C...`, unchanged) | Balance Flow (USDC SAC) | Recovery Elapsed (ms) | Prove (ms) | Rejections Verified | Finalize Tx |
| :---: | :--- | :---: | ---: | ---: | :---: | :--- |
| R1 | `CCRPWFJPS5DFQS2MNJ3WHEVQYDT4NA5F6OSTV7HAT3V3GRDUFPS4YFEB` | `1.00 → 0.75 → 0.60` | 38,870 | 27 | `#9`, `#14`, `#13`, `#3` | `ec53f2932acd3c0cf70a585641329f2f733f9a443ebd6e2ca1ab760b41bb91ff` |
| R2 | `CCU7I7QZAW5ME4IJDO7EHKIHJ3M36SHCBBLOV7ERC6ZWLSIPX4URM6NZ` | `1.00 → 0.75 → 0.60` | 41,307 | 21 | `#9`, `#14`, `#13`, `#3` | `97ebc58447e4e026f5f4aead99b70f0099f6a44513010fc361a31fb8e420b882` |
| R3 | `CAQ3RIVJ2DO7ANG676PFECT4PSAEH62HOK7BVMBRB34BO7WJKO73MRMK` | `1.00 → 0.75 → 0.60` | 47,313 | 18 | `#9`, `#14`, `#13`, `#3` | `3c3849c327dafcb588a97e5e7fccc31d56c21d28a33ec29a673d8ee3851f6cc8` |

- **Rejections:** `#9` low guardian quorum (`1-of-3`), `#14` wrong seed credential (`salt_fr`), `#13` duplicate/revoked recovery key, `#3` old device spend post-recovery.
- **Protocol 30 `pay_webauthn` Upgrade (`1260c06`, Synthetic P-256 Assertion Only — NOT Physical Phone Test):**
  - Added backward-compatible `pay_challenge` (read-only 32B digest) and `pay_webauthn` (enforces UP `0x01` + UV `0x04` → `#15`, `"type":"webauthn.get"` + 43-char base64url challenge → `#16`, native Protocol 30 `env.crypto().secp256r1_verify`), plus zero-CDN `web-recovery/index.html` and local bridge `scripts/track2_device_server.mjs`.
  - `cargo test --workspace --release`: **`6/6` passed** (including `track2_webauthn_passkey_pay_and_recovery`).
  - Live Testnet synthetic P-256 end-to-end smoke run (`CDFLEC3XPEO7TK6FQMUZET3GSZE7K5D6HU42LWOCAXUHHQ3BT4PV55O5`, balance `1.00 → 0.75 → 0.60 USDC`, `/tmp` smoke file deleted, `artifacts/track2-real-device-run.json` absent):
    - Device A `pay_webauthn` (`0.25 USDC`): `c0071d79c6b31b692aed1ea0e739fae930008d73aceca90d905c1c1fa634a854`
    - Groth16 recovery finalize (`#9`, `#14` verified): `0fd6d3f344eba4ce4a4ca06906cc43aedfdc897de6901803352b61168c0ecc9d`
    - Device B `pay_webauthn` (`0.15 USDC`): `caa0154256a33a04a0a36c701f0c0194d63e051d83282b8a572fadaeef541c5f`
    - Revoked Device A rejected: `pay_webauthn` → `Error(Contract, #3)`, `initiate_recovery` → `Error(Contract, #13)`.
- **Explicit Scope Closure & 3-Column Separation (`OMITTED_BY_OWNER / 未测试`):**

| 真机双设备实测 | 独立真人实测 | 开发者自动化自测与 WebAuthn 合成断言 |
| :--- | :--- | :--- |
| **`OMITTED_BY_OWNER / 未测试`** — 2026-12-23 owner confirmed omitting physical dual-device airplane-mode video and manual phone testing. Explicitly **not** claimed as passed. | **`OMITTED_BY_OWNER / 未测试`** — `0` external human blind testers (`成功数 / 总人数 = 0/0`, blank sheet in `TRACK2-DUAL-DEVICE-RUNBOOK.md`). | **通过** — 3/3 rounds `developer_self_test: true` + `6/6` Rust tests + live Testnet synthetic P-256 `pay_webauthn` smoke run (`1260c06`). **NEVER** counted as physical dual-device or independent human validation. |

  - Verifiable owner protocol with **`5` OS biometric owner verification checkpoints (`系统本人验证节点`)** and hard rules (`不绕过本人验证`、`不改设备设置`、no desktop/emulator substitution) remains preserved in `TRACK2-DUAL-DEVICE-RUNBOOK.md`.

---

## 4. Track 3 — 大规模抗量子升级降本 (Live Stellar Testnet, Protocol 30)

- **Artifacts:**
  - `artifacts/track3-scale-results.json`
  - `artifacts/track3-per-vault.csv` (`300` lines = 1 header + `9` `N=1` + `90` `N=10` + `200` `N=100` live independent vaults)
- **Baselines:**
  - **Crossmint (real upstream primary baseline):** `Crossmint/stellar-smart-account` `v2.0.0@0a07c3e56e61` (`46,901 B`) → `main@407b7b0419dc` (PR `#160`, `62,187 B`, version `4`). **Verified upstream timeline:** PR `#141` (`3912aa5`, 2026-12-04) introduced `ML-DSA-65`/`87` in `v3.0.0` (`e97fdf7`, raw pubkey storage); PR `#160` (`407b7b0419dc`, 2026-12-21, v4) introduced 32B `SHA-256(pk)` pubkey fingerprint + pass-pubkey-per-proof. Per upstream `contracts/smart-account/README.md:622`, `v2.0.0 → v4` officially migrates via `upgrade(v4) → migrate(MigrationData::V2ToV3)` (sets stored version directly to `4`; `V3ToV4` is only for v3 accounts). Executed `6` txs per vault (`deploy`, `upgrade`, `migrate(V2ToV3)`, `add_signer(MlDsa65)`, `update_signer(demote Ed25519)`, `revoke_signer(Ed25519)`), totaling `33` benchmark vaults (`N=1 × 3` + `N=10 × 3`) + `1` earlier live smoke vault (`CABRZXIB...`) = **`34` live Crossmint vaults**. `--skip-cm-100` skipped `N=100` Crossmint for wall-clock/rent-surge pacing.
  - **FingerprintVault (same-technique ablation control, NOT a second independent competitor):** `fingerprint_vault_v1` (`3,750 B`) → `v2` (`3,917 B`), uses the **same** 32B `SHA-256(pk)` fingerprint technique as Crossmint PR `#160` with multisig/plugin/policy overhead stripped (per-instance `update_current_contract_wasm`, no CAP-85, no Groth16 recovery) solely to isolate CAP-85 fleet cutover vs per-instance upgrade. Executed `3 + 30 + 100 = 133` live vaults.
  - **QSwitch CAP-85 Fleet (pre-enrolled):** `qswitch_vault_v1` (`25,677 B`) → `v2` (`24,404 B`), `qswitch_fleet` (`21,320 B`), `quantum_canary` (`6,393 B`), `groth16_verifier` (`4,976 B`). Executed `3 + 30 + 100 = 133` live vaults.
- **First-Time WASM Upload Fees (before Testnet ledger dedup):** `cmV2` `342,233,384s`, `cmV4` `433,309,250s`, `fpV1` `39,156,391s`, `fpV2` `38,688,079s`. During this benchmark run, all 9 WASMs were already cached on Testnet (`deduplicatedOnLedger: true`, `0s` upload fee).

### 4.1 Live Testnet `>7 GB` Storage-Rent Surge Disclosure

During execution on 2026-12-22, Stellar Testnet's `live_soroban_state_size_window` crossed `soroban_state_target_size_bytes = 7,000,000,000 B`, activating Soroban's piecewise-linear storage-rent surge (`soroban_state_rent_fee_growth_factor = 5000`, ticked every 64 ledgers):

- `N=1` (`R1→R3`): `7.009 GB → 7.014 GB` (`cm1`: `7.012 → 7.017 GB`).
- `N=10` (`R1→R3`): QSwitch `7.017 → 7.027 GB`; Fingerprint & Crossmint `7.020 → 7.030 GB` (mean `cm10 = 7,024,822,053 B`).
- `N=100`: `qs100 = 7,032,335,871 B` (tail `7.068 GB`); `fp100 = 7,107,157,304 B` (tail `7.151 GB`).

Because `fp100` ran ~20 minutes after `qs100` during rising rent, **`fp100` deploy fees (`68.22M`/vault) are artificially higher than `qs100` (`48.61M`/vault)**; use **same-window `N=10` back-to-back rounds** for apples-to-apples deploy comparison. *(For historical reference only, earlier pre-surge `<7 GB` smoke checks measured `QSwitch` total migration at `~48,953–49,085` stroops and `Crossmint` migration at `~1.52M` stroops/vault; those pre-surge figures are NOT mixed into the `track3-scale-results.json` dataset.)*

### 4.2 3-Round Variances (`N=1` and `N=10`, stroops)

| Tier / Arm | Deploy Vaults (min / avg / max) | Migration Total (min / avg / max) | Daily Ed25519 / PQ Spend (avg) | Elapsed ms (avg) | Mig Txs |
| :--- | :---: | :---: | :---: | ---: | ---: |
| `N=1` QSwitch | 13,591,556 / 17,060,471 / 20,549,011 | 752,427 / 941,955 / 1,132,570 *(cap85: 5,853 constant)* | 10,200 / 21,833 | 105,984 | 2 |
| `N=1` Fingerprint | 6,166,199 / 8,277,650 / 10,936,113 | 4,108 / 4,108 / 4,108 | 8,324 / 20,304 | 66,815 | 1 |
| `N=1` Crossmint | 51,472,455 / 58,589,613 / 72,823,930 | 34,803,882 / 39,881,812 / 49,214,039 | 16,611 / 29,368 | 85,407 | 5 |
| `N=10` QSwitch | 241,083,498 / 312,701,446 / 383,587,959 *(+fixed avg 40,159,311)* | 1,522,976 / 1,783,584 / 2,105,584 *(cap85: 6,015 constant)* | 10,204 / 21,833 | 218,620 | 2 |
| `N=10` Fingerprint | 125,627,510 / 157,797,913 / 189,451,010 | 41,080 / 41,080 / 41,080 | 8,324 / 20,304 | 112,846 | 10 |
| `N=10` Crossmint | 858,634,052 / 1,064,936,837 / 1,281,856,770 | 580,143,144 / 734,748,366 / 904,840,186 | 21,286 / 33,995 | 199,215 | 50 |

- TTL renewal references: QSwitch `extend_fleet_ttl` = `1,802s` (`N=1`), `1,807s` (`N=10`), `1,859s` (`N=100`); Fingerprint `extend_ttl` = `1,579s` per vault. Note all 3 arms also extend per-vault instance TTL (`500,000` ledgers ≈ 29 days) on active spend/migration calls; idle vault renewal still scales with `N` for idle vaults.

### 4.3 `N=100` Live Independent Vaults & Explicit `80%` Cost-Target Verdicts

- **QSwitch `N=100` live (`CDJF6FIKB42DE7JA4RQTT4JLC2HQ7OST4XJZG3KTNXDIVPXVBIMM6JOA`, canary `CCTYIE344K74FI4YNUO5BXK4POHN5RLRNZX45TQJXHM6BLGCSLYIOO42`):**
  - Cutover tx `7da6216e40658a40feadb3d950829871b039c6bd59aa140693b39b6196bfbae0`: **`cap85CutoverFee = 7,628` stroops** (`0.000763 XLM` for ALL 100 vaults!).
  - `canaryTripFee = 2,823,561` stroops; `migrationTotalFees = 2,831,189` stroops (`2` txs, `0` manual ops).
  - `deployVaultsFees = 4,861,051,926` stroops; `deployFixedFees = 57,919,553` stroops; `ttlExtendFleetRefFee = 1,859` stroops.
  - `100/100` PQ spends passed (`avg 21,833s`), `100/100` old Ed25519 blocked (`#2`). Elapsed `996,480 ms`.
- **Fingerprint `N=100` live:**
  - `migrationTotalFees = 410,800` stroops (`4,108s × 100`, `100` txs, `100` manual ops).
  - `deployVaultsFees = 6,822,121,932` stroops (`7.107 GB` rent window — NOT apples-to-apples vs `qs100`!).
  - `100/100` PQ spends passed (`avg 20,304s`), `100/100` old Ed25519 blocked (`#3`). Elapsed `520,037 ms`.

| Comparison Basis | QSwitch (stroops) | Baseline (stroops) | Reduction | `80%` Target Verdict |
| :--- | ---: | ---: | ---: | :---: |
| **Same-window `N=10` migration vs Crossmint** | 1,783,584 | 734,748,366 | **99.76%** | **达标** |
| **Same-window `N=10` deploy+mig vs Crossmint** | 354,644,341 | 1,799,685,203 | **80.29%** | **达标** |
| **Same-window `N=10` migration vs Fingerprint** | 1,783,584 | 41,080 | **-4,241.73%** | **未达标** *(Fingerprint wins)* |
| **Same-window `N=10` deploy+mig vs Fingerprint** | 354,644,341 | 157,838,993 | **-124.69%** | **未达标** *(Fingerprint wins)* |
| **`N=100` total migration vs `10× cm10` Crossmint** | 2,831,189 | 7,347,483,660 | **99.96%** | **达标** |
| **`N=100` deploy+mig vs `10× cm10` Crossmint** | 4,921,802,668 | 17,996,852,100 | **72.65%** | **未达标** *(rent drift + fixed setup)* |
| **`N=100` total migration vs Fingerprint** | 2,831,189 | 410,800 | **-589.19%** | **未达标** *(`N* = 690` under surge)* |
| **`N=100` `cap85CutoverFee` ONLY vs Fingerprint** | **7,628** | 410,800 | **98.14%** | *(sub-metric only; excludes `canaryTripFee`)* |

- **30-day same-period 100-vault total (`deploy + migration + TTL ref + tx/mo × avgDailyPqSpend`, cross-window caveat applies):**
  - `1 tx/mo`: Crossmint `18,000,251,533` / Fingerprint `6,824,721,032` / QSwitch `4,923,987,827` stroops.
  - `5 tx/mo`: Crossmint `18,013,849,533` / Fingerprint `6,832,842,632` / QSwitch `4,932,721,027` stroops.
  - `30 tx/mo`: Crossmint `18,098,837,033` / Fingerprint `6,883,602,632` / QSwitch `4,987,303,527` stroops.
- **Per-vault PQ spend overhead (`avgDailyPqSpend - avgDailyEd25519Spend`):** QSwitch `+11,575s` (`10,258 → 21,833`), Fingerprint `+11,980s` (`8,324 → 20,304`), Crossmint `+12,709s` (`21,286 → 33,995`).
- **Break-even fleet size vs Fingerprint:** **`N* = 690` vaults** under the live `>7 GB` surge (`2,831,189 / 4,108`); for context, pre-surge normal `<7 GB` rent yielded `N* ≈ 12–14` vaults (`~55,000 / 4,108`).

### 4.4 Fault-Injection & Idempotent Resume Cohort (Live Testnet)

*(Fixed test fixture after initial run erroneously passed `unpCanary.id` instead of an un-cutover `QSwitchFleet` as `--fleet`.)*

| Contract (`C...`) | Role | Result | On-Chain Error / Proof |
| :--- | :--- | :--- | :--- |
| `CD76NZWCLQCZIK5HGBAHHQ2JTPMA7JYHC7MOFVP5N7GVXSV6O7TMZORL` | Unprepared standalone `v1` (fleet `CAUGTWV4...`) | `PINPOINT_ERROR_UNPREPARED_AND_UNLOCKED` (`locked: false`, `skippedSilently: false`) | `Error(Contract, #1)` (`CanaryNotBroken`); Ed25519 recovery tx `23fb8b5008ed533f19534c09eff8591945a7566d02a2fc1322bc215b3f89a094` |
| `CBGYPG7TWWSGNSLVO6TX2SUDI7TR4FVSCMZIACGQO5VGUNGRI5XS2F6L` | Unprepared standalone `v1` (fleet `CAUGTWV4...`) | `PINPOINT_ERROR_UNPREPARED_AND_UNLOCKED` (`locked: false`, `skippedSilently: false`) | `Error(Contract, #1)` (`CanaryNotBroken`); Ed25519 recovery tx `a478a80aa36942b98c010b03047c851d00223ffa2b436752797f781429c532ff` |
| `CDJF6FIKB42DE7JA4RQTT4JLC2HQ7OST4XJZG3KTNXDIVPXVBIMM6JOA` | Already-cutover `qs100` fleet | `IDEMPOTENT_NO_DOUBLE_BILL` (`duplicateBilled: false`) | `Error(Contract, #2)` (`AlreadyCutover`) |

### 4.5 Mandatory Disclosures & Model Extrapolation

- **Byte shrink ≠ fee reduction (shared parity, forbidden as lead claim):** QSwitch's `-98.36%` stored key-byte reduction (`1,952 B → 32 B` Poseidon2 commitment) is **shared parity with Crossmint PR `#160`** (32B `SHA-256(pk)` fingerprint + pass-pubkey-per-proof). It is **FORBIDDEN** as a lead claim over Crossmint and is **NEVER** counted as a fee reduction. All percentages above come strictly from measured Soroban `fee_charged` stroops.
- **Non-equivalent baselines & ablation scope:** Crossmint and FingerprintVault do NOT include built-in BN254 Groth16 seed recovery; Crossmint includes full multisig/plugin/policy framework overhead (`62,187 B` vs `24,404 B`). FingerprintVault is a stripped ablation control of the same 32B `SHA-256(pk)` technique as Crossmint PR `#160`, NOT a second independent competitor.
- **`1,000,000`-account numbers (`模型推算`, NOT live measured):**
  - Crossmint migration-only: `73,474,836,600,000` stroops (`7.35M XLM`, linear extrapolation from surged `cm10` mean).
  - Fingerprint migration-only: `4,108,000,000` stroops (`410.8 XLM`, linear extrapolation from `4,108s/vault`).
  - QSwitch fixed migration (`canaryTrip + cap85Cutover`): `2,831,189` stroops (`0.283 XLM`).

---

## 5. Reproducible Commands

```bash
cd qswitch-2.0

# Rust unit & integration tests (all 2.0 contracts + ZK prover)
cargo test --workspace --release

# Track 1: live Testnet (3 rounds) + local 10k-tx stress harness (3 rounds)
NODE_USE_ENV_PROXY=1 node scripts/bench_track1_testnet.mjs
cargo run --release -p qswitch-zk --bin track1_stress_10k

# Track 2: automated developer self-test (NOT real devices / NOT human trials)
NODE_USE_ENV_PROXY=1 node scripts/bench_track2_dev_selftest.mjs

# Track 3: Crossmint baseline build + live Testnet N=1/10/100 + fault injection
bash scripts/build_crossmint_baselines.sh
TRACK3_WORKERS=8 NODE_USE_ENV_PROXY=1 node scripts/bench_track3_scale.mjs --skip-cm-100
```
