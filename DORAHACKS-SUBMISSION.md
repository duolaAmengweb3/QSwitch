# DoraHacks BUIDL Submission Pack — QSwitch 2.0

Copy the English fields below directly into the **Stellar Hacks: Full Orbit** DoraHacks submission form.

---

## Form Fields (Ready to Paste)

- **Project Name:** `QSwitch 2.0`
- **One-Line Tagline (155 chars / ≤160):** `One-tx CAP-85 post-quantum fleet cutover (7,628 stroops/100 vaults), zero-downtime USDC payouts, and same-address BN254 Groth16 + WebAuthn wallet recovery.`
- **GitHub Repository URL:** `https://github.com/duolaAmengweb3/QSwitch` *(currently hosts frozen `v1.0-freeze`; push local branch `v2.0` only after owner approval)*
- **Demo Video File:** `artifacts/qswitch-2.0-demo-60s.mp4` (`1920x1080`, `30 fps`, `H.264 / yuv420p`, `55.60s`, `~3.2 MB`, faststart web MP4; upload to DoraHacks or unlisted video host before submitting)
- **Network / Protocol:** Stellar Testnet — Protocol 30 ("Bell")

---

## Project Description (Markdown Body)

### Problem
Post-quantum readiness on smart-account chains breaks down in three concrete ways:
1. **Mass migration bottlenecks:** Migrating 100+ smart accounts one-by-one when classical curves weaken costs linear fees, linear transactions, and manual operator triage (benchmarked against upstream `Crossmint/stellar-smart-account` PR `#141` / `#160`).
2. **Disbursement downtime during key compromise:** Standard payout rotation (benchmarked against **Stellar SDP v7.2.0**) requires pausing distribution, creating and funding a new account, managing trustlines, reconciling Horizon history, and manually rotating keys before payments resume.
3. **Lost-device wallet recovery:** Losing a phone should not force users onto a new address or expose raw recovery keys; recovery must bind quorum approvals, a cryptographic proof, and permanent old-device revocation on the exact same `C...` contract address.

### What QSwitch 2.0 Ships on Stellar Protocol 30
QSwitch 2.0 is a suite of 9 optimized Soroban WASMs (`wasm32v1-none`) plus a pure Rust `ark-bn254` / `ark-groth16` prover, verified end-to-end on live Stellar Testnet using real **Circle Testnet USDC SAC** (`CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA`):

- **Track 3 — Atomic Fleet PQ Cutover (`QSwitchFleet` + `QuantumCanary` + `QSwitchVault v1/v2`):**
  Uses Protocol 30 **CAP-85 `ExecutableRefs`** to flip **100 independent vaults** from Ed25519-enabled `v1` (`25,677 B`) to PQ-only `v2` (`24,404 B`, `CAP-87 ML-DSA-65`) in **one permissionless transaction for `7,628` stroops (`0.0007628 XLM`)**. All `100/100` vaults subsequently spent real USDC via `ML-DSA-65` and rejected old `Ed25519` spends with `Error(Contract, #2)`.
- **Track 1 — Incident-Resilient Payouts (`QSwitchDisbursement`):**
  Commits pre-approved payout manifests in a Merkle tree, freezes compromised Ed25519 keys immediately upon cutover, and completes remaining USDC payouts via backup `ML-DSA-65` authority with **zero manual rotation steps**, **`-22.2%` faster recovery to first payout** vs Stellar SDP v7.2.0 (`24,643 ms` vs `31,667 ms` across 3 live Testnet rounds), **`18/18` attack reverts** (`#2`, `#3`, `#6`, `#11`, `#12`), and **`0` unexplained balance delta**.
- **Track 2 — Same-Address Lost-Device Recovery (`QSwitchRecoverableWallet` + `Groth16Verifier`):**
  Combines `2-of-3` guardian Ed25519 approvals (`#9`), a **`4,976 B` (`4.86 KB`) BN254 Groth16 verifier** with zero `ark-*` crates linked into WASM (`723` R1CS constraints, byte-identical `Poseidon2` host parity), permanent old-device revocation (`#3` / `#13`), and native Protocol 30 **`secp256r1` WebAuthn (`pay_webauthn`)** checking UP/UV flags (`#15`) and exact 43-char base64url challenge (`#16`).

### Verified Testnet Contracts & `stellar.expert` Links
- **100-Vault CAP-85 Fleet:** `CDJF6FIKB42DE7JA4RQTT4JLC2HQ7OST4XJZG3KTNXDIVPXVBIMM6JOA`
  - Single-tx cutover (`7,628` stroops, `100/100` vaults): https://stellar.expert/explorer/testnet/tx/7da6216e40658a40feadb3d950829871b039c6bd59aa140693b39b6196bfbae0
- **Fault-Injection Unprepared `v1` Vaults (remained unlocked, `#1`):**
  - Vault #1 Ed25519 recovery tx: https://stellar.expert/explorer/testnet/tx/23fb8b5008ed533f19534c09eff8591945a7566d02a2fc1322bc215b3f89a094
  - Vault #2 Ed25519 recovery tx: https://stellar.expert/explorer/testnet/tx/a478a80aa36942b98c010b03047c851d00223ffa2b436752797f781429c532ff
- **Track 1 `QSwitchDisbursement` (R1):** `CAFS6VX26ZQIG7HOO4NDKW3CY7B7MKASJBXZJLWLQ24TIMZR62C4OA5D`
  - Pre-cutover Ed25519 payout #0: https://stellar.expert/explorer/testnet/tx/347c304891c7093e179e7550e68a7eb345b71de8acab14e053f9dcebd461d589
  - Post-cutover ML-DSA-65 payout #5: https://stellar.expert/explorer/testnet/tx/33de5a859fdbb0143c75a63204b599f592539422bdbbf491566c2790d6c09e4c
- **Track 2 `QSwitchRecoverableWallet` (Auto R1):** `CCRPWFJPS5DFQS2MNJ3WHEVQYDT4NA5F6OSTV7HAT3V3GRDUFPS4YFEB`
  - Groth16 recovery finalize (`1.00 → 0.75 → 0.60 USDC`): https://stellar.expert/explorer/testnet/tx/ec53f2932acd3c0cf70a585641329f2f733f9a443ebd6e2ca1ab760b41bb91ff
- **Track 2 `pay_webauthn` (Synthetic P-256 Assertion Wallet):** `CDFLEC3XPEO7TK6FQMUZET3GSZE7K5D6HU42LWOCAXUHHQ3BT4PV55O5`
  - Device A `pay_webauthn` (`0.25 USDC`): https://stellar.expert/explorer/testnet/tx/c0071d79c6b31b692aed1ea0e739fae930008d73aceca90d905c1c1fa634a854
  - Groth16 finalize: https://stellar.expert/explorer/testnet/tx/0fd6d3f344eba4ce4a4ca06906cc43aedfdc897de6901803352b61168c0ecc9d
  - Device B `pay_webauthn` (`0.15 USDC`): https://stellar.expert/explorer/testnet/tx/caa0154256a33a04a0a36c701f0c0194d63e051d83282b8a572fadaeef541c5f

### Honest Benchmarks & Scope Disclosures
| Area | What QSwitch 2.0 Won | What Did Not Win / Disclosure |
| :--- | :--- | :--- |
| **vs Crossmint PR `#141`/`#160` (`v2.0.0 → v4`)** | Pure migration **`-99.76%`** (same-window `N=10`) & **`-99.96%`** (`N=100` vs `10× cm10`); deploy+migration **`-80.29%`** (`N=10`). | `N=100` deploy+mig vs `10× cm10` was **`-72.65%`** (rent drift + fixed setup). `-98.36%` stored key-byte shrink (`1,952 B → 32 B`) is **parity with Crossmint PR `#160`**, never counted as fee reduction. `N=100` Crossmint skipped (`34` live vaults run). |
| **vs Slim `FingerprintVault` Ablation** *(same 32B SHA-256 technique, not a 2nd competitor)* | Single `cutover_to_pq` tx alone was **`7,628s`** (`-98.14%` vs `410,800s`, `1` vs `100` txs, `0` vs `100` manual ops). | During the live Testnet `>7 GB` storage-rent surge (`7.009 → 7.107 GB`), one-time `canaryTripFee` (`2.82M` stroops) pushed total migration break-even to **`N* = 690`** (vs `~12–14` pre-surge `<7 GB`). Fingerprint also had lower deploy cost (`15.78M` vs `31.27M`/vault same-window `N=10`). |
| **vs Stellar SDP v7.2.0** | Live Testnet TTFR **`-22.2%`** (`24.6s` vs `31.7s`), manual ops **`0 vs 5`**, `18/18` attacks blocked, `0` delta. Local 10k-tx stress (NOT live Testnet): TTFR `105.7 µs` vs `182.0 µs`, scans `0 vs 5,000`. | **SDP won** live total batch time (`100.4s` vs `169.2s`), classic op fees (`1,800` vs `2,052,826` stroops), and local 10k CPU total (`263.97 ms` vs `669.72 ms`). |
| **Track 2 Scope** | `6/6` Rust tests + 3-round automated Testnet self-test + live Testnet synthetic P-256 `pay_webauthn` run (`#9`/`#14`/`#3`/`#13` exact). | Physical dual-phone airplane-mode video and external human blind trials were **omitted by owner decision (`OMITTED_BY_OWNER`, 2026-12-23)** and are not claimed as passed. |
| **Security & Extrapolation** | Production NUMS canary (`is_drill=false`) remains intact (`broken=false`). | Testnet-only, unaudited prototype with deterministic single-contributor Groth16 SRS. `1,000,000`-account numbers in JSON are linear model extrapolations only. |

### Judge 1-Command Verification (Zero Keys, ~1.5 Seconds)
```bash
node scripts/verify_judge.mjs --with-tests
```
Checks all **11 live Stellar Testnet transactions** directly on Horizon (including `7da6216e…` `fee_charged === "7628"` and Track 2 USDC `0.25` / `0.15` credits) and runs all **6 Rust workspace unit & WASM integration tests**.

---

## 主人发布前检查清单（中文，仅在本地就绪后由主人确认执行）

1. **保底状态确认**：公开仓库 `https://github.com/duolaAmengweb3/QSwitch` 的 `v1.0-freeze` 已是可运行保底版；`stellar-full-orbit/` 本地完全未动。
2. **决定是否推送 `v2.0`**：当前 `v2.0` 仍严格在本地分支，零远程。确认要对外展示 2.0 时，建议先在 GitHub 推送 `v2.0` 分支（或合并 `main` 并打 `v2.0` 标签，保留 `v1.0-freeze` 标签不动，继续使用 GitHub 隐私邮箱提交）。
3. **上传演示视频**：将 `artifacts/qswitch-2.0-demo-60s.mp4`（1080p、`55.60s`、`~3.2 MB`、无个人路径与敏感信息）上传至 DoraHacks 附件或 YouTube 不公开链接，替换表单视频地址。
4. **隐私复查**：提交前确认仓库内零个人邮箱、零私钥、零本机绝对路径（本轮已自动扫描通过）。
5. **DoraHacks 交卷截止时间**：**2026-12-30 04:00（北京时间）** 前粘贴上方英文表单内容并核验提交回执。
6. **诚实口径提醒**：如评委追问双真机演示，如实说明已实现并验证 Protocol 30 原生 `pay_webauthn`（合约测试 + 测试网合成 P-256 断言实跑），物理双机与真人盲测按主动收口决定未做。
