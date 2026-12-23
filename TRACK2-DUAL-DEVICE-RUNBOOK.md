# Track 2 — Dual-Device Lost-Phone Same-Address Recovery Runbook & Baseline Comparison

## 0. Verification Status Matrix (Strictly Separated Columns)

| 真机双设备实测 (Physical Dual-Device) | 独立真人实测 (Independent Human) | 开发者自动化自测与 WebAuthn 合成断言 |
| :--- | :--- | :--- |
| **`OMITTED_BY_OWNER / 未测试`** — On **2026-12-23**, the owner decided to omit physical dual-device airplane-mode video and manual phone testing. Earlier Fold5 (`0%` battery) / second-phone gap is closed as omitted rather than passed. | **`OMITTED_BY_OWNER / 未测试`** — `0` independent human test participants (`成功数 / 总人数 = 0/0`). Human trial sheet below remains blank. | **通过** — 3/3 rounds `scripts/bench_track2_dev_selftest.mjs` (`developer_self_test: true`, `artifacts/track2-dev-selftest-3rounds.json`) + commit `1260c06` Protocol 30 `pay_webauthn` (`cargo test` `6/6` + live Testnet synthetic P-256 smoke run `c0071d79...`/`0fd6d3f3...`/`caa01542...` on `CDFLEC3X...`, `1.00 → 0.75 → 0.60 USDC`, `#9`/`#14`/`#3`/`#13`). **Synthetic assertions are NOT physical phone testing.** |

> **Hard Rules:** Do **NOT** bypass OS owner/biometric verification (`不绕过本人验证`), do **NOT** modify device security, lockscreen, or developer settings (`不改设备设置`), and do **NOT** substitute desktop browsers or emulators for physical dual-device recovery acceptance.

---

## 1. Pre-Declared Recovery Contract & Trust Boundaries

| Item | QSwitch `QSwitchRecoverableWallet` | Manatee Wallet (`lightsail-network/manatee-wallet`) | Nido / Perch (`stellar-registry/perch@7c635e8f9c29`) |
| :--- | :--- | :--- | :--- |
| **Account Type** | Soroban custom contract (`C...`, same address across recovery) | Soroban smart account + Relay `G...` account | Soroban smart account + Perch on-chain policy compiler |
| **Daily Auth** | `secp256r1` passkey or `Ed25519` device key | WebAuthn passkey (PRF extension via iCloud Keychain / 1Password) + optional ML-DSA | WebAuthn passkey (multi-device) |
| **Recovery Credential** | **3-factor:** `2-of-3` guardian Ed25519 approvals + BN254 Groth16 proof of master seed preimage + `recovery_delay_ledgers` | **1-factor offline:** 24-word recovery code via standalone offline `manatee-recovery.html` | Perch on-chain recovery controller + policy rules (OpenZeppelin-compatible wire types) |
| **Old Device Revocation** | Permanent `RevokedDevice(sha256(pk))` entry in persistent storage upon `finalize_recovery` | Replaces signers / recovery code on-chain | Policy-controlled signer replacement |
| **Trust Assumptions** | Guardians cannot steal alone (no seed preimage); seed thief cannot recover alone (`2-of-3` guardian quorum + delay required); demo Groth16 SRS (single-contributor in 2.0 prototype) | Anyone obtaining the 24-word backup gains recovery power (no guardian quorum or on-chain delay by default) | Depends on user-configured Perch recovery controller & verifier registry (`perch/verifiers`) |
| **Independent Recovery Tool** | `web-recovery/` zero-CDN static HTML + `qswitch-zk` prover | Single-file offline `dist/manatee-recovery.html` (SHA-256 verified) | `@stellar-registry/perch` SDK + wallet web UI |
| **Post-Quantum Readiness** | Seed recovery rotates directly on BN254 Groth16; pairable with QSwitch v2 `ML-DSA-65` vaults | Native ML-DSA passkey support (beta) | Verifier-extensible via `perch/verifiers` |

---

## 2. Owner Dual-Device Physical Test Protocol (For Real-Device Sign-Off)

**Equipment needed:** Two real phones (Device A = "old/lost phone", Device B = "new phone") with HTTPS origin (or local Wi-Fi TLS proxy for WebAuthn `rpId`). Do **NOT** use desktop browser dev-tools emulation as a substitute for physical devices.

1. **Setup & Funding (same Testnet `C...` wallet):**
   - Open `web-recovery/` on Device A and register a real WebAuthn/Passkey (`ES256`/`secp256r1`) public key. **[系统本人验证节点 1 — Device A OS Face ID / Touch ID / Android BiometricPrompt passkey creation; owner completes directly on Device A.]**
   - Deploy `QSwitchRecoverableWallet` on Stellar Testnet with Device A's key, `2-of-3` guardian keys (held separately), `seed_commitment`, `groth16_verifier`, and fund with `1.00` real Circle Testnet USDC SAC.
   - Send `0.25 USDC` from Device A (`nonce = 0`). **[系统本人验证节点 2 — Device A OS biometric assertion signing the spend.]** Record tx hash, timestamp, and balance (`0.75 USDC`).
2. **Simulate Loss (Device A Offline):**
   - Turn **Airplane Mode ON** on Device A (record visible airplane-mode icon in video). Keep Device A completely untouched during recovery.
3. **Recover on Device B (Zero Device A Cooperation, Zero Raw Seed Export):**
   - On Device B, create a fresh WebAuthn/Passkey (`new_device_pk`). **[系统本人验证节点 3 — Device B OS Face ID / Touch ID / Android BiometricPrompt passkey creation while Device A stays in Airplane Mode.]**
   - Run `initiate_recovery` on the **exact same `C...` address**.
   - Attempt finalize with only **1-of-3** guardian approval → confirm on-chain revert `Error(Contract, #9)` (`InsufficientApprovals`).
   - Collect **2nd guardian approval**, wait `recovery_delay_ledgers`, verify wrong `salt_fr` reverts `#14`.
   - Submit valid BN254 Groth16 proof + `finalize_recovery`.
   - Send `0.15 USDC` from Device B (`nonce = 1`). **[系统本人验证节点 4 — Device B OS biometric assertion post-recovery.]** Verify balance **`0.60 USDC`** and identical `C...` address on `stellar.expert`.
4. **Old Device Comes Back Online:**
   - Turn Airplane Mode **OFF** on Device A.
   - Attempt to spend `0.15 USDC` **[系统本人验证节点 5 — Device A OS biometric assertion attempted after reconnection]** → confirm revert `Error(Contract, #3)` (`DeviceKeyRevoked`).
   - Attempt to initiate recovery back to Device A → confirm revert `Error(Contract, #13)` (`NewKeyRevoked`).
5. **Sanitized Recording & Real-Human Trial Sheet:**
   - Redact any private keys, guardian secret seeds, and real personal info from the side-by-side recording.
   - Have `K` independent human testers (not the developer) execute steps 2–4 without coaching; record:
     - `Success count / Total testers`
     - `Time to recovery (seconds)` per tester
     - `Manual assistance prompts` per tester
     - `Failure / confusion reasons`

### Human Trial Log Template (Blank — To Be Filled Only With Real Participants)
| Tester ID | Device A / B | Completed? | Elapsed (s) | Assist Count | Failure / Notes |
| :--- | :--- | :---: | ---: | ---: | :--- |
| H-01 | *(pending)* | *(pending)* | — | — | Not yet executed |
| H-02 | *(pending)* | *(pending)* | — | — | Not yet executed |
| H-03 | *(pending)* | *(pending)* | — | — | Not yet executed |
