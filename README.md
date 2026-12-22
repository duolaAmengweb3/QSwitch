# QSwitch 1.0 — Autonomous Post-Quantum Emergency Switch for Stellar Protocol 30

> **When Q-Day breaks Ed25519, QSwitch freezes every vault in zero ledgers, flips an entire CAP-85 fleet to post-quantum-only code in one permissionless transaction, and escapes over a 4.86 KB Soroban BN254 Groth16 verifier — storing only 32 bytes instead of a 1,952-byte FIPS-204 ML-DSA-65 public key (`-98.36%` storage footprint).**

Built for **Stellar Hacks: Full Orbit (Protocol 30 "Bell", December 2026)**. Verified end-to-end on live Stellar Testnet using **real Circle Testnet USDC SAC** (`CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA`) acquired live via Horizon SDEX.

---

## 30-Second Summary

| Capability | What QSwitch Does | Live Testnet Evidence |
| :--- | :--- | :--- |
| **Zero-Window Q-Day Freeze** | On-chain `QuantumCanary` flips `broken=true` upon a valid Ed25519 challenge signature and pays a USDC bounty; all `v1` vaults check `is_broken(1)` before every Ed25519 spend. | All 3 vaults blocked valid Ed25519 drains (`Error(Contract, #1)`) before cutover even ran. |
| **-98.36% PQ Key Storage** | Stores `Poseidon2_t3(hi128(sha256(pk)), lo128(sha256(pk)))` (`32 B`) instead of the raw `1,952 B` FIPS-204 `ML-DSA-65` public key (`1,920 B` saved per vault). | Full `ML-DSA-65` spend verified on-chain via `env.crypto().ml_dsa_65_verify()` (`5.72M` CPU). |
| **1-Tx CAP-85 Fleet Cutover** | `QSwitchFleet` swaps `ExecutableRefs` from `v1` to PQ-only `v2` (Ed25519 spend code physically removed) across every vault in a single permissionless tx. | 1 tx (`1.34M` CPU) upgraded Vaults #1, #2, and #3 simultaneously; classical spends revert `#2`. |
| **SDF Stage-3 BN254 Groth16 Recovery** | 723-constraint pure Rust `ark-bn254` circuit proves knowledge of a master recovery seed preimage with 2-step `env.ledger().sequence()` commit-reveal (`4`-ledger delay) and `CAP-84 W...` escape sweep. | `4,976 B` (`4.86 KB`) verifier WASM (zero `ark-*` deps), `18 ms` Apple M5 prove, `30.93M` live recovery CPU, `1.00 USDC` swept to `W...` sub-id `888`. |

---

## Architecture

```text
  Peacetime (v1)                 Q-Day Trigger                 Emergency Cutover (v2)          Stage-3 Recovery
  --------------                 -------------                 ----------------------          ----------------
  Ed25519 spend                  QuantumCanary                 QSwitchFleet (CAP-85)           groth16_verifier
  + 32B Poseidon2  ──canary──▶   is_drill=true flips  ──1 tx─▶ All 3 ExternalRef vaults  ──▶   4.86 KB WASM
    PQ commitment                broken=true + pays            upgrade v1 → v2 atomically      723 R1CS · 5 pub inputs
                                 1.00 USDC bounty              (Ed25519 path removed)          4-ledger commit-reveal
                                                               • ML-DSA-65 spend → W... 777    • Rotates PQ commitment
  [Production NUMS canary                                                                      • Sweeps 1.00 USDC → W... 888
   is_drill=false stays intact]                                                                • Rotated PQ key spends 0.10 USDC
```

### Contracts & Prover

- `crates/qswitch-zk` — Pure Rust `ark-bn254` / `ark-groth16` prover & CLI (`poseidon2_t3` with verbatim constants from `rs-soroban-poseidon v30.0.0`, `Stage3RecoveryCircuit`, FIPS-204 `ml-dsa 0.1.3`, NUMS Ed25519 derivation, `CAP-84 W...` encoder via `stellar-strkey 1.0.0`).
- `contracts/groth16_verifier` (**`4,976 B`**) — Pure Soroban `env.crypto().bn254()` Groth16 verifier with zero `ark-*` prover dependencies inside WASM.
- `contracts/quantum_canary` (**`6,393 B`**) — Hosts both the unbreakable production NUMS Ed25519 canary (`is_drill=false`) and clearly labeled 🧪 `DrillCanary` (`is_drill=true`) with escrowed USDC bounty payout.
- `contracts/qswitch_fleet` (**`21,320 B`**) — Protocol 28/30 `CAP-85 ExecutableRefs` deployer and permissionless 1-tx fleet cutover coordinator.
- `contracts/qswitch_vault_v1` (**`25,677 B`**) — Peacetime Ed25519 vault with canary freeze guard, fleet-version check, `32 B` PQ commitment storage, and `CAP-84` `MuxedAddress` support.
- `contracts/qswitch_vault_v2` (**`24,404 B`**) — Storage-identical post-quantum vault where `transfer_classical` unconditionally returns `Err(VaultError::ClassicalDisabled)`.
- `web/` — Zero-bundler, zero-wallet, zero-CDN static audit ledger reading `web/data/testnet-proof.json` with direct browser `getLatestLedger` RPC probing.

---

## Measured Benchmarks (Stellar Testnet Protocol 30)

Verified from [`deployments/testnet-proof.json`](./deployments/testnet-proof.json) (`2026-12-22T08:40:26Z`):

| Metric | Measured Value | Notes |
| :--- | ---: | :--- |
| Stored PQ key commitment | **`32 B`** vs **`1,952 B`** | **`1,920 B` saved (`-98.36%`)** — storage footprint reduction, *not* total tx-fee reduction. |
| `groth16_verifier.wasm` | **`4,976 B`** (`4.86 KB`) | Target `<30 KB`; zero `ark-*` crates linked into WASM. |
| `quantum_canary.wasm` | **`6,393 B`** | Optimized `wasm32v1-none`. |
| `qswitch_fleet.wasm` | **`21,320 B`** | Optimized `wasm32v1-none`. |
| `qswitch_vault_v1.wasm` | **`25,677 B`** | Optimized `wasm32v1-none`. |
| `qswitch_vault_v2.wasm` | **`24,404 B`** | Optimized `wasm32v1-none`. |
| Groth16 circuit / Apple M5 timing | **`723` R1CS**, `5` pub inputs | `setup = 24 ms`, `prove = 18 ms` (6/6 Poseidon2 vectors byte-identical to host). |
| Step 1: Peacetime Ed25519 USDC tx | `2,953,534` CPU / `15,120` stroops fee | Ledger `6381017`, `2,680,594 B` mem, `1,032 B` write. |
| Step 2: DrillCanary trip + bounty | `1,531,275` CPU / `58,240` stroops fee | Ledger `6381018`, `1,263,046 B` mem, `812 B` write. |
| Step 4: 1-tx CAP-85 fleet cutover | `1,342,054` CPU / `10,714` stroops fee | Ledger `6381020`, switches **all 3 vaults** in 1 tx. |
| Step 4: `ML-DSA-65` transfer to `W...` | `5,715,062` CPU / `26,850` stroops fee | Ledger `6381022`; host const CPU `2.54M` vs Passkey `3.00M` (`55×` payload is the real cost). |
| Step 5: Groth16 recovery + `W...` sweep | `30,933,909` CPU / `183,364` stroops fee | Ledger `6381030`, `2,882,646 B` mem, `1,280 B` write. |
| Step 5: Rotated `ML-DSA-65` spend | `5,650,436` CPU / `27,353` stroops fee | Ledger `6381032`, proves immediate post-recovery liveness. |

---

## Live Stellar Testnet Proof (`2026-12-22`)

- **Circle Testnet USDC SAC:** [`CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA`](https://stellar.expert/explorer/testnet/contract/CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA) (acquired `32.2306 USDC` live via SDEX `15 XLM` swap tx [`43af95dd…`](https://stellar.expert/explorer/testnet/tx/43af95dd818ff4dd1ed11571fe7f8fe0da1d60d81f05c5c508d309fe9bf2a7fd)).
- **Production NUMS `QuantumCanary` (`is_drill=false`, intact `broken=false`):** [`CB4UTGHBGNIQ4ZWF63SOWD2N2F54HBCCAQHM4BLY37523AARLTK7E5BP`](https://stellar.expert/explorer/testnet/contract/CB4UTGHBGNIQ4ZWF63SOWD2N2F54HBCCAQHM4BLY37523AARLTK7E5BP) (`pk_hex`: `3da4d73d2c147eee5472ce5fed1063d5e88b7b26750c877ab39c4437a9684a8f`, preimage: `QSWITCH-NUMS-ED25519-V1:0`).
- **🧪 `DrillCanary` (`is_drill=true`, tripped `broken=true`):** [`CDTVR2LXPP37Q7H72PARWTZ7F5LPTZLHKC2BKDJDX4OLFWX32XNIT3OX`](https://stellar.expert/explorer/testnet/contract/CDTVR2LXPP37Q7H72PARWTZ7F5LPTZLHKC2BKDJDX4OLFWX32XNIT3OX)
- **`groth16_verifier`:** [`CANVQWX7AWFJXOVVMS2MIKSDAZWAPSAKHCEBQLRGG3WCEGGG2QPEYRON`](https://stellar.expert/explorer/testnet/contract/CANVQWX7AWFJXOVVMS2MIKSDAZWAPSAKHCEBQLRGG3WCEGGG2QPEYRON)
- **`QSwitchFleet` (CAP-85):** [`CDRFDJXP6QZB4BKZX7RQFQRYEHEQH5F36VZIZIRHGU2YFFAZIXP6XKO4`](https://stellar.expert/explorer/testnet/contract/CDRFDJXP6QZB4BKZX7RQFQRYEHEQH5F36VZIZIRHGU2YFFAZIXP6XKO4) (`v1`: `3442b308…a7dc` → `v2`: `5d767fb0…99ac`)
- **Vault #1 (`v1 → v2`):** [`CDSDEQW3PJEPWX5HTZEZFJADFVZ776XSXLYMVLFP2YXIEMLCQWYDU557`](https://stellar.expert/explorer/testnet/contract/CDSDEQW3PJEPWX5HTZEZFJADFVZ776XSXLYMVLFP2YXIEMLCQWYDU557)
- **Vault #2 (`v1 → v2`, final `0.90 USDC`):** [`CAK75A2KNVKI3YOPZFVOQZKMAKLZAEDJBUP43LIISWIH43PN5542QOKT`](https://stellar.expert/explorer/testnet/contract/CAK75A2KNVKI3YOPZFVOQZKMAKLZAEDJBUP43LIISWIH43PN5542QOKT)
- **Vault #3 (`v1 → v2`, final `3.50 USDC`):** [`CBEQE6CJNXMQQGK7BNMIVRRI63BCJY7CUOZOPJIN4VXYF6QWSL74P3NP`](https://stellar.expert/explorer/testnet/contract/CBEQE6CJNXMQQGK7BNMIVRRI63BCJY7CUOZOPJIN4VXYF6QWSL74P3NP)

| Step | Action | Status | TX Hash |
| :--- | :--- | :--- | :--- |
| 1 | Peacetime Ed25519 `0.25 USDC` transfer | `PASS` | [`14d46a0fcadda032…c0f5`](https://stellar.expert/explorer/testnet/tx/14d46a0fcadda032be3f14437f0010bab9da0453bd7dd47de1cadfb58721c0f5) |
| 2 | 🧪 `DrillCanary` trip + `1.00 USDC` bounty | `PASS` | [`4a37d4b302f4e13a…ea7f`](https://stellar.expert/explorer/testnet/tx/4a37d4b302f4e13ac34d9562d3192e0c480029d09cd18ebc09380b4c7279ea7f) |
| 3 | Pre-cutover Ed25519 drain on Vaults #1–#3 | `BLOCKED` | All 3 reverted `Error(Contract, #1)` `CurveBroken` |
| 4 | 1-tx CAP-85 fleet cutover `v1 → v2` | `PASS` | [`1d95f5f2e71b1de2…34f0`](https://stellar.expert/explorer/testnet/tx/1d95f5f2e71b1de29344ea980a84f05e81ab236d1cedff44ea3521ce91c534f0) |
| 4b | `ML-DSA-65` `0.50 USDC` → `W…` (`sub-id 777`) | `PASS` | [`f1cb055793b8211b…421c`](https://stellar.expert/explorer/testnet/tx/f1cb055793b8211b8fba4a4dc1aa7fd52bfa6b57bd8e1f877aac8e85efb7421c) |
| 5a | Recovery commit (ledger `6381024`, delay `4`) | `PASS` | [`e5211ecda6c211fe…5097`](https://stellar.expert/explorer/testnet/tx/e5211ecda6c211fe53d1566d371435c1d26043a0d0923d3b64967f5c17735097) |
| 5b | Groth16 recovery + `1.00 USDC` → `W…` (`sub-id 888`) | `PASS` | [`3b7984ee0ee2451c…11a3`](https://stellar.expert/explorer/testnet/tx/3b7984ee0ee2451c62aea8e552f8fe12e19c078ffaabd48df816d482cd1011a3) |
| 5c | Immediate rotated `ML-DSA-65` `0.10 USDC` spend | `PASS` | [`fb7952b4ffd99091…b304`](https://stellar.expert/explorer/testnet/tx/fb7952b4ffd9909137d3e43fb69a90544edd929d428e06b8cdbd20685135b304) |
| 6 | **10 / 10 Adversarial Checks** | `BLOCKED` | `#1` (×3), `#2`, `#7` (4-ledger early reveal), `#6` (front-run & replay), `#5` (mutated G1 proof), `Error(Crypto, InvalidInput)` (flipped ML-DSA-65 sig), `#4` (wrong PK) |

Balance reconciliation: Vault #2 started `2.00` − `1.00` (ZK sweep to `W… 888`) − `0.10` (rotated PQ spend) = **`0.90 USDC`**. Vault #3 started `2.00` + `0.50` (`ML-DSA-65` to `W… 777`) + `1.00` (ZK sweep to `W… 888`) = **`3.50 USDC`**.

---

## How to Run (Zero Secrets, Single Command)

### Prerequisites
- Rust toolchain with `wasm32v1-none` target
- `stellar-cli` `30.1.0+` (Protocol 30)
- Node.js `22+` / `24+` (zero `npm install` dependencies required)

### One-Command Full Reproduction (Fresh Clone)

```bash
npm run verify:testnet && cargo test --workspace --release && npm run build:web
```

What this single command does automatically:
1. Builds `target/release/qswitch-zk` and all 5 optimized Soroban WASMs if missing.
2. Generates a throwaway Testnet identity, funds it via Friendbot, swaps `15 XLM → real Circle Testnet USDC` via Horizon SDEX, executes all 6 live steps + 10 strict adversarial checks (`requireRevert`), reconciles Vault #2 (`0.90 USDC`) and Vault #3 (`3.50 USDC`), removes the temporary identity (`stellar keys rm --force`), and writes `deployments/testnet-proof.json` + `web/data/testnet-proof.json`.
3. Runs the workspace Rust unit tests (Poseidon2 host parity + 723-constraint Groth16 prover) and full WASM end-to-end positive/adversarial test suite.
4. Verifies static assets for the zero-wallet audit console.

> **Proxy note:** If running behind a local `HTTPS_PROXY`, `scripts/rpc_proxy.mjs` automatically creates an ephemeral localhost forwarder for `stellar-cli` and `NODE_USE_ENV_PROXY=1` is already set in `package.json`. With direct internet access, it connects directly to `https://soroban-testnet.stellar.org`.

### View the Zero-Wallet Read-Only Audit Console

```bash
npm run build:web && python3 -m http.server 4173 --bind 127.0.0.1 --directory web
```

Open `http://127.0.0.1:4173` — no wallet extension required. Use **Stream Audit Replay** to step through the transcript and **Probe Live RPC** to query `getLatestLedger` directly from Testnet.

---

## Limitations

- **Testnet only & unaudited:** Contracts and circuits are hackathon prototypes deployed on Stellar Testnet only. They have not received an independent security audit and must not hold production funds.
- **Single-contributor demo Groth16 SRS:** `qswitch-zk setup-zk` runs a deterministic local setup for reproducible judging rather than a multi-party trusted setup ceremony.
- **NUMS canary vs 🧪 `DrillCanary`:** The production Nothing-Up-My-Sleeve canary (`is_drill=false`) remains uncracked (`broken=false`). The live Q-Day flip and bounty payout exercise a separate, explicitly labeled `DrillCanary` (`is_drill=true`).
- **CAP-87 Stage-1 scope:** Post-quantum `ML-DSA-65` authorization applies to Soroban custom accounts/contracts. Classic `G...` transaction envelopes remain Ed25519 until SDF Stage 2 (Q1 2027).
- **CAP-88 timestamps in Soroban:** Millisecond timestamps live in the ledger header only; inside Soroban, `env.ledger().timestamp()` stays whole-second `u64`, so commit-reveal timing enforces `env.ledger().sequence()`.
- **Storage footprint vs total tx fee:** The `-98.36%` metric compares stored PQ public key commitment bytes (`32 B`) against raw `ML-DSA-65` public keys (`1,952 B`), not overall transaction fee reduction.
- **Version scope:** This frozen `v1.0-freeze` snapshot covers the core QSwitch 1.0 protocol only (`QSWITCH-DESIGN.md`). No private keys or deployment secrets are stored in this repository.
