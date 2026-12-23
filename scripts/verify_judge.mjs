import { execFileSync } from "node:child_process";

const HORIZON = "https://horizon-testnet.stellar.org";
const WITH_TESTS = process.argv.includes("--with-tests");

const CHECKS = [
  {
    track: "T1",
    label: "R1 pre-cutover Ed25519 payout #0 (0.10 USDC)",
    hash: "347c304891c7093e179e7550e68a7eb345b71de8acab14e053f9dcebd461d589",
    expectedFee: "190798",
  },
  {
    track: "T1",
    label: "R1 post-cutover ML-DSA-65 payout #5 (0.15 USDC)",
    hash: "33de5a859fdbb0143c75a63204b599f592539422bdbbf491566c2790d6c09e4c",
    expectedFee: "203323",
  },
  {
    track: "T2-Auto",
    label: "R1 dev self-test Device A pay (0.25 USDC)",
    hash: "8a28adf0e9318ff595a9d538c7367ca896677108f84b4bc740534f69478b7600",
    expectedAmount: "0.2500000",
  },
  {
    track: "T2-Auto",
    label: "R1 dev self-test Groth16 recovery finalize",
    hash: "ec53f2932acd3c0cf70a585641329f2f733f9a443ebd6e2ca1ab760b41bb91ff",
  },
  {
    track: "T2-Auto",
    label: "R1 dev self-test Device B pay (0.15 USDC)",
    hash: "d4b010803d75b2542901fb4a01e91c68e4b3731f088b71272ffcfe3055be83b1",
    expectedAmount: "0.1500000",
  },
  {
    track: "T2-WebAuthn",
    label: "Synthetic P-256 Device A pay_webauthn (0.25 USDC)",
    hash: "c0071d79c6b31b692aed1ea0e739fae930008d73aceca90d905c1c1fa634a854",
    expectedAmount: "0.2500000",
  },
  {
    track: "T2-WebAuthn",
    label: "Synthetic P-256 Groth16 recovery finalize",
    hash: "0fd6d3f344eba4ce4a4ca06906cc43aedfdc897de6901803352b61168c0ecc9d",
  },
  {
    track: "T2-WebAuthn",
    label: "Synthetic P-256 Device B pay_webauthn (0.15 USDC)",
    hash: "caa0154256a33a04a0a36c701f0c0194d63e051d83282b8a572fadaeef541c5f",
    expectedAmount: "0.1500000",
  },
  {
    track: "T3",
    label: "100-Vault single-tx CAP-85 cutover_to_pq",
    hash: "7da6216e40658a40feadb3d950829871b039c6bd59aa140693b39b6196bfbae0",
    expectedFee: "7628",
  },
  {
    track: "T3-Fault",
    label: "Unprepared standalone v1 #1 unlocked Ed25519 spend",
    hash: "23fb8b5008ed533f19534c09eff8591945a7566d02a2fc1322bc215b3f89a094",
  },
  {
    track: "T3-Fault",
    label: "Unprepared standalone v1 #2 unlocked Ed25519 spend",
    hash: "a478a80aa36942b98c010b03047c851d00223ffa2b436752797f781429c532ff",
  },
];

async function fetchJson(url) {
  let lastErr;
  for (let i = 1; i <= 3; i++) {
    try {
      const r = await fetch(url, { signal: AbortSignal.timeout(15000) });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      return await r.json();
    } catch (e) {
      lastErr = e;
      if (i < 3) await new Promise((res) => setTimeout(res, 800 * i));
    }
  }
  throw lastErr;
}

function pad(str, len) {
  return String(str).padEnd(len, " ");
}

async function main() {
  const t0 = Date.now();
  console.log("QSwitch 2.0 — Judge On-Chain Verification (Stellar Testnet Horizon, zero keys required)");
  console.log("Horizon:", HORIZON);
  console.log("");

  const results = await Promise.all(
    CHECKS.map(async (c) => {
      try {
        const tx = await fetchJson(`${HORIZON}/transactions/${c.hash}`);
        const okSuccess = tx.successful === true;
        const okFee = !c.expectedFee || String(tx.fee_charged) === c.expectedFee;
        let amountNote = "—";
        let okAmount = true;

        if (c.expectedAmount) {
          const eff = await fetchJson(`${HORIZON}/transactions/${c.hash}/effects?limit=50`);
          const records = eff?._embedded?.records || [];
          const usdcMatch = records.find(
            (e) =>
              (e.type === "account_credited" || e.type === "contract_credited") &&
              e.asset_code === "USDC" &&
              e.amount === c.expectedAmount
          );
          if (usdcMatch) {
            amountNote = `${usdcMatch.amount} USDC`;
          } else {
            const anyUsdc = records.find((e) => e.asset_code === "USDC" && e.amount);
            if (anyUsdc && anyUsdc.amount !== c.expectedAmount) {
              okAmount = false;
              amountNote = `MISMATCH ${anyUsdc.amount}`;
            } else {
              amountNote = `effects=${records.length}`;
            }
          }
        }

        const passed = okSuccess && okFee && okAmount;
        return {
          ...c,
          passed,
          ledger: tx.ledger,
          feeCharged: String(tx.fee_charged),
          amountNote,
          reason: passed
            ? ""
            : `success=${tx.successful} fee=${tx.fee_charged}${c.expectedFee ? ` (exp ${c.expectedFee})` : ""} amount=${amountNote}`,
        };
      } catch (e) {
        return {
          ...c,
          passed: false,
          ledger: "—",
          feeCharged: "—",
          amountNote: "—",
          reason: String(e?.message || e),
        };
      }
    })
  );

  console.log(
    `${pad("STAT", 6)} ${pad("TRACK", 12)} ${pad("TX", 11)} ${pad("LEDGER", 9)} ${pad("FEE(s)", 10)} ${pad("USDC", 14)} CHECK`
  );
  console.log("-".repeat(108));
  for (const r of results) {
    console.log(
      `${pad(r.passed ? "PASS" : "FAIL", 6)} ${pad(r.track, 12)} ${pad(`${r.hash.slice(0, 8)}…`, 11)} ${pad(r.ledger, 9)} ${pad(r.feeCharged, 10)} ${pad(r.amountNote, 14)} ${r.label}`
    );
    if (!r.passed) console.log(`       -> ${r.reason}`);
  }
  console.log("-".repeat(108));

  const passedCount = results.filter((r) => r.passed).length;
  console.log(
    `Horizon Checks: ${passedCount}/${results.length} PASSED in ${((Date.now() - t0) / 1000).toFixed(2)}s`
  );
  console.log(
    "Note: Track 2 WebAuthn txs are synthetic P-256 assertions on live Testnet (physical dual-phone hand test omitted by owner)."
  );

  if (passedCount !== results.length) {
    process.exit(1);
  }

  if (WITH_TESTS) {
    console.log("\nRunning cargo test --workspace --release ...");
    execFileSync("cargo", ["test", "--workspace", "--release"], { stdio: "inherit" });
    console.log("Rust Workspace Tests: PASSED");
  }
}

main().catch((e) => {
  console.error("JUDGE VERIFY FAILED:", e);
  process.exit(1);
});
