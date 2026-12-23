import { execFile, execFileSync } from "node:child_process";
import { promisify } from "node:util";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { createRpcEndpoint } from "./rpc_proxy.mjs";

const execFileAsync = promisify(execFile);
const ROOT = path.resolve(import.meta.dirname, "..");
const TARGET_RPC = "https://soroban-testnet.stellar.org";
const HORIZON_URL = "https://horizon-testnet.stellar.org";
const FRIENDBOT_URL = "https://friendbot.stellar.org";
const PASSPHRASE = "Test SDF Network ; September 2015";
const USDC_ISSUER = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
const USDC_ASSET = `USDC:${USDC_ISSUER}`;
const USDC_SAC = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";
const QSWITCH_ZK = path.join(ROOT, "target", "release", "qswitch-zk");
const WASM_DIR = path.join(ROOT, "target", "wasm32v1-none", "release");
const ARTIFACTS_DIR = path.join(ROOT, "artifacts");
fs.mkdirSync(ARTIFACTS_DIR, { recursive: true });
const ROUNDS = Number(process.env.TRACK2_ROUNDS || "3");

let RPC_URL = TARGET_RPC;
let CLI_ENV = process.env;
let SOURCE = process.env.STELLAR_SOURCE || "";

function sha256(buf) {
  return crypto.createHash("sha256").update(buf).digest();
}

function zk(args) {
  return execFileSync(QSWITCH_ZK, args, { cwd: ROOT, encoding: "utf8", maxBuffer: 20e6 }).trim();
}

async function cli(args) {
  try {
    const { stdout, stderr } = await execFileAsync("stellar", args, {
      cwd: ROOT,
      env: CLI_ENV,
      encoding: "utf8",
      timeout: 60000,
      maxBuffer: 20e6,
    });
    return { ok: true, stdout: (stdout || "").trim(), stderr: (stderr || "").trim() };
  } catch (e) {
    return {
      ok: false,
      stdout: (e.stdout || "").toString().trim(),
      stderr: (e.stderr || "").toString().trim(),
    };
  }
}

async function rpc(method, params = {}) {
  const r = await fetch(TARGET_RPC, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    signal: AbortSignal.timeout(15000),
  });
  return r.json();
}

async function getLedger() {
  const d = await rpc("getLatestLedger");
  return d?.result?.sequence || 0;
}

async function waitForLedger(minLedger) {
  while (true) {
    const cur = await getLedger();
    if (cur >= minLedger) return cur;
    await new Promise((r) => setTimeout(r, 1500));
  }
}

function extractTxHash(stderr, stdout) {
  const m = (stderr + "\n" + stdout).match(/tx\/([0-9a-f]{64})/);
  if (m) return m[1];
  const all = (stderr + "\n" + stdout).match(/\b([0-9a-f]{64})\b/g);
  return all ? all[all.length - 1] : null;
}

async function deployContract(file, ctorArgs) {
  const r = await cli([
    "contract", "deploy", "--wasm", file,
    "--source-account", SOURCE,
    "--rpc-url", RPC_URL,
    "--network-passphrase", PASSPHRASE,
    "--", ...ctorArgs,
  ]);
  if (!r.ok) throw new Error(`deploy failed: ${r.stderr}\n${r.stdout}`);
  const id = r.stdout.split(/\s+/).filter((s) => /^C[A-Z2-7]{55}$/.test(s)).pop();
  return { id, txHash: extractTxHash(r.stderr, r.stdout) };
}

async function invoke(id, fnArgs, send = "yes") {
  const r = await cli([
    "contract", "invoke", "--id", id,
    "--source-account", SOURCE,
    "--rpc-url", RPC_URL,
    "--network-passphrase", PASSPHRASE,
    "--send", send,
    "--", ...fnArgs,
  ]);
  return { ...r, txHash: extractTxHash(r.stderr, r.stdout) };
}

function requireRevert(res, label, checkFn) {
  const txt = `${res.stderr}\n${res.stdout}`;
  const line = txt.split("\n").find((l) => l.includes("Error(") || l.includes("HostError")) || "";
  if (res.ok || !line || !checkFn(line)) {
    throw new Error(`Check [${label}] failed revert assertion: ok=${res.ok}, line=${line}\n${txt}`);
  }
  return line.trim();
}

function payMsgDigest(walletId, tokenStr, toStr, amountStroops, nonce) {
  const netId = sha256(Buffer.from(PASSPHRASE));
  const wid = Buffer.alloc(8);
  wid.writeBigUInt64BE(BigInt(walletId));
  const amt = Buffer.alloc(16);
  amt.writeBigInt64BE(BigInt(amountStroops), 8);
  const n = Buffer.alloc(8);
  n.writeBigUInt64BE(BigInt(nonce));
  return sha256(
    Buffer.concat([
      Buffer.from("QSWITCH-RECOV-PAY"),
      netId,
      wid,
      sha256(Buffer.from(tokenStr)),
      sha256(Buffer.from(toStr)),
      amt,
      n,
    ])
  ).toString("hex");
}

function guardianMsgDigest(walletId, bindHashHex, newPkFrHex) {
  const netId = sha256(Buffer.from(PASSPHRASE));
  const wid = Buffer.alloc(8);
  wid.writeBigUInt64BE(BigInt(walletId));
  return sha256(
    Buffer.concat([
      Buffer.from("QSWITCH-RECOV-GUARDIAN"),
      netId,
      wid,
      Buffer.from(bindHashHex, "hex"),
      Buffer.from(newPkFrHex, "hex"),
    ])
  ).toString("hex");
}

async function getUsdcBalHorizon(addr) {
  const r = await fetch(`${HORIZON_URL}/accounts/${addr}`, { signal: AbortSignal.timeout(10000) });
  if (!r.ok) return 0;
  const d = await r.json();
  const b = (d.balances || []).find((x) => x.asset_code === "USDC" && x.asset_issuer === USDC_ISSUER);
  return b ? Math.round(parseFloat(b.balance) * 1e7) : 0;
}

async function main() {
  const ep = await createRpcEndpoint(TARGET_RPC);
  RPC_URL = ep.rpcUrl;
  CLI_ENV = ep.cliEnv;
  const generatedTemp = !SOURCE;

  try {
    if (generatedTemp) {
      SOURCE = `qswitch-t2-src-${Date.now()}`;
      await cli(["keys", "generate", SOURCE]);
      const addr = (await cli(["keys", "address", SOURCE])).stdout.trim();
      console.log(`Funding Track 2 dev self-test account ${addr}...`);
      const fb = await fetch(`${FRIENDBOT_URL}/?addr=${addr}`);
      if (!fb.ok) throw new Error(`Friendbot failed: ${fb.status}`);
    }
    const sourceAddr = (await cli(["keys", "address", SOURCE])).stdout.trim();
    if ((await getUsdcBalHorizon(sourceAddr)) < 25_000_000) {
      const trust = await cli(["tx", "new", "change-trust", "--source-account", SOURCE, "--line", USDC_ASSET, "--rpc-url", RPC_URL, "--network-passphrase", PASSPHRASE]);
      if (!trust.ok && !trust.stderr.includes("already")) throw new Error(`change-trust failed: ${trust.stderr}`);
      const swap = await cli([
        "tx", "new", "path-payment-strict-send",
        "--source-account", SOURCE,
        "--send-asset", "native", "--send-amount", "100000000",
        "--destination", sourceAddr, "--dest-asset", USDC_ASSET, "--dest-min", "50000000",
        "--rpc-url", RPC_URL, "--network-passphrase", PASSPHRASE,
      ]);
      if (!swap.ok) throw new Error(`swap failed: ${swap.stderr}`);
    }

    const zkDir = path.join(ARTIFACTS_DIR, "zk-track2");
    fs.mkdirSync(zkDir, { recursive: true });
    const setup = JSON.parse(zk(["setup-zk", zkDir]));
    const vk = JSON.parse(fs.readFileSync(setup.vk_json, "utf8"));
    const verifier = await deployContract(path.join(WASM_DIR, "groth16_verifier.wasm"), ["--vk", JSON.stringify(vk)]);
    const recovWasm = path.join(WASM_DIR, "qswitch_recoverable_wallet.wasm");

    const rounds = [];
    for (let round = 1; round <= ROUNDS; round++) {
      console.log(`\n========== TRACK 2 DEV SELF-TEST ROUND ${round} / ${ROUNDS} ==========`);
      const t0 = Date.now();
      const walletNum = 100 + round;
      const devA = JSON.parse(zk(["keygen-ed25519"]));
      const devB = JSON.parse(zk(["keygen-ed25519"]));
      const g0 = JSON.parse(zk(["keygen-ed25519"]));
      const g1 = JSON.parse(zk(["keygen-ed25519"]));
      const g2 = JSON.parse(zk(["keygen-ed25519"]));
      const masterSeedHex = crypto.randomBytes(32).toString("hex");
      const seedCommitHex = zk(["seed-commit", masterSeedHex]);

      const devAJson = JSON.stringify({ Ed25519: devA.pk_hex });
      const devBJson = JSON.stringify({ Ed25519: devB.pk_hex });

      const w = await deployContract(recovWasm, [
        "--device_pk", devAJson,
        "--guardians", JSON.stringify([g0.pk_hex, g1.pk_hex, g2.pk_hex]),
        "--threshold", "2",
        "--seed_commitment", seedCommitHex,
        "--zk_verifier", verifier.id,
        "--wallet_id", String(walletNum),
        "--recovery_delay_ledgers", "2",
      ]);
      // Fund wallet with 1.00 real Testnet USDC SAC
      await invoke(USDC_SAC, ["transfer", "--from", sourceAddr, "--to", w.id, "--amount", "10000000"]);

      // 1. Device A pays 0.25 USDC
      const d0 = payMsgDigest(walletNum, USDC_SAC, sourceAddr, 2_500_000, 0);
      const s0 = JSON.parse(zk(["sign-ed25519", devA.sk_hex, d0]));
      const payATx = await invoke(w.id, [
        "pay_device", "--token", USDC_SAC, "--to", sourceAddr, "--amount", "2500000", "--nonce", "0",
        "--signer_pk", devAJson, "--sig", s0.sig_hex,
      ]);
      if (!payATx.ok) throw new Error(`Device A pay failed: ${payATx.stderr}`);
      const balMid = Number((await invoke(USDC_SAC, ["balance", "--id", w.id], "no")).stdout.replace(/"/g, "").trim());
      if (balMid !== 7_500_000) throw new Error(`Unexpected mid balance: ${balMid}`);

      // 2. Compute device B Fr via contract read-only helper + prove Groth16
      const devBFrHex = (await invoke(w.id, ["device_pk_fr", "--dk", devBJson], "no")).stdout.replace(/"/g, "").trim();
      const saltHex = crypto.randomBytes(31).toString("hex").padStart(64, "0");
      const recStartMs = Date.now();
      const proofOut = JSON.parse(zk(["prove-recovery", setup.pk_path, masterSeedHex, saltHex, String(walletNum), devBFrHex]));

      // 3. Initiate recovery on Device B (Device A assumed offline/lost, zero Device A participation)
      const initTx = await invoke(w.id, ["initiate_recovery", "--new_device_pk", devBJson, "--bind_hash", proofOut.bind_hash]);
      if (!initTx.ok) throw new Error(`initiate_recovery failed: ${initTx.stderr}`);
      const initLedger = Number(initTx.stdout.replace(/"/g, "").trim()) || (await getLedger());

      // Guardian 0 approves (1/3 < 2)
      const gDig = guardianMsgDigest(walletNum, proofOut.bind_hash, devBFrHex);
      const g0Sig = JSON.parse(zk(["sign-ed25519", g0.sk_hex, gDig]));
      const app0Tx = await invoke(w.id, ["approve_recovery", "--guardian_idx", "0", "--guardian_sig", g0Sig.sig_hex]);
      if (!app0Tx.ok) throw new Error(`approve_recovery #0 failed: ${app0Tx.stderr}`);

      await waitForLedger(initLedger + 2);

      // Negative: insufficient quorum (1/3 < 2) -> #9
      const lowQuorumErr = requireRevert(
        await invoke(w.id, ["finalize_recovery", "--proof", JSON.stringify(proofOut.proof), "--nullifier", proofOut.nullifier, "--salt_fr", saltHex], "no"),
        "low_quorum",
        (l) => l.includes("#9")
      );

      // Guardian 1 approves (2/3 >= 2)
      const g1Sig = JSON.parse(zk(["sign-ed25519", g1.sk_hex, gDig]));
      const app1Tx = await invoke(w.id, ["approve_recovery", "--guardian_idx", "1", "--guardian_sig", g1Sig.sig_hex]);
      if (!app1Tx.ok) throw new Error(`approve_recovery #1 failed: ${app1Tx.stderr}`);

      // Negative: wrong credential (mutated salt_fr) -> #14
      const badSaltHex = "00".repeat(31) + "01";
      const wrongCredErr = requireRevert(
        await invoke(w.id, ["finalize_recovery", "--proof", JSON.stringify(proofOut.proof), "--nullifier", proofOut.nullifier, "--salt_fr", badSaltHex], "no"),
        "wrong_credential",
        (l) => l.includes("#14")
      );

      // 4. Finalize recovery on SAME address!
      const finTx = await invoke(w.id, ["finalize_recovery", "--proof", JSON.stringify(proofOut.proof), "--nullifier", proofOut.nullifier, "--salt_fr", saltHex]);
      if (!finTx.ok) throw new Error(`finalize_recovery failed: ${finTx.stderr}`);
      const recoveryMs = Date.now() - recStartMs;

      // Negative: duplicate recovery -> #6 / #13
      const dupErr = requireRevert(
        await invoke(w.id, ["initiate_recovery", "--new_device_pk", devAJson, "--bind_hash", proofOut.bind_hash], "no"),
        "duplicate_readd_old",
        (l) => l.includes("#13")
      );

      // 5. Device A comes back online -> MUST FAIL payment (#3 DeviceKeyRevoked)
      const d1 = payMsgDigest(walletNum, USDC_SAC, sourceAddr, 1_500_000, 1);
      const oldASig = JSON.parse(zk(["sign-ed25519", devA.sk_hex, d1]));
      const oldSpendErr = requireRevert(
        await invoke(w.id, ["pay_device", "--token", USDC_SAC, "--to", sourceAddr, "--amount", "1500000", "--nonce", "1", "--signer_pk", devAJson, "--sig", oldASig.sig_hex], "no"),
        "old_device_spend",
        (l) => l.includes("#3")
      );

      // 6. Device B pays 0.15 USDC on SAME C... address!
      const newBSig = JSON.parse(zk(["sign-ed25519", devB.sk_hex, d1]));
      const payBTx = await invoke(w.id, [
        "pay_device", "--token", USDC_SAC, "--to", sourceAddr, "--amount", "1500000", "--nonce", "1",
        "--signer_pk", devBJson, "--sig", newBSig.sig_hex,
      ]);
      if (!payBTx.ok) throw new Error(`Device B pay failed: ${payBTx.stderr}`);
      const balEnd = Number((await invoke(USDC_SAC, ["balance", "--id", w.id], "no")).stdout.replace(/"/g, "").trim());
      if (balEnd !== 6_000_000) throw new Error(`Unexpected end balance: ${balEnd}`);

      console.log(`  Round ${round} PASS: same address ${w.id}, recoveryMs=${recoveryMs}, balance 1.00->0.75->0.60 USDC`);
      rounds.push({
        round,
        developerSelfTest: true,
        walletAddress: w.id,
        addressUnchanged: true,
        startBalanceStroops: 10_000_000,
        midBalanceStroops: balMid,
        endBalanceStroops: balEnd,
        recoveryElapsedMs: recoveryMs,
        totalRoundMs: Date.now() - t0,
        proveMs: proofOut.prove_ms,
        txs: { deploy: w.txHash, payDeviceA: payATx.txHash, initRecovery: initTx.txHash, guardian0Approve: app0Tx.txHash, guardian1Approve: app1Tx.txHash, finalizeRecovery: finTx.txHash, payDeviceB: payBTx.txHash },
        rejections: { lowQuorumErr, wrongCredErr, dupErr, oldSpendErr },
      });
    }

    const out = {
      track: "Track 2 — Lost-Phone Same-Address Recovery (AUTOMATED DEVELOPER SELF-TEST ONLY)",
      developer_self_test: true,
      human_testing_status: "BLOCKED — 0 physical phones attached (adb devices empty) and 0 independent human participants available on this single macOS M5 host.",
      dual_device_video_status: "BLOCKED — awaiting owner execution with 2 real physical devices per TRACK2-DUAL-DEVICE-RUNBOOK.md.",
      timestamp: new Date().toISOString(),
      network: "testnet",
      protocolVersion: 30,
      usdcSac: USDC_SAC,
      verifierContractId: verifier.id,
      roundsCount: ROUNDS,
      rounds,
    };
    const outPath = path.join(ARTIFACTS_DIR, "track2-dev-selftest-3rounds.json");
    fs.writeFileSync(outPath, JSON.stringify(out, null, 2));
    console.log(`\nTRACK 2 DEV SELF-TEST COMPLETE! Saved ${outPath}`);
  } catch (err) {
    console.error("TRACK 2 ERROR:", err);
    throw err;
  } finally {
    if (generatedTemp && SOURCE) {
      await cli(["keys", "rm", "--force", SOURCE]);
    }
    await ep.close();
  }
}

main().catch((e) => {
  console.error("TRACK 2 FAILED:", e);
  process.exit(1);
});
