import { execFile, execFileSync } from "node:child_process";
import { promisify } from "node:util";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { createRpcEndpoint } from "./rpc_proxy.mjs";

const execFileAsync = promisify(execFile);
const ROOT = path.resolve(import.meta.dirname, "..");
const NETWORK = "testnet";
const TARGET_RPC = "https://soroban-testnet.stellar.org";
const HORIZON_URL = "https://horizon-testnet.stellar.org";
const FRIENDBOT_URL = "https://friendbot.stellar.org";
const PASSPHRASE = "Test SDF Network ; September 2015";
const USDC_ISSUER = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
const USDC_ASSET = `USDC:${USDC_ISSUER}`;
const USDC_SAC = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";
const QSWITCH_ZK = path.join(ROOT, "target", "release", "qswitch-zk");
const WASM_DIR = path.join(ROOT, "target", "wasm32v1-none", "release");
const CONTRACT_PKGS = [
  "groth16_verifier",
  "quantum_canary",
  "qswitch_fleet",
  "qswitch_vault_v1",
  "qswitch_vault_v2",
];
const OUT_DIR = path.join(ROOT, "deployments");
fs.mkdirSync(OUT_DIR, { recursive: true });

function ensureBuilt() {
  if (!fs.existsSync(QSWITCH_ZK)) {
    console.log("[BUILD] Building qswitch-zk release binary...");
    execFileSync("cargo", ["build", "-p", "qswitch-zk", "--release"], {
      cwd: ROOT,
      stdio: "inherit",
    });
  }
  for (const pkg of CONTRACT_PKGS) {
    const wasmPath = path.join(WASM_DIR, `${pkg}.wasm`);
    if (!fs.existsSync(wasmPath)) {
      console.log(`[BUILD] Building Soroban WASM package: ${pkg}...`);
      execFileSync("stellar", ["contract", "build", "--package", pkg], {
        cwd: ROOT,
        stdio: "inherit",
      });
    }
  }
}

let RPC_URL = TARGET_RPC;
let CLI_ENV = process.env;
let SOURCE = process.env.STELLAR_SOURCE || "";

function zk(args) {
  return execFileSync(QSWITCH_ZK, args, {
    cwd: ROOT,
    encoding: "utf8",
    maxBuffer: 20 * 1024 * 1024,
  }).trim();
}

async function cli(args) {
  try {
    const { stdout, stderr } = await execFileAsync("stellar", args, {
      cwd: ROOT,
      env: CLI_ENV,
      encoding: "utf8",
      timeout: 45000,
      maxBuffer: 20 * 1024 * 1024,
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

function extractTxHash(stderr, stdout) {
  const urlMatch = (stderr + "\n" + stdout).match(/tx\/([0-9a-f]{64})/);
  if (urlMatch) return urlMatch[1];
  const m = (stderr + "\n" + stdout).match(/\b([0-9a-f]{64})\b/g);
  return m ? m[m.length - 1] : null;
}

async function getTxMetrics(txHash) {
  if (!txHash) return null;
  for (let i = 0; i < 6; i++) {
    const d = await rpc("getTransaction", { hash: txHash });
    if (d?.result?.status === "SUCCESS") {
      try {
        const envJson = JSON.parse(
          execFileSync("stellar", ["xdr", "decode", "--type", "TransactionEnvelope", "--output", "json"], {
            input: d.result.envelopeXdr,
            encoding: "utf8",
            maxBuffer: 20e6,
          })
        );
        const metaJson = JSON.parse(
          execFileSync("stellar", ["xdr", "decode", "--type", "TransactionMeta", "--output", "json"], {
            input: d.result.resultMetaXdr,
            encoding: "utf8",
            maxBuffer: 20e6,
          })
        );
        const sData = envJson?.tx?.tx?.ext?.v1 || envJson?.v1?.tx?.ext?.v1;
        const metaStr = JSON.stringify(metaJson);
        const cpu = metaStr.match(/"cpu_insn".{0,80}"u64":"?(\d+)"?/);
        const mem = metaStr.match(/"mem_byte".{0,80}"u64":"?(\d+)"?/);
        return {
          status: "SUCCESS",
          ledger: d.result.ledger,
          cpuInsn: cpu ? Number(cpu[1]) : null,
          memByte: mem ? Number(mem[1]) : null,
          resourceFeeStroops: sData?.resource_fee ? Number(sData.resource_fee) : null,
          writeBytes: sData?.resources?.write_bytes ?? null,
        };
      } catch {
        return { status: "SUCCESS", ledger: d.result.ledger };
      }
    }
    await new Promise((r) => setTimeout(r, 1200));
  }
  return null;
}

async function uploadWasm(file) {
  const r = await cli([
    "contract",
    "upload",
    "--wasm",
    file,
    "--source-account",
    SOURCE,
    "--rpc-url",
    RPC_URL,
    "--network-passphrase",
    PASSPHRASE,
  ]);
  if (!r.ok) throw new Error(`upload failed (${file}): ${r.stderr}`);
  const hash = r.stdout.split(/\s+/).filter((s) => /^[0-9a-f]{64}$/.test(s)).pop();
  return { hash, txHash: extractTxHash(r.stderr, r.stdout) };
}

async function deployContract(file, ctorArgs = []) {
  const args = [
    "contract",
    "deploy",
    "--wasm",
    file,
    "--source-account",
    SOURCE,
    "--rpc-url",
    RPC_URL,
    "--network-passphrase",
    PASSPHRASE,
  ];
  if (ctorArgs.length > 0) args.push("--", ...ctorArgs);
  const r = await cli(args);
  if (!r.ok) throw new Error(`deploy failed (${file}): ${r.stderr}\n${r.stdout}`);
  const id = r.stdout.split(/\s+/).filter((s) => /^C[A-Z2-7]{55}$/.test(s)).pop();
  return { id, txHash: extractTxHash(r.stderr, r.stdout) };
}

async function invoke(id, fnArgs, send = "yes") {
  const r = await cli([
    "contract",
    "invoke",
    "--id",
    id,
    "--source-account",
    SOURCE,
    "--rpc-url",
    RPC_URL,
    "--network-passphrase",
    PASSPHRASE,
    "--send",
    send,
    "--",
    ...fnArgs,
  ]);
  return { ...r, txHash: extractTxHash(r.stderr, r.stdout) };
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

function requireRevert(res, label, checkFn) {
  const combined = `${res.stderr}\n${res.stdout}`;
  const errLine =
    combined.split("\n").find((l) => l.includes("Error(") || l.includes("HostError")) || "";
  if (res.ok || !errLine || !checkFn(errLine)) {
    throw new Error(
      `Adversarial check [${label}] did not produce expected on-chain revert: ok=${res.ok}, errLine=${errLine}\nstderr=${res.stderr}\nstdout=${res.stdout}`
    );
  }
  return errLine.trim();
}

function buildTransferMsg(tag, vaultId, tokenId, toStrkey, amountStroops, nonce) {
  const netId = crypto.createHash("sha256").update(PASSPHRASE).digest();
  const vidBuf = Buffer.alloc(8);
  vidBuf.writeBigUInt64BE(BigInt(vaultId));
  const tokHash = crypto.createHash("sha256").update(tokenId).digest();
  const toHash = crypto.createHash("sha256").update(toStrkey).digest();
  const amtBuf = Buffer.alloc(16);
  amtBuf.writeBigInt64BE(BigInt(amountStroops), 8); // positive i128
  const nBuf = Buffer.alloc(8);
  nBuf.writeBigUInt64BE(BigInt(nonce));
  return Buffer.concat([Buffer.from(tag), netId, vidBuf, tokHash, toHash, amtBuf, nBuf]);
}

function txUrl(hash) {
  return hash ? `https://stellar.expert/explorer/testnet/tx/${hash}` : null;
}

function contractUrl(id) {
  return `https://stellar.expert/explorer/testnet/contract/${id}`;
}

async function ensureUsdcBalance(addr) {
  const check = async () => {
    const r = await fetch(`${HORIZON_URL}/accounts/${addr}`);
    if (!r.ok) return 0;
    const d = await r.json();
    const b = (d.balances || []).find(
      (x) => x.asset_code === "USDC" && x.asset_issuer === USDC_ISSUER
    );
    return b ? Math.round(parseFloat(b.balance) * 1e7) : 0;
  };

  let bal = await check();
  if (bal >= 80_000_000) {
    console.log(`Account already holds ${(bal / 1e7).toFixed(2)} real Testnet USDC.`);
    return { balanceStroops: bal, trustTx: null, swapTx: null };
  }

  console.log("Adding Circle Testnet USDC trustline...");
  const trustRes = await cli([
    "tx",
    "new",
    "change-trust",
    "--source-account",
    SOURCE,
    "--line",
    USDC_ASSET,
    "--rpc-url",
    RPC_URL,
    "--network-passphrase",
    PASSPHRASE,
  ]);
  const trustTx = extractTxHash(trustRes.stderr, trustRes.stdout);
  if (!trustRes.ok && !trustRes.stderr.includes("already")) {
    throw new Error(`change-trust failed: ${trustRes.stderr}`);
  }

  console.log("Swapping 15 XLM -> real Circle Testnet USDC via Horizon SDEX pathPaymentStrictSend...");
  const swapRes = await cli([
    "tx",
    "new",
    "path-payment-strict-send",
    "--source-account",
    SOURCE,
    "--send-asset",
    "native",
    "--send-amount",
    "150000000", // 15 XLM
    "--destination",
    addr,
    "--dest-asset",
    USDC_ASSET,
    "--dest-min",
    "75000000", // >= 7.50 USDC floor (covers 1 USDC bounty + 3 x 2 USDC vaults)
    "--rpc-url",
    RPC_URL,
    "--network-passphrase",
    PASSPHRASE,
  ]);
  const swapTx = extractTxHash(swapRes.stderr, swapRes.stdout);
  if (!swapRes.ok) {
    throw new Error(`SDEX XLM->USDC swap failed: ${swapRes.stderr}\n${swapRes.stdout}`);
  }

  for (let i = 0; i < 6; i++) {
    bal = await check();
    if (bal >= 75_000_000) break;
    await new Promise((r) => setTimeout(r, 1500));
  }
  if (bal < 75_000_000) {
    throw new Error(`Insufficient Testnet USDC after swap: ${(bal / 1e7).toFixed(4)} USDC (< 7.50 USDC)`);
  }
  console.log(`Acquired ${(bal / 1e7).toFixed(4)} real Circle Testnet USDC (SAC: ${USDC_SAC}).`);
  return { balanceStroops: bal, trustTx, swapTx };
}

async function main() {
  ensureBuilt();
  const ep = await createRpcEndpoint(TARGET_RPC);
  RPC_URL = ep.rpcUrl;
  CLI_ENV = ep.cliEnv;
  const generatedTemp = !SOURCE;

  try {
    // 0. Identity bootstrap (zero committed secrets; fresh throwaway key if STELLAR_SOURCE unset)
    if (generatedTemp) {
      SOURCE = `qswitch-tmp-${Date.now()}`;
      console.log(`Generating throwaway Testnet identity: ${SOURCE}`);
      const gen = await cli(["keys", "generate", SOURCE]);
      if (!gen.ok) throw new Error(`keys generate failed: ${gen.stderr}`);
      const addr = (await cli(["keys", "address", SOURCE])).stdout.trim();
      console.log(`Funding ${addr} via Friendbot...`);
      const fb = await fetch(`${FRIENDBOT_URL}/?addr=${addr}`);
      if (!fb.ok) throw new Error(`Friendbot failed: ${fb.status} ${await fb.text()}`);
    }
    const sourceAddr = (await cli(["keys", "address", SOURCE])).stdout.trim();
    console.log(`Runner account: ${sourceAddr} (RPC: ${TARGET_RPC})`);

    const usdcInit = await ensureUsdcBalance(sourceAddr);
    const nums = JSON.parse(zk(["nums-canaries"]));
    const zkDir = path.join(OUT_DIR, "zk-verify");
    const setup = JSON.parse(zk(["setup-zk", zkDir]));
    const vk = JSON.parse(fs.readFileSync(setup.vk_json, "utf8"));

    const verifierWasm = path.join(WASM_DIR, "groth16_verifier.wasm");
    const canaryWasm = path.join(WASM_DIR, "quantum_canary.wasm");
    const fleetWasm = path.join(WASM_DIR, "qswitch_fleet.wasm");
    const v1Wasm = path.join(WASM_DIR, "qswitch_vault_v1.wasm");
    const v2Wasm = path.join(WASM_DIR, "qswitch_vault_v2.wasm");
    const verifierBytes = fs.statSync(verifierWasm).size;

    const steps = [];
    const adversarial = [];

    // === STEP 1: Deploy NUMS + Drill Canary, Groth16 Verifier, CAP-85 Fleet, 3 Vaults + Real USDC + Peacetime Ed25519 ===
    console.log("\n[STEP 1] Deploying contracts & running peacetime Ed25519 USDC SAC transfer...");
    const prodCanary = await deployContract(canaryWasm, ["--admin", sourceAddr]);
    await invoke(prodCanary.id, [
      "register_canary",
      "--curve_id", "1",
      "--pubkey", nums.ed25519.pk_hex,
      "--challenge_msg", nums.ed25519.challenge_msg_hex,
      "--is_drill", "false",
      "--bounty_asset", USDC_SAC,
    ]);

    const drillCanary = await deployContract(canaryWasm, ["--admin", sourceAddr]);
    const drillEd = JSON.parse(zk(["keygen-ed25519"]));
    const drillMsgHex = Buffer.from("QSWITCH-DRILL-ED25519-CHALLENGE-V1").toString("hex");
    await invoke(drillCanary.id, [
      "register_canary",
      "--curve_id", "1",
      "--pubkey", drillEd.pk_hex,
      "--challenge_msg", drillMsgHex,
      "--is_drill", "true",
      "--bounty_asset", USDC_SAC,
    ]);
    // Fund drill bounty with 1.00 USDC
    const fundBounty = await invoke(drillCanary.id, [
      "fund_bounty",
      "--from", sourceAddr,
      "--curve_id", "1",
      "--amount", "10000000",
    ]);
    if (!fundBounty.ok) throw new Error(`fund_bounty failed: ${fundBounty.stderr}`);

    const verifier = await deployContract(verifierWasm, ["--vk", JSON.stringify(vk)]);
    const v1Up = await uploadWasm(v1Wasm);
    const v2Up = await uploadWasm(v2Wasm);

    const pqAdmin = JSON.parse(zk(["keygen-pq"]));
    const vaultEd = JSON.parse(zk(["keygen-ed25519"]));
    const vaultPq1 = JSON.parse(zk(["keygen-pq"]));
    const vaultPq2 = JSON.parse(zk(["keygen-pq"]));
    const masterSeedHex = crypto.randomBytes(32).toString("hex");
    const seedCommitHex = zk(["seed-commit", masterSeedHex]);

    const fleet = await deployContract(fleetWasm, [
      "--admin_pq_hash", pqAdmin.pq_pk_commitment_hex,
      "--canary", drillCanary.id,
      "--v1_wasm", v1Up.hash,
      "--v2_wasm", v2Up.hash,
      "--fallback_mode", "false",
    ]);

    // Deploy 3 vaults referencing CAP-85 ExternalRef & fund each with 2.00 real Testnet USDC
    const vaults = [];
    for (let i = 1; i <= 3; i++) {
      const saltHex = crypto.randomBytes(32).toString("hex");
      const dep = await invoke(fleet.id, [
        "deploy_qswitch_vault",
        "--salt", saltHex,
        "--ed25519_pk", vaultEd.pk_hex,
        "--pq_pk_commitment", vaultPq1.pq_pk_commitment_hex,
        "--seed_commitment", seedCommitHex,
        "--zk_verifier", verifier.id,
        "--vault_id", String(i),
        "--recovery_delay_ledgers", i === 2 ? "4" : "1",
      ]);
      if (!dep.ok) throw new Error(`deploy vault #${i} failed: ${dep.stderr}`);
      const vid = dep.stdout.replace(/"/g, "").trim();
      const fund = await invoke(USDC_SAC, [
        "transfer",
        "--from", sourceAddr,
        "--to", vid,
        "--amount", "20000000", // 2.00 USDC
      ]);
      if (!fund.ok) throw new Error(`fund vault #${i} failed: ${fund.stderr}`);
      const ver = Number((await invoke(vid, ["version"], "no")).stdout.trim());
      vaults.push({ index: i, id: vid, deployTx: dep.txHash, fundTx: fund.txHash, versionBefore: ver });
    }

    // Peacetime Ed25519 spend of 0.25 USDC from Vault #1 to runner G-address
    const peaceMsg = buildTransferMsg("QSWITCH-V1-ED25519", 1, USDC_SAC, sourceAddr, 2_500_000, 0);
    const peaceDigest = crypto.createHash("sha256").update(peaceMsg).digest("hex");
    const peaceSig = JSON.parse(zk(["sign-ed25519", vaultEd.sk_hex, peaceDigest]));
    const peaceTx = await invoke(vaults[0].id, [
      "transfer_classical",
      "--token", USDC_SAC,
      "--to", sourceAddr,
      "--amount", "2500000",
      "--nonce", "0",
      "--sig_ed25519", peaceSig.sig_hex,
    ]);
    if (!peaceTx.ok) throw new Error(`peacetime transfer failed: ${peaceTx.stderr}`);
    const peaceMetrics = await getTxMetrics(peaceTx.txHash);
    steps.push({
      step: 1,
      title: "Peacetime Ed25519 USDC Transfer & -98.36% Storage Setup",
      status: "PASS",
      detail: "Deployed NUMS production canary, 🧪 DrillCanary (1 USDC bounty), Groth16 verifier (4.86 KB WASM), CAP-85 fleet, and 3 ExternalRef vaults funded with real Testnet USDC SAC. Vault #1 paid 0.25 USDC via Ed25519 while storing only 32B PQ commitment instead of 1,952B.",
      txHash: peaceTx.txHash,
      explorerUrl: txUrl(peaceTx.txHash),
      metrics: peaceMetrics,
    });
    console.log("  Peacetime TX:", peaceTx.txHash, "CPU:", peaceMetrics?.cpuInsn);

    // === STEP 2: Trip 🧪 DrillCanary (1-ledger Q-Day Flip + 1 USDC Bounty Payout) ===
    console.log("\n[STEP 2] Tripping 🧪 DrillCanary with valid Ed25519 signature...");
    const drillSig = JSON.parse(zk(["sign-ed25519", drillEd.sk_hex, drillMsgHex]));
    const tripTx = await invoke(drillCanary.id, [
      "trip_canary",
      "--curve_id", "1",
      "--signature", drillSig.sig_hex,
      "--claimer", sourceAddr,
    ]);
    if (!tripTx.ok) throw new Error(`trip_canary failed: ${tripTx.stderr}`);
    const tripMetrics = await getTxMetrics(tripTx.txHash);
    const isBroken = (await invoke(drillCanary.id, ["is_broken", "--curve_id", "1"], "no")).stdout.trim();
    const prodBroken = (await invoke(prodCanary.id, ["is_broken", "--curve_id", "1"], "no")).stdout.trim();
    if (isBroken !== "true" || prodBroken !== "false") {
      throw new Error(`Unexpected canary states: drill=${isBroken}, prod=${prodBroken}`);
    }
    steps.push({
      step: 2,
      title: "🧪 Q-Day Trigger (DrillCanary) & 1.00 USDC Bounty Payout",
      status: "PASS",
      detail: "Valid Ed25519 proof flipped DrillCanary (is_drill=true) broken=true in 1 ledger and paid 1.00 real Testnet USDC bounty. Production NUMS canary remains broken=false.",
      txHash: tripTx.txHash,
      explorerUrl: txUrl(tripTx.txHash),
      metrics: tripMetrics,
    });
    console.log("  Trip TX:", tripTx.txHash, "CPU:", tripMetrics?.cpuInsn);

    // === STEP 3: Zero-Window Freeze on ALL 3 v1 Vaults ===
    console.log("\n[STEP 3] Verifying zero-window Ed25519 freeze on ALL 3 vaults (pre-cutover)...");
    for (const v of vaults) {
      const nonce = v.index === 1 ? 1 : 0;
      const m = buildTransferMsg("QSWITCH-V1-ED25519", v.index, USDC_SAC, sourceAddr, 1_000_000, nonce);
      const sig = JSON.parse(zk(["sign-ed25519", vaultEd.sk_hex, crypto.createHash("sha256").update(m).digest("hex")]));
      const res = await invoke(
        v.id,
        ["transfer_classical", "--token", USDC_SAC, "--to", sourceAddr, "--amount", "1000000", "--nonce", String(nonce), "--sig_ed25519", sig.sig_hex],
        "no"
      );
      const postTripErr = requireRevert(res, `post-trip drain v#${v.index}`, (l) => l.includes("#1"));
      adversarial.push({
        check: `Post-trip Ed25519 drain on Vault #${v.index} (pre-cutover)`,
        expected: "REVERT CurveBroken (#1)",
        actual: "BLOCKED",
        detail: postTripErr,
      });
    }
    steps.push({
      step: 3,
      title: "Zero-Window Ed25519 Freeze Across All 3 Fleet Vaults",
      status: "BLOCKED AS EXPECTED",
      detail: "Immediately after DrillCanary flipped (even before CAP-85 cutover), valid Ed25519 drain attempts on Vaults #1, #2, and #3 all reverted on-chain with Error(Contract, #1) CurveBroken.",
      txHash: null,
      explorerUrl: contractUrl(drillCanary.id),
      metrics: null,
    });
    console.log("  All 3 vaults froze Ed25519 instantly.");

    // === STEP 4: Permissionless 1-tx CAP-85 Cutover + FIPS-204 ML-DSA-65 Spend to CAP-84 W... ===
    console.log("\n[STEP 4] Executing permissionless 1-tx CAP-85 fleet cutover + ML-DSA-65 spend to CAP-84 W... address...");
    const cutoverTx = await invoke(fleet.id, ["cutover_to_pq"]);
    if (!cutoverTx.ok) throw new Error(`cutover_to_pq failed: ${cutoverTx.stderr}`);
    const cutoverMetrics = await getTxMetrics(cutoverTx.txHash);
    for (const v of vaults) {
      v.versionAfter = Number((await invoke(v.id, ["version"], "no")).stdout.trim());
      if (v.versionAfter !== 2) throw new Error(`Vault #${v.index} did not upgrade to v2!`);
    }

    // Build CAP-84 W... muxed escape destination (pointing to Vault #3 with virtual sub-account ID 777)
    const escapeW = zk(["build-muxed-w", vaults[2].id, "777"]);
    console.log("  CAP-84 escape W... address:", escapeW);

    const pqMsg = buildTransferMsg("QSWITCH-PQ-TRANSFER", 1, USDC_SAC, escapeW, 5_000_000, 1); // 0.50 USDC
    const pqSig = JSON.parse(zk(["sign-pq", vaultPq1.seed_hex, pqMsg.toString("hex"), "qswitch-mldsa65-v1"]));
    const pqTx = await invoke(vaults[0].id, [
      "transfer_pq",
      "--token", USDC_SAC,
      "--to", escapeW,
      "--amount", "5000000",
      "--nonce", "1",
      "--pk_mldsa65", pqSig.pk_hex,
      "--sig_mldsa65", pqSig.sig_hex,
    ]);
    if (!pqTx.ok) throw new Error(`ML-DSA-65 transfer_pq failed: ${pqTx.stderr}\n${pqTx.stdout}`);
    const pqMetrics = await getTxMetrics(pqTx.txHash);

    // Post-cutover classical check -> ClassicalDisabled (#2)
    const postClass = await invoke(
      vaults[0].id,
      ["transfer_classical", "--token", USDC_SAC, "--to", sourceAddr, "--amount", "100", "--nonce", "2", "--sig_ed25519", "00".repeat(64)],
      "no"
    );
    const postClassErr = requireRevert(postClass, "post-cutover classical", (l) => l.includes("#2"));
    adversarial.push({
      check: "Post-cutover transfer_classical on v2 Vault #1",
      expected: "REVERT ClassicalDisabled (#2)",
      actual: "BLOCKED",
      detail: postClassErr,
    });

    steps.push({
      step: 4,
      title: "1-tx CAP-85 Fleet Cutover (v1→v2) + ML-DSA-65 Spend to CAP-84 W...",
      status: "PASS",
      detail: `1 permissionless transaction switched all 3 vaults from v1 to v2 (Ed25519 physically disabled). Vault #1 then transferred 0.50 real Testnet USDC using FIPS-204 ML-DSA-65 (32B stored commitment) to CAP-84 muxed contract address ${escapeW.slice(0, 12)}...${escapeW.slice(-6)} (sub-id 777).`,
      txHash: cutoverTx.txHash,
      secondaryTxHash: pqTx.txHash,
      explorerUrl: txUrl(cutoverTx.txHash),
      secondaryExplorerUrl: txUrl(pqTx.txHash),
      metrics: cutoverMetrics,
      secondaryMetrics: pqMetrics,
      escapeMuxedW: escapeW,
    });
    console.log("  Cutover TX:", cutoverTx.txHash, "CPU:", cutoverMetrics?.cpuInsn);
    console.log("  ML-DSA-65 TX:", pqTx.txHash, "CPU:", pqMetrics?.cpuInsn);

    // === STEP 5: SDF Stage-3 Groth16 ZK Recovery (2-Step Commit-Reveal + CAP-84 W... Escape Sweep) ===
    console.log("\n[STEP 5] Running SDF Stage-3 BN254 Groth16 ZK recovery on Vault #2...");
    const saltHex = crypto.randomBytes(31).toString("hex").padStart(64, "0"); // strictly < r_BN254
    const proofOut = JSON.parse(
      zk(["prove-recovery", setup.pk_path, masterSeedHex, saltHex, "2", vaultPq2.pq_pk_commitment_hex])
    );
    const commitTx = await invoke(vaults[1].id, ["commit_recovery", "--bind_hash", proofOut.bind_hash]);
    if (!commitTx.ok) throw new Error(`commit_recovery failed: ${commitTx.stderr}`);
    const commitLedger = Number(commitTx.stdout.replace(/"/g, "").trim()) || (await getLedger());
    console.log(`  Committed bind_hash at ledger ${commitLedger} (tx: ${commitTx.txHash}, delay=4 ledgers)`);

    const zkEscapeW = zk(["build-muxed-w", vaults[2].id, "888"]);
    const execArgs = [
      "execute_recovery",
      "--proof", JSON.stringify(proofOut.proof),
      "--new_pk_hash_fr", proofOut.new_pk_hash,
      "--nullifier", proofOut.nullifier,
      "--salt_fr", saltHex,
      "--escape_token", JSON.stringify(USDC_SAC),
      "--escape_to", JSON.stringify(zkEscapeW),
      "--escape_amount", "10000000", // 1.00 USDC
    ];

    // Live Testnet adversarial check: immediate early reveal BEFORE commitLedger + 4 must revert #7
    const curBeforeWait = await getLedger();
    if (curBeforeWait >= commitLedger + 4) {
      throw new Error(`Ledger already advanced past delay (${curBeforeWait} >= ${commitLedger + 4}) before early-reveal check`);
    }
    const earlyReveal = await invoke(vaults[1].id, execArgs, "no");
    const earlyErrLine = requireRevert(earlyReveal, "early reveal delay", (l) => l.includes("#7"));
    adversarial.push({
      check: "Early Stage-3 ZK reveal before 4-ledger commit delay on Vault #2",
      expected: "REVERT RecoveryDelayNotMet (#7)",
      actual: "BLOCKED",
      detail: earlyErrLine,
    });
    console.log("  Early reveal blocked as expected:", earlyErrLine);

    const recoveryLedger = await waitForLedger(commitLedger + 4);
    console.log(`  Ledger advanced to ${recoveryLedger}; running anti-frontrun checks + executing Groth16 recovery...`);

    // Adversarial check BEFORE executing valid recovery: tampered new_pk_hash_fr (front-run)
    const frontRun = await invoke(
      vaults[1].id,
      [
        "execute_recovery",
        "--proof", JSON.stringify(proofOut.proof),
        "--new_pk_hash_fr", vaultPq1.pq_pk_commitment_hex,
        "--nullifier", proofOut.nullifier,
        "--salt_fr", saltHex,
        "--escape_token", JSON.stringify(USDC_SAC),
        "--escape_to", JSON.stringify(zkEscapeW),
        "--escape_amount", "10000000",
      ],
      "no"
    );
    const frontRunErr = requireRevert(frontRun, "front-run pk swap", (l) => l.includes("#6"));
    adversarial.push({
      check: "Mempool front-run substituting attacker new_pk_hash_fr",
      expected: "REVERT CommitNotFound (#6)",
      actual: "BLOCKED",
      detail: frontRunErr,
    });

    // Adversarial check: mutated Groth16 proof byte
    const badProof = { ...proofOut.proof };
    badProof.a = badProof.a.slice(0, -2) + (badProof.a.slice(-2) === "00" ? "01" : "00");
    const badProofRes = await invoke(
      vaults[1].id,
      [
        "execute_recovery",
        "--proof", JSON.stringify(badProof),
        "--new_pk_hash_fr", proofOut.new_pk_hash,
        "--nullifier", proofOut.nullifier,
        "--salt_fr", saltHex,
        "--escape_token", JSON.stringify(USDC_SAC),
        "--escape_to", JSON.stringify(zkEscapeW),
        "--escape_amount", "10000000",
      ],
      "no"
    );
    const badProofErr = requireRevert(badProofRes, "mutated Groth16 proof", (l) => l.includes("Error("));
    adversarial.push({
      check: "Mutated BN254 Groth16 proof (1-byte flip in G1 A)",
      expected: "REVERT InvalidPoint / InvalidZkProof",
      actual: "BLOCKED",
      detail: badProofErr,
    });

    // Execute REAL valid Stage-3 Groth16 ZK Recovery!
    const recoverTx = await invoke(vaults[1].id, execArgs);
    if (!recoverTx.ok) throw new Error(`execute_recovery failed: ${recoverTx.stderr}\n${recoverTx.stdout}`);
    const recoverMetrics = await getTxMetrics(recoverTx.txHash);
    const nullUsed = (await invoke(vaults[1].id, ["is_nullifier_used", "--nullifier", proofOut.nullifier], "no")).stdout.trim();
    if (nullUsed !== "true") throw new Error("Nullifier not marked used!");

    // Verify newly rotated ML-DSA-65 key works immediately on Vault #2 (0.10 USDC, nonce=0)
    const rotMsg = buildTransferMsg("QSWITCH-PQ-TRANSFER", 2, USDC_SAC, sourceAddr, 1_000_000, 0);
    const rotSig = JSON.parse(zk(["sign-pq", vaultPq2.seed_hex, rotMsg.toString("hex"), "qswitch-mldsa65-v1"]));
    const rotTx = await invoke(vaults[1].id, [
      "transfer_pq",
      "--token", USDC_SAC,
      "--to", sourceAddr,
      "--amount", "1000000",
      "--nonce", "0",
      "--pk_mldsa65", rotSig.pk_hex,
      "--sig_mldsa65", rotSig.sig_hex,
    ]);
    if (!rotTx.ok) throw new Error(`Post-recovery rotated ML-DSA-65 spend failed: ${rotTx.stderr}\n${rotTx.stdout}`);
    const rotMetrics = await getTxMetrics(rotTx.txHash);

    steps.push({
      step: 5,
      title: "SDF Stage-3 BN254 Groth16 ZK Recovery + CAP-84 W... Escape Sweep",
      status: "PASS",
      detail: `Committed bind_hash at ledger ${commitLedger} (4-ledger delay enforced live), waited to ledger ${recoveryLedger}, proved seed preimage in ${proofOut.prove_ms}ms (723 R1CS constraints), verified on-chain via 4.86 KB verifier WASM, rotated Vault #2 to fresh ML-DSA-65 commitment, swept 1.00 real USDC SAC to ${zkEscapeW.slice(0, 12)}...${zkEscapeW.slice(-6)} (sub-id 888), and immediately spent 0.10 USDC using the newly rotated PQ key.`,
      txHash: recoverTx.txHash,
      secondaryTxHash: commitTx.txHash,
      rotatedPqTxHash: rotTx.txHash,
      explorerUrl: txUrl(recoverTx.txHash),
      secondaryExplorerUrl: txUrl(commitTx.txHash),
      rotatedPqExplorerUrl: txUrl(rotTx.txHash),
      metrics: recoverMetrics,
      rotatedPqMetrics: rotMetrics,
      proveMs: proofOut.prove_ms,
      escapeMuxedW: zkEscapeW,
    });
    console.log("  ZK Recovery TX:", recoverTx.txHash, "CPU:", recoverMetrics?.cpuInsn, "proveMs:", proofOut.prove_ms);
    console.log("  Rotated PQ Spend TX:", rotTx.txHash, "CPU:", rotMetrics?.cpuInsn);

    // === STEP 6: Remaining Adversarial Checks (Replay + Flipped ML-DSA-65) ===
    console.log("\n[STEP 6] Running final adversarial replay & ML-DSA-65 tamper checks...");
    const replay = await invoke(vaults[1].id, execArgs, "no");
    const replayErr = requireRevert(replay, "ZK replay", (l) => l.includes("#6") || l.includes("#8"));
    adversarial.push({
      check: "Replay of already-spent Stage-3 ZK proof & nullifier",
      expected: "REVERT CommitNotFound / NullifierAlreadyUsed",
      actual: "BLOCKED",
      detail: replayErr,
    });

    const badPqSigHex = pqSig.sig_hex.slice(0, -2) + (pqSig.sig_hex.slice(-2) === "00" ? "01" : "00");
    const badPq = await invoke(
      vaults[0].id,
      [
        "transfer_pq",
        "--token", USDC_SAC,
        "--to", escapeW,
        "--amount", "5000000",
        "--nonce", "2",
        "--pk_mldsa65", pqSig.pk_hex,
        "--sig_mldsa65", badPqSigHex,
      ],
      "no"
    );
    const badPqErr = requireRevert(badPq, "flipped ML-DSA-65 sig", (l) => l.includes("Error(") || l.includes("HostError"));
    adversarial.push({
      check: "1-byte flipped FIPS-204 ML-DSA-65 signature on Vault #1",
      expected: "REVERT host crypto verification panic",
      actual: "BLOCKED",
      detail: badPqErr,
    });

    const wrongPk = await invoke(
      vaults[0].id,
      [
        "transfer_pq",
        "--token", USDC_SAC,
        "--to", escapeW,
        "--amount", "5000000",
        "--nonce", "2",
        "--pk_mldsa65", vaultPq2.pk_hex,
        "--sig_mldsa65", pqSig.sig_hex,
      ],
      "no"
    );
    const wrongPkErr = requireRevert(wrongPk, "wrong ML-DSA-65 pk", (l) => l.includes("#4"));
    adversarial.push({
      check: "Uncommitted ML-DSA-65 public key against Vault #1 32B commitment",
      expected: "REVERT PqCommitmentMismatch (#4)",
      actual: "BLOCKED",
      detail: wrongPkErr,
    });

    steps.push({
      step: 6,
      title: `Adversarial Defense Verification (${adversarial.length}/${adversarial.length} BLOCKED)`,
      status: "BLOCKED AS EXPECTED",
      detail: `All ${adversarial.length} on-chain adversarial simulations (3 post-trip Ed25519 drains, post-cutover classical spend, 4-ledger early ZK reveal, mempool front-run pk swap, mutated Groth16 G1 point, ZK replay, flipped ML-DSA-65 signature, uncommitted ML-DSA-65 pubkey) reverted deterministically.`,
      txHash: null,
      explorerUrl: contractUrl(vaults[1].id),
      metrics: null,
    });

    const finalBal2 = Number((await invoke(USDC_SAC, ["balance", "--id", vaults[1].id], "no")).stdout.replace(/"/g, "").trim());
    const finalBal3 = Number((await invoke(USDC_SAC, ["balance", "--id", vaults[2].id], "no")).stdout.replace(/"/g, "").trim());
    if (finalBal3 !== 35_000_000) {
      throw new Error(`Unexpected Vault #3 balance: ${finalBal3} (expected 35000000)`);
    }
    if (finalBal2 !== 9_000_000) {
      throw new Error(`Unexpected Vault #2 balance: ${finalBal2} (expected 9000000)`);
    }
    const proof = {
      project: "QSwitch",
      hackathon: "Stellar Hacks: Full Orbit (Dec 2026)",
      timestamp: new Date().toISOString(),
      network: NETWORK,
      protocolVersion: 30,
      rpc: TARGET_RPC,
      usdcSac: USDC_SAC,
      usdcAcquisition: usdcInit,
      numsCanary: nums.ed25519,
      benchmarks: {
        verifierWasmBytes: verifierBytes,
        constraints: 723,
        publicInputs: 5,
        setupMs: setup.setup_ms,
        proveMs: proofOut.prove_ms,
        rawMldsa65PkBytes: 1952,
        storedCommitmentBytes: 32,
        bytesSaved: 1920,
        storageReductionPct: 98.36,
        peacetimeEd25519Cpu: peaceMetrics?.cpuInsn ?? null,
        canaryTripCpu: tripMetrics?.cpuInsn ?? null,
        cap85CutoverCpu: cutoverMetrics?.cpuInsn ?? null,
        mldsa65TransferCpu: pqMetrics?.cpuInsn ?? null,
        groth16RecoveryCpu: recoverMetrics?.cpuInsn ?? null,
        passkeyBaselineCpuConst: 3000906,
        mldsa65HostCpuConst: 2536581,
      },
      contracts: {
        prodCanary: prodCanary.id,
        drillCanary: drillCanary.id,
        groth16Verifier: verifier.id,
        qswitchFleet: fleet.id,
        v1WasmHash: v1Up.hash,
        v2WasmHash: v2Up.hash,
        vaults,
        vault2UsdcBalanceStroops: finalBal2,
        vault3UsdcBalanceStroops: finalBal3,
      },
      steps,
      adversarial,
      limitations: [
        "Testnet only, unaudited contracts and single-contributor demo Groth16 SRS.",
        "Production NUMS canary (is_drill=false) remains broken=false; live Q-Day flip uses separate clearly labeled DrillCanary (is_drill=true).",
        "CAP-87 protects Soroban custom account authorization; classic G... transaction envelopes remain Ed25519 until SDF Stage 2 (Q1 2027).",
        "CAP-88 millisecond timestamps are ledger-header only; Soroban env.ledger().timestamp() stays whole-second u64, so commit-reveal uses env.ledger().sequence().",
      ],
    };

    const outPath = path.join(OUT_DIR, "testnet-proof.json");
    fs.writeFileSync(outPath, JSON.stringify(proof, null, 2));
    const webDir = path.join(ROOT, "web");
    if (fs.existsSync(webDir)) {
      const webDataDir = path.join(webDir, "data");
      fs.mkdirSync(webDataDir, { recursive: true });
      fs.copyFileSync(outPath, path.join(webDataDir, "testnet-proof.json"));
      console.log("Synced deployments/testnet-proof.json -> web/data/testnet-proof.json");
    }
    console.log(`\nALL 6 TESTNET STEPS + ${adversarial.length} ADVERSARIAL CHECKS PASSED!`);
    console.log(`Vault #2 final real Testnet USDC balance: ${(finalBal2 / 1e7).toFixed(2)} USDC (started 2.00 - 1.00 ZK W... - 0.10 rotated PQ = 0.90 USDC)`);
    console.log(`Vault #3 final real Testnet USDC balance: ${(finalBal3 / 1e7).toFixed(2)} USDC (started 2.00 + 0.50 ML-DSA-65 W... + 1.00 ZK W... = 3.50 USDC)`);
    console.log(`Proof transcript written to ${outPath}`);
  } catch (err) {
    console.error("VERIFY TESTNET ERROR:", err);
    throw err;
  } finally {
    if (generatedTemp && SOURCE) {
      await cli(["keys", "rm", "--force", SOURCE]);
    }
    await ep.close();
  }
}

main().catch((e) => {
  console.error("VERIFY TESTNET FAILED:", e);
  process.exit(1);
});
