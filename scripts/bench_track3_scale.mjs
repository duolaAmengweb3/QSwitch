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
const NET_ID_HEX = crypto.createHash("sha256").update(PASSPHRASE).digest("hex");
const USDC_ISSUER = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
const USDC_ASSET = `USDC:${USDC_ISSUER}`;
const USDC_SAC = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";
const QSWITCH_ZK = path.join(ROOT, "target", "release", "qswitch-zk");
const WASM_DIR = path.join(ROOT, "target", "wasm32v1-none", "release");
const CM_WASM_DIR = path.join(ROOT, "baselines", "wasm");
const ARTIFACTS_DIR = path.join(ROOT, "artifacts");
fs.mkdirSync(ARTIFACTS_DIR, { recursive: true });

// CLI flags
const ONLY_CM_SMOKE = process.argv.includes("--cm-smoke");
const SKIP_N100_CM = process.argv.includes("--skip-cm-100");
const RESUME = process.argv.includes("--resume");
const MAX_CM_100 = Number(process.env.CM_100_LIMIT || "100");
const WORKER_COUNT = Number(process.env.TRACK3_WORKERS || "8");

let RPC_URL = TARGET_RPC;
let CLI_ENV = process.env;
let SOURCE = process.env.STELLAR_SOURCE || "";

function sha256(buf) {
  return crypto.createHash("sha256").update(buf).digest();
}

function zk(args) {
  return execFileSync(QSWITCH_ZK, args, { cwd: ROOT, encoding: "utf8", maxBuffer: 20e6 }).trim();
}

function xdrDecode(type, b64) {
  return JSON.parse(
    execFileSync("stellar", ["xdr", "decode", "--type", type, "--output", "json"], {
      input: b64,
      encoding: "utf8",
      maxBuffer: 20e6,
    })
  );
}

function xdrEncode(type, obj, output = "single-base64") {
  const mapped = output === "base64" ? "single-base64" : output;
  return execFileSync("stellar", ["xdr", "encode", "--type", type, "--input", "json", "--output", mapped], {
    input: JSON.stringify(obj),
    encoding: "utf8",
    maxBuffer: 20e6,
  }).trim();
}

async function cli(args) {
  try {
    const { stdout, stderr } = await execFileAsync("stellar", args, {
      cwd: ROOT,
      env: CLI_ENV,
      encoding: "utf8",
      timeout: 120000,
      maxBuffer: 20e6,
    });
    return { ok: true, stdout: (stdout || "").trim(), stderr: (stderr || "").trim() };
  } catch (e) {
    const extra = e.killed ? `\n[CLI_TIMEOUT] ${e.signal || "SIGTERM"} after 120s` : "";
    return {
      ok: false,
      stdout: (e.stdout || "").toString().trim(),
      stderr: ((e.stderr || "").toString().trim() + extra).trim(),
    };
  }
}

const CHECKPOINT_PATH = path.join(ARTIFACTS_DIR, "track3-checkpoint.json");

const CSV_HEADER = "tier_n,round,arm,vault_index,vault_id,deploy_fee_stroops,migration_fee_stroops,daily_pq_spend_fee_stroops,tx_count,pq_spend_ok,old_spend_blocked,old_rekey_blocked";

function loadCheckpoint() {
  try {
    const d = JSON.parse(fs.readFileSync(CHECKPOINT_PATH, "utf8"));
    return {
      uploads: d.uploads || null,
      tiers: d.tiers || {},
      faultInjection: d.faultInjection || null,
      csvRows: Array.isArray(d.csvRows) && d.csvRows.length > 0 ? d.csvRows : [CSV_HEADER],
    };
  } catch {
    return { uploads: null, tiers: {}, faultInjection: null, csvRows: [CSV_HEADER] };
  }
}

function saveCheckpoint(cp) {
  const tmp = CHECKPOINT_PATH + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(cp, null, 2));
  fs.renameSync(tmp, CHECKPOINT_PATH);
}

async function withRetry(label, fn, retries = 5) {
  let lastErr;
  for (let attempt = 1; attempt <= retries; attempt++) {
    try {
      return await fn();
    } catch (e) {
      lastErr = e;
      const msg = String(e?.message || e);
      const transient = /timeout|429|502|503|504|ECONNRESET|ETIMEDOUT|fetch failed|try again|TRY_AGAIN_LATER|retry later|preflight queue full|-32004|rate limit|TxBadSeq|sequence|ResourceLimitExceeded|byte-write|InsufficientRefundableFee/i.test(msg);
      if (!transient || attempt === retries) throw e;
      console.warn(`  [RETRY ${attempt}/${retries}] ${label}: ${msg.slice(0, 120)}`);
      await new Promise((r) => setTimeout(r, 2000 * attempt));
    }
  }
  throw lastErr;
}

async function rpc(method, params = {}) {
  return withRetry(`rpc:${method}`, async () => {
    const r = await fetch(TARGET_RPC, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      signal: AbortSignal.timeout(25000),
    });
    if (!r.ok && r.status >= 429) throw new Error(`RPC HTTP ${r.status}`);
    return r.json();
  });
}

async function getLatestLedger() {
  const d = await rpc("getLatestLedger");
  return d?.result?.sequence || 0;
}

function extractTxHash(stderr, stdout) {
  const m = (stderr + "\n" + stdout).match(/tx\/([0-9a-f]{64})/);
  if (m) return m[1];
  const all = (stderr + "\n" + stdout).match(/\b([0-9a-f]{64})\b/g);
  return all ? all[all.length - 1] : null;
}

async function getTxMetrics(txHash) {
  if (!txHash) return { ledger: null, feeCharged: 0, resourceFee: 0, cpuInsn: 0, writeBytes: 0 };
  for (let i = 0; i < 8; i++) {
    const d = await rpc("getTransaction", { hash: txHash });
    if (d?.result?.status === "SUCCESS") {
      try {
        const resJson = xdrDecode("TransactionResult", d.result.resultXdr);
        const envJson = xdrDecode("TransactionEnvelope", d.result.envelopeXdr);
        const metaJson = xdrDecode("TransactionMeta", d.result.resultMetaXdr);
        const sData = envJson?.tx?.tx?.ext?.v1 || envJson?.v1?.tx?.ext?.v1;
        const metaStr = JSON.stringify(metaJson);
        const cpu = metaStr.match(/"cpu_insn".{0,80}"u64":"?(\d+)"?/);
        return {
          ledger: d.result.ledger,
          feeCharged: Number(resJson?.fee_charged ?? 0),
          resourceFee: Number(sData?.resource_fee ?? 0),
          cpuInsn: cpu ? Number(cpu[1]) : 0,
          writeBytes: Number(sData?.resources?.write_bytes ?? 0),
        };
      } catch {
        return { ledger: d.result.ledger, feeCharged: 0, resourceFee: 0, cpuInsn: 0, writeBytes: 0 };
      }
    }
    await new Promise((r) => setTimeout(r, 1200));
  }
  return { ledger: null, feeCharged: 0, resourceFee: 0, cpuInsn: 0, writeBytes: 0 };
}

function parseRequiredRent(stderr) {
  const m = String(stderr || "").match(/storage rent:\s*\{\}\s*>\s*\{\}"\s*\}\s*,\s*\{\s*"u64"\s*:\s*"?(\d+)"?\s*\}/);
  return m ? Number(m[1]) : 0;
}

async function getRentContext() {
  try {
    const lat = await rpc("getLatestLedger");
    const latestLedger = Number(lat?.result?.sequence || 0);
    const keyB64 = xdrEncode("LedgerKey", { config_setting: { config_setting_id: "live_soroban_state_size_window" } }, "single-base64");
    const res = await rpc("getLedgerEntries", { keys: [keyB64] });
    const entry = res?.result?.entries?.[0];
    let stateWindowAvgBytes = null;
    let stateWindowTailBytes = null;
    if (entry?.xdr) {
      const dec = xdrDecode("LedgerEntryData", entry.xdr);
      const win = (dec?.config_setting?.live_soroban_state_size_window || []).map(Number).filter((x) => Number.isFinite(x) && x > 0);
      if (win.length > 0) {
        stateWindowAvgBytes = Math.round(win.reduce((s, v) => s + v, 0) / win.length);
        stateWindowTailBytes = win[win.length - 1];
      }
    }
    return { latestLedger, stateWindowAvgBytes, stateWindowTailBytes, targetBytes: 7_000_000_000 };
  } catch (e) {
    return { latestLedger: 0, stateWindowAvgBytes: null, stateWindowTailBytes: null, targetBytes: 7_000_000_000, error: String(e?.message || e).slice(0, 120) };
  }
}

async function uploadWasm(file, signer = SOURCE) {
  const r = await cli([
    "contract", "upload", "--wasm", file,
    "--source-account", signer,
    "--rpc-url", RPC_URL,
    "--network-passphrase", PASSPHRASE,
  ]);
  if (!r.ok) throw new Error(`upload failed (${path.basename(file)}): ${r.stderr}`);
  const hash = r.stdout.split(/\s+/).filter((s) => /^[0-9a-f]{64}$/.test(s)).pop();
  const txMatch = (r.stderr + "\n" + r.stdout).match(/tx\/([0-9a-f]{64})/);
  if (!txMatch) {
    return {
      hash,
      txHash: null,
      deduplicatedOnLedger: true,
      bytes: fs.statSync(file).size,
      ledger: null,
      feeCharged: 0,
      resourceFee: 0,
      cpuInsn: 0,
      writeBytes: 0,
    };
  }
  const txHash = txMatch[1];
  const metrics = await getTxMetrics(txHash);
  return { hash, txHash, deduplicatedOnLedger: false, bytes: fs.statSync(file).size, ...metrics };
}

async function deployContract(file, ctorArgs, signer = SOURCE, extraCliFlags = []) {
  const baseArgs = [
    "contract", "deploy", "--wasm", file,
    "--source-account", signer,
    "--rpc-url", RPC_URL,
    "--network-passphrase", PASSPHRASE,
  ];
  let r = await cli([...baseArgs, ...extraCliFlags, "--", ...ctorArgs]);
  if (!r.ok && /InsufficientRefundableFee/i.test(r.stderr) && !extraCliFlags.includes("--resource-fee")) {
    const req1 = parseRequiredRent(r.stderr);
    const bump1 = req1 ? Math.ceil(req1 * 1.6) + 2_000_000 : 100_000_000;
    console.warn(`  [RENT-BUMP 1] deploy ${path.basename(file)}: req=${req1 || "?"}, retry --resource-fee ${bump1}`);
    r = await cli([...baseArgs, ...extraCliFlags, "--resource-fee", String(bump1), "--", ...ctorArgs]);
    if (!r.ok && /InsufficientRefundableFee/i.test(r.stderr)) {
      const req2 = parseRequiredRent(r.stderr);
      const bump2 = Math.max(bump1 * 2, req2 ? Math.ceil(req2 * 2) + 5_000_000 : 250_000_000);
      console.warn(`  [RENT-BUMP 2] deploy ${path.basename(file)}: req=${req2 || "?"}, retry --resource-fee ${bump2}`);
      r = await cli([...baseArgs, ...extraCliFlags, "--resource-fee", String(bump2), "--", ...ctorArgs]);
    }
  }
  if (!r.ok) throw new Error(`deploy failed (${path.basename(file)}): ${r.stderr}\n${r.stdout}`);
  const id = r.stdout.split(/\s+/).filter((s) => /^C[A-Z2-7]{55}$/.test(s)).pop();
  const txHash = extractTxHash(r.stderr, r.stdout);
  const metrics = await getTxMetrics(txHash);
  return { id, txHash, ...metrics };
}

async function invoke(id, fnArgs, send = "yes", signer = SOURCE, extraCliFlags = []) {
  const baseArgs = [
    "contract", "invoke", "--id", id,
    "--source-account", signer,
    "--rpc-url", RPC_URL,
    "--network-passphrase", PASSPHRASE,
    "--send", send,
  ];
  let r = await cli([...baseArgs, ...extraCliFlags, "--", ...fnArgs]);
  if (send === "yes" && !r.ok && /InsufficientRefundableFee/i.test(r.stderr) && !extraCliFlags.includes("--resource-fee")) {
    const req1 = parseRequiredRent(r.stderr);
    const bump1 = req1 ? Math.ceil(req1 * 1.6) + 2_000_000 : 100_000_000;
    console.warn(`  [RENT-BUMP 1] invoke ${fnArgs[0]}: req=${req1 || "?"}, retry --resource-fee ${bump1}`);
    r = await cli([...baseArgs, ...extraCliFlags, "--resource-fee", String(bump1), "--", ...fnArgs]);
    if (!r.ok && /InsufficientRefundableFee/i.test(r.stderr)) {
      const req2 = parseRequiredRent(r.stderr);
      const bump2 = Math.max(bump1 * 2, req2 ? Math.ceil(req2 * 2) + 5_000_000 : 250_000_000);
      console.warn(`  [RENT-BUMP 2] invoke ${fnArgs[0]}: req=${req2 || "?"}, retry --resource-fee ${bump2}`);
      r = await cli([...baseArgs, ...extraCliFlags, "--resource-fee", String(bump2), "--", ...fnArgs]);
    }
  }
  const txHash = extractTxHash(r.stderr, r.stdout);
  return { ...r, txHash };
}

function buildCmEd25519ProofScVal(pkHex, sigHex) {
  return {
    vec: [{
      map: [{
        key: { vec: [{ symbol: "Ed25519" }, { bytes: pkHex }] },
        val: { vec: [{ symbol: "Ed25519" }, { bytes: sigHex }] },
      }],
    }],
  };
}

function buildCmMlDsa65ProofScValExact(pkHashHex, pkHex, sigHex) {
  return {
    vec: [{
      map: [{
        key: { vec: [{ symbol: "MlDsa65" }, { bytes: pkHashHex }] },
        val: {
          vec: [
            { symbol: "MlDsa65" },
            {
              map: [
                { key: { symbol: "public_key" }, val: { bytes: pkHex } },
                { key: { symbol: "signature" }, val: { bytes: sigHex } },
              ],
            },
          ],
        },
      }],
    }],
  };
}

/**
 * Signs a Crossmint SmartAccount `__check_auth` SorobanAuthorizationEntry using real
 * Ed25519 or FIPS-204 ML-DSA-65 (empty context per Crossmint ml_dsa65.rs) and submits via Soroban RPC.
 */
async function invokeCrossmintAuthed({ sourceKey, sourceAddr, contractId, fnArgs, signerMode, signerCred, dryRun = false }) {
  // 1. Build base unsigned tx envelope via stellar CLI (no auth simulation panic because we simulate via RPC)
  const build = await cli([
    "contract", "invoke", "--id", contractId,
    "--source-account", sourceKey,
    "--rpc-url", RPC_URL,
    "--network-passphrase", PASSPHRASE,
    "--build-only",
    "--", ...fnArgs,
  ]);
  if (!build.ok) {
    if (dryRun) return { ok: false, stderr: build.stderr };
    throw new Error(`CM build-only failed (${fnArgs[0]}): ${build.stderr}\n${build.stdout}`);
  }
  const unsignedB64 = build.stdout.split(/\s+/).filter((s) => s.length > 40).pop();

  // 2. Simulate directly against RPC to get unsigned auth entries & resource estimates
  const sim = await rpc("simulateTransaction", { transaction: unsignedB64 });
  if (sim?.result?.error) {
    if (dryRun) return { ok: false, stderr: sim.result.error };
    throw new Error(`CM simulate failed (${fnArgs[0]}): ${sim.result.error}`);
  }
  const latestLedger = Number(sim?.result?.latestLedger) || (await getLatestLedger());
  const txDataB64 = sim.result.transactionData;
  const minResourceFee = Number(sim.result.minResourceFee || 0);
  const rawAuths = (sim.result.results || []).flatMap((r) => r.auth || []);

  // 3. Sign each SorobanCredentials::Address entry with Ed25519 or ML-DSA-65
  const signedAuthObjs = rawAuths.map((authB64) => {
    const entry = xdrDecode("SorobanAuthorizationEntry", authB64);
    if (entry?.credentials?.address) {
      entry.credentials.address.signature_expiration_ledger = latestLedger + 100;
      const preimageObj = {
        soroban_authorization: {
          network_id: NET_ID_HEX,
          nonce: entry.credentials.address.nonce,
          signature_expiration_ledger: entry.credentials.address.signature_expiration_ledger,
          invocation: entry.root_invocation,
        },
      };
      const preimageB64 = xdrEncode("HashIdPreimage", preimageObj, "single-base64");
      const payloadHashHex = sha256(Buffer.from(preimageB64, "base64")).toString("hex");
      if (signerMode === "ed25519") {
        const s = JSON.parse(zk(["sign-ed25519", signerCred.sk_hex, payloadHashHex]));
        entry.credentials.address.signature = buildCmEd25519ProofScVal(signerCred.pk_hex, s.sig_hex);
      } else {
        const s = JSON.parse(zk(["sign-pq", signerCred.seed_hex, payloadHashHex, ""]));
        const pkHashHex = sha256(Buffer.from(s.pk_hex, "hex")).toString("hex");
        entry.credentials.address.signature = buildCmMlDsa65ProofScValExact(pkHashHex, s.pk_hex, s.sig_hex);
      }
    }
    return entry;
  });

  // 4. Re-assemble tx envelope with signed auth entries + buffered resources + transactionData
  const envObj = xdrDecode("TransactionEnvelope", unsignedB64);
  const txObj = envObj.tx.tx;
  const op = txObj.operations[0];
  op.body.invoke_host_function.auth = signedAuthObjs;

  const txDataObj = xdrDecode("SorobanTransactionData", txDataB64);
  // Add modest resource buffer for upgrade/ML-DSA-65 safety
  txDataObj.resources.instructions = Math.ceil(Number(txDataObj.resources.instructions) * 1.25);
  txDataObj.resources.disk_read_bytes = Math.ceil(Number(txDataObj.resources.disk_read_bytes) * 1.2);
  txDataObj.resources.write_bytes = Math.ceil(Number(txDataObj.resources.write_bytes) * 1.25);
  txDataObj.resource_fee = String(Math.ceil(Number(txDataObj.resource_fee) * 1.25));
  txObj.ext = { v1: txDataObj };
  txObj.fee = Math.ceil(minResourceFee * 1.35) + 1000;

  const finalUnsignedB64 = xdrEncode("TransactionEnvelope", envObj, "base64");

  // If dryRun, simulate the SIGNED envelope (validates __check_auth!) without submitting
  if (dryRun) {
    const checkSim = await rpc("simulateTransaction", { transaction: finalUnsignedB64 });
    return { ok: !checkSim?.result?.error, stderr: checkSim?.result?.error || "", result: checkSim?.result };
  }

  // 5. Re-simulate signed tx to get exact final resource footprint (critical for auth storage reads!)
  const reSim = await rpc("simulateTransaction", { transaction: finalUnsignedB64 });
  if (reSim?.result?.error) {
    throw new Error(`CM signed re-sim failed (${fnArgs[0]}): ${reSim.result.error}`);
  }
  const finalDataObj = xdrDecode("SorobanTransactionData", reSim.result.transactionData);
  finalDataObj.resources.instructions = Math.ceil(Number(finalDataObj.resources.instructions) * 1.2);
  finalDataObj.resources.disk_read_bytes = Math.ceil(Number(finalDataObj.resources.disk_read_bytes) * 1.2);
  finalDataObj.resources.write_bytes = Math.ceil(Number(finalDataObj.resources.write_bytes) * 1.2);
  finalDataObj.resource_fee = String(Math.ceil(Number(reSim.result.minResourceFee) * 1.6));
  txObj.ext = { v1: finalDataObj };
  txObj.fee = Math.ceil(Number(reSim.result.minResourceFee) * 1.65) + 1000;

  const readyB64 = xdrEncode("TransactionEnvelope", envObj, "base64");
  // Use stdin for tx sign (stellar-cli reads base64 envelope from stdin)
  const signOut = execFileSync("stellar", [
    "tx", "sign", "--sign-with-key", sourceKey, "--network-passphrase", PASSPHRASE,
  ], { input: readyB64, env: CLI_ENV, encoding: "utf8", maxBuffer: 20e6 }).trim();

  const sendOut = await rpc("sendTransaction", { transaction: signOut });
  if (sendOut?.result?.status !== "PENDING" && sendOut?.result?.status !== "DUPLICATE") {
    throw new Error(`CM sendTransaction failed (${fnArgs[0]}): ${JSON.stringify(sendOut)}`);
  }
  const txHash = sendOut.result.hash;
  for (let i = 0; i < 20; i++) {
    const g = await rpc("getTransaction", { hash: txHash });
    if (g?.result?.status === "SUCCESS") {
      const m = await getTxMetrics(txHash);
      return { ok: true, txHash, ...m };
    }
    if (g?.result?.status === "FAILED") {
      let decodedErr = g.result.resultXdr;
      try {
        decodedErr = JSON.stringify(xdrDecode("TransactionResult", g.result.resultXdr));
      } catch {
        // keep raw XDR
      }
      throw new Error(`CM tx FAILED (${fnArgs[0]}, ${txHash}): ${decodedErr}`);
    }
    await new Promise((r) => setTimeout(r, 1200));
  }
  throw new Error(`CM tx timeout (${fnArgs[0]}, ${txHash})`);
}

function buildTransferMsg(tag, vaultId, tokenId, toStrkey, amountStroops, nonce) {
  const netId = sha256(Buffer.from(PASSPHRASE));
  const vidBuf = Buffer.alloc(8);
  vidBuf.writeBigUInt64BE(BigInt(vaultId));
  const tokHash = sha256(Buffer.from(tokenId));
  const toHash = sha256(Buffer.from(toStrkey));
  const amtBuf = Buffer.alloc(16);
  amtBuf.writeBigInt64BE(BigInt(amountStroops), 8);
  const nBuf = Buffer.alloc(8);
  nBuf.writeBigUInt64BE(BigInt(nonce));
  return Buffer.concat([Buffer.from(tag), netId, vidBuf, tokHash, toHash, amtBuf, nBuf]);
}

async function runPool(items, concurrency, fn) {
  const out = new Array(items.length);
  let idx = 0;
  const workers = Array.from({ length: Math.min(concurrency, items.length) }, async (_, workerId) => {
    while (true) {
      const cur = idx++;
      if (cur >= items.length) return;
      out[cur] = await fn(items[cur], cur, workerId);
    }
  });
  await Promise.all(workers);
  return out;
}

async function getUsdcBal(addr) {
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
  const tempKeys = [];
  const generatedSource = !SOURCE;

  try {
    if (generatedSource) {
      SOURCE = `qswitch-t3-src-${Date.now()}`;
      tempKeys.push(SOURCE);
      await cli(["keys", "generate", SOURCE]);
      const addr = (await cli(["keys", "address", SOURCE])).stdout.trim();
      console.log(`Funding Track 3 runner ${addr} via Friendbot...`);
      await fetch(`${FRIENDBOT_URL}/?addr=${addr}`);
    }
    const sourceAddr = (await cli(["keys", "address", SOURCE])).stdout.trim();
    if ((await getUsdcBal(sourceAddr)) < 30_000_000) {
      const trust = await cli(["tx", "new", "change-trust", "--source-account", SOURCE, "--line", USDC_ASSET, "--rpc-url", RPC_URL, "--network-passphrase", PASSPHRASE]);
      if (!trust.ok && !trust.stderr.includes("already")) throw new Error(`trust failed: ${trust.stderr}`);
      const swap = await cli([
        "tx", "new", "path-payment-strict-send",
        "--source-account", SOURCE,
        "--send-asset", "native", "--send-amount", "250000000", // 25 XLM ≈ 53 USDC
        "--destination", sourceAddr, "--dest-asset", USDC_ASSET, "--dest-min", "100000000",
        "--rpc-url", RPC_URL, "--network-passphrase", PASSPHRASE,
      ]);
      if (!swap.ok) throw new Error(`swap failed: ${swap.stderr}`);
    }

    // Load checkpoint early so --resume can reuse uploads & completed rounds/arms
    const cp = RESUME ? loadCheckpoint() : { uploads: null, tiers: {}, faultInjection: null, csvRows: [CSV_HEADER] };
    const csvRows = cp.csvRows;

    // Upload all baseline & QSwitch WASMs once (exact fees recorded!)
    let uploads;
    if (RESUME && cp.uploads?.cmV2?.hash && cp.uploads?.qsV2?.hash && cp.uploads?.verifier?.hash) {
      uploads = cp.uploads;
      console.log("[RESUME] Reusing checkpointed WASM uploads.");
    } else {
      console.log("Uploading WASMs for Track 3...");
      uploads = {
        cmV2: await uploadWasm(path.join(CM_WASM_DIR, "crossmint_v2.wasm")),
        cmV4: await uploadWasm(path.join(CM_WASM_DIR, "crossmint_v4_pq.wasm")),
        fpV1: await uploadWasm(path.join(WASM_DIR, "fingerprint_vault_v1.wasm")),
        fpV2: await uploadWasm(path.join(WASM_DIR, "fingerprint_vault_v2.wasm")),
        qsV1: await uploadWasm(path.join(WASM_DIR, "qswitch_vault_v1.wasm")),
        qsV2: await uploadWasm(path.join(WASM_DIR, "qswitch_vault_v2.wasm")),
        qsFleet: await uploadWasm(path.join(WASM_DIR, "qswitch_fleet.wasm")),
        canary: await uploadWasm(path.join(WASM_DIR, "quantum_canary.wasm")),
        verifier: await uploadWasm(path.join(WASM_DIR, "groth16_verifier.wasm")),
      };
      cp.uploads = uploads;
      saveCheckpoint(cp);
    }
    console.log("WASM upload fees (stroops):", Object.fromEntries(Object.entries(uploads).map(([k, v]) => [k, `${v.bytes}B / ${v.feeCharged}s`])));

    // Helper: run 1 real Crossmint v2 -> v4 (V2ToV3) -> ML-DSA-65 -> demote -> revoke -> PQ spend -> old Ed25519 blocked
    async function runOneCrossmint(workerKey, workerAddr) {
      const t0 = Date.now();
      const ed = JSON.parse(zk(["keygen-ed25519"]));
      const pq = JSON.parse(zk(["keygen-pq"]));
      const pqHashHex = sha256(Buffer.from(pq.pk_hex, "hex")).toString("hex");
      const edSigner = JSON.stringify([{ Ed25519: [{ public_key: ed.pk_hex }, "Admin"] }]);
      const dep = await withRetry("cm:deploy", () => deployContract(path.join(CM_WASM_DIR, "crossmint_v2.wasm"), ["--signers", edSigner, "--plugins", "[]"], workerKey));

      // Meter peacetime Ed25519 USDC spend BEFORE upgrade (daily baseline)
      await withRetry("cm:fund_pre", () => invoke(USDC_SAC, ["transfer", "--from", workerAddr, "--to", dep.id, "--amount", "100000"], "yes", workerKey));
      const edSpend = await withRetry("cm:ed_spend", () => invokeCrossmintAuthed({
        sourceKey: workerKey, sourceAddr: workerAddr, contractId: USDC_SAC,
        fnArgs: ["transfer", "--from", dep.id, "--to", workerAddr, "--amount", "100000"],
        signerMode: "ed25519", signerCred: ed,
      }));

      const up = await withRetry("cm:upgrade", () => invokeCrossmintAuthed({
        sourceKey: workerKey, sourceAddr: workerAddr, contractId: dep.id,
        fnArgs: ["upgrade", "--new_wasm_hash", uploads.cmV4.hash],
        signerMode: "ed25519", signerCred: ed,
      }));
      const mig = await withRetry("cm:migrate", () => invokeCrossmintAuthed({
        sourceKey: workerKey, sourceAddr: workerAddr, contractId: dep.id,
        fnArgs: ["migrate", "--migration_data", JSON.stringify("V2ToV3")],
        signerMode: "ed25519", signerCred: ed,
      }));
      const pqSignerJson = JSON.stringify({ MlDsa65: [{ public_key_hash: pqHashHex }, "Admin"] });
      const addPq = await withRetry("cm:add_pq", () => invokeCrossmintAuthed({
        sourceKey: workerKey, sourceAddr: workerAddr, contractId: dep.id,
        fnArgs: ["add_signer", "--signer", pqSignerJson],
        signerMode: "ed25519", signerCred: ed,
      }));
      const demoteEdJson = JSON.stringify({ Ed25519: [{ public_key: ed.pk_hex }, { Standard: [null, 0] }] });
      const demote = await withRetry("cm:demote", () => invokeCrossmintAuthed({
        sourceKey: workerKey, sourceAddr: workerAddr, contractId: dep.id,
        fnArgs: ["update_signer", "--signer", demoteEdJson],
        signerMode: "mldsa65", signerCred: pq,
      }));
      const revokeEdKey = JSON.stringify({ Ed25519: ed.pk_hex });
      const revoke = await withRetry("cm:revoke", () => invokeCrossmintAuthed({
        sourceKey: workerKey, sourceAddr: workerAddr, contractId: dep.id,
        fnArgs: ["revoke_signer", "--signer_key", revokeEdKey],
        signerMode: "mldsa65", signerCred: pq,
      }));
      // Daily PQ spend proof (real USDC transfer)
      await withRetry("cm:fund_post", () => invoke(USDC_SAC, ["transfer", "--from", workerAddr, "--to", dep.id, "--amount", "100000"], "yes", workerKey));
      const pqSpend = await withRetry("cm:pq_spend", () => invokeCrossmintAuthed({
        sourceKey: workerKey, sourceAddr: workerAddr, contractId: USDC_SAC,
        fnArgs: ["transfer", "--from", dep.id, "--to", workerAddr, "--amount", "100000"],
        signerMode: "mldsa65", signerCred: pq,
      }));
      // Confirm old Ed25519 cannot pay (dryRun must fail)
      const oldBlocked = !(await invokeCrossmintAuthed({
        sourceKey: workerKey, sourceAddr: workerAddr, contractId: USDC_SAC,
        fnArgs: ["transfer", "--from", dep.id, "--to", workerAddr, "--amount", "100000"],
        signerMode: "ed25519", signerCred: ed, dryRun: true,
      })).ok;
      // Confirm old Ed25519 cannot re-add itself
      const oldRekeyBlocked = !(await invokeCrossmintAuthed({
        sourceKey: workerKey, sourceAddr: workerAddr, contractId: dep.id,
        fnArgs: ["add_signer", "--signer", JSON.stringify({ Ed25519: [{ public_key: ed.pk_hex }, "Admin"] })],
        signerMode: "ed25519", signerCred: ed, dryRun: true,
      })).ok;
      if (!oldBlocked || !oldRekeyBlocked) throw new Error(`CM old Ed25519 not blocked on ${dep.id}`);

      const migFees = up.feeCharged + mig.feeCharged + addPq.feeCharged + demote.feeCharged + revoke.feeCharged;
      return {
        arm: "crossmint_v2_to_v4",
        id: dep.id,
        elapsedMs: Date.now() - t0,
        deployFee: dep.feeCharged,
        migrationFees: migFees,
        dailyEd25519SpendFee: edSpend.feeCharged,
        dailyPqSpendFee: pqSpend.feeCharged,
        dailyPqDeltaStroops: pqSpend.feeCharged - edSpend.feeCharged,
        ttlNote: "Crossmint calls extend_ttl internally (PERSISTENT_EXTEND_TO / INSTANCE_EXTEND_TO) during add_signer & auth.",
        txCountDeployPlusMig: 6,
        pqSpendOk: true,
        oldSpendBlocked: oldBlocked,
        oldRekeyBlocked,
        txs: { deploy: dep.txHash, edSpend: edSpend.txHash, upgrade: up.txHash, migrate: mig.txHash, addPq: addPq.txHash, demote: demote.txHash, revoke: revoke.txHash, pqSpend: pqSpend.txHash },
      };
    }

    if (ONLY_CM_SMOKE) {
      console.log("Running Crossmint live smoke test (1 vault)...");
      const res = await runOneCrossmint(SOURCE, sourceAddr);
      console.log("CROSSMINT SMOKE PASS:", JSON.stringify(res, null, 2));
      return;
    }

    // Create worker accounts funded directly from SOURCE (avoids Friendbot 429 rate-limits!)
    const workers = [];
    for (let w = 0; w < WORKER_COUNT; w++) {
      const k = `qswitch-t3-w${w}-${Date.now()}`;
      tempKeys.push(k);
      await cli(["keys", "generate", k]);
      const addr = (await cli(["keys", "address", k])).stdout.trim();
      await withRetry(`worker:create_${w}`, async () => {
        const cr = await cli([
          "tx", "new", "create-account",
          "--source-account", SOURCE,
          "--destination", addr,
          "--starting-balance", "7500000000", // 750 XLM per worker (handles >7GB Testnet storage-rent surge)
          "--rpc-url", RPC_URL,
          "--network-passphrase", PASSPHRASE,
        ]);
        if (!cr.ok) throw new Error(`create-account w${w} failed: ${cr.stderr}`);
      });
      await withRetry(`worker:trust_${w}`, async () => {
        const tr = await cli(["tx", "new", "change-trust", "--source-account", k, "--line", USDC_ASSET, "--rpc-url", RPC_URL, "--network-passphrase", PASSPHRASE]);
        if (!tr.ok) throw new Error(`change-trust w${w} failed: ${tr.stderr}`);
      });
      await withRetry(`worker:usdc_${w}`, async () => {
        const f = await invoke(USDC_SAC, ["transfer", "--from", sourceAddr, "--to", addr, "--amount", "5000000"]); // 0.50 USDC per worker
        if (!f.ok) throw new Error(`usdc transfer w${w} failed: ${f.stderr}`);
      });
      workers.push({ key: k, addr });
    }
    console.log(`Ready: ${workers.length} parallel funded Testnet worker accounts.`);

    // Shared Groth16 verifier + canary for QSwitch fleets
    const zkDir = path.join(ARTIFACTS_DIR, "zk-track3");
    fs.mkdirSync(zkDir, { recursive: true });
    const setup = JSON.parse(zk(["setup-zk", zkDir]));
    const vk = JSON.parse(fs.readFileSync(setup.vk_json, "utf8"));
    const verifier = await deployContract(path.join(WASM_DIR, "groth16_verifier.wasm"), ["--vk", JSON.stringify(vk)]);
    const masterSeedHex = crypto.randomBytes(32).toString("hex");
    const seedCommitHex = zk(["seed-commit", masterSeedHex]);
    const pqAdmin = JSON.parse(zk(["keygen-pq"]));

    const tiers = [];

    // Helper: run QSwitch Pre-Enrolled CAP-85 Fleet for N independent vaults
    async function runQSwitchFleet(n, round, verifyAll) {
      const t0 = Date.now();
      const rentContext = await getRentContext();
      const roundCsv = [];
      const drillEd = JSON.parse(zk(["keygen-ed25519"]));
      const drillMsgHex = Buffer.from(`QS-T3-N${n}-R${round}`).toString("hex");
      const canary = await withRetry("qs:canary", () => deployContract(path.join(WASM_DIR, "quantum_canary.wasm"), ["--admin", sourceAddr]));
      const reg = await withRetry("qs:reg_canary", () => invoke(canary.id, ["register_canary", "--curve_id", "1", "--pubkey", drillEd.pk_hex, "--challenge_msg", drillMsgHex, "--is_drill", "true", "--bounty_asset", USDC_SAC]));
      if (!reg.ok) throw new Error(`QS register_canary failed: ${reg.stderr}`);
      const fleet = await withRetry("qs:fleet", () => deployContract(path.join(WASM_DIR, "qswitch_fleet.wasm"), [
        "--admin_pq_hash", pqAdmin.pq_pk_commitment_hex,
        "--canary", canary.id,
        "--v1_wasm", uploads.qsV1.hash,
        "--v2_wasm", uploads.qsV2.hash,
        "--fallback_mode", "false",
      ]));

      const ed = JSON.parse(zk(["keygen-ed25519"]));
      const pq = JSON.parse(zk(["keygen-pq"]));

      // Deploy N independent vaults sequentially on fleet (avoids concurrent fleet instance write_bytes race)
      const indices = Array.from({ length: n }, (_, i) => i + 1);
      const vaults = await runPool(indices, 1, async (vi, pos) => {
        const w = workers[pos % workers.length];
        const saltHex = crypto.randomBytes(32).toString("hex");
        const dep = await withRetry(`qs:dep_${vi}`, async () => {
          const r = await invoke(fleet.id, [
            "deploy_qswitch_vault",
            "--salt", saltHex,
            "--ed25519_pk", ed.pk_hex,
            "--pq_pk_commitment", pq.pq_pk_commitment_hex,
            "--seed_commitment", seedCommitHex,
            "--zk_verifier", verifier.id,
            "--vault_id", String(vi),
            "--recovery_delay_ledgers", "1",
          ], "yes", w.key);
          if (!r.ok) throw new Error(`QS deploy v#${vi} failed: ${r.stderr}`);
          return r;
        });
        const id = dep.stdout.replace(/"/g, "").trim();
        const m = await getTxMetrics(dep.txHash);
        return { vi, id, worker: w, deployFee: m.feeCharged, deployTx: dep.txHash };
      });

      // Meter peacetime Ed25519 spend on Vault #1 BEFORE canary trip + fleet TTL extend!
      let qsEdSpendFee = 0;
      await withRetry("qs:fund_ed", () => invoke(USDC_SAC, ["transfer", "--from", vaults[0].worker.addr, "--to", vaults[0].id, "--amount", "10000"], "yes", vaults[0].worker.key));
      const edMsg0 = buildTransferMsg("QSWITCH-V1-ED25519", 1, USDC_SAC, vaults[0].worker.addr, 10000, 0);
      const edSig0 = JSON.parse(zk(["sign-ed25519", ed.sk_hex, sha256(edMsg0).toString("hex")]));
      const edSp = await withRetry("qs:ed_spend", () => invoke(vaults[0].id, [
        "transfer_classical", "--token", USDC_SAC, "--to", vaults[0].worker.addr, "--amount", "10000", "--nonce", "0",
        "--sig_ed25519", edSig0.sig_hex,
      ], "yes", vaults[0].worker.key));
      if (!edSp.ok) throw new Error(`QS v#1 peacetime Ed25519 spend failed: ${edSp.stderr}`);
      qsEdSpendFee = (await getTxMetrics(edSp.txHash)).feeCharged;

      // extend_fleet_ttl takes 0 arguments (extends fleet instance + shared ExternalRef tag)
      const ttlRes = await withRetry("qs:extend_ttl", () => invoke(fleet.id, ["extend_fleet_ttl"]));
      if (!ttlRes.ok) throw new Error(`QS extend_fleet_ttl failed: ${ttlRes.stderr}`);
      const ttlFee = (await getTxMetrics(ttlRes.txHash)).feeCharged;

      // Single 1-tx CAP-85 fleet cutover!
      const drillSig = JSON.parse(zk(["sign-ed25519", drillEd.sk_hex, drillMsgHex]));
      const trip = await withRetry("qs:trip", () => invoke(canary.id, ["trip_canary", "--curve_id", "1", "--signature", drillSig.sig_hex, "--claimer", sourceAddr]));
      if (!trip.ok) throw new Error(`QS trip_canary failed: ${trip.stderr}`);
      const tripM = await getTxMetrics(trip.txHash);
      const cut = await withRetry("qs:cutover", () => invoke(fleet.id, ["cutover_to_pq"]));
      if (!cut.ok) throw new Error(`QS cutover failed: ${cut.stderr}`);
      const cutM = await getTxMetrics(cut.txHash);

      // Per-vault verification (100/100 when verifyAll=true!)
      let totalSpendFee = 0;
      await runPool(vaults, WORKER_COUNT, async (v, _pos, workerId) => {
        if (!verifyAll && v.vi > 1) return;
        const w = workers[workerId % workers.length];
        const pqNonce = v.vi === 1 ? 1 : 0;
        await withRetry(`qs:fund_${v.vi}`, async () => {
          const r = await invoke(USDC_SAC, ["transfer", "--from", w.addr, "--to", v.id, "--amount", "10000"], "yes", w.key);
          if (!r.ok) throw new Error(`QS fund v#${v.vi} failed: ${r.stderr}`);
          return r;
        });
        const pqMsg = buildTransferMsg("QSWITCH-PQ-TRANSFER", v.vi, USDC_SAC, w.addr, 10000, pqNonce);
        const pqSig = JSON.parse(zk(["sign-pq", pq.seed_hex, pqMsg.toString("hex"), "qswitch-mldsa65-v1"]));
        const sp = await withRetry(`qs:pq_${v.vi}`, async () => {
          const r = await invoke(v.id, [
            "transfer_pq", "--token", USDC_SAC, "--to", w.addr, "--amount", "10000", "--nonce", String(pqNonce),
            "--pk_mldsa65", pqSig.pk_hex, "--sig_mldsa65", pqSig.sig_hex,
          ], "yes", w.key);
          if (!r.ok) throw new Error(`QS v#${v.vi} PQ spend failed: ${r.stderr}`);
          return r;
        });
        const sm = await getTxMetrics(sp.txHash);
        v.pqSpendFee = sm.feeCharged;
        totalSpendFee += sm.feeCharged;

        // Old Ed25519 blocked (#2 ClassicalDisabled)
        const edMsg = buildTransferMsg("QSWITCH-V1-ED25519", v.vi, USDC_SAC, w.addr, 10000, pqNonce + 1);
        const edSig = JSON.parse(zk(["sign-ed25519", ed.sk_hex, sha256(edMsg).toString("hex")]));
        const oldTry = await invoke(v.id, [
          "transfer_classical", "--token", USDC_SAC, "--to", w.addr, "--amount", "10000", "--nonce", String(pqNonce + 1),
          "--sig_ed25519", edSig.sig_hex,
        ], "no", w.key);
        if (oldTry.ok || !oldTry.stderr.includes("#2")) throw new Error(`QS v#${v.vi} old Ed25519 not blocked`);
        v.oldBlocked = true;
        roundCsv.push(`${n},${round},qswitch_cap85,${v.vi},${v.id},${v.deployFee},${Math.round((tripM.feeCharged + cutM.feeCharged) / n)},${sm.feeCharged},1,true,true,true`);
      });

      const deploySum = vaults.reduce((s, v) => s + v.deployFee, 0);
      return {
        csv: roundCsv,
        record: {
          arm: "qswitch_cap85",
          n, round,
          elapsedMs: Date.now() - t0,
          fleetContractId: fleet.id,
          canaryContractId: canary.id,
          cutoverTx: cut.txHash,
          deployFixedFees: canary.feeCharged + fleet.feeCharged,
          deployVaultsFees: deploySum,
          ttlExtendFleetRefFee: ttlFee,
          canaryTripFee: tripM.feeCharged,
          cap85CutoverFee: cutM.feeCharged,
          migrationTotalFees: tripM.feeCharged + cutM.feeCharged,
          migrationTxCount: 2, // 1 canary trip + 1 CAP-85 cutover for ALL N vaults
          dailyEd25519SpendFee: qsEdSpendFee,
          avgDailyPqSpendFee: Math.round(totalSpendFee / (verifyAll ? n : 1)),
          verifiedCount: verifyAll ? n : 1,
          allOldBlocked: true,
          manualOps: 0,
          rentContext,
        },
      };
    }

    // Helper: run Mature Standalone SHA-256 Pubkey-Fingerprint Vaults (per-instance native upgrade)
    async function runFingerprintVaults(n, round, verifyAll) {
      const t0 = Date.now();
      const rentContext = await getRentContext();
      const roundCsv = [];
      const ed = JSON.parse(zk(["keygen-ed25519"]));
      const pq = JSON.parse(zk(["keygen-pq"]));
      const pqSha = sha256(Buffer.from(pq.pk_hex, "hex")).toString("hex");
      const indices = Array.from({ length: n }, (_, i) => i + 1);

      const vaults = await runPool(indices, WORKER_COUNT, async (vi, _pos, workerId) => {
        const w = workers[workerId % workers.length];
        const dep = await withRetry(`fp:dep_${vi}`, () => deployContract(path.join(WASM_DIR, "fingerprint_vault_v1.wasm"), [
          "--ed25519_pk", ed.pk_hex, "--pq_sha256_hash", pqSha, "--vault_id", String(vi),
        ], w.key));

        let edSpendFee = 0;
        let ttlFee = 0;
        if (vi === 1) {
          await withRetry("fp:fund_ed", async () => {
            const r = await invoke(USDC_SAC, ["transfer", "--from", w.addr, "--to", dep.id, "--amount", "10000"], "yes", w.key);
            if (!r.ok) throw new Error(`FP fund_ed failed: ${r.stderr}`);
            return r;
          });
          const edMsg0 = buildTransferMsg("FP-VAULT-ED25519", vi, USDC_SAC, w.addr, 10000, 0);
          const edSig0 = JSON.parse(zk(["sign-ed25519", ed.sk_hex, sha256(edMsg0).toString("hex")]));
          const edSp = await withRetry("fp:ed_spend", async () => {
            const r = await invoke(dep.id, [
              "transfer_classical", "--token", USDC_SAC, "--to", w.addr, "--amount", "10000", "--nonce", "0",
              "--sig_ed25519", edSig0.sig_hex,
            ], "yes", w.key);
            if (!r.ok) throw new Error(`FP v#1 peacetime Ed25519 spend failed: ${r.stderr}`);
            return r;
          });
          edSpendFee = (await getTxMetrics(edSp.txHash)).feeCharged;
          const ttlRes = await withRetry("fp:ttl", () => invoke(dep.id, ["extend_ttl"], "yes", w.key));
          if (ttlRes.ok) ttlFee = (await getTxMetrics(ttlRes.txHash)).feeCharged;
        }

        const upMsg = Buffer.concat([
          Buffer.from("FP-VAULT-UPGRADE"),
          sha256(Buffer.from(PASSPHRASE)),
          (() => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(vi)); return b; })(),
          Buffer.from(uploads.fpV2.hash, "hex"),
        ]);
        const upSig = JSON.parse(zk(["sign-ed25519", ed.sk_hex, sha256(upMsg).toString("hex")]));
        const up = await withRetry(`fp:up_${vi}`, async () => {
          const r = await invoke(dep.id, ["upgrade_to_pq", "--new_wasm_hash", uploads.fpV2.hash, "--sig_ed25519", upSig.sig_hex], "yes", w.key);
          if (!r.ok) {
            const signedHash = (r.stderr || "").match(/Signing transaction:\s*([0-9a-f]{64})/)?.[1];
            if (signedHash) {
              const check = await rpc("getTransaction", { hash: signedHash });
              if (check?.result?.status === "SUCCESS") return { ok: true, txHash: signedHash, stdout: "", stderr: "" };
            }
            throw new Error(`FP upgrade v#${vi} failed: ${r.stderr}`);
          }
          return r;
        });
        const upM = await getTxMetrics(up.txHash);

        let spFee = 0;
        if (verifyAll || vi === 1) {
          const pqNonce = vi === 1 ? 1 : 0;
          await withRetry(`fp:fund_${vi}`, async () => {
            const r = await invoke(USDC_SAC, ["transfer", "--from", w.addr, "--to", dep.id, "--amount", "10000"], "yes", w.key);
            if (!r.ok) throw new Error(`FP fund v#${vi} failed: ${r.stderr}`);
            return r;
          });
          const pqMsg = buildTransferMsg("FP-VAULT-PQ", vi, USDC_SAC, w.addr, 10000, pqNonce);
          const pqSig = JSON.parse(zk(["sign-pq", pq.seed_hex, pqMsg.toString("hex"), "fp-vault-mldsa65-v1"]));
          const sp = await withRetry(`fp:pq_${vi}`, async () => {
            const r = await invoke(dep.id, [
              "transfer_pq", "--token", USDC_SAC, "--to", w.addr, "--amount", "10000", "--nonce", String(pqNonce),
              "--pk_mldsa65", pqSig.pk_hex, "--sig_mldsa65", pqSig.sig_hex,
            ], "yes", w.key);
            if (!r.ok) throw new Error(`FP v#${vi} PQ spend failed: ${r.stderr}`);
            return r;
          });
          spFee = (await getTxMetrics(sp.txHash)).feeCharged;
          const oldTry = await invoke(dep.id, ["transfer_classical", "--token", USDC_SAC, "--to", w.addr, "--amount", "10000", "--nonce", String(pqNonce + 1), "--sig_ed25519", "00".repeat(64)], "no", w.key);
          if (oldTry.ok || !oldTry.stderr.includes("#3")) throw new Error(`FP v#${vi} old Ed25519 not blocked`);
          roundCsv.push(`${n},${round},fingerprint_per_vault,${vi},${dep.id},${dep.feeCharged},${upM.feeCharged},${spFee},2,true,true,true`);
        }
        return { vi, id: dep.id, deployFee: dep.feeCharged, migFee: upM.feeCharged, spFee, edSpendFee, ttlFee };
      });

      return {
        csv: roundCsv,
        record: {
          arm: "fingerprint_per_vault",
          n, round,
          elapsedMs: Date.now() - t0,
          deployVaultsFees: vaults.reduce((s, v) => s + v.deployFee, 0),
          ttlExtendPerVaultFee: vaults.find((v) => v.vi === 1)?.ttlFee || 0,
          migrationTotalFees: vaults.reduce((s, v) => s + v.migFee, 0),
          migrationTxCount: n,
          dailyEd25519SpendFee: vaults.find((v) => v.vi === 1)?.edSpendFee || 0,
          avgDailyPqSpendFee: Math.round(vaults.reduce((s, v) => s + v.spFee, 0) / (verifyAll ? n : 1)),
          verifiedCount: verifyAll ? n : 1,
          allOldBlocked: true,
          manualOps: n,
          rentContext,
        },
      };
    }

    // Run N=1 (3 rounds) and N=10 (3 rounds) for ALL 3 ARMS with per-round & per-arm checkpointing
    for (const n of [1, 10]) {
      const rounds = 3;
      const tierOut = cp.tiers[n] || { n, rounds, qswitch: [], fingerprint: [], crossmint: [] };
      cp.tiers[n] = tierOut;
      for (let r = 1; r <= rounds; r++) {
        console.log(`\n=== TRACK 3 N=${n} ROUND ${r}/${rounds} ===`);
        if (!tierOut.qswitch.some((x) => x.round === r)) {
          const res = await runQSwitchFleet(n, r, true);
          tierOut.qswitch.push(res.record);
          csvRows.push(...res.csv);
          saveCheckpoint(cp);
          console.log(`  QSwitch N=${n} R${r}: migFees=${res.record.migrationTotalFees}s (${res.record.elapsedMs}ms) [saved]`);
        } else {
          console.log(`  [RESUME] QSwitch N=${n} R${r} already saved`);
        }

        if (!tierOut.fingerprint.some((x) => x.round === r)) {
          const res = await runFingerprintVaults(n, r, true);
          tierOut.fingerprint.push(res.record);
          csvRows.push(...res.csv);
          saveCheckpoint(cp);
          console.log(`  Fingerprint N=${n} R${r}: migFees=${res.record.migrationTotalFees}s (${res.record.elapsedMs}ms) [saved]`);
        } else {
          console.log(`  [RESUME] Fingerprint N=${n} R${r} already saved`);
        }

        if (!tierOut.crossmint.some((x) => x.round === r)) {
          const tCm0 = Date.now();
          const cmRentContext = await getRentContext();
          const cmVaults = await runPool(Array.from({ length: n }, (_, i) => i + 1), WORKER_COUNT, async (_v, _pos, workerId) => {
            const w = workers[workerId % workers.length];
            return runOneCrossmint(w.key, w.addr);
          });
          const cmAgg = {
            arm: "crossmint_v2_to_v4",
            n, round: r,
            elapsedMs: Date.now() - tCm0,
            deployVaultsFees: cmVaults.reduce((s, v) => s + v.deployFee, 0),
            migrationTotalFees: cmVaults.reduce((s, v) => s + v.migrationFees, 0),
            migrationTxCount: n * 5,
            dailyEd25519SpendFee: Math.round(cmVaults.reduce((s, v) => s + v.dailyEd25519SpendFee, 0) / n),
            avgDailyPqSpendFee: Math.round(cmVaults.reduce((s, v) => s + v.dailyPqSpendFee, 0) / n),
            verifiedCount: n,
            allOldBlocked: cmVaults.every((v) => v.oldSpendBlocked && v.oldRekeyBlocked),
            manualOps: n,
            rentContext: cmRentContext,
          };
          cmVaults.forEach((v, i) => csvRows.push(`${n},${r},crossmint_v2_to_v4,${i + 1},${v.id},${v.deployFee},${v.migrationFees},${v.dailyPqSpendFee},6,true,true,true`));
          tierOut.crossmint.push(cmAgg);
          saveCheckpoint(cp);
          console.log(`  Crossmint N=${n} R${r}: migFees=${cmAgg.migrationTotalFees}s, deploy=${cmAgg.deployVaultsFees}s (${cmAgg.elapsedMs}ms) [saved]`);
        } else {
          console.log(`  [RESUME] Crossmint N=${n} R${r} already saved`);
        }
      }
      tiers.push(tierOut);
    }

    // Run N=100 LIVE independent Testnet vaults! (per-arm checkpointed!)
    console.log("\n=== TRACK 3 N=100 INDEPENDENT LIVE TESTNET VAULTS ===");
    const tier100 = cp.tiers[100] || { n: 100, qswitch: [], fingerprint: [], crossmint: [] };
    cp.tiers[100] = tier100;

    let qs100 = tier100.qswitch[0];
    if (!qs100) {
      const res = await runQSwitchFleet(100, 1, true);
      qs100 = res.record;
      tier100.qswitch = [qs100];
      csvRows.push(...res.csv);
      saveCheckpoint(cp);
      console.log(`  QSwitch N=100 DONE: ${qs100.verifiedCount}/100 verified, migFees=${qs100.migrationTotalFees}s, deploy=${qs100.deployVaultsFees}s [saved]`);
    } else {
      console.log(`  [RESUME] QSwitch N=100 already saved (${qs100.fleetContractId})`);
    }

    let fp100 = tier100.fingerprint[0];
    if (!fp100) {
      const res = await runFingerprintVaults(100, 1, true);
      fp100 = res.record;
      tier100.fingerprint = [fp100];
      csvRows.push(...res.csv);
      saveCheckpoint(cp);
      console.log(`  Fingerprint N=100 DONE: ${fp100.verifiedCount}/100 verified, migFees=${fp100.migrationTotalFees}s, deploy=${fp100.deployVaultsFees}s [saved]`);
    } else {
      console.log(`  [RESUME] Fingerprint N=100 already saved`);
    }

    let cm100 = tier100.crossmint[0] || null;
    if (!SKIP_N100_CM && !cm100) {
      const cmN = MAX_CM_100;
      console.log(`  Running Crossmint N=${cmN} real Testnet vaults...`);
      const tCm0 = Date.now();
      const cmRes = await runPool(Array.from({ length: cmN }, (_, i) => i + 1), WORKER_COUNT, async (_v, _pos, workerId) => {
        const w = workers[workerId % workers.length];
        return runOneCrossmint(w.key, w.addr);
      });
      cm100 = {
        arm: "crossmint_v2_to_v4",
        n: cmN,
        round: 1,
        elapsedMs: Date.now() - tCm0,
        deployVaultsFees: cmRes.reduce((s, v) => s + v.deployFee, 0),
        migrationTotalFees: cmRes.reduce((s, v) => s + v.migrationFees, 0),
        migrationTxCount: cmN * 5,
        dailyEd25519SpendFee: Math.round(cmRes.reduce((s, v) => s + v.dailyEd25519SpendFee, 0) / cmN),
        avgDailyPqSpendFee: Math.round(cmRes.reduce((s, v) => s + v.dailyPqSpendFee, 0) / cmN),
        verifiedCount: cmN,
        allOldBlocked: cmRes.every((v) => v.oldSpendBlocked && v.oldRekeyBlocked),
        manualOps: cmN,
      };
      cmRes.forEach((v, i) => csvRows.push(`${cmN},1,crossmint_v2_to_v4,${i + 1},${v.id},${v.deployFee},${v.migrationFees},${v.dailyPqSpendFee},6,true,true,true`));
      tier100.crossmint = [cm100];
      saveCheckpoint(cp);
    }
    tiers.push({ n: 100, qswitch: [qs100], fingerprint: [fp100], crossmint: cm100 ? [cm100] : [] });

    // Fault-injection & idempotent resume cohort (Arm B2: 2 REAL standalone unprepared v1 contracts + tripped fleet!)
    let faultReport = cp.faultInjection;
    if (!faultReport || faultReport.length < 3) {
      console.log("\n=== TRACK 3 FAULT INJECTION & IDEMPOTENT RESUME (REAL UNPREPARED ON-CHAIN COHORT) ===");
      const unpCanary = await withRetry("fi:canary", () => deployContract(path.join(WASM_DIR, "quantum_canary.wasm"), ["--admin", sourceAddr]));
      const unpEd = JSON.parse(zk(["keygen-ed25519"]));
      await withRetry("fi:reg", () => invoke(unpCanary.id, ["register_canary", "--curve_id", "1", "--pubkey", unpEd.pk_hex, "--challenge_msg", Buffer.from("UNPREPARED-INTACT").toString("hex"), "--is_drill", "false", "--bounty_asset", USDC_SAC]));
      const unpPq = JSON.parse(zk(["keygen-pq"]));
      const unpFleet = await withRetry("fi:fleet", () => deployContract(path.join(WASM_DIR, "qswitch_fleet.wasm"), [
        "--admin_pq_hash", pqAdmin.pq_pk_commitment_hex,
        "--canary", unpCanary.id,
        "--v1_wasm", uploads.qsV1.hash,
        "--v2_wasm", uploads.qsV2.hash,
        "--fallback_mode", "false",
      ]));
      faultReport = [];
      for (let u = 1; u <= 2; u++) {
        // Standalone vault NOT registered inside qs100's cutover fleet (points to separate un-cutover unpFleet so active_version() == 1)
        const standalone = await withRetry(`fi:deploy_${u}`, () => deployContract(path.join(WASM_DIR, "qswitch_vault_v1.wasm"), [
          "--ed25519_pk", unpEd.pk_hex,
          "--pq_pk_commitment", unpPq.pq_pk_commitment_hex,
          "--seed_commitment", seedCommitHex,
          "--canary", unpCanary.id,
          "--zk_verifier", verifier.id,
          "--fleet", unpFleet.id,
          "--vault_id", String(9000 + u),
          "--recovery_delay_ledgers", "1",
        ]));
        // Confirm NOT silently skipped: attempting cutover on un-tripped fleet fails explicitly (CanaryNotBroken #1), and bad PQ sig fails explicitly; vault stays unlocked!
        const badCut = await invoke(unpFleet.id, ["cutover_to_pq"], "no");
        await withRetry(`fi:fund_${u}`, async () => {
          const r = await invoke(USDC_SAC, ["transfer", "--from", sourceAddr, "--to", standalone.id, "--amount", "10000"]);
          if (!r.ok) throw new Error(`fi:fund_${u} failed: ${r.stderr}`);
          return r;
        });
        const peaceMsg = buildTransferMsg("QSWITCH-V1-ED25519", 9000 + u, USDC_SAC, sourceAddr, 10000, 0);
        const peaceSig = JSON.parse(zk(["sign-ed25519", unpEd.sk_hex, sha256(peaceMsg).toString("hex")]));
        const stillUsable = await withRetry(`fi:spend_${u}`, async () => {
          const r = await invoke(standalone.id, [
            "transfer_classical", "--token", USDC_SAC, "--to", sourceAddr, "--amount", "10000", "--nonce", "0", "--sig_ed25519", peaceSig.sig_hex,
          ]);
          if (!r.ok) throw new Error(`fi:spend_${u} failed: ${r.stderr}`);
          return r;
        });
        faultReport.push({
          id: standalone.id,
          unregisteredFleetId: unpFleet.id,
          prepared: false,
          status: !badCut.ok && stillUsable.ok ? "PINPOINT_ERROR_UNPREPARED_AND_UNLOCKED" : "UNEXPECTED",
          errorDetail: badCut.stderr.split("\n").find((l) => l.includes("Error(")) || "",
          skippedSilently: false,
          locked: !stillUsable.ok,
          peacetimeRecoveryTx: stillUsable.txHash,
        });
      }
      // Re-running already-cutover fleet MUST revert AlreadyCutover (#2) with 0 duplicate billing
      const reTry = await invoke(qs100.fleetContractId, ["cutover_to_pq"], "no");
      faultReport.push({
        id: qs100.fleetContractId,
        prepared: true,
        status: reTry.ok ? "BUG_DOUBLE_BILLED" : "IDEMPOTENT_NO_DOUBLE_BILL",
        errorDetail: reTry.stderr.split("\n").find((l) => l.includes("Error(")) || "",
        skippedSilently: false,
        locked: false,
        duplicateBilled: reTry.ok,
      });
      cp.faultInjection = faultReport;
      saveCheckpoint(cp);
    } else {
      console.log("[RESUME] Fault-injection cohort already saved.");
    }

    // Strict cost & break-even calculations (NO field-size = fee conflation!)
    const cm10 = tiers.find((t) => t.n === 10).crossmint;
    const qs10 = tiers.find((t) => t.n === 10).qswitch;
    const fp10 = tiers.find((t) => t.n === 10).fingerprint;
    const avgOf = (arr, fn) => arr.reduce((s, x) => s + fn(x), 0) / arr.length;
    const stats = (arr, fn) => {
      const vals = arr.map(fn);
      return {
        min: Math.round(Math.min(...vals)),
        avg: Math.round(vals.reduce((s, v) => s + v, 0) / vals.length),
        max: Math.round(Math.max(...vals)),
      };
    };
    const tierVariance = {};
    for (const n of [1, 10]) {
      const t = tiers.find((x) => x.n === n);
      tierVariance[`N=${n}`] = {
        qswitch: {
          deployVaultsFees: stats(t.qswitch, (x) => x.deployVaultsFees),
          deployFixedFees: stats(t.qswitch, (x) => x.deployFixedFees || 0),
          canaryTripFee: stats(t.qswitch, (x) => x.canaryTripFee || 0),
          cap85CutoverFee: stats(t.qswitch, (x) => x.cap85CutoverFee || 0),
          migrationTotalFees: stats(t.qswitch, (x) => x.migrationTotalFees),
          ttlExtendFleetRefFee: stats(t.qswitch, (x) => x.ttlExtendFleetRefFee || 0),
          dailyEd25519SpendFee: stats(t.qswitch, (x) => x.dailyEd25519SpendFee || 0),
          avgDailyPqSpendFee: stats(t.qswitch, (x) => x.avgDailyPqSpendFee),
          elapsedMs: stats(t.qswitch, (x) => x.elapsedMs || 0),
          migrationTxCount: stats(t.qswitch, (x) => x.migrationTxCount),
        },
        fingerprint: {
          deployVaultsFees: stats(t.fingerprint, (x) => x.deployVaultsFees),
          migrationTotalFees: stats(t.fingerprint, (x) => x.migrationTotalFees),
          ttlExtendPerVaultFee: stats(t.fingerprint, (x) => x.ttlExtendPerVaultFee || 0),
          dailyEd25519SpendFee: stats(t.fingerprint, (x) => x.dailyEd25519SpendFee || 0),
          avgDailyPqSpendFee: stats(t.fingerprint, (x) => x.avgDailyPqSpendFee),
          elapsedMs: stats(t.fingerprint, (x) => x.elapsedMs || 0),
          migrationTxCount: stats(t.fingerprint, (x) => x.migrationTxCount),
        },
        crossmint: {
          deployVaultsFees: stats(t.crossmint, (x) => x.deployVaultsFees),
          migrationTotalFees: stats(t.crossmint, (x) => x.migrationTotalFees),
          dailyEd25519SpendFee: stats(t.crossmint, (x) => x.dailyEd25519SpendFee || 0),
          avgDailyPqSpendFee: stats(t.crossmint, (x) => x.avgDailyPqSpendFee),
          elapsedMs: stats(t.crossmint, (x) => x.elapsedMs || 0),
          migrationTxCount: stats(t.crossmint, (x) => x.migrationTxCount),
        },
      };
    }

    // Same-window N=10 3-round apples-to-apples comparison (all 3 arms ran back-to-back per round)
    const n10QsMigAvg = avgOf(qs10, (x) => x.migrationTotalFees);
    const n10FpMigAvg = avgOf(fp10, (x) => x.migrationTotalFees);
    const n10CmMigAvg = avgOf(cm10, (x) => x.migrationTotalFees);
    const n10QsDeployPlusMigAvg = avgOf(qs10, (x) => x.deployVaultsFees + x.deployFixedFees + x.migrationTotalFees);
    const n10CmDeployPlusMigAvg = avgOf(cm10, (x) => x.deployVaultsFees + x.migrationTotalFees);
    const n10MigReductionVsCmPct = Number((((n10CmMigAvg - n10QsMigAvg) / n10CmMigAvg) * 100).toFixed(2));
    const n10MigReductionVsFpPct = Number((((n10FpMigAvg - n10QsMigAvg) / n10FpMigAvg) * 100).toFixed(2));
    const n10LifecycleReductionVsCmPct = Number((((n10CmDeployPlusMigAvg - n10QsDeployPlusMigAvg) / n10CmDeployPlusMigAvg) * 100).toFixed(2));

    // N=100 comparison (QSwitch & Fingerprint measured live on 100 vaults; Crossmint scaled from 3-round N=10 mean with explicit rentDriftNote)
    const cmMigPerVault = avgOf(cm10, (x) => x.migrationTotalFees / 10);
    const fpMigPerVault = fp100.migrationTotalFees / 100;
    const qsMigFixed = qs100.migrationTotalFees; // 1 canary trip + 1 CAP-85 cutover!
    const qsDeployPerVault = qs100.deployVaultsFees / 100;
    const fpDeployPerVault = fp100.deployVaultsFees / 100;
    const cmDeployPerVault = avgOf(cm10, (x) => x.deployVaultsFees / 10);
    const qsDailyPq = qs100.avgDailyPqSpendFee;
    const qsDailyEd = qs100.dailyEd25519SpendFee || avgOf(qs10, (x) => x.dailyEd25519SpendFee);
    const fpDailyPq = fp100.avgDailyPqSpendFee;
    const fpDailyEd = fp100.dailyEd25519SpendFee || avgOf(fp10, (x) => x.dailyEd25519SpendFee);
    const cmDailyPq = avgOf(cm10, (x) => x.avgDailyPqSpendFee);
    const cmDailyEd = avgOf(cm10, (x) => x.dailyEd25519SpendFee || 0);
    const qsTtlFleetRef = qs100.ttlExtendFleetRefFee || avgOf(qs10, (x) => x.ttlExtendFleetRefFee || 0);
    const fpTtlPerVault = fp100.ttlExtendPerVaultFee || avgOf(fp10, (x) => x.ttlExtendPerVaultFee || 0);

    const migReductionVsCm100 = Number((((cmMigPerVault * 100 - qsMigFixed) / (cmMigPerVault * 100)) * 100).toFixed(2));
    const migReductionVsFp100 = Number((((fp100.migrationTotalFees - qsMigFixed) / fp100.migrationTotalFees) * 100).toFixed(2));
    const totalLifecycleVsCm100 = Number(((((cmDeployPerVault + cmMigPerVault) * 100 - (qs100.deployVaultsFees + qs100.deployFixedFees + qsMigFixed)) / ((cmDeployPerVault + cmMigPerVault) * 100)) * 100).toFixed(2));
    const cap85OnlyReductionVsFp100 = Number((((fp100.migrationTotalFees - (qs100.cap85CutoverFee || 0)) / fp100.migrationTotalFees) * 100).toFixed(2));

    const cm10WinVals = cm10.map((x) => x.rentContext?.stateWindowAvgBytes).filter(Boolean);
    const cm10AvgWin = cm10WinVals.length ? Math.round(cm10WinVals.reduce((s, v) => s + v, 0) / cm10WinVals.length) : null;
    const qs100Win = qs100.rentContext?.stateWindowAvgBytes || null;
    const fp100Win = fp100.rentContext?.stateWindowAvgBytes || null;
    const rentDriftNote = `Live Testnet crossed soroban_state_target_size_bytes (7,000,000,000 B), activating piecewise-linear rent surge (growth_factor=5000, sampled every 64 ledgers). Window avg bytes: cm10=${cm10AvgWin ?? "n/a"}, qs100=${qs100Win ?? "n/a"}, fp100=${fp100Win ?? "n/a"}. Compare same-window N=10 back-to-back rounds first; N=100 vs 10x cm10 reflects any rent drift between those ledgers.`;

    const lifecycle30dWithSpends = (txPerMo) => ({
      txPerMonth: txPerMo,
      crossmint100Stroops: Math.round((cmDeployPerVault + cmMigPerVault + txPerMo * cmDailyPq) * 100),
      fingerprint100Stroops: Math.round((fpDeployPerVault + fpMigPerVault + fpTtlPerVault + txPerMo * fpDailyPq) * 100),
      qswitch100Stroops: Math.round(qs100.deployVaultsFees + qs100.deployFixedFees + qsMigFixed + qsTtlFleetRef + txPerMo * qsDailyPq * 100),
    });

    const out = {
      track: "Track 3 — Large-Scale Post-Quantum Upgrade Cost (Live Stellar Testnet)",
      timestamp: new Date().toISOString(),
      network: "testnet",
      protocolVersion: 30,
      baselines: {
        crossmint: "Crossmint/stellar-smart-account v2.0.0@0a07c3e56e61 -> main@407b7b0419dc (PR #141 added ML-DSA in v3.0.0@e97fdf7; PR #160 added 32B SHA-256 pk fingerprint + pass-pk-per-proof in v4; README.md:622 confirms v2->v4 via upgrade+migrate(MigrationData::V2ToV3))",
        fingerprint: "Local slim ablation control fingerprint_vault_v1/v2 (same 32B SHA-256(pk) fingerprint technique as Crossmint PR #160, per-instance update_current_contract_wasm, no CAP-85, no Groth16; NOT a second independent competitor)",
      },
      nonEquivalentDisclosures: [
        "Crossmint and FingerprintVault baselines do NOT include built-in BN254 Groth16 seed recovery (QSwitch pre-enrolls 32B Poseidon2 seed commitment + verifier ref at deploy).",
        "Crossmint v2.0.0 -> v4 adds full multisig/plugin/policy framework overhead (62,187 B WASM vs QSwitch 24,404 B); FingerprintVault is a stripped ablation of the same 32B SHA-256(pk) technique as Crossmint PR #160, NOT a second independent competitor.",
        "80% cost reduction is evaluated separately on (a) pure migration cutover fees and (b) deploy + pre-enrollment + migration total lifecycle fees. Stored key-byte shrink (-98.36%) is shared parity with Crossmint PR #160, FORBIDDEN as a lead claim, and NEVER counted as fee reduction.",
      ],
      ttlNote: "All 3 arms extend per-vault instance TTL (500,000 ledgers ~= 29 days) during active spend/migration calls. Idle vaults require explicit TTL renewal (extend_ttl per vault for Fingerprint vs 1x extend_fleet_ttl for QSwitch's shared ExternalRef + fleet instance; per-vault idle renewal still scales with N for idle vaults).",
      rentDriftNote,
      uploads,
      firstTimeUploadReferenceStroops: {
        note: "Measured on first live Testnet upload before ledger dedup (task-594 for cm/fp; QSwitch already cached from 1.0 deploy).",
        cmV2_46901B: 342233384,
        cmV4_62187B: 433309250,
        fpV1_3750B: 39156391,
        fpV2_3917B: 38688079,
      },
      tiers,
      faultInjectionLegacyCohort: faultReport,
      costAnalysis: {
        sameWindowN10Comparison: {
          qswitchAvgMigrationFees: Math.round(n10QsMigAvg),
          fingerprintAvgMigrationFees: Math.round(n10FpMigAvg),
          crossmintAvgMigrationFees: Math.round(n10CmMigAvg),
          migrationReductionVsCrossmintPct: n10MigReductionVsCmPct,
          migrationReductionVsFingerprintPct: n10MigReductionVsFpPct,
          deployPlusMigReductionVsCrossmintPct: n10LifecycleReductionVsCmPct,
          target80PctMigrationVsCrossmint: n10MigReductionVsCmPct >= 80 ? "达标" : "未达标",
          target80PctMigrationVsFingerprint: n10MigReductionVsFpPct >= 80 ? "达标" : "未达标",
          target80PctLifecycleVsCrossmint: n10LifecycleReductionVsCmPct >= 80 ? "达标" : "未达标",
        },
        measuredMigrationFeeReductionVsCrossmintAt100Pct: migReductionVsCm100,
        measuredMigrationFeeReductionVsFingerprintAt100Pct: migReductionVsFp100,
        cap85CutoverOnlyReductionVsFingerprintAt100Pct: cap85OnlyReductionVsFp100,
        measuredDeployPlusMigReductionVsCrossmintAt100Pct: totalLifecycleVsCm100,
        target80PctMigrationVsCrossmint: migReductionVsCm100 >= 80 ? "达标" : "未达标",
        target80PctMigrationVsFingerprint: migReductionVsFp100 >= 80 ? "达标" : "未达标",
        target80PctLifecycleVsCrossmint: totalLifecycleVsCm100 >= 80 ? "达标" : "未达标",
        tierVariance,
        perVaultFeesStroops: {
          crossmintDeploy: Math.round(cmDeployPerVault),
          crossmintMigration: Math.round(cmMigPerVault),
          crossmintDailyEd25519Spend: Math.round(cmDailyEd),
          crossmintDailyPqSpend: Math.round(cmDailyPq),
          crossmintDailyPqDelta: Math.round(cmDailyPq - cmDailyEd),
          fingerprintDeploy: Math.round(fpDeployPerVault),
          fingerprintMigration: Math.round(fpMigPerVault),
          fingerprintTtlExtend500k: Math.round(fpTtlPerVault),
          fingerprintDailyEd25519Spend: Math.round(fpDailyEd),
          fingerprintDailyPqSpend: Math.round(fpDailyPq),
          fingerprintDailyPqDelta: Math.round(fpDailyPq - fpDailyEd),
          qswitchDeployPreEnrolled: Math.round(qsDeployPerVault),
          qswitchCanaryTripFee: qs100.canaryTripFee || 0,
          qswitchCap85CutoverOnlyFee: qs100.cap85CutoverFee || 0,
          qswitchMigrationFixedForFleet: qsMigFixed,
          qswitchTtlExtendFleetRef: Math.round(qsTtlFleetRef),
          qswitchDailyEd25519Spend: Math.round(qsDailyEd),
          qswitchDailyPqSpend: Math.round(qsDailyPq),
          qswitchDailyPqDelta: Math.round(qsDailyPq - qsDailyEd),
        },
        samePeriod30dTotal100VaultsByFrequency: [
          lifecycle30dWithSpends(1),
          lifecycle30dWithSpends(5),
          lifecycle30dWithSpends(30),
        ],
        breakEvenMigrationFleetSizeVsFingerprint: Math.ceil(qsMigFixed / Math.max(1, fpMigPerVault)),
        modelExtrapolationOneMillionAccounts_DO_NOT_CONFUSE_WITH_LIVE: {
          label: "模型推算 (MODEL EXTRAPOLATION ONLY — NOT live measured)",
          n: 1_000_000,
          crossmintMigrationOnlyStroops: Math.round(cmMigPerVault * 1_000_000),
          fingerprintMigrationOnlyStroops: Math.round(fpMigPerVault * 1_000_000),
          qswitchMigrationFixedStroops: qsMigFixed,
        },
      },
    };

    const jsonPath = path.join(ARTIFACTS_DIR, "track3-scale-results.json");
    const csvPath = path.join(ARTIFACTS_DIR, "track3-per-vault.csv");
    fs.writeFileSync(jsonPath, JSON.stringify(out, null, 2));
    fs.writeFileSync(csvPath, csvRows.join("\n") + "\n");
    console.log(`\nTRACK 3 COMPLETE! Saved ${jsonPath} and ${csvPath}`);
    console.log("Cost Analysis:", JSON.stringify(out.costAnalysis, null, 2));
  } catch (err) {
    console.error("TRACK 3 ERROR:", err);
    throw err;
  } finally {
    for (const k of tempKeys) {
      await cli(["keys", "rm", "--force", k]);
    }
    await ep.close();
  }
}

main().catch((e) => {
  console.error("TRACK 3 FAILED:", e);
  process.exit(1);
});
