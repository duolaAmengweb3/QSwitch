import http from "node:http";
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
const INDEX_HTML_PATH = path.join(ROOT, "web-recovery", "index.html");
const ZK_DIR = path.join(ROOT, "artifacts", "zk-track2-live");
const PORT = Number(process.env.PORT || "8787");
const REPORT_PATH = path.resolve(
  ROOT,
  process.env.TRACK2_REPORT_PATH || path.join("artifacts", "track2-real-device-run.json")
);

const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const P256_HALF_N = P256_N >> 1n;

let RPC_URL = TARGET_RPC;
let CLI_ENV = process.env;
let SOURCE = process.env.STELLAR_SOURCE || "";
let SOURCE_ADDR = "";
let VERIFIER_ID = "";
let ZK_SETUP = null;
let GENERATED_TEMP_KEY = false;
let RPC_EP = null;
let SERVER_READY = false;
let INIT_ERROR = null;
let BUSY = false;

// Ephemeral secrets kept strictly in RAM (NEVER written to disk or sent over HTTP)
let secrets = null;
let state = emptyState();

function emptyState() {
  return {
    sessionId: `t2-${Date.now()}`,
    testKind: "real_device_track2",
    network: "testnet",
    protocolVersion: 30,
    usdcSac: USDC_SAC,
    verifierContractId: VERIFIER_ID || null,
    walletId: null,
    walletNum: null,
    stellarExpertUrl: null,
    activeDeviceRole: null,
    nonce: 0,
    recoveryCount: 0,
    balanceStroops: 0,
    balanceUsdc: "0.00",
    offlineAckAt: null,
    deviceA: null,
    deviceB: null,
    steps: [],
    checkpoints: {
      c1_device_a_register: "pending",
      c2_device_a_pay_025: "pending",
      offline_airplane_mode: "pending",
      c3_device_b_recover: "pending",
      c4_device_b_pay_015: "pending",
      c5_device_a_revoked: "pending",
    },
    updatedAt: new Date().toISOString(),
  };
}

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function formatUsdc(stroops) {
  const n = Number(stroops || 0);
  return (n / 1e7).toFixed(2);
}

function isHex(str, expectedBytes = null) {
  if (typeof str !== "string" || !/^[0-9a-fA-F]*$/.test(str) || str.length % 2 !== 0) {
    return false;
  }
  if (expectedBytes !== null && str.length !== expectedBytes * 2) return false;
  return true;
}

function assertLowSP256(sigHex) {
  if (!isHex(sigHex, 64)) throw new Error("sigHex must be 64-byte (128 hex char) raw r||s");
  const r = BigInt("0x" + sigHex.slice(0, 64));
  const s = BigInt("0x" + sigHex.slice(64, 128));
  if (r <= 0n || r >= P256_N) throw new Error("Invalid P-256 signature r scalar");
  if (s <= 0n || s > P256_HALF_N) throw new Error("P-256 signature s must be normalized low-S");
}

function persistReport() {
  state.updatedAt = new Date().toISOString();
  fs.mkdirSync(path.dirname(REPORT_PATH), { recursive: true });
  const tmp = `${REPORT_PATH}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(state, null, 2));
  fs.renameSync(tmp, REPORT_PATH);
}

function zk(args) {
  return execFileSync(QSWITCH_ZK, args, { cwd: ROOT, encoding: "utf8", maxBuffer: 20e6 }).trim();
}

function parseRequiredRent(stderr) {
  const m = String(stderr || "").match(/storage rent:\s*\{\}\s*>\s*\{\}"\s*\}\s*,\s*\{\s*"u64"\s*:\s*"?(\d+)"?\s*\}/);
  return m ? Number(m[1]) : 0;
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
    const extra = e.killed ? "\n[CLI_TIMEOUT]" : "";
    return {
      ok: false,
      stdout: (e.stdout || "").toString().trim(),
      stderr: ((e.stderr || "").toString().trim() + extra).trim(),
    };
  }
}

async function withRetry(label, fn, retries = 4) {
  let lastErr;
  for (let i = 1; i <= retries; i++) {
    try {
      return await fn();
    } catch (e) {
      lastErr = e;
      const msg = String(e?.message || e);
      const transient = /timeout|429|502|503|504|ECONNRESET|ETIMEDOUT|fetch failed|try again|TRY_AGAIN_LATER|retry later|preflight queue full|-32004|rate limit|TxBadSeq|sequence|InsufficientRefundableFee/i.test(msg);
      if (!transient || i === retries) throw e;
      console.warn(`[RETRY ${i}/${retries}] ${label}: ${msg.slice(0, 120)}`);
      await new Promise((r) => setTimeout(r, 1500 * i));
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
      signal: AbortSignal.timeout(20000),
    });
    if (!r.ok && r.status >= 429) throw new Error(`RPC HTTP ${r.status}`);
    return r.json();
  });
}

async function getLatestLedger() {
  const d = await rpc("getLatestLedger");
  return Number(d?.result?.sequence || 0);
}

async function waitForLedger(minLedger) {
  for (let i = 0; i < 40; i++) {
    const cur = await getLatestLedger();
    if (cur >= minLedger) return cur;
    await new Promise((r) => setTimeout(r, 1500));
  }
  throw new Error(`Timed out waiting for ledger >= ${minLedger}`);
}

function extractTxHash(stderr, stdout) {
  const m = (stderr + "\n" + stdout).match(/tx\/([0-9a-f]{64})/);
  if (m) return m[1];
  const all = (stderr + "\n" + stdout).match(/\b([0-9a-f]{64})\b/g);
  return all ? all[all.length - 1] : null;
}

async function deployContract(file, ctorArgs) {
  const baseArgs = [
    "contract", "deploy", "--wasm", file,
    "--source-account", SOURCE,
    "--rpc-url", RPC_URL,
    "--network-passphrase", PASSPHRASE,
  ];
  let r = await cli([...baseArgs, "--", ...ctorArgs]);
  if (!r.ok && /InsufficientRefundableFee/i.test(r.stderr)) {
    const req1 = parseRequiredRent(r.stderr);
    const bump1 = req1 ? Math.ceil(req1 * 1.6) + 2_000_000 : 100_000_000;
    r = await cli([...baseArgs, "--resource-fee", String(bump1), "--", ...ctorArgs]);
    if (!r.ok && /InsufficientRefundableFee/i.test(r.stderr)) {
      const req2 = parseRequiredRent(r.stderr);
      const bump2 = Math.max(bump1 * 2, req2 ? Math.ceil(req2 * 2) + 5_000_000 : 250_000_000);
      r = await cli([...baseArgs, "--resource-fee", String(bump2), "--", ...ctorArgs]);
    }
  }
  if (!r.ok) throw new Error(`deploy failed (${path.basename(file)}): ${r.stderr}`);
  const id = r.stdout.split(/\s+/).filter((s) => /^C[A-Z2-7]{55}$/.test(s)).pop();
  return { id, txHash: extractTxHash(r.stderr, r.stdout) };
}

async function invoke(id, fnArgs, send = "yes") {
  const baseArgs = [
    "contract", "invoke", "--id", id,
    "--source-account", SOURCE,
    "--rpc-url", RPC_URL,
    "--network-passphrase", PASSPHRASE,
    "--send", send,
  ];
  let r = await cli([...baseArgs, "--", ...fnArgs]);
  if (send === "yes" && !r.ok && /InsufficientRefundableFee/i.test(r.stderr)) {
    const req1 = parseRequiredRent(r.stderr);
    const bump1 = req1 ? Math.ceil(req1 * 1.6) + 2_000_000 : 100_000_000;
    r = await cli([...baseArgs, "--resource-fee", String(bump1), "--", ...fnArgs]);
    if (!r.ok && /InsufficientRefundableFee/i.test(r.stderr)) {
      const req2 = parseRequiredRent(r.stderr);
      const bump2 = Math.max(bump1 * 2, req2 ? Math.ceil(req2 * 2) + 5_000_000 : 250_000_000);
      r = await cli([...baseArgs, "--resource-fee", String(bump2), "--", ...fnArgs]);
    }
  }
  return { ...r, txHash: extractTxHash(r.stderr, r.stdout) };
}

function requireRevert(res, label, checkFn) {
  const txt = `${res.stderr}\n${res.stdout}`;
  const line = txt.split("\n").find((l) => l.includes("Error(") || l.includes("HostError")) || "";
  if (res.ok || !line || !checkFn(line)) {
    throw new Error(`Expected revert [${label}] failed: ok=${res.ok}, line=${line}\n${txt}`);
  }
  return line.trim();
}

function guardianMsgDigest(walletId, bindHashHex, newPkFrHex) {
  const netId = crypto.createHash("sha256").update(Buffer.from(PASSPHRASE)).digest();
  const wid = Buffer.alloc(8);
  wid.writeBigUInt64BE(BigInt(walletId));
  return crypto.createHash("sha256").update(
    Buffer.concat([
      Buffer.from("QSWITCH-RECOV-GUARDIAN"),
      netId,
      wid,
      Buffer.from(bindHashHex, "hex"),
      Buffer.from(newPkFrHex, "hex"),
    ])
  ).digest("hex");
}

async function getUsdcBalHorizon(addr) {
  const r = await fetch(`${HORIZON_URL}/accounts/${addr}`, { signal: AbortSignal.timeout(12000) });
  if (!r.ok) return 0;
  const d = await r.json();
  const b = (d.balances || []).find((x) => x.asset_code === "USDC" && x.asset_issuer === USDC_ISSUER);
  return b ? Math.round(parseFloat(b.balance) * 1e7) : 0;
}

async function getWalletSacBalance(walletId) {
  if (!walletId) return 0;
  const res = await invoke(USDC_SAC, ["balance", "--id", walletId], "no");
  if (!res.ok) return state.balanceStroops;
  return Number(res.stdout.replace(/"/g, "").trim() || "0");
}

async function initBackend() {
  RPC_EP = await createRpcEndpoint(TARGET_RPC);
  RPC_URL = RPC_EP.rpcUrl;
  CLI_ENV = RPC_EP.cliEnv;

  if (!SOURCE) {
    SOURCE = `qswitch-t2-live-${Date.now()}`;
    GENERATED_TEMP_KEY = true;
    const g = await cli(["keys", "generate", SOURCE]);
    if (!g.ok) throw new Error(`keys generate failed: ${g.stderr}`);
    SOURCE_ADDR = (await cli(["keys", "address", SOURCE])).stdout.trim();
    console.log(`[INIT] Funding Testnet runner ${SOURCE_ADDR} via Friendbot...`);
    await withRetry("friendbot", async () => {
      const fb = await fetch(`${FRIENDBOT_URL}/?addr=${SOURCE_ADDR}`, { signal: AbortSignal.timeout(20000) });
      if (!fb.ok) throw new Error(`Friendbot HTTP ${fb.status}`);
    });
  } else {
    SOURCE_ADDR = (await cli(["keys", "address", SOURCE])).stdout.trim();
  }

  if ((await getUsdcBalHorizon(SOURCE_ADDR)) < 15_000_000) {
    console.log("[INIT] Acquiring real Circle Testnet USDC via Horizon SDEX...");
    await withRetry("change-trust", async () => {
      const tr = await cli(["tx", "new", "change-trust", "--source-account", SOURCE, "--line", USDC_ASSET, "--rpc-url", RPC_URL, "--network-passphrase", PASSPHRASE]);
      if (!tr.ok && !tr.stderr.includes("already")) throw new Error(`change-trust failed: ${tr.stderr}`);
    });
    await withRetry("sdex-swap", async () => {
      const sw = await cli([
        "tx", "new", "path-payment-strict-send",
        "--source-account", SOURCE,
        "--send-asset", "native", "--send-amount", "100000000",
        "--destination", SOURCE_ADDR, "--dest-asset", USDC_ASSET, "--dest-min", "30000000",
        "--rpc-url", RPC_URL, "--network-passphrase", PASSPHRASE,
      ]);
      if (!sw.ok) throw new Error(`SDEX swap failed: ${sw.stderr}`);
    });
  }

  fs.mkdirSync(ZK_DIR, { recursive: true });
  const pkPath = path.join(ZK_DIR, "proving_key.bin");
  const vkPath = path.join(ZK_DIR, "vk.json");
  if (fs.existsSync(pkPath) && fs.existsSync(vkPath)) {
    ZK_SETUP = { pk_path: pkPath, vk_json: vkPath };
  } else {
    ZK_SETUP = JSON.parse(zk(["setup-zk", ZK_DIR]));
  }
  const vk = JSON.parse(fs.readFileSync(ZK_SETUP.vk_json, "utf8"));
  console.log("[INIT] Deploying Groth16 verifier to Stellar Testnet...");
  const verifier = await withRetry("deploy-verifier", () =>
    deployContract(path.join(WASM_DIR, "groth16_verifier.wasm"), ["--vk", JSON.stringify(vk)])
  );
  VERIFIER_ID = verifier.id;
  state.verifierContractId = VERIFIER_ID;
  SERVER_READY = true;
  console.log(`[READY] http://0.0.0.0:${PORT} | verifier=${VERIFIER_ID} | source=${SOURCE_ADDR}`);
  console.log(`[READY] Report path: ${REPORT_PATH}`);
}

async function readJsonBody(req) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > 262144) throw new Error("Request body exceeds 256 KB limit");
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString("utf8");
  return raw ? JSON.parse(raw) : {};
}

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
  });
  res.end(body);
}

function requireReady() {
  if (!SERVER_READY) {
    throw new Error(INIT_ERROR ? `Server init failed: ${INIT_ERROR}` : "Server is still initializing Testnet verifier; retry shortly.");
  }
}

async function withBusyLock(fn) {
  if (BUSY) throw new Error("Another on-chain step is currently running; please wait.");
  BUSY = true;
  try {
    return await fn();
  } finally {
    BUSY = false;
  }
}

const server = http.createServer(async (req, res) => {
  try {
    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Headers": "Content-Type",
        "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
      });
      return res.end();
    }

    const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
    const p = url.pathname;

    if (req.method === "GET" && (p === "/" || p === "/index.html")) {
      const html = fs.readFileSync(INDEX_HTML_PATH, "utf8");
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
      return res.end(html);
    }

    if (req.method === "GET" && p === "/api/health") {
      let latestLedger = null;
      if (SERVER_READY) {
        try {
          latestLedger = await getLatestLedger();
        } catch {
          latestLedger = null;
        }
      }
      return sendJson(res, 200, {
        ok: SERVER_READY,
        ready: SERVER_READY,
        busy: BUSY,
        initError: INIT_ERROR,
        protocolVersion: 30,
        latestLedger,
        verifierId: VERIFIER_ID || null,
        sourceAddress: SOURCE_ADDR || null,
        reportPath: REPORT_PATH,
      });
    }

    if (req.method === "GET" && p === "/api/state") {
      return sendJson(res, 200, { ...state, ready: SERVER_READY, busy: BUSY, initError: INIT_ERROR });
    }

    if (req.method === "POST" && p === "/api/reset") {
      requireReady();
      return await withBusyLock(async () => {
        secrets = null;
        state = emptyState();
        return sendJson(res, 200, state);
      });
    }

    if (req.method === "POST" && p === "/api/device-a/register") {
      requireReady();
      const body = await readJsonBody(req);
      const { credentialId, publicKeyHex } = body;
      const pk = String(publicKeyHex || "").toLowerCase();
      if (!credentialId || typeof credentialId !== "string") throw new Error("Missing credentialId");
      if (!isHex(pk, 65) || !pk.startsWith("04")) {
        throw new Error("Device A publicKeyHex must be 65-byte uncompressed SEC-1 P-256 hex starting with 04");
      }

      return await withBusyLock(async () => {
        const t0 = Date.now();
        const walletNum = 5000 + Math.floor(Math.random() * 1_000_000);
        const g0 = JSON.parse(zk(["keygen-ed25519"]));
        const g1 = JSON.parse(zk(["keygen-ed25519"]));
        const g2 = JSON.parse(zk(["keygen-ed25519"]));
        const masterSeedHex = crypto.randomBytes(32).toString("hex");
        const seedCommitHex = zk(["seed-commit", masterSeedHex]);
        const devAJson = JSON.stringify({ Secp256r1: pk });

        const dep = await withRetry("deploy-wallet", () =>
          deployContract(path.join(WASM_DIR, "qswitch_recoverable_wallet.wasm"), [
            "--device_pk", devAJson,
            "--guardians", JSON.stringify([g0.pk_hex, g1.pk_hex, g2.pk_hex]),
            "--threshold", "2",
            "--seed_commitment", seedCommitHex,
            "--zk_verifier", VERIFIER_ID,
            "--wallet_id", String(walletNum),
            "--recovery_delay_ledgers", "2",
          ])
        );
        const fund = await withRetry("fund-usdc", async () => {
          const r = await invoke(USDC_SAC, ["transfer", "--from", SOURCE_ADDR, "--to", dep.id, "--amount", "10000000"]);
          if (!r.ok) throw new Error(`USDC funding failed: ${r.stderr}`);
          return r;
        });
        const bal = await getWalletSacBalance(dep.id);
        const elapsedMs = Date.now() - t0;

        secrets = { masterSeedHex, g0, g1, g2, walletNum, devAPkHex: pk, devBPkHex: null, lastBindHashHex: null };
        state = emptyState();
        state.walletId = dep.id;
        state.walletNum = walletNum;
        state.stellarExpertUrl = `https://stellar.expert/explorer/testnet/contract/${dep.id}`;
        state.activeDeviceRole = "a";
        state.nonce = 0;
        state.recoveryCount = 0;
        state.balanceStroops = bal;
        state.balanceUsdc = formatUsdc(bal);
        state.deviceA = { credentialId, publicKeyHex: pk, pubKeySha256: sha256Hex(Buffer.from(pk, "hex")), registeredAt: new Date().toISOString() };
        state.checkpoints.c1_device_a_register = "passed";
        state.steps.push({
          step: "c1_device_a_register",
          ts: new Date().toISOString(),
          elapsedMs,
          deployTx: dep.txHash,
          fundTx: fund.txHash,
          balanceStroops: bal,
          balanceUsdc: formatUsdc(bal),
          note: "Device A hardware passkey registered; wallet deployed and funded with 1.00 Testnet USDC SAC.",
        });
        persistReport();
        return sendJson(res, 200, state);
      });
    }

    if (req.method === "POST" && p === "/api/pay/challenge") {
      requireReady();
      if (!state.walletId) throw new Error("No active wallet yet. Register Device A first.");
      const body = await readJsonBody(req);
      const role = body.role === "b" ? "b" : "a";
      const amountStroops = Number(body.amountStroops || 0);
      const nonce = Number(body.nonce ?? state.nonce);
      if (!Number.isInteger(amountStroops) || amountStroops <= 0) throw new Error("Invalid amountStroops");
      const devInfo = role === "b" ? state.deviceB : state.deviceA;
      if (!devInfo?.credentialId) throw new Error(`Device ${role.toUpperCase()} is not registered yet.`);

      const chalRes = await withRetry("pay-challenge", async () => {
        const r = await invoke(state.walletId, [
          "pay_challenge",
          "--token", USDC_SAC,
          "--to", SOURCE_ADDR,
          "--amount", String(amountStroops),
          "--nonce", String(nonce),
        ], "no");
        if (!r.ok) throw new Error(`pay_challenge failed: ${r.stderr}`);
        return r;
      });
      const challengeHex = chalRes.stdout.replace(/"/g, "").trim().toLowerCase();
      if (!isHex(challengeHex, 32)) throw new Error(`Unexpected pay_challenge output: ${challengeHex}`);
      return sendJson(res, 200, {
        challengeHex,
        walletId: state.walletId,
        token: USDC_SAC,
        to: SOURCE_ADDR,
        amountStroops,
        nonce,
        role,
        credentialId: devInfo.credentialId,
      });
    }

    if (req.method === "POST" && p === "/api/pay/submit") {
      requireReady();
      if (!state.walletId || !secrets) throw new Error("No active wallet session.");
      const body = await readJsonBody(req);
      const role = body.role === "b" ? "b" : "a";
      const amountStroops = Number(body.amountStroops || 0);
      const nonce = Number(body.nonce ?? state.nonce);
      const authHex = String(body.authenticatorDataHex || "").toLowerCase();
      const clientHex = String(body.clientDataJsonHex || "").toLowerCase();
      const sigHex = String(body.sigHex || "").toLowerCase();
      const expectRevoked = Boolean(body.expectRevoked);

      if (!Number.isInteger(amountStroops) || amountStroops <= 0) throw new Error("Invalid amountStroops");
      if (!isHex(authHex) || authHex.length < 74) throw new Error("authenticatorDataHex must be >= 37 bytes");
      if (!isHex(clientHex) || clientHex.length < 20) throw new Error("Invalid clientDataJsonHex");
      assertLowSP256(sigHex);

      const pk = role === "b" ? secrets.devBPkHex : secrets.devAPkHex;
      if (!pk) throw new Error(`Missing public key for Device ${role.toUpperCase()}`);
      const signerJson = JSON.stringify({ Secp256r1: pk });
      const authDataHash = sha256Hex(Buffer.from(authHex, "hex"));
      const clientDataHash = sha256Hex(Buffer.from(clientHex, "hex"));

      return await withBusyLock(async () => {
        const t0 = Date.now();
        if (expectRevoked) {
          const payTry = await invoke(state.walletId, [
            "pay_webauthn",
            "--token", USDC_SAC,
            "--to", SOURCE_ADDR,
            "--amount", String(amountStroops),
            "--nonce", String(nonce),
            "--signer_pk", signerJson,
            "--authenticator_data", authHex,
            "--client_data_json", clientHex,
            "--sig", sigHex,
          ], "no");
          const payRevokedErr = requireRevert(payTry, "old_device_pay_webauthn", (l) => l.includes("#3"));

          const dummyBind = secrets.lastBindHashHex || "00".repeat(32);
          const initTry = await invoke(state.walletId, [
            "initiate_recovery",
            "--new_device_pk", signerJson,
            "--bind_hash", dummyBind,
          ], "no");
          const reRecoverRevokedErr = requireRevert(initTry, "old_device_initiate_recovery", (l) => l.includes("#13"));

          const elapsedMs = Date.now() - t0;
          state.checkpoints.c5_device_a_revoked = "passed";
          state.steps.push({
            step: "c5_device_a_revoked",
            ts: new Date().toISOString(),
            elapsedMs,
            role,
            amountStroops,
            nonce,
            authDataHash,
            clientDataHash,
            payRevokedErr,
            reRecoverRevokedErr,
            balanceStroops: state.balanceStroops,
            balanceUsdc: state.balanceUsdc,
          });
          persistReport();
          return sendJson(res, 200, { ok: true, revokedVerified: true, payRevokedErr, reRecoverRevokedErr, state });
        }

        const balBefore = state.balanceStroops;
        const payRes = await withRetry(`pay_webauthn_${role}`, async () => {
          const r = await invoke(state.walletId, [
            "pay_webauthn",
            "--token", USDC_SAC,
            "--to", SOURCE_ADDR,
            "--amount", String(amountStroops),
            "--nonce", String(nonce),
            "--signer_pk", signerJson,
            "--authenticator_data", authHex,
            "--client_data_json", clientHex,
            "--sig", sigHex,
          ], "yes");
          if (!r.ok) throw new Error(`pay_webauthn failed: ${r.stderr}`);
          return r;
        });
        const balAfter = await getWalletSacBalance(state.walletId);
        const elapsedMs = Date.now() - t0;

        state.nonce = nonce + 1;
        state.balanceStroops = balAfter;
        state.balanceUsdc = formatUsdc(balAfter);
        const stepKey = role === "a" ? "c2_device_a_pay_025" : "c4_device_b_pay_015";
        state.checkpoints[stepKey] = "passed";
        state.steps.push({
          step: stepKey,
          ts: new Date().toISOString(),
          elapsedMs,
          role,
          txHash: payRes.txHash,
          amountStroops,
          nonce,
          authDataHash,
          clientDataHash,
          balanceBeforeStroops: balBefore,
          balanceStroops: balAfter,
          balanceUsdc: formatUsdc(balAfter),
        });
        persistReport();
        return sendJson(res, 200, { ok: true, txHash: payRes.txHash, state });
      });
    }

    if (req.method === "POST" && p === "/api/offline-ack") {
      requireReady();
      if (!state.walletId) throw new Error("No active wallet yet.");
      const ts = new Date().toISOString();
      state.offlineAckAt = ts;
      state.checkpoints.offline_airplane_mode = "confirmed";
      state.steps.push({
        step: "offline_airplane_mode",
        ts,
        note: "Owner confirmed Device A switched to Airplane Mode and video recording active.",
      });
      persistReport();
      return sendJson(res, 200, state);
    }

    if (req.method === "POST" && p === "/api/device-b/recover") {
      requireReady();
      if (!state.walletId || !secrets) throw new Error("No active wallet session.");
      const body = await readJsonBody(req);
      const { credentialId, publicKeyHex } = body;
      const pk = String(publicKeyHex || "").toLowerCase();
      if (!credentialId || typeof credentialId !== "string") throw new Error("Missing credentialId");
      if (!isHex(pk, 65) || !pk.startsWith("04")) {
        throw new Error("Device B publicKeyHex must be 65-byte uncompressed SEC-1 P-256 hex starting with 04");
      }

      return await withBusyLock(async () => {
        const t0 = Date.now();
        const devBJson = JSON.stringify({ Secp256r1: pk });
        const devBFrRes = await withRetry("device_pk_fr", async () => {
          const r = await invoke(state.walletId, ["device_pk_fr", "--dk", devBJson], "no");
          if (!r.ok) throw new Error(`device_pk_fr failed: ${r.stderr}`);
          return r;
        });
        const devBFrHex = devBFrRes.stdout.replace(/"/g, "").trim();

        const saltHex = crypto.randomBytes(31).toString("hex").padStart(64, "0");
        const proveT0 = Date.now();
        const proofOut = JSON.parse(
          zk(["prove-recovery", ZK_SETUP.pk_path, secrets.masterSeedHex, saltHex, String(secrets.walletNum), devBFrHex])
        );
        const proveMs = Date.now() - proveT0;

        const initTx = await withRetry("initiate_recovery", async () => {
          const r = await invoke(state.walletId, ["initiate_recovery", "--new_device_pk", devBJson, "--bind_hash", proofOut.bind_hash]);
          if (!r.ok) throw new Error(`initiate_recovery failed: ${r.stderr}`);
          return r;
        });
        const initLedger = Number(initTx.stdout.replace(/"/g, "").trim()) || (await getLatestLedger());

        const gDig = guardianMsgDigest(secrets.walletNum, proofOut.bind_hash, devBFrHex);
        const g0Sig = JSON.parse(zk(["sign-ed25519", secrets.g0.sk_hex, gDig]));
        const app0Tx = await withRetry("approve_g0", async () => {
          const r = await invoke(state.walletId, ["approve_recovery", "--guardian_idx", "0", "--guardian_sig", g0Sig.sig_hex]);
          if (!r.ok) throw new Error(`approve_recovery #0 failed: ${r.stderr}`);
          return r;
        });

        await waitForLedger(initLedger + 2);

        const lowQuorumErr = requireRevert(
          await invoke(state.walletId, [
            "finalize_recovery",
            "--proof", JSON.stringify(proofOut.proof),
            "--nullifier", proofOut.nullifier,
            "--salt_fr", saltHex,
          ], "no"),
          "low_quorum",
          (l) => l.includes("#9")
        );

        const g1Sig = JSON.parse(zk(["sign-ed25519", secrets.g1.sk_hex, gDig]));
        const app1Tx = await withRetry("approve_g1", async () => {
          const r = await invoke(state.walletId, ["approve_recovery", "--guardian_idx", "1", "--guardian_sig", g1Sig.sig_hex]);
          if (!r.ok) throw new Error(`approve_recovery #1 failed: ${r.stderr}`);
          return r;
        });

        const badSaltHex = "00".repeat(31) + "01";
        const wrongCredErr = requireRevert(
          await invoke(state.walletId, [
            "finalize_recovery",
            "--proof", JSON.stringify(proofOut.proof),
            "--nullifier", proofOut.nullifier,
            "--salt_fr", badSaltHex,
          ], "no"),
          "wrong_credential",
          (l) => l.includes("#14")
        );

        const finTx = await withRetry("finalize_recovery", async () => {
          const r = await invoke(state.walletId, [
            "finalize_recovery",
            "--proof", JSON.stringify(proofOut.proof),
            "--nullifier", proofOut.nullifier,
            "--salt_fr", saltHex,
          ]);
          if (!r.ok) throw new Error(`finalize_recovery failed: ${r.stderr}`);
          return r;
        });
        const elapsedMs = Date.now() - t0;

        secrets.devBPkHex = pk;
        secrets.lastBindHashHex = proofOut.bind_hash;
        state.activeDeviceRole = "b";
        state.recoveryCount += 1;
        state.deviceB = { credentialId, publicKeyHex: pk, pubKeySha256: sha256Hex(Buffer.from(pk, "hex")), recoveredAt: new Date().toISOString() };
        state.checkpoints.c3_device_b_recover = "passed";
        state.steps.push({
          step: "c3_device_b_recover",
          ts: new Date().toISOString(),
          elapsedMs,
          proveMs,
          initLedger,
          initTx: initTx.txHash,
          guardian0ApproveTx: app0Tx.txHash,
          guardian1ApproveTx: app1Tx.txHash,
          finalizeTx: finTx.txHash,
          rejections: { lowQuorumErr, wrongCredErr },
          balanceStroops: state.balanceStroops,
          balanceUsdc: state.balanceUsdc,
        });
        persistReport();
        return sendJson(res, 200, { ok: true, state });
      });
    }

    return sendJson(res, 404, { error: "Not found" });
  } catch (err) {
    console.error("[ERR]", err?.message || err);
    return sendJson(res, 400, { ok: false, error: String(err?.message || err) });
  }
});

async function cleanupAndExit(code = 0) {
  try {
    server.close();
  } catch {}
  if (GENERATED_TEMP_KEY && SOURCE) {
    await cli(["keys", "rm", "--force", SOURCE]);
  }
  if (RPC_EP) {
    try {
      await RPC_EP.close();
    } catch {}
  }
  process.exit(code);
}

process.on("SIGINT", () => {
  void cleanupAndExit(0);
});
process.on("SIGTERM", () => {
  void cleanupAndExit(0);
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`[BOOT] Listening on http://0.0.0.0:${PORT} (initializing Stellar Testnet verifier...)`);
  initBackend().catch((e) => {
    INIT_ERROR = String(e?.message || e);
    console.error("[INIT_ERROR]", INIT_ERROR);
  });
});
