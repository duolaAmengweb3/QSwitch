import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..");
const PORT = Number(process.env.SMOKE_PORT || "8797");
const BASE = `http://127.0.0.1:${PORT}`;
const SMOKE_REPORT = "/tmp/qswitch-track2-smoke.json";
const REAL_REPORT = path.join(ROOT, "artifacts", "track2-real-device-run.json");
const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const P256_HALF_N = P256_N >> 1n;

function sha256(buf) {
  return crypto.createHash("sha256").update(buf).digest();
}

function derToLowSRaw64Hex(derBuf) {
  const b = new Uint8Array(derBuf);
  let p = 0;
  if (b[p++] !== 0x30) throw new Error("Expected DER SEQUENCE");
  let seqLen = b[p++];
  if (seqLen & 0x80) {
    const nBytes = seqLen & 0x7f;
    seqLen = 0;
    for (let i = 0; i < nBytes; i++) seqLen = (seqLen << 8) | b[p++];
  }
  const readInt = () => {
    if (b[p++] !== 0x02) throw new Error("Expected DER INTEGER");
    const len = b[p++];
    let sl = b.slice(p, p + len);
    p += len;
    while (sl.length > 32 && sl[0] === 0x00) sl = sl.slice(1);
    const out = new Uint8Array(32);
    out.set(sl, 32 - sl.length);
    return out;
  };
  const r = readInt();
  const sRaw = readInt();
  let s = BigInt("0x" + Buffer.from(sRaw).toString("hex"));
  if (s > P256_HALF_N) s = P256_N - s;
  return Buffer.from(r).toString("hex") + s.toString(16).padStart(64, "0");
}

function makeSyntheticPasskey(label) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const spki = publicKey.export({ type: "spki", format: "der" });
  const uncompressed = spki.subarray(spki.length - 65);
  if (uncompressed[0] !== 0x04) throw new Error("Expected uncompressed P-256 key");
  return {
    credentialId: crypto.createHash("sha256").update(label).digest("base64url"),
    publicKeyHex: uncompressed.toString("hex"),
    privateKey,
  };
}

function makeAssertion(kp, challengeHex, flags = 0x05) {
  const authData = Buffer.alloc(37);
  sha256(Buffer.from("localhost")).copy(authData, 0);
  authData[32] = flags;
  authData.writeUInt32BE(1, 33);
  const chalB64Url = Buffer.from(challengeHex, "hex").toString("base64url");
  const clientDataJSON = Buffer.from(
    JSON.stringify({
      type: "webauthn.get",
      challenge: chalB64Url,
      origin: `http://localhost:${PORT}`,
      crossOrigin: false,
    }),
    "utf8"
  );
  const signedPayload = Buffer.concat([authData, sha256(clientDataJSON)]);
  const derSig = crypto.sign("sha256", signedPayload, kp.privateKey);
  return {
    authenticatorDataHex: authData.toString("hex"),
    clientDataJsonHex: clientDataJSON.toString("hex"),
    sigHex: derToLowSRaw64Hex(derSig),
  };
}

async function api(urlPath, method = "GET", body = null) {
  const r = await fetch(`${BASE}${urlPath}`, {
    method,
    headers: body ? { "Content-Type": "application/json" } : {},
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(180000),
  });
  const d = await r.json();
  if (!r.ok || d.ok === false) throw new Error(`${method} ${urlPath} failed: ${JSON.stringify(d)}`);
  return d;
}

async function main() {
  if (fs.existsSync(SMOKE_REPORT)) fs.unlinkSync(SMOKE_REPORT);
  if (fs.existsSync(REAL_REPORT)) {
    throw new Error(`Refusing smoke test: ${REAL_REPORT} already exists.`);
  }

  const child = spawn(process.execPath, [path.join(ROOT, "scripts", "track2_device_server.mjs")], {
    cwd: ROOT,
    env: { ...process.env, PORT: String(PORT), TRACK2_REPORT_PATH: SMOKE_REPORT, NODE_USE_ENV_PROXY: "1" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => process.stdout.write(`[srv] ${d}`));
  child.stderr.on("data", (d) => process.stderr.write(`[srv-err] ${d}`));

  try {
    // Wait for Testnet verifier deployment
    let ready = false;
    for (let i = 0; i < 90; i++) {
      try {
        const h = await fetch(`${BASE}/api/health`).then((r) => r.json());
        if (h.initError) throw new Error(`Server initError: ${h.initError}`);
        if (h.ready) {
          ready = true;
          console.log("[SMOKE] Server ready:", h);
          break;
        }
      } catch {}
      await new Promise((r) => setTimeout(r, 2000));
    }
    if (!ready) throw new Error("Timed out waiting for track2_device_server readiness");

    // Verify HTML page serves cleanly with zero CDN links
    const html = await fetch(`${BASE}/`).then((r) => r.text());
    if (/https?:\/\/(cdn|unpkg|jsdelivr|fonts\.googleapis)/i.test(html)) {
      throw new Error("Unexpected external CDN reference in web-recovery/index.html");
    }

    const devA = makeSyntheticPasskey("synthetic-device-a");
    const devB = makeSyntheticPasskey("synthetic-device-b");

    // 1. Register Device A -> deploy + fund 1.00 USDC
    const s1 = await api("/api/device-a/register", "POST", { credentialId: devA.credentialId, publicKeyHex: devA.publicKeyHex });
    if (s1.balanceStroops !== 10_000_000) throw new Error(`Expected 10000000, got ${s1.balanceStroops}`);
    const walletId = s1.walletId;
    console.log(`[SMOKE 1/6] Device A wallet deployed: ${walletId} bal=${s1.balanceUsdc} USDC`);

    // 2. Device A pays 0.25 USDC via pay_webauthn
    const c0 = await api("/api/pay/challenge", "POST", { role: "a", amountStroops: 2_500_000, nonce: 0 });
    const a0 = makeAssertion(devA, c0.challengeHex, 0x05);
    const p0 = await api("/api/pay/submit", "POST", { role: "a", amountStroops: 2_500_000, nonce: 0, ...a0 });
    if (p0.state.balanceStroops !== 7_500_000) throw new Error(`Expected 7500000, got ${p0.state.balanceStroops}`);
    console.log(`[SMOKE 2/6] Device A pay_webauthn OK: tx=${p0.txHash} bal=${p0.state.balanceUsdc} USDC`);

    // 3. Offline ack
    await api("/api/offline-ack", "POST", {});
    console.log("[SMOKE 3/6] Offline ack recorded");

    // 4. Device B registers & recovers same C... address (#9, #14, Groth16)
    const rB = await api("/api/device-b/recover", "POST", { credentialId: devB.credentialId, publicKeyHex: devB.publicKeyHex });
    if (rB.state.walletId !== walletId || rB.state.recoveryCount !== 1) throw new Error("Recovery state mismatch");
    console.log(`[SMOKE 4/6] Device B recovery OK on SAME address ${walletId}`);

    // 5. Device B pays 0.15 USDC via pay_webauthn
    const c1 = await api("/api/pay/challenge", "POST", { role: "b", amountStroops: 1_500_000, nonce: 1 });
    const a1 = makeAssertion(devB, c1.challengeHex, 0x05);
    const p1 = await api("/api/pay/submit", "POST", { role: "b", amountStroops: 1_500_000, nonce: 1, ...a1 });
    if (p1.state.walletId !== walletId || p1.state.balanceStroops !== 6_000_000) {
      throw new Error(`Expected 6000000 on same wallet, got ${p1.state.balanceStroops}`);
    }
    console.log(`[SMOKE 5/6] Device B pay_webauthn OK: tx=${p1.txHash} bal=${p1.state.balanceUsdc} USDC`);

    // 6. Old Device A rejected (#3 pay_webauthn + #13 initiate_recovery)
    const c2 = await api("/api/pay/challenge", "POST", { role: "a", amountStroops: 1_500_000, nonce: 2 });
    const aOld = makeAssertion(devA, c2.challengeHex, 0x05);
    const rev = await api("/api/pay/submit", "POST", { role: "a", amountStroops: 1_500_000, nonce: 2, expectRevoked: true, ...aOld });
    if (!rev.revokedVerified || !rev.payRevokedErr.includes("#3") || !rev.reRecoverRevokedErr.includes("#13")) {
      throw new Error(`Unexpected revocation verification: ${JSON.stringify(rev)}`);
    }
    console.log(`[SMOKE 6/6] Old Device A revoked verified: ${rev.payRevokedErr} | ${rev.reRecoverRevokedErr}`);

    // Confirm real-device report untouched and smoke report has zero secrets
    if (fs.existsSync(REAL_REPORT)) throw new Error("Smoke test unexpectedly wrote real-device report!");
    const reportRaw = fs.readFileSync(SMOKE_REPORT, "utf8");
    if (/\bS[A-Z2-7]{55}\b|masterSeedHex|sk_hex/i.test(reportRaw)) {
      throw new Error("Secret leak detected in smoke report!");
    }
    console.log("SYNTHETIC WEBAUTHN SMOKE TEST PASSED (NOT A REAL-DEVICE VERDICT)");
    console.log(JSON.stringify({
      walletId,
      txPayA: p0.txHash,
      txFinalize: rB.state.steps.find((s) => s.step === "c3_device_b_recover")?.finalizeTx,
      rejections: rB.state.steps.find((s) => s.step === "c3_device_b_recover")?.rejections,
      txPayB: p1.txHash,
      payRevokedErr: rev.payRevokedErr,
      reRecoverRevokedErr: rev.reRecoverRevokedErr,
      balanceFlow: "1.00 -> 0.75 -> 0.60 USDC",
      secretHits: 0,
    }, null, 2));
  } finally {
    if (fs.existsSync(SMOKE_REPORT)) fs.unlinkSync(SMOKE_REPORT);
    child.kill("SIGTERM");
    await new Promise((resolve) => {
      const t = setTimeout(() => { child.kill("SIGKILL"); resolve(); }, 5000);
      child.once("exit", () => { clearTimeout(t); resolve(); });
    });
  }
}

main().catch((e) => {
  console.error("SMOKE TEST FAILED:", e);
  process.exit(1);
});
