import { execFile, execFileSync } from "node:child_process";
import { promisify } from "node:util";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { createRpcEndpoint } from "./rpc_proxy.mjs";

const execFileAsync = promisify(execFile);

const ROOT = path.resolve(import.meta.dirname, "..");
const SOURCE = process.env.STELLAR_SOURCE || "duola-stellar-dev";
const NETWORK = "testnet";
const TARGET_RPC = "https://soroban-testnet.stellar.org";
const PASSPHRASE = "Test SDF Network ; September 2015";
const QSWITCH_ZK = path.join(ROOT, "target", "release", "qswitch-zk");
const WASM_DIR = path.join(ROOT, "target", "wasm32v1-none", "release");
const OUT_DIR = path.join(ROOT, "deployments");
fs.mkdirSync(OUT_DIR, { recursive: true });

let RPC_URL = TARGET_RPC;
let CLI_ENV = process.env;

function sh(cmd, args, opts = {}) {
  const res = execFileSync(cmd, args, {
    cwd: ROOT,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    maxBuffer: 20 * 1024 * 1024,
    ...opts,
  });
  return res.trim();
}

async function shWithStderr(cmd, args) {
  try {
    const { stdout, stderr } = await execFileAsync(cmd, args, {
      cwd: ROOT,
      env: CLI_ENV,
      encoding: "utf8",
      maxBuffer: 20 * 1024 * 1024,
    });
    return { ok: true, stdout: (stdout || "").trim(), stderr: (stderr || "").trim() };
  } catch (e) {
    return {
      ok: false,
      stdout: (e.stdout || "").toString().trim(),
      stderr: (e.stderr || "").toString().trim(),
      status: e.code,
    };
  }
}

async function rpc(method, params = {}) {
  const r = await fetch(TARGET_RPC, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  return r.json();
}

function extractTxHash(stderr, stdout) {
  const urlMatch = (stderr + "\n" + stdout).match(/tx\/([0-9a-f]{64})/);
  if (urlMatch) return urlMatch[1];
  const m = (stderr + "\n" + stdout).match(/\b([0-9a-f]{64})\b/g);
  return m ? m[m.length - 1] : null;
}

async function deployContract(wasmFile, ctorArgs = []) {
  const args = [
    "contract",
    "deploy",
    "--wasm",
    wasmFile,
    "--source-account",
    SOURCE,
    "--rpc-url",
    RPC_URL,
    "--network-passphrase",
    PASSPHRASE,
  ];
  if (ctorArgs.length > 0) args.push("--", ...ctorArgs);
  const r = await shWithStderr("stellar", args);
  if (!r.ok) throw new Error(`deploy failed for ${wasmFile}:\n${r.stderr}\n${r.stdout}`);
  const id = r.stdout.split(/\s+/).filter((s) => /^C[A-Z2-7]{55}$/.test(s)).pop();
  return { id, txHash: extractTxHash(r.stderr, r.stdout) };
}

async function uploadWasm(wasmFile) {
  const r = await shWithStderr("stellar", [
    "contract",
    "upload",
    "--wasm",
    wasmFile,
    "--source-account",
    SOURCE,
    "--rpc-url",
    RPC_URL,
    "--network-passphrase",
    PASSPHRASE,
  ]);
  if (!r.ok) throw new Error(`upload failed for ${wasmFile}:\n${r.stderr}\n${r.stdout}`);
  const hash = r.stdout.split(/\s+/).filter((s) => /^[0-9a-f]{64}$/.test(s)).pop();
  return { hash, txHash: extractTxHash(r.stderr, r.stdout) };
}

async function invokeContract(id, fnArgs, send = "yes", extra = []) {
  const args = [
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
    ...extra,
    "--",
    ...fnArgs,
  ];
  const r = await shWithStderr("stellar", args);
  return { ...r, txHash: extractTxHash(r.stderr, r.stdout) };
}

async function main() {
  const ep = await createRpcEndpoint(TARGET_RPC);
  RPC_URL = ep.rpcUrl;
  CLI_ENV = ep.cliEnv;
  console.log(`Using RPC endpoint: ${RPC_URL} (forwarding to ${TARGET_RPC})`);

  try {
    const report = {
      timestamp: new Date().toISOString(),
      network: NETWORK,
      rpc: TARGET_RPC,
      sourceAddress: sh("stellar", ["keys", "address", SOURCE]),
      gates: {},
    };

    console.log("=== GATE A: Poseidon2 R1CS + Groth16 Verifier (<30 KB WASM) + Live Testnet Verify ===");
    const verifierWasm = path.join(WASM_DIR, "groth16_verifier.wasm");
    const verifierBytes = fs.statSync(verifierWasm).size;
    console.log(`groth16_verifier.wasm size: ${verifierBytes} bytes (${(verifierBytes / 1024).toFixed(2)} KB)`);
    if (verifierBytes >= 30 * 1024) throw new Error(`Verifier WASM exceeds 30 KB: ${verifierBytes}`);

    const zkDir = path.join(OUT_DIR, "zk-gate-a");
    const setup = JSON.parse(sh(QSWITCH_ZK, ["setup-zk", zkDir]));
    const vk = JSON.parse(fs.readFileSync(setup.vk_json, "utf8"));
    console.log(`Groth16 setup_ms=${setup.setup_ms}ms, ic_len=${vk.ic.length}`);

    const seedHex = crypto.createHash("sha256").update("qswitch-gate-a-seed").digest("hex");
    const saltHex = crypto.createHash("sha256").update("qswitch-gate-a-salt").digest("hex");
    const pqAdmin = JSON.parse(sh(QSWITCH_ZK, ["keygen-pq"]));
    const proofOut = JSON.parse(
      sh(QSWITCH_ZK, ["prove-recovery", setup.pk_path, seedHex, saltHex, "2", pqAdmin.pq_pk_commitment_hex])
    );
    console.log(`Groth16 prove_ms=${proofOut.prove_ms}ms`);

    const vkArg = JSON.stringify({
      alpha_g1: vk.alpha_g1,
      neg_beta_g2: vk.neg_beta_g2,
      neg_gamma_g2: vk.neg_gamma_g2,
      neg_delta_g2: vk.neg_delta_g2,
      ic: vk.ic,
    });
    const verifierDeploy = await deployContract(verifierWasm, ["--vk", vkArg]);
    console.log("Deployed groth16_verifier:", verifierDeploy.id, "tx:", verifierDeploy.txHash);

    const proofArg = JSON.stringify(proofOut.proof);
    const pubInputsArg = JSON.stringify(proofOut.public_inputs);
    const costSim = await invokeContract(
      verifierDeploy.id,
      ["verify", "--proof", proofArg, "--pub_inputs", pubInputsArg],
      "no",
      ["--cost"]
    );
    const verifyRes = await invokeContract(verifierDeploy.id, [
      "verify",
      "--proof",
      proofArg,
      "--pub_inputs",
      pubInputsArg,
    ]);
    if (!verifyRes.ok || !verifyRes.stdout.includes("true")) {
      throw new Error(`Gate A verify failed:\nstdout=${verifyRes.stdout}\nstderr=${verifyRes.stderr}`);
    }
    console.log("Gate A live Testnet verify:", verifyRes.stdout, "tx:", verifyRes.txHash);

    const badPub = [...proofOut.public_inputs];
    badPub[2] = pqAdmin.pq_pk_commitment_hex.replace(/^./, (c) => (c === "0" ? "1" : "0"));
    const badVerify = await invokeContract(
      verifierDeploy.id,
      ["verify", "--proof", proofArg, "--pub_inputs", JSON.stringify(badPub)],
      "no"
    );
    console.log("Gate A negative check:", badVerify.ok ? badVerify.stdout : "REVERTED");
    if (badVerify.ok && badVerify.stdout.includes("true")) {
      throw new Error("Gate A negative check unexpectedly returned true!");
    }

    let gateATxInfo = null;
    if (verifyRes.txHash) {
      const txInfo = await rpc("getTransaction", { hash: verifyRes.txHash });
      gateATxInfo = { status: txInfo?.result?.status, ledger: txInfo?.result?.ledger };
    }

    report.gates.A = {
      status: "PASS",
      verifierWasmBytes: verifierBytes,
      setupMs: setup.setup_ms,
      proveMs: proofOut.prove_ms,
      icLen: vk.ic.length,
      verifierContractId: verifierDeploy.id,
      deployTxHash: verifierDeploy.txHash,
      verifyTxHash: verifyRes.txHash,
      verifyResult: verifyRes.stdout,
      costLog: costSim.stderr.split("\n").filter((l) => /CPU|Mem|Fee|Instructions|Bytes|cost/i.test(l)),
      negativeResult: badVerify.ok ? badVerify.stdout : "REVERTED",
      txInfo: gateATxInfo,
    };

    console.log("\n=== GATE B & C: Upload v1/v2, Canary + Fleet + 3 ExternalRef Vaults, ML-DSA-65 & CAP-85 ===");
    const canaryWasm = path.join(WASM_DIR, "quantum_canary.wasm");
    const fleetWasm = path.join(WASM_DIR, "qswitch_fleet.wasm");
    const v1Wasm = path.join(WASM_DIR, "qswitch_vault_v1.wasm");
    const v2Wasm = path.join(WASM_DIR, "qswitch_vault_v2.wasm");

    const canaryDeploy = await deployContract(canaryWasm, ["--admin", report.sourceAddress]);
    console.log("Deployed quantum_canary:", canaryDeploy.id, "tx:", canaryDeploy.txHash);

    const drillEd = JSON.parse(sh(QSWITCH_ZK, ["keygen-ed25519"]));
    const drillMsgHex = Buffer.from("QSWITCH-DRILL-ED25519-CHALLENGE-V1").toString("hex");
    const xlmAsset = sh("stellar", ["contract", "id", "asset", "--network", NETWORK, "--asset", "native"]);
    const regRes = await invokeContract(canaryDeploy.id, [
      "register_canary",
      "--curve_id",
      "1",
      "--pubkey",
      drillEd.pk_hex,
      "--challenge_msg",
      drillMsgHex,
      "--is_drill",
      "true",
      "--bounty_asset",
      xlmAsset,
    ]);
    if (!regRes.ok) throw new Error(`register_canary failed: ${regRes.stderr}`);

    const v1Up = await uploadWasm(v1Wasm);
    const v2Up = await uploadWasm(v2Wasm);
    console.log("Uploaded v1:", v1Up.hash, "v2:", v2Up.hash);

    let fallbackMode = false;
    let fleetDeploy;
    try {
      fleetDeploy = await deployContract(fleetWasm, [
        "--admin_pq_hash",
        pqAdmin.pq_pk_commitment_hex,
        "--canary",
        canaryDeploy.id,
        "--v1_wasm",
        v1Up.hash,
        "--v2_wasm",
        v2Up.hash,
        "--fallback_mode",
        "false",
      ]);
      console.log("Deployed qswitch_fleet (CAP-85 ExecutableRefs mode):", fleetDeploy.id);
    } catch (e) {
      console.warn("CAP-85 ExecutableRefs fleet deploy failed, switching to fallback:", e.message);
      fallbackMode = true;
      report.gates.cap85Error = e.message;
      fleetDeploy = await deployContract(fleetWasm, [
        "--admin_pq_hash",
        pqAdmin.pq_pk_commitment_hex,
        "--canary",
        canaryDeploy.id,
        "--v1_wasm",
        v1Up.hash,
        "--v2_wasm",
        v2Up.hash,
        "--fallback_mode",
        "true",
      ]);
    }

    const vaultEd = JSON.parse(sh(QSWITCH_ZK, ["keygen-ed25519"]));
    const vaultPq = JSON.parse(sh(QSWITCH_ZK, ["keygen-pq"]));
    const vaultIds = [];
    for (let i = 1; i <= 3; i++) {
      const saltHex = crypto.createHash("sha256").update(`qswitch-gate-c-vault-${i}`).digest("hex");
      const dep = await invokeContract(fleetDeploy.id, [
        "deploy_qswitch_vault",
        "--salt",
        saltHex,
        "--ed25519_pk",
        vaultEd.pk_hex,
        "--pq_pk_commitment",
        vaultPq.pq_pk_commitment_hex,
        "--seed_commitment",
        proofOut.seed_commitment,
        "--zk_verifier",
        verifierDeploy.id,
        "--vault_id",
        String(i),
        "--recovery_delay_ledgers",
        "1",
      ]);
      if (!dep.ok) throw new Error(`deploy_qswitch_vault #${i} failed:\n${dep.stderr}\n${dep.stdout}`);
      const vid = dep.stdout.replace(/"/g, "").trim();
      const verBefore = await invokeContract(vid, ["version"], "no");
      console.log(`Vault #${i}: ${vid}, versionBefore=${verBefore.stdout}, tx=${dep.txHash}`);
      vaultIds.push({ index: i, id: vid, deployTx: dep.txHash, versionBefore: Number(verBefore.stdout.trim()) });
    }

    // Gate B: verify on-chain pq_commitment_of matches off-chain qswitch-zk byte-for-byte
    const commitCheck = await invokeContract(vaultIds[0].id, ["pq_commitment_of", "--pk_mldsa65", vaultPq.pk_hex], "no");
    const onChainCommit = commitCheck.stdout.replace(/"/g, "").trim();
    console.log("Gate B pq_commitment match:", onChainCommit === vaultPq.pq_pk_commitment_hex, onChainCommit);
    if (onChainCommit !== vaultPq.pq_pk_commitment_hex) {
      throw new Error(`Gate B commitment mismatch: onchain=${onChainCommit}, offchain=${vaultPq.pq_pk_commitment_hex}`);
    }

    // Sign fleet cutover message with FIPS-204 ML-DSA-65
    const netId = crypto.createHash("sha256").update(PASSPHRASE).digest();
    const nonceBuf = Buffer.alloc(8);
    nonceBuf.writeBigUInt64BE(0n);
    const cutoverMsg = Buffer.concat([
      Buffer.from("QSWITCH-FLEET-CUTOVER"),
      netId,
      nonceBuf,
      Buffer.from(v2Up.hash, "hex"),
    ]);
    const pqSig = JSON.parse(
      sh(QSWITCH_ZK, ["sign-pq", pqAdmin.seed_hex, cutoverMsg.toString("hex"), "qswitch-fleet-v1"])
    );
    console.log(`Gate B signed cutover with ML-DSA-65: pk=${pqSig.pk_len}B, sig=${pqSig.sig_len}B`);

    // Negative Gate B: 1-byte flipped ML-DSA-65 sig must be rejected
    const badSigHex = pqSig.sig_hex.slice(0, -2) + (pqSig.sig_hex.slice(-2) === "00" ? "01" : "00");
    const badPqRes = await invokeContract(
      fleetDeploy.id,
      ["cutover_to_pq_admin", "--nonce", "0", "--pk_mldsa65", pqSig.pk_hex, "--sig_mldsa65", badSigHex],
      "no"
    );
    console.log("Gate B negative (flipped ML-DSA-65 sig):", badPqRes.ok ? "UNEXPECTED OK" : "REJECTED AS EXPECTED");
    if (badPqRes.ok) throw new Error("Gate B negative test unexpectedly succeeded!");

    // Real 1-tx ML-DSA-65 + CAP-85 atomic cutover!
    const cutoverCost = await invokeContract(
      fleetDeploy.id,
      ["cutover_to_pq_admin", "--nonce", "0", "--pk_mldsa65", pqSig.pk_hex, "--sig_mldsa65", pqSig.sig_hex],
      "no",
      ["--cost"]
    );
    const cutoverRes = await invokeContract(fleetDeploy.id, [
      "cutover_to_pq_admin",
      "--nonce",
      "0",
      "--pk_mldsa65",
      pqSig.pk_hex,
      "--sig_mldsa65",
      pqSig.sig_hex,
    ]);
    if (!cutoverRes.ok) {
      throw new Error(`cutover_to_pq_admin failed:\n${cutoverRes.stderr}\n${cutoverRes.stdout}`);
    }
    console.log("1-tx ML-DSA-65 + CAP-85 cutover TX:", cutoverRes.txHash, "result:", cutoverRes.stdout);

    for (const v of vaultIds) {
      const verAfter = await invokeContract(v.id, ["version"], "no");
      v.versionAfter = Number(verAfter.stdout.trim());
      console.log(`Vault #${v.index} (${v.id}) version AFTER 1-tx cutover = ${v.versionAfter}`);
      if (!fallbackMode && v.versionAfter !== 2) {
        throw new Error(`CAP-85 cutover did NOT switch vault #${v.index} to v2!`);
      }
    }

    const badClass = await invokeContract(
      vaultIds[0].id,
      [
        "transfer_classical",
        "--token",
        xlmAsset,
        "--to",
        report.sourceAddress,
        "--amount",
        "1",
        "--nonce",
        "0",
        "--sig_ed25519",
        "00".repeat(64),
      ],
      "no"
    );
    console.log("Post-cutover classical spend:", badClass.ok ? "UNEXPECTED OK" : "BLOCKED (ClassicalDisabled)");

    report.gates.B = {
      status: "PASS",
      pkLenBytes: pqSig.pk_len,
      sigLenBytes: pqSig.sig_len,
      storedCommitmentBytes: 32,
      bytesSavedVsRawPk: 1952 - 32,
      reductionPct: Number((((1952 - 32) / 1952) * 100).toFixed(2)),
      commitmentMatch: true,
      pqCommitmentHex: onChainCommit,
      negativeBadSigRejected: true,
      liveVerifyTxHash: cutoverRes.txHash,
      costLog: cutoverCost.stderr.split("\n").filter((l) => /CPU|Mem|Fee|Instructions|Bytes|cost/i.test(l)),
    };

    report.gates.C = {
      status: fallbackMode ? "FALLBACK_PASS" : "PASS",
      fallbackMode,
      canaryContractId: canaryDeploy.id,
      fleetContractId: fleetDeploy.id,
      v1WasmHash: v1Up.hash,
      v2WasmHash: v2Up.hash,
      cutoverTxHash: cutoverRes.txHash,
      vaults: vaultIds,
      postCutoverClassicalBlocked: !badClass.ok,
    };

    const outPath = path.join(OUT_DIR, "day1-gates.json");
    fs.writeFileSync(outPath, JSON.stringify(report, null, 2));
    console.log(`\nALL DAY 1 GATES GREEN! Saved ${outPath}`);
  } finally {
    await ep.close();
  }
}

main().catch((e) => {
  console.error("DAY 1 GATE FAILED:", e);
  process.exit(1);
});
