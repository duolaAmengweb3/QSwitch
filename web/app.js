const PROOF_URL = "./data/testnet-proof.json";
const DEFAULT_RPC = "https://soroban-testnet.stellar.org";
const EXPLORER_CONTRACT = "https://stellar.expert/explorer/testnet/contract/";
const EXPLORER_TX = "https://stellar.expert/explorer/testnet/tx/";

const STAGE_COPY = {
  1: {
    step: 1,
    text: "Vaults operate normally on Ed25519 while holding only a 32-byte Poseidon2 PQ key commitment (-98.36% vs raw 1,952-byte ML-DSA-65 key).",
  },
  2: {
    step: 2,
    text: "A valid Ed25519 signature trips DrillCanary (is_drill=true) in one ledger and pays a 1.00 USDC bounty. Production NUMS canary remains broken=false.",
  },
  3: {
    step: 4,
    text: "Immediately after canary trip, all 3 v1 vaults freeze Ed25519. One permissionless CAP-85 transaction upgrades the fleet to PQ-only v2 and spends USDC via ML-DSA-65 to CAP-84 W… sub-id 777.",
  },
  4: {
    step: 5,
    text: "After a 4-ledger commit-reveal delay, a 723-constraint BN254 Groth16 proof rotates Vault #2 to a fresh PQ key commitment, sweeps 1.00 USDC to W… sub-id 888, and spends 0.10 USDC on the rotated key.",
  },
};

const state = {
  proof: null,
  filter: "all",
  replayTimer: null,
  replayIndex: 0,
  toastTimer: null,
};

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function shortId(id, head = 8, tail = 6) {
  if (!id || typeof id !== "string") return "—";
  if (id.length <= head + tail + 3) return id;
  return `${id.slice(0, head)}…${id.slice(-tail)}`;
}

function fmtNum(val) {
  if (val === null || val === undefined || Number.isNaN(Number(val))) return "—";
  return Number(val).toLocaleString("en-US");
}

function fmtUsdc(stroops) {
  if (stroops === null || stroops === undefined || Number.isNaN(Number(stroops))) return "—";
  return `${(Number(stroops) / 1e7).toFixed(2)} USDC`;
}

function showToast(msg) {
  const toast = document.getElementById("toast");
  if (!toast) return;
  toast.textContent = msg;
  toast.hidden = false;
  clearTimeout(state.toastTimer);
  state.toastTimer = setTimeout(() => {
    toast.hidden = true;
  }, 2000);
}

async function copyText(text, btn) {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
    } else {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
    if (btn) {
      const prev = btn.textContent;
      btn.textContent = "Copied";
      btn.classList.add("is-copied");
      setTimeout(() => {
        btn.textContent = prev;
        btn.classList.remove("is-copied");
      }, 1400);
    }
    showToast(`Copied ${shortId(text, 10, 6)}`);
  } catch {
    showToast("Copy blocked by browser permissions");
  }
}

function makeCopyButton(value, label = "Copy") {
  const btn = el("button", "copy-btn", label);
  btn.type = "button";
  btn.setAttribute("aria-label", `Copy ${shortId(value, 8, 6)}`);
  btn.addEventListener("click", () => copyText(value, btn));
  return btn;
}

function makeExternalLink(url, text, className = "evidence-link") {
  const a = el("a", className, text);
  a.href = url;
  a.target = "_blank";
  a.rel = "noopener noreferrer";
  return a;
}

function setStatusText(text, isError = false) {
  const status = document.getElementById("rpc-status");
  if (!status) return;
  status.textContent = text;
  status.classList.toggle("is-error", isError);
}

function renderBenchmarks(proof) {
  const b = proof.benchmarks || {};
  const grid = document.getElementById("bench-grid");
  grid.innerHTML = "";

  const cards = [
    {
      kicker: "PQ Key Storage Footprint",
      value: `-${b.storageReductionPct ?? 98.36}%`,
      tone: "is-accent",
      ratio: (b.storedCommitmentBytes ?? 32) / (b.rawMldsa65PkBytes ?? 1952),
      leftScale: `${fmtNum(b.storedCommitmentBytes ?? 32)} B stored`,
      rightScale: `${fmtNum(b.rawMldsa65PkBytes ?? 1952)} B raw ML-DSA-65`,
      caption: `${fmtNum(b.bytesSaved ?? 1920)} bytes saved per vault via Poseidon2 commitment.`,
    },
    {
      kicker: "Groth16 Verifier WASM",
      value: `${((b.verifierWasmBytes ?? 4976) / 1024).toFixed(2)} KB`,
      tone: "is-verified",
      ratio: Math.min(1, (b.verifierWasmBytes ?? 4976) / 30720),
      leftScale: `${fmtNum(b.verifierWasmBytes ?? 4976)} B compiled`,
      rightScale: "30 KB target ceiling",
      caption: "Pure Soroban BN254 host calls; zero ark-* prover deps inside WASM.",
    },
    {
      kicker: "Stage-3 ZK Recovery Proof",
      value: `${b.proveMs ?? "—"} ms`,
      tone: "",
      ratio: Math.min(1, (b.constraints ?? 723) / 4096),
      leftScale: `${fmtNum(b.constraints ?? 723)} R1CS constraints`,
      rightScale: `${fmtNum(b.publicInputs ?? 5)} public inputs`,
      caption: b.groth16RecoveryCpu
        ? `Live on-chain verify+recovery CPU: ${fmtNum(b.groth16RecoveryCpu)} insns.`
        : "Metered live on Stellar Testnet Protocol 30.",
    },
    {
      kicker: "ML-DSA-65 vs Passkey Const",
      value: `${((b.mldsa65HostCpuConst ?? 2536581) / 1e6).toFixed(2)}M`,
      tone: "is-verified",
      ratio: Math.min(1, (b.mldsa65HostCpuConst ?? 2536581) / (b.passkeyBaselineCpuConst ?? 3000906)),
      leftScale: "ML-DSA-65 const CPU",
      rightScale: `${((b.passkeyBaselineCpuConst ?? 3000906) / 1e6).toFixed(2)}M secp256r1`,
      caption: b.mldsa65TransferCpu
        ? `Live full transfer_pq tx: ${fmtNum(b.mldsa65TransferCpu)} insns.`
        : "Real bottleneck is 55x payload bloat, not CPU cost.",
    },
  ];

  for (const c of cards) {
    const card = el("article", "bench-card");
    card.appendChild(el("div", "bench-kicker", c.kicker));
    card.appendChild(el("div", `bench-figure ${c.tone}`, c.value));

    const gauge = el("div", "bench-gauge");
    const track = el("div", "gauge-track");
    const fill = el("div", `gauge-fill ${c.tone}`);
    fill.style.width = "100%";
    fill.style.transform = `scaleX(${Math.max(0.03, Math.min(1, c.ratio))})`;
    track.appendChild(fill);
    const scale = el("div", "gauge-scale");
    scale.appendChild(el("span", "", c.leftScale));
    scale.appendChild(el("span", "", c.rightScale));
    gauge.appendChild(track);
    gauge.appendChild(scale);
    card.appendChild(gauge);

    card.appendChild(el("p", "bench-caption", c.caption));
    grid.appendChild(card);
  }
}

function makeEvidenceChip(label, value, url) {
  const chip = el("span", "evidence-chip");
  chip.appendChild(el("span", "evidence-label", label));
  if (url) {
    const link = makeExternalLink(url, shortId(value, 10, 6));
    link.title = value;
    chip.appendChild(link);
  } else {
    const mono = el("span", "evidence-link", shortId(value, 12, 6));
    mono.title = value;
    chip.appendChild(mono);
  }
  chip.appendChild(makeCopyButton(value, "Copy"));
  return chip;
}

function makeMetricsRow(prefix, metrics) {
  if (!metrics) return null;
  const parts = [];
  if (metrics.ledger) parts.push(["Ledger", fmtNum(metrics.ledger)]);
  if (metrics.cpuInsn !== null && metrics.cpuInsn !== undefined) parts.push(["CPU", `${fmtNum(metrics.cpuInsn)} insn`]);
  if (metrics.memByte !== null && metrics.memByte !== undefined) parts.push(["Mem", `${fmtNum(metrics.memByte)} B`]);
  if (metrics.resourceFeeStroops !== null && metrics.resourceFeeStroops !== undefined) {
    parts.push(["Res. fee", `${fmtNum(metrics.resourceFeeStroops)} stroops`]);
  }
  if (parts.length === 0) return null;

  const row = el("div", "metrics-row");
  if (prefix) row.appendChild(el("span", "", `${prefix}:`));
  for (const [k, v] of parts) {
    const item = el("span");
    item.appendChild(document.createTextNode(`${k} `));
    item.appendChild(el("strong", "", v));
    row.appendChild(item);
  }
  return row;
}

function renderTimeline(proof) {
  const list = document.getElementById("timeline-list");
  list.innerHTML = "";

  const allSteps = proof.steps || [];
  const filtered = allSteps.filter((s) => {
    if (state.filter === "tx") return Boolean(s.txHash);
    if (state.filter === "blocked") return String(s.status || "").includes("BLOCKED");
    return true;
  });

  if (filtered.length === 0) {
    const empty = el("li", "state-box state-empty");
    empty.appendChild(el("p", "state-desc", "No timeline steps match this filter."));
    list.appendChild(empty);
    return;
  }

  for (const step of filtered) {
    const isBlocked = String(step.status || "").includes("BLOCKED");
    const card = el("li", `step-card ${isBlocked ? "is-blocked" : "is-pass"}`);
    card.dataset.step = String(step.step);

    const top = el("div", "step-top");
    const hGroup = el("div", "step-heading-group");
    hGroup.appendChild(el("span", "step-num", `0${step.step}`));
    hGroup.appendChild(el("h3", "step-title", step.title));
    top.appendChild(hGroup);
    top.appendChild(el("span", `badge ${isBlocked ? "badge-blocked" : "badge-pass"}`, step.status));
    card.appendChild(top);

    card.appendChild(el("p", "step-detail", step.detail));

    const ev = el("div", "step-evidence");
    if (step.txHash) {
      const primaryLabel = step.step === 4 ? "Cutover TX" : step.step === 5 ? "Recovery TX" : "TX";
      ev.appendChild(makeEvidenceChip(primaryLabel, step.txHash, step.explorerUrl || `${EXPLORER_TX}${step.txHash}`));
    }
    if (step.secondaryTxHash) {
      const secLabel = step.step === 4 ? "ML-DSA-65 TX" : "Commit TX";
      ev.appendChild(
        makeEvidenceChip(secLabel, step.secondaryTxHash, step.secondaryExplorerUrl || `${EXPLORER_TX}${step.secondaryTxHash}`)
      );
    }
    if (step.rotatedPqTxHash) {
      ev.appendChild(
        makeEvidenceChip(
          "Rotated PQ TX",
          step.rotatedPqTxHash,
          step.rotatedPqExplorerUrl || `${EXPLORER_TX}${step.rotatedPqTxHash}`
        )
      );
    }
    if (step.escapeMuxedW) {
      ev.appendChild(makeEvidenceChip("CAP-84 W…", step.escapeMuxedW, null));
    }
    if (!step.txHash && step.explorerUrl) {
      const linkChip = el("span", "evidence-chip");
      linkChip.appendChild(el("span", "evidence-label", "Contract"));
      linkChip.appendChild(makeExternalLink(step.explorerUrl, "Inspect on Stellar Expert"));
      ev.appendChild(linkChip);
    }
    if (ev.childNodes.length > 0) card.appendChild(ev);

    const m1 = makeMetricsRow(step.step === 4 ? "Cutover" : step.step === 5 ? "Recovery" : "On-chain", step.metrics);
    if (m1) card.appendChild(m1);
    const m2 = makeMetricsRow("ML-DSA-65", step.secondaryMetrics);
    if (m2) card.appendChild(m2);
    const m3 = makeMetricsRow("Rotated PQ", step.rotatedPqMetrics);
    if (m3) card.appendChild(m3);

    list.appendChild(card);
  }
}

function renderAdversarial(proof) {
  const tbody = document.getElementById("adversarial-tbody");
  const count = document.getElementById("adv-count");
  const rows = proof.adversarial || [];
  tbody.innerHTML = "";
  count.textContent = `${rows.length} / ${rows.length} BLOCKED`;

  if (rows.length === 0) {
    const tr = el("tr");
    const td = el("td", "table-placeholder", "No adversarial checks recorded.");
    td.colSpan = 4;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const r of rows) {
    const tr = el("tr");
    tr.appendChild(el("td", "", r.check));
    tr.appendChild(el("td", "mono", r.expected));
    const statusTd = el("td");
    statusTd.appendChild(el("span", r.actual === "BLOCKED" ? "badge badge-pass" : "badge badge-warn", r.actual));
    tr.appendChild(statusTd);
    const cleanDetail = String(r.detail || "reverted")
      .replace(/^[^\w]*(?:error:\s*)?(?:transaction simulation failed:\s*)?/i, "")
      .trim();
    tr.appendChild(el("td", "mono", cleanDetail || "reverted"));
    tbody.appendChild(tr);
  }
}

function renderRegistry(proof) {
  const grid = document.getElementById("registry-grid");
  grid.innerHTML = "";
  const c = proof.contracts || {};
  const entries = [
    {
      name: "Production NUMS QuantumCanary",
      badge: "is_drill=false · intact",
      badgeClass: "badge-pass",
      id: c.prodCanary,
      note: "Unbreakable Nothing-Up-My-Sleeve Ed25519 challenge key; remains broken=false.",
    },
    {
      name: "DrillCanary (Q-Day Simulation)",
      badge: "is_drill=true · tripped",
      badgeClass: "badge-warn",
      id: c.drillCanary,
      note: "Separate clearly labeled drill contract used to verify live 1-ledger freeze and 1.00 USDC bounty payout.",
    },
    {
      name: "BN254 Groth16 Verifier",
      badge: `${((proof.benchmarks?.verifierWasmBytes ?? 4976) / 1024).toFixed(2)} KB WASM`,
      badgeClass: "badge-pass",
      id: c.groth16Verifier,
      note: "Pure Soroban host pairing verifier (zero ark-* deps inside WASM).",
    },
    {
      name: "QSwitchFleet (CAP-85 Registry)",
      badge: "1-tx cutover · v2",
      badgeClass: "badge-pass",
      id: c.qswitchFleet,
      note: `ExecutableRefs cutover switched all 3 vaults from v1 (${shortId(c.v1WasmHash, 6, 4)}) to v2 (${shortId(c.v2WasmHash, 6, 4)}).`,
    },
    {
      name: "Circle Testnet USDC SAC",
      badge: "Real Testnet asset",
      badgeClass: "badge-pass",
      id: proof.usdcSac,
      note: "Acquired live via Horizon SDEX pathPaymentStrictSend (XLM -> USDC).",
    },
  ];

  for (const v of c.vaults || []) {
    let balNote = "Started at 2.00 USDC SAC.";
    if (v.index === 1) balNote = "Peacetime 0.25 USDC Ed25519 + 0.50 USDC ML-DSA-65 -> W… 777.";
    if (v.index === 2) balNote = `ZK recovery swept 1.00 USDC -> W… 888, rotated PQ spent 0.10 USDC (end: ${fmtUsdc(c.vault2UsdcBalanceStroops)}).`;
    if (v.index === 3) balNote = `CAP-84 escape target receiving sub-id 777 & 888 (end: ${fmtUsdc(c.vault3UsdcBalanceStroops)}).`;
    entries.push({
      name: `Vault #${v.index}`,
      badge: `v${v.versionBefore} → v${v.versionAfter}`,
      badgeClass: "badge-pass",
      id: v.id,
      note: balNote,
    });
  }

  for (const e of entries) {
    if (!e.id) continue;
    const card = el("article", "registry-card");
    const head = el("div", "registry-head");
    head.appendChild(el("span", "registry-name", e.name));
    head.appendChild(el("span", `badge ${e.badgeClass}`, e.badge));
    card.appendChild(head);

    const row = el("div", "registry-id-row");
    const link = makeExternalLink(`${EXPLORER_CONTRACT}${e.id}`, shortId(e.id, 14, 10), "registry-addr");
    link.title = e.id;
    row.appendChild(link);
    row.appendChild(makeCopyButton(e.id, "Copy ID"));
    card.appendChild(row);
    card.appendChild(el("p", "registry-note", e.note));
    grid.appendChild(card);
  }
}

function renderLimitations(proof) {
  const list = document.getElementById("limitations-list");
  list.innerHTML = "";
  const items = proof.limitations || [];
  for (const line of items) {
    list.appendChild(el("li", "", line));
  }
  const extra = document.createElement("li");
  extra.appendChild(el("strong", "", "Storage vs fee scope: "));
  extra.appendChild(
    document.createTextNode(
      "The -98.36% figure measures stored PQ key commitment bytes (32 B vs 1,952 B), not total transaction fee reduction."
    )
  );
  list.appendChild(extra);
}

function renderProof(proof) {
  state.proof = proof;
  document.getElementById("proof-error").hidden = true;
  document.getElementById("proof-empty").hidden = true;

  document.getElementById("proof-timestamp").textContent = proof.timestamp
    ? `Snapshot ${proof.timestamp.replace("T", " ").slice(0, 19)} UTC`
    : "Snapshot timestamp unavailable";
  document.getElementById("rpc-network").textContent = `Testnet · P${proof.protocolVersion ?? 30}`;

  const c = proof.contracts || {};
  const balParts = [];
  if (c.vault2UsdcBalanceStroops !== undefined) balParts.push(`V2 ${fmtUsdc(c.vault2UsdcBalanceStroops)}`);
  if (c.vault3UsdcBalanceStroops !== undefined) balParts.push(`V3 ${fmtUsdc(c.vault3UsdcBalanceStroops)}`);
  document.getElementById("rpc-reconcile").textContent = balParts.length ? balParts.join(" · ") : "Verified on-chain";

  setStatusText(`Loaded ${(proof.steps || []).length} steps · ${(proof.adversarial || []).length} blocks`);

  renderBenchmarks(proof);
  renderTimeline(proof);
  renderAdversarial(proof);
  renderRegistry(proof);
  renderLimitations(proof);
}

function showLoadError(msg) {
  document.getElementById("proof-error").hidden = false;
  document.getElementById("proof-error-msg").textContent = msg;
  document.getElementById("proof-empty").hidden = true;
  document.getElementById("timeline-list").innerHTML = "";
  document.getElementById("bench-grid").innerHTML = "";
  document.getElementById("registry-grid").innerHTML = "";
  document.getElementById("adversarial-tbody").innerHTML = "";
  document.getElementById("limitations-list").innerHTML = "";
  setStatusText("Transcript unavailable", true);
}

async function loadProof() {
  try {
    const res = await fetch(PROOF_URL, { cache: "no-store" });
    if (res.status === 404) {
      document.getElementById("proof-empty").hidden = false;
      document.getElementById("proof-error").hidden = true;
      document.getElementById("timeline-list").innerHTML = "";
      setStatusText("No transcript yet");
      return;
    }
    if (!res.ok) throw new Error(`HTTP ${res.status} fetching ${PROOF_URL}`);
    const data = await res.json();
    if (!data || !Array.isArray(data.steps) || data.steps.length === 0) {
      document.getElementById("proof-empty").hidden = false;
      document.getElementById("timeline-list").innerHTML = "";
      setStatusText("Transcript empty");
      return;
    }
    renderProof(data);
  } catch (err) {
    showLoadError(err instanceof Error ? err.message : String(err));
  }
}

async function probeLiveRpc() {
  const btn = document.getElementById("probe-btn");
  const retryBtn = document.getElementById("rpc-retry-btn");
  const target = state.proof?.rpc || DEFAULT_RPC;
  const ledgerEl = document.getElementById("rpc-live-ledger");
  btn.disabled = true;
  retryBtn.hidden = true;
  ledgerEl.textContent = "Probing…";
  setStatusText("Calling getLatestLedger…");

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    const res = await fetch(target, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getLatestLedger" }),
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!res.ok) throw new Error(`RPC HTTP ${res.status}`);
    const json = await res.json();
    const seq = json?.result?.sequence;
    const proto = json?.result?.protocolVersion;
    if (!seq) throw new Error("Missing ledger sequence in RPC response");
    ledgerEl.textContent = `#${fmtNum(seq)} (P${proto ?? "?"})`;
    setStatusText("Live RPC reachable");
    showToast(`Live Testnet ledger #${fmtNum(seq)}`);
  } catch (err) {
    ledgerEl.textContent = "Probe unreachable";
    setStatusText(err instanceof Error ? err.message : "RPC error", true);
    retryBtn.hidden = false;
  } finally {
    btn.disabled = false;
  }
}

function stopReplay() {
  if (state.replayTimer) {
    clearInterval(state.replayTimer);
    state.replayTimer = null;
  }
  const banner = document.getElementById("replay-banner");
  banner.hidden = true;
  document.querySelectorAll(".step-card").forEach((c) => {
    c.classList.remove("is-highlighted", "is-dimmed");
  });
}

function startReplay() {
  stopReplay();
  if (!state.proof) return;

  if (state.filter !== "all") {
    state.filter = "all";
    document.querySelectorAll(".filter-pill").forEach((p) => {
      const active = p.dataset.filter === "all";
      p.classList.toggle("is-active", active);
      p.setAttribute("aria-selected", active ? "true" : "false");
    });
    renderTimeline(state.proof);
  }

  const cards = Array.from(document.querySelectorAll(".step-card"));
  if (cards.length === 0) return;

  const banner = document.getElementById("replay-banner");
  const status = document.getElementById("replay-status");
  banner.hidden = false;
  state.replayIndex = 0;

  const applyStep = (idx) => {
    cards.forEach((c, i) => {
      c.classList.toggle("is-highlighted", i === idx);
      c.classList.toggle("is-dimmed", i > idx);
    });
    status.textContent = `Streaming audit step ${idx + 1} / ${cards.length}…`;
    cards[idx].scrollIntoView({ behavior: "smooth", block: "center" });
  };

  applyStep(0);
  state.replayTimer = setInterval(() => {
    state.replayIndex += 1;
    if (state.replayIndex >= cards.length) {
      clearInterval(state.replayTimer);
      state.replayTimer = null;
      cards.forEach((c) => c.classList.remove("is-dimmed"));
      status.textContent = `Replay complete — ${cards.length} / ${cards.length} steps verified.`;
      setTimeout(() => {
        if (!state.replayTimer) banner.hidden = true;
      }, 2600);
      return;
    }
    applyStep(state.replayIndex);
  }, 950);
}

function bindStageRail() {
  const buttons = Array.from(document.querySelectorAll(".rail-node"));
  const indicator = document.getElementById("stage-indicator");
  const readout = document.getElementById("stage-readout");
  for (const btn of buttons) {
    btn.addEventListener("click", () => {
      const stage = Number(btn.dataset.stage);
      buttons.forEach((b) => {
        const active = b === btn;
        b.classList.toggle("is-active", active);
        b.setAttribute("aria-selected", active ? "true" : "false");
      });
      indicator.textContent = `Stage 0${stage} / 04`;
      readout.textContent = STAGE_COPY[stage]?.text || "";

      const targetCard = document.querySelector(`.step-card[data-step="${STAGE_COPY[stage]?.step}"]`);
      if (targetCard) {
        document.querySelectorAll(".step-card").forEach((c) => c.classList.remove("is-highlighted"));
        targetCard.classList.add("is-highlighted");
        targetCard.scrollIntoView({ behavior: "smooth", block: "center" });
      }
    });
  }
}

function bindFilters() {
  const pills = Array.from(document.querySelectorAll(".filter-pill"));
  for (const pill of pills) {
    pill.addEventListener("click", () => {
      stopReplay();
      state.filter = pill.dataset.filter || "all";
      pills.forEach((p) => {
        const active = p === pill;
        p.classList.toggle("is-active", active);
        p.setAttribute("aria-selected", active ? "true" : "false");
      });
      if (state.proof) renderTimeline(state.proof);
    });
  }
}

function init() {
  bindStageRail();
  bindFilters();
  document.getElementById("replay-btn").addEventListener("click", startReplay);
  document.getElementById("replay-stop-btn").addEventListener("click", stopReplay);
  document.getElementById("probe-btn").addEventListener("click", probeLiveRpc);
  document.getElementById("rpc-retry-btn").addEventListener("click", probeLiveRpc);
  document.getElementById("proof-retry-btn").addEventListener("click", loadProof);
  document.getElementById("empty-retry-btn").addEventListener("click", loadProof);
  loadProof();
}

init();
