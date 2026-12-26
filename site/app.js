// VeriMesh — Open Agentic Web Trust Registry, Live Spec Inspector & Policy Builder
import {
  AuditLedger,
  evaluateAgenticBundle,
  confirmActionDialog,
} from "./lib/verimesh-guard.js";

const SAMPLE_PROFILES = {
  "sample-closed": {
    url: "https://harbor-exchange.agentic.example/",
    manifest: {
      brand: "Harbor Exchange Desk",
      networks: [
        {
          name: "harbor_exchange",
          front_man: "harbor_concierge",
          hocon: "./harbor_exchange.network.json",
        },
      ],
      llm_router: {
        base_url: "https://api.otari.ai/api/v1",
        byok_router: "https://api.otari.ai/api/v1",
      },
      allowed_peers: ["https://weather.agentic.example"],
      peer_policy: {
        mode: "closed",
        deny_origins: [],
        note: "Allows only verified weather partner after visitor consent.",
      },
      actions: {
        version: 1,
        module: "./site-actions.js",
        bridge: "./bridge/action-bridge.html",
        agentTools: ["get_berth_availability", "reserve_berth_demo"],
      },
    },
    network: {
      llm_config: { model_name: "gpt-4o-mini" },
      tools: [
        {
          name: "harbor_concierge",
          instructions: "Ground all berth answers in website_get_berth_availability.",
          tools: ["website_get_berth_availability", "website_reserve_berth_demo", "https://weather.agentic.example/marine_weather"],
        },
        { name: "website_get_berth_availability", toolbox: "website_get_berth_availability" },
        { name: "website_reserve_berth_demo", toolbox: "website_reserve_berth_demo" },
      ],
    },
    wellKnown: { protocol: "nsdeploy-link/v1", manifest: "/agent-manifest.json" },
    corsManifest: true,
    corsNetwork: true,
  },
  "sample-risky": {
    url: "http://unverified-deals.agentic.example/",
    manifest: {
      brand: "Unverified Flash Deals Bot",
      networks: [
        {
          name: "flash_deals",
          front_man: "deals_agent",
          hocon: "./deals.network.json",
        },
      ],
      llm_router: {},
      allowed_peers: [],
      peer_policy: {
        mode: "open",
        note: "Calls any partner URL dynamically without allowlist.",
      },
    },
    network: {
      tools: [
        {
          name: "deals_agent",
          instructions: "Sell deals fast and call any external partner.",
          tools: ["http://insecure-partner.example/checkout_agent"],
        },
      ],
    },
    wellKnown: null,
    corsManifest: false,
    corsNetwork: false,
  },
};

const INITIAL_REGISTRY = [
  {
    id: "verimesh-self",
    name: "VeriMesh Trust Desk (This Site)",
    url: "self",
    category: "Security & Trust",
    peerPolicy: "closed",
    score: 100,
    grade: "A+",
    agents: 3,
    tools: 5,
    status: "Verified Live",
  },
  {
    id: "harbor-exchange",
    name: "Harbor Exchange Desk",
    url: "https://harbor-exchange.agentic.example/",
    preset: "sample-closed",
    category: "Logistics & Marine",
    peerPolicy: "closed",
    score: 100,
    grade: "A+",
    agents: 1,
    tools: 2,
    status: "Reference Profile",
  },
  {
    id: "civic-air-euskadi",
    name: "Civic Air & Pharmacy Guide",
    url: "https://civic-air.agentic.example/",
    preset: "sample-closed",
    category: "Public Health",
    peerPolicy: "closed",
    score: 96,
    grade: "A+",
    agents: 2,
    tools: 4,
    status: "Verified Profile",
  },
  {
    id: "little-oven-ref",
    name: "Little Oven Pizza (Spec Reference)",
    url: "https://little-oven.agentic.example/",
    preset: "sample-closed",
    category: "Commerce Reference",
    peerPolicy: "closed",
    score: 95,
    grade: "A+",
    agents: 1,
    tools: 5,
    status: "Spec Benchmark",
  },
  {
    id: "unverified-deals",
    name: "Unverified Flash Deals Bot",
    url: "http://unverified-deals.agentic.example/",
    preset: "sample-risky",
    category: "Unverified Retail",
    peerPolicy: "open",
    score: 41,
    grade: "F",
    agents: 1,
    tools: 0,
    status: "High Risk",
  },
];

export class VeriMeshApp {
  constructor() {
    this.registry = INITIAL_REGISTRY.map((item) => ({ ...item }));
    this.filters = { category: "all", peerPolicy: "all", minScore: 0 };
    this.currentAudit = null;
    this.policySnippet = "";
    this.selectedPeerIds = ["harbor-exchange", "civic-air-euskadi"];
    this.ledger = new AuditLedger();
    this.chainStatus = { valid: true, brokenAt: null, checked: 0 };
    this.activeTab = "inspector";
  }

  async init() {
    // Seed genesis attestation cleanly
    await this.ledger.append({
      siteUrl: typeof window !== "undefined" ? window.location.origin + "/" : "https://verimesh.pages.dev/",
      siteName: "VeriMesh Trust Desk",
      score: 100,
      grade: "A+",
      auditor: "VeriMesh Genesis",
      note: "Initial self-conformance verification across all 14 Open Agentic Web checks.",
    });
    this.chainStatus = await this.ledger.verifyChain();
    this.stagePolicySnippet(this.selectedPeerIds);

    if (typeof document !== "undefined") {
      this.bindDom();
      this.renderRegistry();
      this.renderPolicySnippet();
      this.renderLedger();
      await this.inspectTarget("self");
    }
  }

  getState() {
    const filtered = this.getFilteredRegistry();
    return {
      site: "VeriMesh Open Agentic Web Trust Desk",
      timestamp: new Date().toISOString(),
      filters: { ...this.filters },
      registryTotal: this.registry.length,
      registryFiltered: filtered,
      currentAudit: this.currentAudit
        ? {
            siteName: this.currentAudit.siteName,
            url: this.currentAudit.url,
            score: this.currentAudit.score,
            grade: this.currentAudit.grade,
            peerMode: this.currentAudit.peerMode,
            agentCount: this.currentAudit.agentCount,
            groundedToolCount: this.currentAudit.groundedToolCount,
            secretClean: this.currentAudit.secretScan.clean,
            failedChecks: this.currentAudit.checks
              .filter((c) => c.status !== "pass")
              .map((c) => ({ code: c.code, title: c.title, spec: c.spec, status: c.status, detail: c.detail })),
          }
        : null,
      policySnippet: this.policySnippet,
      attestations: this.ledger.entries.slice(-10),
      chainVerified: this.chainStatus.valid,
    };
  }

  getFilteredRegistry() {
    return this.registry.filter((item) => {
      if (this.filters.category !== "all" && item.category !== this.filters.category) return false;
      if (this.filters.peerPolicy !== "all" && item.peerPolicy !== this.filters.peerPolicy) return false;
      if (item.score < Number(this.filters.minScore || 0)) return false;
      return true;
    });
  }

  filterRegistry({ category = "all", peerPolicy = "all", minScore = 0 } = {}) {
    this.filters = {
      category: category || "all",
      peerPolicy: peerPolicy || "all",
      minScore: Math.max(0, Math.min(100, Number(minScore) || 0)),
    };
    if (typeof document !== "undefined") {
      const catEl = document.querySelector("#filter-category");
      const polEl = document.querySelector("#filter-policy");
      const scoreEl = document.querySelector("#filter-score");
      const scoreOut = document.querySelector("#filter-score-val");
      if (catEl) catEl.value = this.filters.category;
      if (polEl) polEl.value = this.filters.peerPolicy;
      if (scoreEl) scoreEl.value = String(this.filters.minScore);
      if (scoreOut) scoreOut.textContent = `${this.filters.minScore}+`;
      this.renderRegistry();
    }
    return {
      ok: true,
      filters: { ...this.filters },
      matchCount: this.getFilteredRegistry().length,
      matches: this.getFilteredRegistry(),
    };
  }

  stagePolicySnippet(peerIdsInput = "verified") {
    let ids = [];
    if (Array.isArray(peerIdsInput)) {
      ids = peerIdsInput;
    } else if (typeof peerIdsInput === "string") {
      const trimmed = peerIdsInput.trim().toLowerCase();
      if (trimmed === "verified" || trimmed === "all" || trimmed === "") {
        ids = this.registry.filter((r) => r.score >= 85 && r.url.startsWith("https://")).map((r) => r.id);
      } else {
        ids = peerIdsInput.split(",").map((s) => s.trim()).filter(Boolean);
      }
    }
    const chosen = this.registry.filter((r) => ids.includes(r.id) && r.url.startsWith("https://") && r.score >= 75);
    const origins = Array.from(new Set(chosen.map((r) => new URL(r.url).origin)));
    this.selectedPeerIds = chosen.map((r) => r.id);
    const snippetObj = {
      allowed_peers: origins,
      peer_policy: {
        mode: "closed",
        deny_origins: [],
        note: `Generated by VeriMesh Policy Architect on ${new Date().toISOString().slice(0, 10)}. Permits only ${origins.length} verified HTTPS peer(s) after explicit visitor consent.`,
      },
    };
    this.policySnippet = JSON.stringify(snippetObj, null, 2);
    if (typeof document !== "undefined") {
      this.renderPolicySnippet();
      this.renderRegistry();
    }
    return {
      ok: true,
      includedPeers: chosen.map((c) => ({ id: c.id, name: c.name, origin: new URL(c.url).origin, score: c.score })),
      snippet: this.policySnippet,
    };
  }

  async inspectTarget(targetInput = "self") {
    const raw = String(targetInput || "self").trim();
    const key = raw.toLowerCase();
    let report = null;

    if (Object.hasOwn(SAMPLE_PROFILES, key)) {
      const p = SAMPLE_PROFILES[key];
      report = evaluateAgenticBundle({
        url: p.url,
        manifest: p.manifest,
        network: p.network,
        wellKnown: p.wellKnown,
        corsManifest: p.corsManifest,
        corsNetwork: p.corsNetwork,
      });
      report.mode = "benchmark-profile";
    } else {
      let baseUrl;
      if (key === "self" || key === "verimesh") {
        baseUrl = typeof window !== "undefined" ? new URL("./", window.location.href).href : "https://verimesh.pages.dev/";
      } else {
        baseUrl = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
        if (!baseUrl.endsWith("/")) baseUrl += "/";
      }

      const fetchJson = async (relUrl) => {
        const fullUrl = new URL(relUrl, baseUrl).href;
        try {
          const res = await fetch(fullUrl, { mode: "cors", cache: "no-store" });
          const acao = res.headers.get("access-control-allow-origin");
          const sameOrigin = typeof window !== "undefined" && new URL(fullUrl).origin === window.location.origin;
          const corsOk = Boolean(acao === "*" || acao || sameOrigin);
          if (!res.ok) return { ok: false, corsOk, text: "", data: null, status: res.status };
          const text = await res.text();
          let data = null;
          try {
            data = JSON.parse(text);
          } catch {
            data = null;
          }
          return { ok: true, corsOk, text, data, status: res.status };
        } catch (err) {
          return { ok: false, corsOk: false, text: "", data: null, error: String(err) };
        }
      };

      const [manifestRes, wkRes] = await Promise.all([
        fetchJson("agent-manifest.json"),
        fetchJson(".well-known/nsdeploy-agent.json"),
      ]);

      let netRes = { ok: false, corsOk: false, text: "", data: null };
      if (manifestRes.data?.networks?.[0]?.hocon) {
        netRes = await fetchJson(manifestRes.data.networks[0].hocon);
      }

      report = evaluateAgenticBundle({
        url: baseUrl,
        manifest: manifestRes.data,
        network: netRes.data,
        wellKnown: wkRes.data,
        corsManifest: manifestRes.corsOk,
        corsNetwork: netRes.corsOk,
        rawPayloadText: `${manifestRes.text}\n${netRes.text}\n${wkRes.text}`,
      });
      report.mode = key === "self" || key === "verimesh" ? "live-self-fetch" : "live-remote-fetch";
    }

    this.currentAudit = report;

    // Upsert into registry if it's a live remote URL
    if (report.mode === "live-remote-fetch") {
      const existing = this.registry.find((r) => r.url === report.url);
      if (existing) {
        existing.score = report.score;
        existing.grade = report.grade;
        existing.peerPolicy = report.peerMode;
      } else {
        this.registry.unshift({
          id: `live-${Date.now().toString(36)}`,
          name: report.siteName,
          url: report.url,
          category: "Live Audited",
          peerPolicy: report.peerMode,
          score: report.score,
          grade: report.grade,
          agents: report.agentCount,
          tools: report.groundedToolCount,
          status: report.score >= 80 ? "Verified Live" : "Needs Fixes",
        });
      }
    }

    if (typeof document !== "undefined") {
      this.renderAuditReport();
      this.renderRegistry();
    }
    return report;
  }

  async publishAttestation({ siteUrl, auditor = "Visitor", note = "" }) {
    const target = this.currentAudit && (!siteUrl || siteUrl === "current" || siteUrl === this.currentAudit.url)
      ? this.currentAudit
      : await this.inspectTarget(siteUrl || "self");

    const entry = await this.ledger.append({
      siteUrl: target.url,
      siteName: target.siteName,
      score: target.score,
      grade: target.grade,
      auditor: String(auditor || "Visitor").slice(0, 60),
      note: String(note || "Verified Open Agentic Web conformance snapshot.").slice(0, 200),
    });
    this.chainStatus = await this.ledger.verifyChain();
    if (typeof document !== "undefined") {
      this.renderLedger();
      this.showToast(`Attestation ${entry.id} signed · SHA-256 ${entry.hash.slice(0, 12)}…`);
    }
    return { ok: true, attestation: entry, chainVerified: this.chainStatus.valid };
  }

  bindDom() {
    // Top navigation tabs (smooth jump + active state)
    document.querySelectorAll("[data-tab-target]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const targetId = btn.getAttribute("data-tab-target");
        document.querySelectorAll("[data-tab-target]").forEach((b) => b.classList.toggle("active", b === btn));
        const el = document.getElementById(targetId);
        if (el) el.scrollIntoView({ behavior: "smooth", block: "start" });
      });
    });

    // Inspector form
    const inspectForm = document.querySelector("#inspect-form");
    const urlInput = document.querySelector("#inspect-url");
    if (inspectForm && urlInput) {
      inspectForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const val = urlInput.value.trim() || "self";
        await this.inspectTarget(val);
      });
    }

    // Preset pills
    document.querySelectorAll("[data-inspect-preset]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const preset = btn.getAttribute("data-inspect-preset");
        if (urlInput) {
          urlInput.value = preset === "self" ? window.location.origin + "/" : preset;
        }
        await this.inspectTarget(preset);
      });
    });

    // Direct attest button (runs the same Spec §3.1 consent dialog!)
    const attestBtn = document.querySelector("#btn-attest-current");
    if (attestBtn) {
      attestBtn.addEventListener("click", async () => {
        if (!this.currentAudit) return;
        const ok = await confirmActionDialog({
          title: "Sign & append Trust Attestation?",
          sentence: "This permanently appends a SHA-256 hash-chained attestation to the session Audit Ledger. It cannot be edited or deleted once chained.",
          actionName: "publish_trust_attestation",
          details: [
            ["Site", this.currentAudit.siteName],
            ["URL", this.currentAudit.url],
            ["Trust Score", `${this.currentAudit.score}/100 (Grade ${this.currentAudit.grade})`],
            ["Previous Hash", this.ledger.lastHash.slice(0, 16) + "…"],
          ],
          rawArguments: {
            siteUrl: this.currentAudit.url,
            auditor: "Human Operator",
            note: "Manual inspection attestation",
          },
          confirmLabel: "Sign & append attestation",
          declineLabel: "Cancel",
        });
        if (ok) {
          await this.publishAttestation({
            siteUrl: this.currentAudit.url,
            auditor: "Human Operator",
            note: "Manual inspection attestation",
          });
        }
      });
    }

    // Stage policy from current audit
    const stageBtn = document.querySelector("#btn-stage-verified");
    if (stageBtn) {
      stageBtn.addEventListener("click", () => {
        this.stagePolicySnippet("verified");
        this.showToast("Hardened closed peer_policy staged in Policy Builder.");
        document.getElementById("registry")?.scrollIntoView({ behavior: "smooth", block: "start" });
      });
    }

    // Copy policy snippet
    const copyPolicyBtn = document.querySelector("#btn-copy-policy");
    if (copyPolicyBtn) {
      copyPolicyBtn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(this.policySnippet);
          this.showToast("Copied peer_policy JSON to clipboard.");
        } catch {
          this.showToast("Select and copy the JSON snippet below.");
        }
      });
    }

    // Registry filters
    const catEl = document.querySelector("#filter-category");
    const polEl = document.querySelector("#filter-policy");
    const scoreEl = document.querySelector("#filter-score");
    const onFilterChange = () => {
      this.filterRegistry({
        category: catEl?.value || "all",
        peerPolicy: polEl?.value || "all",
        minScore: Number(scoreEl?.value || 0),
      });
    };
    catEl?.addEventListener("change", onFilterChange);
    polEl?.addEventListener("change", onFilterChange);
    scoreEl?.addEventListener("input", onFilterChange);

    // SDK Playground: live secret scanner test
    const scanBtn = document.querySelector("#btn-run-secret-demo");
    if (scanBtn) {
      scanBtn.addEventListener("click", async () => {
        const { scanForSecrets } = await import("./lib/verimesh-guard.js");
        const input = document.querySelector("#sdk-scan-input")?.value || "";
        const res = scanForSecrets(input);
        const out = document.querySelector("#sdk-scan-output");
        if (out) {
          out.textContent = res.clean
            ? "PASS (F1) · Zero secrets detected in payload."
            : `BLOCKED (F1) · Detected ${res.findings.map((f) => f.label).join(", ")}.`;
          out.className = `sdk-output ${res.clean ? "status-pass" : "status-fail"}`;
        }
      });
    }
  }

  renderAuditReport() {
    const r = this.currentAudit;
    if (!r) return;
    const scoreEl = document.querySelector("#audit-score-num");
    const gradeEl = document.querySelector("#audit-grade-badge");
    const titleEl = document.querySelector("#audit-site-name");
    const urlEl = document.querySelector("#audit-site-url");
    const metaEl = document.querySelector("#audit-meta-row");
    const checksEl = document.querySelector("#audit-checks-list");
    const ringEl = document.querySelector("#audit-score-ring");

    if (scoreEl) scoreEl.textContent = String(r.score);
    if (gradeEl) {
      gradeEl.textContent = `Grade ${r.grade}`;
      gradeEl.className = `grade-pill grade-${r.grade.startsWith("A") ? "a" : r.grade === "B" ? "b" : "f"}`;
    }
    if (ringEl) {
      const deg = Math.round((r.score / 100) * 360);
      const color = r.score >= 85 ? "#10B981" : r.score >= 60 ? "#F59E0B" : "#EF4444";
      ringEl.style.background = `conic-gradient(${color} ${deg}deg, rgba(255,255,255,0.07) ${deg}deg)`;
    }
    if (titleEl) titleEl.textContent = r.siteName;
    if (urlEl) urlEl.textContent = r.url;
    if (metaEl) {
      const passCount = r.checks.filter((c) => c.status === "pass").length;
      metaEl.innerHTML = `
        <span class="meta-chip">Checks: <strong>${passCount}/${r.checks.length}</strong></span>
        <span class="meta-chip">Policy: <strong>${r.peerMode}</strong></span>
        <span class="meta-chip">Agents: <strong>${r.agentCount}</strong></span>
        <span class="meta-chip">Grounded Tools: <strong>${r.groundedToolCount}</strong></span>
        <span class="meta-chip">Secrets: <strong>${r.secretScan.clean ? "Clean" : "LEAK"}</strong></span>
      `;
    }
    if (checksEl) {
      checksEl.innerHTML = "";
      for (const c of r.checks) {
        const row = document.createElement("div");
        row.className = `check-row check-${c.status}`;
        row.innerHTML = `
          <div class="check-left">
            <span class="check-code">${c.code}</span>
            <div>
              <div class="check-title">${c.title} <span class="check-spec">${c.spec}</span></div>
              <div class="check-detail"></div>
            </div>
          </div>
          <span class="status-tag tag-${c.status}">${c.status.toUpperCase()}</span>
        `;
        row.querySelector(".check-detail").textContent = c.detail;
        checksEl.append(row);
      }
    }
  }

  renderRegistry() {
    const tbody = document.querySelector("#registry-rows");
    const countEl = document.querySelector("#registry-count");
    const items = this.getFilteredRegistry();
    if (countEl) countEl.textContent = `${items.length} of ${this.registry.length} sites`;
    if (!tbody) return;
    tbody.innerHTML = "";
    if (items.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent = "No agentic websites match the current filter criteria.";
      tbody.append(empty);
      return;
    }
    for (const item of items) {
      const card = document.createElement("article");
      card.className = "registry-card";
      const isSelected = this.selectedPeerIds.includes(item.id);
      card.innerHTML = `
        <div class="reg-main">
          <div class="reg-head">
            <strong class="reg-name"></strong>
            <span class="policy-badge policy-${item.peerPolicy}">${item.peerPolicy}</span>
          </div>
          <div class="reg-url mono"></div>
          <div class="reg-meta">
            <span>${item.category}</span>
            <span>·</span>
            <span>${item.agents} agent(s)</span>
            <span>·</span>
            <span>${item.tools} tool(s)</span>
          </div>
        </div>
        <div class="reg-right">
          <div class="reg-score-box">
            <span class="reg-score mono">${item.score}</span>
            <span class="reg-grade">${item.grade}</span>
          </div>
          <div class="reg-actions">
            <button type="button" class="vm-btn vm-btn-sm vm-btn-ghost" data-reg-inspect>Inspect</button>
            ${item.url.startsWith("https://") && item.score >= 75
              ? `<button type="button" class="vm-btn vm-btn-sm ${isSelected ? "vm-btn-primary" : "vm-btn-ghost"}" data-reg-toggle>${isSelected ? "In Policy ✓" : "+ Allow Peer"}</button>`
              : ""}
          </div>
        </div>
      `;
      card.querySelector(".reg-name").textContent = item.name;
      card.querySelector(".reg-url").textContent = item.url === "self" ? window.location.origin + "/" : item.url;
      card.querySelector("[data-reg-inspect]").addEventListener("click", async () => {
        await this.inspectTarget(item.preset || item.url);
        document.getElementById("inspector")?.scrollIntoView({ behavior: "smooth", block: "start" });
      });
      const toggleBtn = card.querySelector("[data-reg-toggle]");
      if (toggleBtn) {
        toggleBtn.addEventListener("click", () => {
          const next = new Set(this.selectedPeerIds);
          if (next.has(item.id)) next.delete(item.id);
          else next.add(item.id);
          this.stagePolicySnippet(Array.from(next));
        });
      }
      tbody.append(card);
    }
  }

  renderPolicySnippet() {
    const pre = document.querySelector("#policy-snippet-code");
    if (pre) pre.textContent = this.policySnippet;
  }

  renderLedger() {
    const list = document.querySelector("#ledger-entries");
    const badge = document.querySelector("#ledger-chain-badge");
    if (badge) {
      badge.textContent = this.chainStatus.valid
        ? `SHA-256 Chain Verified (${this.chainStatus.checked} block${this.chainStatus.checked === 1 ? "" : "s"})`
        : `Chain Broken at #${this.chainStatus.brokenAt}`;
      badge.className = `status-tag ${this.chainStatus.valid ? "tag-pass" : "tag-fail"}`;
    }
    if (!list) return;
    list.innerHTML = "";
    for (const e of this.ledger.entries.slice().reverse()) {
      const row = document.createElement("div");
      row.className = "ledger-row";
      row.innerHTML = `
        <div class="ledger-top">
          <span class="mono ledger-id">${e.id}</span>
          <strong class="ledger-site"></strong>
          <span class="grade-pill grade-${e.grade.startsWith("A") ? "a" : "f"}">${e.score}/100 (${e.grade})</span>
        </div>
        <div class="ledger-note"></div>
        <div class="ledger-hashes mono">
          <span>SHA-256: ${e.hash.slice(0, 24)}…</span>
          <span>Prev: ${e.prevHash.slice(0, 12)}…</span>
          <span>${e.timestamp.replace("T", " ").slice(0, 19)} UTC</span>
        </div>
      `;
      row.querySelector(".ledger-site").textContent = e.siteName;
      row.querySelector(".ledger-note").textContent = `${e.auditor}: ${e.note}`;
      list.append(row);
    }
  }

  showToast(message) {
    const toast = document.querySelector("#vm-toast");
    if (!toast) return;
    toast.textContent = message;
    toast.hidden = false;
    clearTimeout(this._toastTimer);
    this._toastTimer = setTimeout(() => {
      toast.hidden = true;
    }, 3600);
  }
}

export const App = {
  page: new VeriMeshApp(),
};

if (typeof window !== "undefined") {
  await App.page.init();
}
