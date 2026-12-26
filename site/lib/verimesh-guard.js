// VeriMesh Guard — Open-Source Reusable Guardrail Library for the Open Agentic Web
// License: MIT | Zero dependencies | Browser & Node ES Module
// Provides:
//   1. Spec §3.1 Human-in-the-Loop <dialog> Consent Gate for irreversible & peer actions
//   2. Spec §4 Pre-Publish Secret Leak Scanner
//   3. Spec §2/§3/§6 14-Point Open Agentic Web Trust & Conformance Auditor
//   4. Web Crypto SHA-256 Hash-Chained Tamper-Evident Audit Ledger

const SECRET_RULES = [
  { id: "openai_key", label: "OpenAI-style secret key", re: new RegExp("sk" + "-[A-Za-z0-9_-]{20,}", "g") },
  { id: "anthropic_key", label: "Anthropic secret key", re: new RegExp("sk-ant" + "-[A-Za-z0-9_-]{20,}", "g") },
  { id: "google_key", label: "Google API key", re: new RegExp("AIza" + "[0-9A-Za-z_-]{35}", "g") },
  { id: "github_pat", label: "GitHub token", re: new RegExp("ghp_" + "[A-Za-z0-9]{36}", "g") },
  { id: "aws_key", label: "AWS access key ID", re: new RegExp("AKIA" + "[0-9A-Z]{16}", "g") },
  { id: "stripe_live", label: "Stripe live key", re: new RegExp("sk_live_" + "[A-Za-z0-9]{20,}", "g") },
];

/**
 * Scan any string or JSON payload for accidentally embedded API secrets (Spec §4).
 */
export function scanForSecrets(payload) {
  const text = typeof payload === "string" ? payload : JSON.stringify(payload ?? "");
  const findings = [];
  for (const rule of SECRET_RULES) {
    rule.re.lastIndex = 0;
    const matches = text.match(rule.re);
    if (matches && matches.length > 0) {
      findings.push({
        ruleId: rule.id,
        label: rule.label,
        count: matches.length,
      });
    }
  }
  return {
    clean: findings.length === 0,
    findings,
  };
}

/**
 * Compute a hex SHA-256 digest using Web Crypto API (with FNV-1a/SHA fallback for non-secure contexts).
 */
export async function sha256Hex(message) {
  const bytes = new TextEncoder().encode(String(message));
  if (typeof globalThis.crypto !== "undefined" && globalThis.crypto.subtle) {
    const hashBuffer = await globalThis.crypto.subtle.digest("SHA-256", bytes);
    return Array.from(new Uint8Array(hashBuffer))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }
  // Deterministic 64-hex fallback when running on plain HTTP without crypto.subtle
  let h1 = 0x811c9dc5;
  let h2 = 0x6a09e667;
  for (let i = 0; i < bytes.length; i++) {
    h1 ^= bytes[i];
    h1 = Math.imul(h1, 0x01000193) >>> 0;
    h2 ^= (bytes[i] + i) & 0xff;
    h2 = Math.imul(h2, 0x85ebca6b) >>> 0;
  }
  return (h1.toString(16).padStart(8, "0") + h2.toString(16).padStart(8, "0")).repeat(4);
}

/**
 * Tamper-evident hash-chained audit ledger for agentic actions & trust attestations.
 */
export class AuditLedger {
  constructor(initialEntries = []) {
    this.entries = Array.isArray(initialEntries) ? initialEntries.slice() : [];
  }

  get lastHash() {
    return this.entries.length > 0
      ? this.entries[this.entries.length - 1].hash
      : "0".repeat(64);
  }

  async append(record) {
    const index = this.entries.length;
    const timestamp = new Date().toISOString();
    const prevHash = this.lastHash;
    const canonical = JSON.stringify({
      index,
      timestamp,
      prevHash,
      siteUrl: record.siteUrl,
      siteName: record.siteName,
      score: record.score,
      grade: record.grade,
      auditor: record.auditor,
      note: record.note,
    });
    const hash = await sha256Hex(canonical);
    const entry = {
      id: `ATT-${String(index + 1).padStart(4, "0")}`,
      index,
      timestamp,
      prevHash,
      hash,
      siteUrl: record.siteUrl,
      siteName: record.siteName,
      score: record.score,
      grade: record.grade,
      auditor: record.auditor,
      note: record.note,
    };
    this.entries.push(entry);
    return entry;
  }

  async verifyChain() {
    let expectedPrev = "0".repeat(64);
    for (let i = 0; i < this.entries.length; i++) {
      const e = this.entries[i];
      if (e.prevHash !== expectedPrev) {
        return { valid: false, brokenAt: i, checked: i + 1 };
      }
      const canonical = JSON.stringify({
        index: e.index,
        timestamp: e.timestamp,
        prevHash: e.prevHash,
        siteUrl: e.siteUrl,
        siteName: e.siteName,
        score: e.score,
        grade: e.grade,
        auditor: e.auditor,
        note: e.note,
      });
      const recomputed = await sha256Hex(canonical);
      if (recomputed !== e.hash) {
        return { valid: false, brokenAt: i, checked: i + 1 };
      }
      expectedPrev = e.hash;
    }
    return { valid: true, brokenAt: null, checked: this.entries.length };
  }
}

/**
 * Evaluate a parsed Open Agentic Website bundle against 14 conformance & trust rules.
 */
export function evaluateAgenticBundle({
  url,
  manifest,
  network,
  wellKnown,
  corsManifest,
  corsNetwork,
  rawPayloadText = "",
}) {
  const checks = [];
  const add = (code, title, spec, status, weight, detail) => {
    checks.push({ code, title, spec, status, weight, detail });
  };

  let parsedUrl = null;
  try {
    parsedUrl = new URL(url);
  } catch {
    parsedUrl = null;
  }

  const isHttps = parsedUrl
    ? parsedUrl.protocol === "https:" || parsedUrl.hostname === "localhost" || parsedUrl.hostname === "127.0.0.1"
    : false;
  add(
    "S2",
    "HTTPS Transport Security",
    "§3.2",
    isHttps ? "pass" : "fail",
    8,
    isHttps ? `Served over ${parsedUrl?.protocol || "secure"} origin.` : "Insecure HTTP origin detected; production agentic sites must use HTTPS."
  );

  const hasManifest = manifest && typeof manifest === "object" && !Array.isArray(manifest);
  add(
    "M1",
    "Public agent-manifest.json",
    "§3.3",
    hasManifest ? "pass" : "fail",
    10,
    hasManifest ? `Brand "${manifest.brand || "Unnamed"}" loaded cleanly.` : "Missing or invalid agent-manifest.json."
  );

  add(
    "M2",
    "Manifest Cross-Origin Access (CORS)",
    "§3.2, §3.3",
    corsManifest ? "pass" : "warn",
    7,
    corsManifest ? "Cross-origin reads allowed for peer discovery." : "CORS header not verified (opaque or restricted cross-origin)."
  );

  const primaryNet = hasManifest && Array.isArray(manifest.networks) ? manifest.networks[0] : null;
  const hasNetDecl = Boolean(primaryNet && primaryNet.name && primaryNet.front_man && primaryNet.hocon);
  add(
    "M3",
    "Network & Front-Man Declaration",
    "§3.3",
    hasNetDecl ? "pass" : "fail",
    8,
    hasNetDecl
      ? `Network "${primaryNet.name}" -> front_man "${primaryNet.front_man}" (${primaryNet.hocon}).`
      : "Manifest must declare networks[] with name, front_man, and hocon."
  );

  const hasRouter = Boolean(
    hasManifest &&
      manifest.llm_router &&
      (manifest.llm_router.base_url || manifest.llm_router.byok_router)
  );
  add(
    "M4",
    "LLM Router / BYOK Configuration",
    "§3.3, §4",
    hasRouter ? "pass" : "fail",
    6,
    hasRouter
      ? `Router configured: ${manifest.llm_router.base_url || manifest.llm_router.byok_router}.`
      : "No default or BYOK LLM router configured."
  );

  const peerMode = hasManifest && manifest.peer_policy ? manifest.peer_policy.mode : null;
  const peerStatus = peerMode === "closed" ? "pass" : peerMode === "open" ? "warn" : "fail";
  add(
    "M5",
    "Peer Policy Posture",
    "§3.3",
    peerStatus,
    10,
    peerMode === "closed"
      ? `Hardened closed policy (${(manifest.allowed_peers || []).length} explicit allowed peer(s)).`
      : peerMode === "open"
        ? "Open peer policy allows arbitrary cross-origin peer calls; prefer closed mode."
        : "Missing peer_policy declaration in manifest."
  );

  const hasWellKnown = Boolean(wellKnown && typeof wellKnown === "object" && wellKnown.manifest);
  add(
    "W1",
    ".well-known Discovery Metadata",
    "§3.2",
    hasWellKnown ? "pass" : "warn",
    5,
    hasWellKnown ? `Discovery protocol "${wellKnown.protocol || "nsdeploy-link/v1"}" published.` : "Optional .well-known/nsdeploy-agent.json not detected."
  );

  const hasNetworkObj = Boolean(network && typeof network === "object" && Array.isArray(network.tools));
  add(
    "N1",
    "Network Definition Reachable & Parsed",
    "§2, §3.3",
    hasNetworkObj ? "pass" : "fail",
    8,
    hasNetworkObj ? `Parsed ${network.tools.length} tool/agent node(s).` : "Network JSON/HOCON file missing or unparseable."
  );

  add(
    "N2",
    "Network File Cross-Origin Access (CORS)",
    "§3.2",
    corsNetwork ? "pass" : "warn",
    5,
    corsNetwork ? "Network JSON accessible cross-origin." : "Network CORS not confirmed."
  );

  const agentNodes = hasNetworkObj ? network.tools.filter((t) => typeof t.instructions === "string" && t.instructions.trim().length > 0) : [];
  const allNames = hasNetworkObj ? network.tools.map((t) => t.name).filter(Boolean) : [];
  const uniqueNames = new Set(allNames).size === allNames.length;
  const frontMatches = Boolean(primaryNet && agentNodes.some((a) => a.name === primaryNet.front_man));
  add(
    "N5",
    "Unique Agents & Front-Man Binding",
    "§1.2, §2.1",
    uniqueNames && frontMatches ? "pass" : "fail",
    8,
    uniqueNames && frontMatches
      ? `${agentNodes.length} agent(s) with unique names; front_man "${primaryNet.front_man}" verified.`
      : "Duplicate tool names or front_man not bound to an agent with instructions."
  );

  const groundedTools = hasNetworkObj
    ? network.tools.filter((t) => Boolean(t.toolbox || t.class || t.mcp))
    : [];
  const manifestActions = hasManifest && manifest.actions && Array.isArray(manifest.actions.agentTools)
    ? manifest.actions.agentTools
    : [];
  const hasGrounded = groundedTools.length > 0 || manifestActions.length > 0;
  add(
    "N10",
    "Grounded Page / Toolbox Capabilities",
    "§6",
    hasGrounded ? "pass" : "fail",
    8,
    hasGrounded
      ? `${Math.max(groundedTools.length, manifestActions.length)} grounded capability tool(s) exposed.`
      : "No grounded actions, toolbox tools, or MCP servers declared."
  );

  const peerUrls = hasNetworkObj
    ? network.tools.flatMap((t) => (Array.isArray(t.tools) ? t.tools : [])).filter((x) => typeof x === "string" && /^https?:\/\//.test(x))
    : [];
  const badPeerUrls = peerUrls.filter((u) => !u.startsWith("https://"));
  add(
    "N9",
    "Partner Peer URL Hygiene",
    "§3.2",
    badPeerUrls.length === 0 ? "pass" : "warn",
    5,
    peerUrls.length === 0
      ? "Zero external peer URLs referenced (self-contained)."
      : badPeerUrls.length === 0
        ? `All ${peerUrls.length} partner URL(s) use HTTPS.`
        : `${badPeerUrls.length} non-HTTPS partner URL(s) detected.`
  );

  const secretScan = scanForSecrets(rawPayloadText || JSON.stringify({ manifest, network }));
  add(
    "F1",
    "Zero Leaked API Keys in Public Files",
    "§4",
    secretScan.clean ? "pass" : "fail",
    7,
    secretScan.clean
      ? "Zero API keys or credentials detected across public files."
      : `CRITICAL: Detected ${secretScan.findings.map((f) => f.label).join(", ")}!`
  );

  const hasActionBridge = Boolean(hasManifest && manifest.actions && manifest.actions.module && manifest.actions.bridge);
  add(
    "G1",
    "Action Bridge & Consent Guardrail Ready",
    "§3.1",
    hasActionBridge ? "pass" : "warn",
    5,
    hasActionBridge
      ? `Action module (${manifest.actions.module}) + bridge (${manifest.actions.bridge}) declared.`
      : "Site actions bridge not declared; ensure irreversible actions enforce human confirmation."
  );

  let earned = 0;
  let maxScore = 0;
  for (const c of checks) {
    maxScore += c.weight;
    if (c.status === "pass") earned += c.weight;
    else if (c.status === "warn") earned += Math.round(c.weight * 0.5);
  }
  const score = maxScore > 0 ? Math.round((earned / maxScore) * 100) : 0;
  const grade =
    !secretScan.clean ? "F" :
    score >= 95 ? "A+" :
    score >= 88 ? "A" :
    score >= 78 ? "B" :
    score >= 65 ? "C" :
    score >= 50 ? "D" : "F";

  return {
    url,
    siteName: hasManifest && manifest.brand ? manifest.brand : parsedUrl ? parsedUrl.hostname : url,
    score: secretScan.clean ? score : Math.min(score, 35),
    grade,
    peerMode: peerMode || "missing",
    agentCount: agentNodes.length,
    groundedToolCount: Math.max(groundedTools.length, manifestActions.length),
    secretScan,
    checks,
    auditedAt: new Date().toISOString(),
  };
}

/**
 * Reusable Spec §3.1 Human-in-the-Loop <dialog> Consent Gate.
 * Any Open Agentic Website can call VeriMeshGuard.confirmAction(...) inside engine.onActionConfirm.
 */
export function confirmActionDialog({
  title,
  sentence,
  actionName,
  details = [],
  rawArguments = {},
  confirmLabel = "Confirm action",
  declineLabel = "Do not run",
}) {
  return new Promise((resolve) => {
    const dialog = document.createElement("dialog");
    dialog.className = "vm-consent-dialog";
    dialog.setAttribute("aria-labelledby", "vm-consent-title");

    const heading = document.createElement("h3");
    heading.id = "vm-consent-title";
    heading.textContent = title;

    const badge = document.createElement("span");
    badge.className = "vm-consent-badge";
    badge.textContent = "IRREVERSIBLE ACTION · SPEC §3.1";

    const body = document.createElement("p");
    body.className = "vm-consent-sentence";
    body.textContent = sentence;

    dialog.append(badge, heading, body);

    if (details.length > 0) {
      const dl = document.createElement("dl");
      dl.className = "vm-consent-dl";
      for (const [k, v] of details) {
        const dt = document.createElement("dt");
        dt.textContent = k;
        const dd = document.createElement("dd");
        dd.textContent = String(v);
        dl.append(dt, dd);
      }
      dialog.append(dl);
    }

    const rawDetails = document.createElement("details");
    rawDetails.className = "vm-consent-raw";
    const summary = document.createElement("summary");
    summary.textContent = "Inspect exact tool call payload";
    const pre = document.createElement("pre");
    pre.textContent = JSON.stringify({ action: actionName, arguments: rawArguments }, null, 2);
    rawDetails.append(summary, pre);
    dialog.append(rawDetails);

    const actionsRow = document.createElement("div");
    actionsRow.className = "vm-consent-actions";

    const confirmBtn = document.createElement("button");
    confirmBtn.type = "button";
    confirmBtn.className = "vm-btn vm-btn-primary";
    confirmBtn.textContent = confirmLabel;
    confirmBtn.addEventListener("click", () => dialog.close("confirm"));

    const declineBtn = document.createElement("button");
    declineBtn.type = "button";
    declineBtn.className = "vm-btn vm-btn-ghost";
    declineBtn.textContent = declineLabel;
    declineBtn.addEventListener("click", () => dialog.close("decline"));

    actionsRow.append(declineBtn, confirmBtn);
    dialog.append(actionsRow);

    dialog.addEventListener("close", () => {
      const accepted = dialog.returnValue === "confirm";
      dialog.remove();
      resolve(accepted);
    });

    document.body.append(dialog);
    dialog.showModal();
  });
}
