# Demo Video Script — VeriMesh (Strict <= 1:50 — under Devpost's 2-minute limit)

**Rules reminder**: Must be **< 2 minutes**, show the project running in a real web browser, be uploaded publicly to YouTube, and feature **the Entrant speaking (not AI-generated voice)**.

---

- **0:00–0:15 — Hook & Problem (On screen: VeriMesh live in browser)**
  "Hi, I'm Serafín, and this is **VeriMesh** — an open-source Trust Registry, Live Spec Inspector, and Guardrail SDK built as a conforming Open Agentic Website. When browser agents discover and call peer agents across origins, how do you know a peer is safe before trusting it?"

- **0:15–0:45 — Live 14-Point Spec Inspector (Click 'VeriMesh (Live Self)', then 'Risky Site (Open Policy)')**
  "Right here in the browser, VeriMesh fetches a site's `agent-manifest.json`, `.well-known` discovery metadata, and network JSON, scoring 14 criteria mapped directly to the Open Agentic Web MVP spec — HTTPS, CORS, front-man binding, grounded tools, secret hygiene, and peer policy. VeriMesh itself scores 100/100 Grade A+. Switch to a risky open-policy site, and VeriMesh immediately flags HTTP transport, open peer policy, and missing grounded tools."

- **0:45–1:10 — Trust Registry & Hardened Policy Builder (Filter registry + toggle a peer + copy JSON)**
  "In the Trust Registry, developers and agents can filter verified peers and generate a hardened `closed` `peer_policy` JSON block with one click to drop straight into `agent-manifest.json`."

- **1:10–1:30 — Reusable Guard SDK & SHA-256 Attestation Consent Dialog (Click 'Sign & Attest' -> show Spec §3.1 dialog -> confirm -> show new SHA-256 block)**
  "Every irreversible action — like signing a Trust Attestation — is protected by our reusable MIT library, `verimesh-guard.js`. It pops a Spec §3.1 human-in-the-loop modal dialog showing the exact tool payload, and once confirmed, appends a Web Crypto SHA-256 hash-chained block to the tamper-evident ledger."

- **1:30–1:50 — Live 3-Agent Network & Close (Scroll to Agent Desk, show `verimesh_front_desk`, `trust_auditor`, `policy_architect`)**
  "Finally, VeriMesh runs the official Open Agentic Web browser runtime with three specialized agents and five grounded page actions, passing all Stage 1 and Chrome conformance checks. Everything is 100% open source under MIT. Thanks for watching!"
