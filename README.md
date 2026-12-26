# VeriMesh — Open Agentic Web Trust Registry, Live Spec Inspector & Guardrail SDK

**Verify any Open Agentic Website before your agent trusts it.**

VeriMesh is a browser-native **Open Agentic Website** and open-source **trust infrastructure layer** built for the **Open Agentic Web Challenge** (Cognizant AI Lab, MIT Project NANDA, Mozilla Otari, AWS). It runs 100% client-side using standard open web technologies with zero backend servers and zero hardcoded API keys.

---


## Live demo and source

- **Live site (HTTPS):** https://verimesh-agentic-web.pages.dev/
- **Source repository:** https://github.com/serafin829-lgtm/verimesh-open-agentic-web
- **Official conformance on the live HTTPS site:** `Result: PASS`, including `S2 site.https` (HTTPS).

## Why VeriMesh Exists

In an Open Agentic Web where browser-resident agents discover and call peer agents across origins (`allowed_peers`), **trust cannot be assumed**. Before Agent A delegates a user's request to Agent B, both humans and agents need deterministic answers to four questions:

1. Does the peer publish a valid, CORS-accessible `agent-manifest.json` and resolved network file (`*.network.json`)?
2. Is its `peer_policy` hardened (`closed`) or dangerously `open`?
3. Are any API keys accidentally leaked in its public files (Spec §4)?
4. Are irreversible actions gated behind explicit human-in-the-loop confirmation (Spec §3.1)?

**VeriMesh solves this** with four integrated capabilities — and exposes all of them through its own conforming 3-agent network so other agents can query VeriMesh directly.

---

## Key Features

1. **Live 14-Point Open Agentic Web Inspector**: Fetches any CORS-enabled Open Agentic Website's `agent-manifest.json`, `.well-known/nsdeploy-agent.json`, and `*.network.json` directly from the browser, scoring 14 criteria mapped to exact MVP spec sections (`S2`, `M1–M5`, `W1`, `N1–N2`, `N5`, `N9–N10`, `F1`, `G1`) from 0–100 (Grade `A+` to `F`).
2. **Agentic Trust Registry & Hardened Policy Builder**: Filterable directory of agentic websites by category, peer policy (`closed` vs `open`), and minimum trust score — paired with a one-click generator for hardened `allowed_peers` + `peer_policy` JSON blocks ready to paste into `agent-manifest.json`.
3. **Reusable Open-Source Guardrail SDK (`site/lib/verimesh-guard.js`, MIT)**: Zero-dependency ES module any developer can drop into their Open Agentic Website for:
   - Spec §3.1 accessible `<dialog>` human-in-the-loop confirmation gate (`confirmActionDialog`)
   - Spec §4 pre-publish secret leak scanner (`scanForSecrets`)
   - Web Crypto SHA-256 hash-chained tamper-evident audit ledger (`AuditLedger`)
   - 14-point conformance evaluator (`evaluateAgenticBundle`)
4. **Conforming 3-Agent Browser Network (`verimesh.network.json`)**:
   - `verimesh_front_desk` (`front_man`): Orchestrates visitor and peer-agent requests.
   - `trust_auditor`: Runs deep spec conformance audits and explains remediation steps.
   - `policy_architect`: Crafts hardened closed `peer_policy` configurations.
   - **5 Grounded Page Actions** (`site/site-actions.js`): `get_registry_state` (`read`), `inspect_agentic_site` (`read`), `filter_registry` (`write`), `stage_policy_snippet` (`write`), and `publish_trust_attestation` (`irreversible` — always triggers the Spec §3.1 confirmation dialog).

---

## Official Conformance Status

Verified directly with Cognizant's official `conformance/check_site.mjs` validator (Stage 1 file checks + Chrome page check):

- **S1, S2 (HTTPS on deploy), M1–M5, L1, N1–N12, F1, R1**: **PASS**
- **P1 (`page.runs`), P3 (`page.grounded`), P4 (`page.asks` on irreversible action), P5, P6 (`page.key` isolation)**: **PASS**
- **Zero secrets in public files** (`F1`), unmodified reference `runtime/`, BYOK compatible with **Mozilla Otari** and **OpenRouter**.

---

## Quick Start (Local)

```bash
# 1. Run unit tests (Node 20+)
node --test tests/verimesh.test.mjs

# 2. Serve locally with CORS headers
node tests/serve.mjs ./site 4179
# Local: http://127.0.0.1:4179/
# Live:  https://verimesh-agentic-web.pages.dev/
```

## Project Structure

```text
site/
├── index.html                        # Responsive UI (320px–1440px, WCAG AA)
├── styles.css                        # Surgical dark SaaS design system
├── app.js                            # Live Inspector, Registry, Policy Builder & Ledger
├── site.js                           # Official Open Agentic Web runtime mount
├── site-actions.js                   # 5 grounded actions (read / write / irreversible)
├── chat-follow.js                    # Smooth chat scroll observer
├── lib/verimesh-guard.js             # Reusable MIT guardrail library for the community
├── agent-manifest.json               # Conforming Open Agentic Web manifest
├── verimesh.network.json             # 3-agent resolved network definition
├── links.json                        # Peer link bindings
├── agent-mcp.json                    # Static bundle MCP declaration
├── .well-known/nsdeploy-agent.json   # Standard discovery pointer
├── .well-known/nsdeploy.json         # Network discovery metadata
├── bridge/action-bridge.html         # Cross-context action bridge
├── runtime/                          # Unmodified reference browser runtime
└── _headers                          # Cloudflare Pages CORS headers
tests/
├── verimesh.test.mjs                 # Automated unit test suite
└── serve.mjs                         # Local static server with CORS
```

## License

MIT — built for the open community.
