# Devpost Submission Copy — Open Agentic Web Challenge

## Live demo
https://verimesh-agentic-web.pages.dev/

## Source code
https://github.com/serafin829-lgtm/verimesh-open-agentic-web

## Project Title
**VeriMesh — Open Agentic Web Trust Registry, Live Spec Inspector & Guardrail SDK**

## Tagline (<= 120 chars)
Verify any Open Agentic Website before your agent trusts it: live 14-point auditor, policy builder & MIT guardrail SDK.

## Inspiration
As the Open Agentic Web grows from individual agentified pages into interconnected multi-agent networks, **trust becomes the missing primitive**. When a visitor's browser-resident agent discovers a peer website and asks to call it across origins, how does the user—or the calling agent—verify that the peer actually conforms to the Open Agentic Web MVP specification, uses a hardened `closed` peer policy, leaks zero API keys, and gates irreversible actions behind human confirmation? We built **VeriMesh** so trust verification is itself an open, browser-native, agentified building block that anyone in the community can run or import.

## What it does
VeriMesh combines four working tools in one zero-backend static Open Agentic Website:
1. **Live 14-Point Spec & Trust Inspector**: Paste any Open Agentic Website URL (or run instant audits on VeriMesh itself and built-in hardened/risky benchmark profiles) to fetch `agent-manifest.json`, `.well-known/nsdeploy-agent.json`, and `*.network.json` directly in the browser and compute a 0–100 Trust Score mapped to exact spec sections (`§1.2–§6`).
2. **Agentic Trust Registry & Policy Hardening Builder**: Filter agentic websites by category, `peer_policy`, and minimum trust score, then export a ready-to-paste hardened `allowed_peers` + `closed` `peer_policy` JSON snippet for `agent-manifest.json`.
3. **Reusable Open-Source Guardrail SDK (`./lib/verimesh-guard.js`, MIT)**: A standalone, zero-dependency ES module any developer can drop into their own agentic website for Spec §3.1 `<dialog>` irreversible-action consent gates, Spec §4 secret-leak pre-flight scanning, and Web Crypto SHA-256 hash-chained audit logs.
4. **3-Agent Browser Network (`verimesh.network.json`)**: `verimesh_front_desk` delegates to `trust_auditor` and `policy_architect`, grounded in 5 live page actions (`get_registry_state`, `inspect_agentic_site`, `filter_registry`, `stage_policy_snippet`, and the irreversible `publish_trust_attestation`).

## How we built it
- **100% Standard Open Web Technologies**: Pure HTML5, CSS3, and ES2022+ JavaScript modules — zero build step, zero server, zero paid APIs.
- **Strict Conformance First**: Integrated the unmodified reference `runtime/` and `bridge/action-bridge.html` from `cognizant-ai-labs/agentic-web`, published full `.well-known/nsdeploy-agent.json` discovery metadata and wildcard CORS headers (`_headers`), and validated the site continuously against the official `conformance/check_site.mjs` suite in headless Chrome.
- **Browser Cryptography**: Used the native Web Crypto API (`crypto.subtle.digest("SHA-256", ...)`) to build a tamper-evident hash-chained Trust Attestation Ledger right in the browser.

## Challenges we ran into
- **Avoiding Secret-Scanner False Positives**: Writing a Spec §4 secret-leak detector inside a public static JS file without triggering the conformance checker's own secret scanner required constructing regex signatures dynamically so no literal key-like prefix appears in public assets.
- **Strict Consent UX for Irreversible Actions**: Ensuring that `publish_trust_attestation` cannot be bundled with other actions in a single confirmation turn and always renders human-readable details plus the raw tool payload inside a modal `<dialog>` before executing.

## Accomplishments that we're proud of
- **100% PASS on Official Stage 1 & Chrome Page Conformance**: Passed every file and browser check (`S1`, `M1–M5`, `L1`, `N1–N12`, `F1`, `R1`, `P1`, `P3`, `P4`, `P5`, `P6`), including automated verification that our Spec §3.1 consent dialog blocks unconfirmed irreversible calls.
- **Community-First Reusable Component**: Shipped `verimesh-guard.js` as a clean, tested MIT ES module any participant in the Open Agentic Web ecosystem can adopt in two lines of code.

## What we learned
Running agents directly in the browser flips traditional AI security assumptions: because the visitor brings their own key (BYOK / Mozilla Otari) and the browser mediates cross-origin requests via CORS and explicit consent dialogs, **lightweight client-side verification and policy hardening** can establish verifiable trust without any centralized gatekeeper.

## What's next for VeriMesh
- Cryptographic peer-to-peer attestation signing using WebAuthn / Ed25519 keys.
- Direct integration with MIT Project NANDA registries for decentralized agent discovery.
- Browser extension companion that badges every Open Agentic Website with its live VeriMesh Trust Score as you browse.
