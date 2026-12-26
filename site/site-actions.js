// Grounded page actions exposed to the Open Agentic Web browser runtime.
import { App } from "./app.js";

export class SiteActions {
  static registerActions(actions) {
    actions.register(SiteActions.getRegistryStateAction());
    actions.register(SiteActions.inspectAgenticSiteAction());
    actions.register(SiteActions.filterRegistryAction());
    actions.register(SiteActions.stagePolicySnippetAction());
    actions.register(SiteActions.publishTrustAttestationAction());
  }

  static getRegistryStateAction() {
    return {
      name: "get_registry_state",
      description:
        "Read the current VeriMesh Trust Registry, active filters, latest 14-point audit report, staged peer_policy JSON snippet, and SHA-256 hash-chained attestation ledger. Call this before answering questions about scores, peers, or attestations.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => App.page.getState(),
    };
  }

  static inspectAgenticSiteAction() {
    return {
      name: "inspect_agentic_site",
      description:
        "Run a live 14-point Open Agentic Web conformance and trust audit on a target URL or built-in profile ('self', 'sample-closed', 'sample-risky') and update the visible Inspector panel.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["target"],
        properties: {
          target: {
            type: "string",
            description: "Target HTTPS URL or preset key ('self', 'sample-closed', 'sample-risky').",
          },
        },
      },
      execute: async ({ target }) => App.page.inspectTarget(target),
    };
  }

  static filterRegistryAction() {
    return {
      name: "filter_registry",
      description:
        "Filter the visible Trust Registry by category, peerPolicy ('all', 'closed', 'open'), and minimum trust score (0-100).",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          category: { type: "string", description: "Category name or 'all'." },
          peerPolicy: { type: "string", enum: ["all", "closed", "open"] },
          minScore: { type: "number", minimum: 0, maximum: 100 },
        },
      },
      execute: (args) => App.page.filterRegistry(args || {}),
    };
  }

  static stagePolicySnippetAction() {
    return {
      name: "stage_policy_snippet",
      description:
        "Generate a hardened agent-manifest.json allowed_peers and closed peer_policy JSON block and load it into the Policy Builder panel.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["peerIds"],
        properties: {
          peerIds: {
            type: "string",
            description: "Comma-separated registry IDs or 'verified' to include all verified HTTPS peers.",
          },
        },
      },
      execute: ({ peerIds }) => App.page.stagePolicySnippet(peerIds),
    };
  }

  static publishTrustAttestationAction() {
    return {
      name: "publish_trust_attestation",
      description:
        "Permanently sign (Web Crypto SHA-256) and append a Trust Attestation to the tamper-evident Audit Ledger. Irreversible: always requires explicit human confirmation.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["siteUrl", "note"],
        properties: {
          siteUrl: { type: "string", description: "Target URL or 'current' / 'self'." },
          auditor: { type: "string", description: "Name or handle of the auditor." },
          note: { type: "string", description: "Concise verification note to sign into the ledger." },
        },
      },
      execute: async (args) => App.page.publishAttestation(args),
    };
  }
}

export function registerActions(actions) {
  SiteActions.registerActions(actions);
}
