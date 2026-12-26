// Mounts the official Open Agentic Web browser runtime inside VeriMesh.
import { App } from "./app.js";
import { ChatFollow } from "./chat-follow.js";
import { confirmActionDialog } from "./lib/verimesh-guard.js";

export class AssistantMount {
  static GREETING =
    "I am VeriMesh Front Desk. Ask me to inspect any Open Agentic Website (or VeriMesh itself), filter the Trust Registry, generate a hardened closed peer_policy JSON, or sign a SHA-256 trust attestation.";

  static DIALOGS = {
    publish_trust_attestation: {
      title: "Sign & append Trust Attestation?",
      sentence:
        "This permanently appends a SHA-256 hash-chained trust attestation to the VeriMesh Audit Ledger. Once chained, it cannot be undone.",
      confirm: "Sign & append attestation",
      decline: "Don't attest",
    },
  };

  static async start() {
    const status = document.querySelector("#assistant-status");
    const siteBase = new URL("./", import.meta.url).href;
    try {
      const { boot } = await import("./runtime/index.js");
      const booted = await boot("#agent-app", {
        originUrl: siteBase,
        sandboxWorkerUrl: new URL("runtime/sandbox-worker.js", siteBase).href,
      });
      AssistantMount.engine = booted.engine;
      AssistantMount.defaultReview = booted.engine.onActionConfirm;
      booted.engine.onActionConfirm = AssistantMount.review;
      AssistantMount.defaultConsent = booted.engine.onConsent;
      booted.engine.onConsent = AssistantMount.consent;
      ChatFollow.start(document.querySelector("#agent-app"));
      const needsKey = AssistantMount.needsKey(booted.engine);
      if (status) {
        status.textContent = needsKey
          ? "Agent runtime ready — add your Mozilla Otari or OpenRouter key in AI Model Settings below to chat live. All Inspector, Registry, and Guard SDK tools above work immediately without a key."
          : "Agent network connected to VeriMesh.";
      }
      if (!needsKey) {
        AssistantMount.greet();
      }
      return booted.engine;
    } catch (error) {
      if (status) {
        status.textContent = "Agent runtime could not boot in this browser. All Inspector, Registry, and Guard SDK tools remain fully usable.";
      }
      console.error("VeriMesh assistant startup failed", error);
      return null;
    }
  }

  static needsKey(engine) {
    return !engine.mockLLM && !engine.publisherFundedLLM && (!engine.byokKey || engine.byokKey === "demo");
  }

  static greet() {
    const first = document.querySelector("#ns-msgs .ns-msg.bot");
    if (first) first.textContent = AssistantMount.GREETING;
  }

  static async review(items) {
    const pageOrigin = new URL(document.URL).origin;
    if (items.length > 1) {
      for (const item of items) {
        if (item.origin === pageOrigin && Object.hasOwn(AssistantMount.DIALOGS, item.action)) {
          throw new Error(`Nothing ran. "${AssistantMount.DIALOGS[item.action].confirm}" requires its own dedicated confirmation.`);
        }
      }
    }
    if (items.length === 1 && items[0].origin === pageOrigin && Object.hasOwn(AssistantMount.DIALOGS, items[0].action)) {
      const item = items[0];
      const cfg = AssistantMount.DIALOGS[item.action];
      const current = App.page.currentAudit;
      const details = [
        ["Target URL", item.arguments?.siteUrl || current?.url || "self"],
        ["Auditor", item.arguments?.auditor || "Agentic Visitor"],
        ["Note", item.arguments?.note || "Conformance snapshot"],
        ["Latest Score", current ? `${current.score}/100 (Grade ${current.grade})` : "Will audit before signing"],
      ];
      const confirmed = await confirmActionDialog({
        title: cfg.title,
        sentence: cfg.sentence,
        actionName: item.action,
        details,
        rawArguments: item.arguments || {},
        confirmLabel: cfg.confirm,
        declineLabel: cfg.decline,
      });
      AssistantMount.keepFocusInChat();
      return confirmed;
    }
    const confirmed = await AssistantMount.defaultReview(items);
    AssistantMount.keepFocusInChat();
    return confirmed;
  }

  static async consent(request) {
    const allowed = await AssistantMount.defaultConsent(request);
    AssistantMount.keepFocusInChat();
    return allowed;
  }

  static keepFocusInChat() {
    if (document.activeElement === document.body || document.activeElement === null) {
      document.querySelector("#ns-input")?.focus();
    }
  }
}

if (typeof window !== "undefined") {
  await AssistantMount.start();
}
