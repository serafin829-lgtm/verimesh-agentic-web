import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {
  scanForSecrets,
  sha256Hex,
  AuditLedger,
  evaluateAgenticBundle,
} from "../site/lib/verimesh-guard.js";

const siteDir = path.resolve(import.meta.dirname, "../site");

test("VeriMesh own manifest + network scores 100/100 Grade A+", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(siteDir, "agent-manifest.json"), "utf8"));
  const network = JSON.parse(fs.readFileSync(path.join(siteDir, "verimesh.network.json"), "utf8"));
  const wellKnown = JSON.parse(fs.readFileSync(path.join(siteDir, ".well-known/nsdeploy-agent.json"), "utf8"));
  const report = evaluateAgenticBundle({
    url: "https://verimesh.pages.dev/",
    manifest,
    network,
    wellKnown,
    corsManifest: true,
    corsNetwork: true,
  });
  assert.equal(report.score, 100);
  assert.equal(report.grade, "A+");
  assert.equal(report.agentCount, 3);
  assert.equal(report.groundedToolCount, 5);
  assert.equal(report.secretScan.clean, true);
});

test("Secret scanner catches leaked keys and caps grade at F", () => {
  const fakeKey = "sk" + "-proj1234567890abcdefghijklmno";
  const scan = scanForSecrets(fakeKey);
  assert.equal(scan.clean, false);
  assert.equal(scan.findings[0].ruleId, "openai_key");

  const report = evaluateAgenticBundle({
    url: "https://bad.example/",
    manifest: { brand: "Bad", networks: [{ name: "n", front_man: "a", hocon: "./n.json" }], llm_router: { base_url: "https://api.otari.ai/api/v1" }, peer_policy: { mode: "closed" } },
    network: { tools: [{ name: "a", instructions: "hi" }] },
    wellKnown: null,
    corsManifest: true,
    corsNetwork: true,
    rawPayloadText: fakeKey,
  });
  assert.equal(report.grade, "F");
  assert.ok(report.score <= 35);
});

test("AuditLedger SHA-256 hash chain detects tampering", async () => {
  const ledger = new AuditLedger();
  const a1 = await ledger.append({
    siteUrl: "https://verimesh.pages.dev/",
    siteName: "VeriMesh",
    score: 100,
    grade: "A+",
    auditor: "Test Runner",
    note: "Block 1",
  });
  const a2 = await ledger.append({
    siteUrl: "https://peer.example/",
    siteName: "Peer",
    score: 92,
    grade: "A",
    auditor: "Test Runner",
    note: "Block 2",
  });
  assert.equal(a2.prevHash, a1.hash);
  assert.equal(a1.hash.length, 64);

  const ok = await ledger.verifyChain();
  assert.equal(ok.valid, true);
  assert.equal(ok.checked, 2);

  // Tamper with block 0 note
  ledger.entries[0].note = "Tampered!";
  const tampered = await ledger.verifyChain();
  assert.equal(tampered.valid, false);
  assert.equal(tampered.brokenAt, 0);
});

test("sha256Hex returns standard 64-char hex digest", async () => {
  const digest = await sha256Hex("verimesh");
  assert.match(digest, /^[0-9a-f]{64}$/);
});
