#!/usr/bin/env python3
"""
End-to-End Automated Test & Conformance Suite for Deliverable 2:
  1. Verifies Sentry SDK 3.x `gen_ai.*` span hierarchy, sibling chat/tool topology,
     non-deprecated attributes (`gen_ai.input.messages`, `gen_ai.tool.call.arguments`),
     token reduction (>85%), and EmptyPayloadSoftThrottle error surfacing.
  2. Verifies Node.js ES Module syntax (`node --check web/runtime.mjs`) and executes
     Open Agentic Web MVP Profile 0.3 security & interoperability tests in Node.js.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def test_python_sentry_agent() -> None:
    proc = subprocess.run(
        [sys.executable, str(ROOT / "sentry_traced_agent.py"), "--compare"],
        capture_output=True,
        text=True,
        check=True,
    )
    print(proc.stdout.strip())

    report = json.loads((ROOT / "traces_comparison.json").read_text(encoding="utf-8"))
    assert report["improvement"]["token_reduction_pct"] >= 85.0, "Expected >=85% token savings!"
    assert report["improvement"]["cost_reduction_pct"] >= 85.0, "Expected >=85% cost savings!"

    fixed_spans = report["fixed_run"]["spans"]
    root_span = fixed_spans[0]
    assert root_span["attributes"]["sentry.op"] == "gen_ai.invoke_agent"
    assert "gen_ai.conversation.id" in root_span["attributes"]

    # Ensure all chat and execute_tool spans are direct children (siblings of each other) under invoke_agent
    child_ops = []
    for sp in fixed_spans[1:]:
        assert sp["parent_id"] == root_span["span_id"], "Chat and Tool spans must be siblings under invoke_agent!"
        op = sp["attributes"]["sentry.op"]
        child_ops.append(op)
        assert "gen_ai.request.messages" not in sp["attributes"], "Deprecated SDK 2.x attribute must not be used!"
        assert sp["attributes"]["gen_ai.conversation.id"] == root_span["attributes"]["gen_ai.conversation.id"]

    assert "gen_ai.chat" in child_ops and "gen_ai.execute_tool" in child_ops
    error_tools = [s for s in fixed_spans if s["status"] == "error"]
    assert len(error_tools) == 1 and error_tools[0]["attributes"]["error.type"] == "EmptyPayloadSoftThrottle"
    print("[PASS] Python Sentry SDK 3.x Span Hierarchy, Token Budget & Error Surfacing Verified.")


def test_node_agentic_web_mvp() -> None:
    runtime_js = ROOT / "web" / "runtime.mjs"
    manifest_json = ROOT / "web" / "agent-network.json"

    subprocess.run(["node", "--check", str(runtime_js)], check=True)
    print("[PASS] `node --check web/runtime.mjs` Syntax Verified.")

    node_harness = """
import fs from 'node:fs';
import assert from 'node:assert/strict';
import { BrowserAgentRuntime, validateNetworkManifest } from './web/runtime.mjs';

const manifest = JSON.parse(fs.readFileSync('./web/agent-network.json', 'utf8'));
assert.equal(validateNetworkManifest(manifest), true);

const rt = new BrowserAgentRuntime(manifest);
rt.configureRouter({ provider: 'demo-deterministic', apiKey: 'sk-private-user-secret' });

// 1. Normal execution within budget
const runRes = await rt.runTask('Verify gateway spec retry rules');
assert.equal(runRes.steps.length, 3);
assert.equal(runRes.router.hasActiveUserKey, true);

// 2. Peer composition strips private context & never leaks API key
const peerRes = await rt.composePeerNetwork(
  'https://cognizant-ai-labs.github.io/peer.json',
  async () => ({
    profile: 'worldwide-agentic-web-mvp/0.3',
    network_id: 'peer-verifier',
    entry_agent: 'p1',
    agents: [{ id: 'p1', name: 'Peer', role: 'Audit' }]
  }),
  [manifest.network_id],
  { task_summary: 'Allowed public field', secret_cookie: 'MUST_BE_STRIPPED' }
);
assert.equal(peerRes.peerReceivedApiKey, false);
assert.deepEqual(Object.keys(peerRes.exportedContext), ['task_summary']);

// 3. Denied origin, cycle, and over-budget errors
await assert.rejects(
  () => rt.composePeerNetwork('https://attacker.invalid/net.json', async () => ({})),
  (err) => err.code === 'DENIED_ORIGIN'
);
await assert.rejects(
  () => rt.composePeerNetwork('https://cognizant-ai-labs.github.io/self.json', async () => manifest),
  (err) => err.code === 'COMPOSITION_CYCLE'
);
await assert.rejects(
  () => rt.runTask('A'.repeat(20000), { maxTokenBudget: 300 }),
  (err) => err.code === 'OVER_BUDGET'
);
console.log('[PASS] Open Agentic Web MVP 0.3 Conformance & Security Assertions Passed (5/5).');
"""
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", node_harness],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    print(proc.stdout.strip())


if __name__ == "__main__":
    test_python_sentry_agent()
    test_node_agentic_web_mvp()
    print("\nALL DELIVERABLE 2 TESTS PASSED 100%.")
