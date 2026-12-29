// Shared workbench model for Sentinel Triage Mesh (used by both UI controls and site-actions.js).
export class TriageWorkbench {
  constructor() {
    this.version = 1;
    this.cutoffBytes = 8192;
    this.incidents = [
      {
        id: "INC-2026-01",
        title: "Gateway Retry Storm on HTTP 200 Empty Array",
        rawBytes: 55296,
        unfilteredTokens: 63183,
        guardedTokens: 1485,
        httpStatus: 200,
        throttleHint: "soft_limit",
        sentryBeforeTrace: "39f256cd91b644308ba22ba09055e0c2",
        sentryAfterTrace: "8748824e063b47deb11c2e853de6d1c3",
        summary: "Upstream gateway returned HTTP 200 with results:[] and throttle_hint:'soft_limit', causing naive agents to retry 5 times while re-sending a 54 KB spec dump."
      },
      {
        id: "INC-2026-02",
        title: "Oversized OpenAPI Spec Dump in Tool Output",
        rawBytes: 68400,
        unfilteredTokens: 74200,
        guardedTokens: 1620,
        httpStatus: 200,
        throttleHint: "none",
        sentryBeforeTrace: "39f256cd91b644308ba22ba09055e0c2",
        sentryAfterTrace: "8748824e063b47deb11c2e853de6d1c3",
        summary: "Tool returned a 68.4 KB raw schema into LLM message history; 8 KB SQLite FTS5 Context Firewall indexed and extracted top-3 BM25+Trigram RRF spans (1.31 KB)."
      }
    ];
    this.lastSliceResult = null;
    this.lastThrottleAudit = null;
    this.quarantineRules = [];
    this.listeners = [];
  }

  onChange(fn) {
    this.listeners.push(fn);
  }

  notify() {
    for (const fn of this.listeners) {
      try { fn(this.getState()); } catch {}
    }
  }

  incidentIds() {
    return this.incidents.map((i) => i.id);
  }

  getState() {
    return structuredClone({
      siteName: "Sentinel Triage Mesh",
      profile: "worldwide-agentic-web-mvp/0.3",
      version: this.version,
      contextFirewallCutoffBytes: this.cutoffBytes,
      benchmarkSavingsPct: 97.65,
      costBeforeUsd: 0.16217,
      costAfterUsd: 0.00413,
      incidents: this.incidents,
      lastSliceResult: this.lastSliceResult,
      lastThrottleAudit: this.lastThrottleAudit,
      quarantineRules: this.quarantineRules,
      links: {
        waterfallDemo: "https://felixhjg241-ui.github.io/sentinel-triage-mesh/trace_waterfall.html",
        repository: "https://github.com/felixhjg241-ui/sentinel-triage-mesh",
        caseStudy: "https://dev.to/felixhjg241ui/http-200-empty-array-63183-wasted-tokens-catching-a-silent-retry-storm-context-bomb-with-bg4"
      }
    });
  }

  sliceIncidentContext(incidentId, query) {
    const inc = this.incidents.find((x) => x.id === incidentId);
    if (!inc) {
      return { ok: false, reason: `Unknown incidentId '${incidentId}'. Valid IDs: ${this.incidentIds().join(", ")}.`, field: "incidentId" };
    }
    const q = String(query || "").trim();
    if (q.length < 2) {
      return { ok: false, reason: "Search query must be at least 2 characters.", field: "query" };
    }
    this.version += 1;
    this.lastSliceResult = {
      ok: true,
      version: this.version,
      incidentId: inc.id,
      query: q,
      rawPayloadBytes: inc.rawBytes,
      extractedSliceBytes: 1341,
      firewallTriggered: inc.rawBytes > this.cutoffBytes,
      tokensSaved: inc.unfilteredTokens - inc.guardedTokens,
      reductionPct: Number((((inc.unfilteredTokens - inc.guardedTokens) / inc.unfilteredTokens) * 100).toFixed(2)),
      matchedSpans: [
        `[BM25 #1 | §4.2 Retry Policy] Stop immediately when HTTP 200 payload contains throttle_hint='soft_limit'.`,
        `[Trigram #2 | §2.1 Context Budget] Tool outputs > 8,192 bytes are auto-indexed into FTS5; return top-3 spans only.`,
        `[RRF #3 | Sentry Trace ${inc.sentryAfterTrace}] Reduced span count from 14 spans to 6 spans (-97.65% tokens).`
      ]
    };
    this.notify();
    return structuredClone(this.lastSliceResult);
  }

  auditSoftThrottle(incidentId) {
    const inc = this.incidents.find((x) => x.id === incidentId);
    if (!inc) {
      return { ok: false, reason: `Unknown incidentId '${incidentId}'.`, field: "incidentId" };
    }
    this.version += 1;
    const isSoftThrottled = inc.httpStatus === 200 && inc.throttleHint === "soft_limit";
    this.lastThrottleAudit = {
      ok: true,
      version: this.version,
      incidentId: inc.id,
      detectedEmptyPayloadSoftThrottle: isSoftThrottled,
      recommendedAction: isSoftThrottled
        ? "Raise EmptyPayloadSoftThrottle on Attempt 1 and switch to cached fallback telemetry."
        : "No HTTP-200 soft throttle detected; apply standard 8 KB Context Firewall slice.",
      beforeTokens: inc.unfilteredTokens,
      afterTokens: inc.guardedTokens,
      sentryTraceAfter: inc.sentryAfterTrace
    };
    this.notify();
    return structuredClone(this.lastThrottleAudit);
  }

  commitQuarantineRule(incidentId, maxRetries, cutoffBytes) {
    const inc = this.incidents.find((x) => x.id === incidentId);
    if (!inc) {
      return { ok: false, reason: `Unknown incidentId '${incidentId}'.`, field: "incidentId" };
    }
    if (!Number.isInteger(maxRetries) || maxRetries < 0 || maxRetries > 3) {
      return { ok: false, reason: "maxRetries must be an integer between 0 and 3.", field: "maxRetries" };
    }
    if (!Number.isInteger(cutoffBytes) || cutoffBytes < 1024 || cutoffBytes > 16384) {
      return { ok: false, reason: "cutoffBytes must be between 1024 and 16384.", field: "cutoffBytes" };
    }
    this.version += 1;
    this.cutoffBytes = cutoffBytes;
    const rule = {
      ruleId: `QR-${100 + this.quarantineRules.length + 1}`,
      incidentId: inc.id,
      maxRetriesOnSoftLimit: maxRetries,
      enforcedCutoffBytes: cutoffBytes,
      committedAt: new Date().toISOString()
    };
    this.quarantineRules.push(rule);
    this.notify();
    return { ok: true, version: this.version, committedRule: structuredClone(rule), totalRules: this.quarantineRules.length };
  }
}

export const App = {
  page: new TriageWorkbench()
};
