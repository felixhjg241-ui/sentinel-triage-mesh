import { App } from "./workbench.js";

class SiteActions {
  static registerActions(actions) {
    actions.register(SiteActions.getWorkbenchStateAction());
    actions.register(SiteActions.sliceIncidentContextAction());
    actions.register(SiteActions.auditSoftThrottleAction());
    actions.register(SiteActions.commitQuarantineRuleAction());
  }

  static getWorkbenchStateAction() {
    return {
      name: "get_triage_workbench_state",
      description: "Read active incidents, token/cost benchmarks (63,183 vs 1,485 tokens), current 8 KB Context Firewall cutoff, latest slice/audit outputs, committed quarantine rules, and verification links. Call before answering factual questions about incidents or benchmarks.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false
      },
      execute: () => App.page.getState()
    };
  }

  static sliceIncidentContextAction() {
    return {
      name: "slice_incident_context",
      description: "Run the 8 KB BM25+Trigram Context Firewall slicer on an incident's oversized payload using a search query, updating the visible workbench.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["incidentId", "query"],
        properties: {
          incidentId: {
            type: "string",
            enum: App.page.incidentIds(),
            description: "Incident ID from website_get_triage_workbench_state."
          },
          query: {
            type: "string",
            minLength: 2,
            maxLength: 120,
            description: "Keywords to rank inside the oversized tool payload."
          }
        }
      },
      execute: (args) => App.page.sliceIncidentContext(args.incidentId, args.query)
    };
  }

  static auditSoftThrottleAction() {
    return {
      name: "audit_soft_throttle",
      description: "Inspect an incident for silent HTTP-200 empty-array soft throttling (throttle_hint='soft_limit') and update the visible diagnostic output.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["incidentId"],
        properties: {
          incidentId: {
            type: "string",
            enum: App.page.incidentIds(),
            description: "Incident ID from website_get_triage_workbench_state."
          }
        }
      },
      execute: (args) => App.page.auditSoftThrottle(args.incidentId)
    };
  }

  static commitQuarantineRuleAction() {
    return {
      name: "commit_quarantine_rule",
      description: "Commit a live circuit-breaker quarantine rule for an incident (setting maxRetries on soft-throttle and enforced byte cutoff). Requires visitor confirmation.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["incidentId", "maxRetries", "cutoffBytes"],
        properties: {
          incidentId: {
            type: "string",
            enum: App.page.incidentIds(),
            description: "Incident ID to protect."
          },
          maxRetries: {
            type: "integer",
            minimum: 0,
            maximum: 3,
            description: "Maximum retries allowed when HTTP 200 returns throttle_hint='soft_limit' (recommended: 0)."
          },
          cutoffBytes: {
            type: "integer",
            minimum: 1024,
            maximum: 16384,
            description: "Context Firewall single-tool payload cutoff in bytes (recommended: 8192)."
          }
        }
      },
      execute: (args) => App.page.commitQuarantineRule(args.incidentId, args.maxRetries, args.cutoffBytes)
    };
  }
}

export const registerActions = SiteActions.registerActions;
