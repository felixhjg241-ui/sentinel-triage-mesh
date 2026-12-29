import { App } from "../workbench.js";

class BridgeActions {
  static registerActions(actions) {
    actions.register({
      name: "get_triage_workbench_state",
      description: "Read public Sentinel Triage Mesh benchmark facts, incidents, and Context Firewall metrics across origins. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: ["*"],
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false
      },
      execute: () => App.page.getState()
    });
  }
}

export const registerActions = BridgeActions.registerActions;
