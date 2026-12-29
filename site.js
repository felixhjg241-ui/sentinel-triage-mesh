import { ChatFollow } from "./chat-follow.js";

export async function mountAssistant() {
  const status = document.querySelector("#assistant-status");
  const siteBase = new URL("./", import.meta.url).href;
  try {
    const { boot } = await import("./runtime/index.js");
    const booted = await boot("#agent-app", {
      originUrl: siteBase,
      sandboxWorkerUrl: new URL("runtime/sandbox-worker.js", siteBase).href
    });
    ChatFollow.start(document.querySelector("#agent-app"));
    const needsKey = !booted.engine.mockLLM
      && !booted.engine.publisherFundedLLM
      && (!booted.engine.byokKey || booted.engine.byokKey === "demo");
    if (status) {
      status.textContent = needsKey
        ? "Open Agentic Web runtime ready. Connect Otari / OpenRouter or paste a BYOK key in AI model settings below (or use the Zero-Key Sandbox above)."
        : "Assistant connected to this page's live triage workbench.";
    }
    return booted.engine;
  } catch (err) {
    if (status) {
      status.textContent = "Assistant runtime could not boot; the Zero-Key Deterministic Workbench above remains fully interactive.";
    }
    console.error("Assistant boot error:", err);
    return null;
  }
}

mountAssistant();
