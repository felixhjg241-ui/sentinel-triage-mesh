# Sentinel Triage Mesh — Open Agentic Web MVP 0.3 & Sentry 3.x Benchmark

Browser-native multi-agent engineering triage website conforming to the **Worldwide Agentic Web Minimum Viable Specification (`MVP Profile 0.3`)**, paired with a reproducible **Python Sentry SDK 3.x GenAI Span Benchmark**.

## Live Public Endpoints (GitHub Pages, Zero Backend, CORS Enabled)
- **Live Interactive Agentic Website (`#agent-app` + Workbench)**: https://felixhjg241-ui.github.io/sentinel-triage-mesh/
- **Published Site Manifest (`agent-manifest.json`)**: https://felixhjg241-ui.github.io/sentinel-triage-mesh/agent-manifest.json
- **Resolved 2-Agent Neuro SAN Network (`sentinel_triage_mesh.network.json`)**: https://felixhjg241-ui.github.io/sentinel-triage-mesh/sentinel_triage_mesh.network.json
- **Discovery Metadata (`.well-known/nsdeploy.json` & `agent-card.json`)**: https://felixhjg241-ui.github.io/sentinel-triage-mesh/.well-known/nsdeploy.json
- **Interactive Sentry Before/After Span Waterfall**: https://felixhjg241-ui.github.io/sentinel-triage-mesh/trace_waterfall.html

## Architecture Highlights
1. **Two-Agent Neuro SAN Browser Network (`sentinel_triage_mesh.hocon`)**:
   - `triage_coordinator` (front agent) orchestrates incident triage, calls internal specialist `context_firewall_specialist`, and triggers visitor-confirmed `website_commit_quarantine_rule` actions.
   - Connects directly in the browser to **Mozilla Otari (`https://api.otari.ai/api/v1`)**, **OpenRouter**, or any **BYOK** OpenAI/SGLang endpoint without exposing visitor credentials to the site host or peer origins.
2. **8 KB BM25 + Trigram RRF Context Firewall**:
   - Prevents oversized tool payloads (`54 KB+`) from polluting multi-turn LLM context history, cutting token usage from **`63,183` down to `1,485` tokens (`-97.65%`)** and per-incident cost from **`$0.16217` to `$0.00413` (`-97.45%`)**.
3. **Semantic HTTP-200 Soft-Throttle Circuit Breaker**:
   - Detects `{"results": [], "throttle_hint": "soft_limit"}` inside HTTP 200 responses on Attempt 1 (`EmptyPayloadSoftThrottle`), collapsing 14 blind retry spans down to 6 clean Sentry GenAI spans.

## Official Conformance & Automated Test Verification
```bash
# 1. Verify Open Agentic Web Neuro SAN build & manifest conformance (0 errors, 0 warnings)
node skills/agentify-website/scripts/build_network.mjs sentinel_triage_mesh.hocon --manifest agent-manifest.json --check

# 2. Verify cross-origin partner callability & bridge discovery
node skills/agentify-website/scripts/check_partner.mjs https://felixhjg241-ui.github.io/sentinel-triage-mesh/sentinel_triage_mesh

# 3. Run Python Sentry 3.x span topology & Node.js security isolation suite
python test_suite.py
```

## License
MIT License. Includes the open-source browser runtime from `cognizant-ai-labs/agentic-web` (`runtime/LICENSE.txt`).
