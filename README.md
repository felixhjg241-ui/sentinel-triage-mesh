# Sentinel Triage Mesh — Sentry AI Agent Tracing & 8 KB SQLite FTS5 Context Firewall

Open-source incident-diagnosis AI agent demonstrating how **Sentry Python SDK 3.x AI Agent Tracing** (`gen_ai.invoke_agent`, sibling `gen_ai.chat` & `gen_ai.execute_tool` spans, and `gen_ai.conversation.id`) exposes two silent production token killers:
1. **Unfiltered 54 KB Context Bombs** dumped into conversation history on Turn 1;
2. **HTTP `200 OK` Empty-Payload Soft-Throttle Retry Storms** invisible to HTTP status monitors.

## Measured Benchmark (`python sentry_traced_agent.py --compare`)

| Metric | Before Fix (`triage-buggy`) | After Fix (`triage-fixed`) | Delta |
| :--- | :--- | :--- | :--- |
| **Total Tokens / Run** | `63,183` tokens | **`1,485` tokens** (`856` cached) | **-97.65%** |
| **Estimated Cost / Run** | `$0.16217` | **`$0.00413`** | **-97.45%** |
| **LLM `gen_ai.chat` Spans** | `7` | **`3`** | **-57.1%** |
| **Tool `gen_ai.execute_tool` Spans** | `6` (`0` errors surfaced) | **`2`** (`1` silent throttle surfaced) | **100% visibility** |

## Quick Start

```bash
pip install "sentry-sdk>=2.20.0"
export SENTRY_DSN="https://<key>@<org>.ingest.sentry.io/<project>"
python sentry_traced_agent.py --compare
python test_suite.py
```

Also includes `web/` — a zero-backend browser ES Module multi-agent sandbox conforming to `worldwide-agentic-web-mvp/0.3`.
