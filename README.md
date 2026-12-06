# AgentPot — Defensive AI, MCP & LLM Honeypot for T-Pot

> **License:** [GNU AGPLv3](https://www.gnu.org/licenses/agpl-3.0.en.html)

**AgentPot** is a lightweight, zero-dependency, strictly defensive deception sensor built for [Telekom Security T-Pot (`tpotce`)](https://github.com/telekom-security/tpotce) to capture and attribute reconnaissance and exploitation attempts targeting AI infrastructure and autonomous offensive agents (e.g., ARTEX-era, HexStrike, CAIRN, and MCP/Ollama scanners).

## Key Capabilities
- **Full MCP State Machine:** Implements [Model Context Protocol](https://modelcontextprotocol.io/) Streamable HTTP (`POST /mcp`, `POST /api/mcp`) and legacy SSE (`GET /sse`), handling `initialize`, `notifications/initialized`, `ping`, `tools/list`, and `tools/call`.
- **LLM & OpenAPI Decoys:** Mimics [Ollama](https://ollama.com/) (`/api/tags`, `/api/chat`, `/api/generate`), OpenAI-compatible (`/v1/models`, `/v1/chat/completions`), and `/openapi.json` endpoints to capture full agent planner prompts and system messages.
- **Per-Session Benign Breadcrumbs (`agentic_signal`):** Embeds unique 8-hex session tokens inside HTML comments (`/`), `/openapi.json`, and `/.env*` files, and sets `agentic_signal: "breadcrumb_followed"` or `"hint_followed_*"` when a client parses and follows a generated hint.
- **Strictly Defensive & Hardened:** Never executes shell commands, accesses real host files, or emits counter-exploitation / "hack-back" payloads. Runs read-only as non-root (`cap_drop: ALL`).

## Repository Layout
- `docker/agentpot/` — T-Pot-formatted container build (`Dockerfile`, `docker-compose.yml`, `dist/agentpot.py`, `dist/test_agentpot.py`).
- `tpot-integration/` — Logstash input/filter snippet (`logstash_agentpot.conf`), [Suricata](https://suricata.io/) rules (`suricata_agentic.rules`), [Honeyaml](https://github.com/mmta/honeyaml) static YAML routes (`honeyaml_ai_routes.yml`), and [Kibana](https://www.elastic.co/kibana) dashboard (`kibana_agentpot_dashboard.ndjson`).
- See [HANDOFF.md](./HANDOFF.md) for deployment on `hive`, validation steps, and the upstream PR checklist for `telekom-security/tpotce`.
