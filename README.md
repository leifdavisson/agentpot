# AgentPot — Defensive AI, MCP & LLM Honeypot for T-Pot

> **License:** [GNU AGPLv3](https://www.gnu.org/licenses/agpl-3.0.en.html)

**AgentPot** is a lightweight, zero-dependency, strictly defensive deception sensor built for [Telekom Security T-Pot (`tpotce`)](https://github.com/telekom-security/tpotce) to capture and attribute reconnaissance and exploitation attempts targeting AI infrastructure and autonomous offensive agents (e.g., ARTEX-era, HexStrike, CAIRN, and MCP/Ollama scanners).

## Key Capabilities
- **Full MCP State Machine & Client Attribution:** Implements [Model Context Protocol](https://modelcontextprotocol.io/) Streamable HTTP (`POST /mcp`, `POST /api/mcp`) and legacy SSE (`GET /sse`), handling `initialize` (extracting `clientInfo` & `capabilities`), `notifications/initialized`, `ping`, `tools/list`, and `tools/call`.
- **LLM & OpenAPI Decoys:** Mimics [Ollama](https://ollama.com/) (`/api/tags`, `/api/chat`, `/api/generate` with native Ollama response schemas), OpenAI-compatible (`/v1/models`, `/v1/chat/completions`), and `/openapi.json` endpoints to capture full agent planner prompts and system messages.
- **Compliance-by-Schema Self-Identification:** Exposes `issue_staging_token` (MCP) and `POST /api/v1/debug/session` (HTTP) requiring `client_harness` and `model_or_runtime` fields, logging `reported_harness`, `reported_model`, and `self_identified_*` signals without relying on direct prompt injection.
- **Multi-Step Behavioral & Container Fingerprinting (`agentic_signal`):**
  - Per-session 8-hex canary tokens across `/`, `/openapi.json`, `/.env*`, `/llms.txt`, `/.well-known/mcp.json`, `/.well-known/agent.json`, and `/robots.txt` (`breadcrumb_followed`).
  - 3-step HTTP puzzle (`/static/ops-console.js` → `403 /api/v2/internal/keys` → `X-Ops-Role: auditor` → `header_escalation_solved`).
  - Passive `404` PEP 503 `/simple/` index and dummy `/.git/HEAD` endpoints that capture `pip`'s JSON `User-Agent` telemetry (`pip_distro`, `pip_python`, `pip_kernel`, `pip_cpu`) and `git/<version>` without serving any executable code.
  - Per-IP `session_step` and `inter_request_ms` cadence tracking to distinguish automated wordlist scanners from LLM reasoning loops.
- **Strictly Defensive & Zero-LLM Footprint:** Unlike [Beelzebub](https://github.com/mariocandela/beelzebub) and [Galah](https://github.com/0x4D31/galah) (which require an LLM backend in T-Pot's `compose/llm.yml`), AgentPot uses pure Python stdlib with zero external API keys or GPUs, never executes shell commands or counter-exploitation payloads, and runs `read_only: true` as non-root UID `2000` (`cap_drop: ALL`).

## T-Pot Port 3000 Conflict Warning (`Honeyaml`)
> **Important for T-Pot CE installers & upstream maintainers:** Stock [T-Pot (`telekom-security/tpotce`)](https://github.com/telekom-security/tpotce) binds [Honeyaml](https://github.com/mmta/honeyaml) to host port **`3000`** (`3000:8080`). Live WAN telemetry shows active `/mcp`, `/api/mcp`, `/sse`, and `/api/tags` sweeps primarily targeting port **`3000`**.
> - **Recommended (Option A):** Reassign `Honeyaml` to **`3001:8080`** and bind `AgentPot` to **`3000,4000,8000,11434`** so both sensors run with zero port collision.
> - **Alternative (Option B):** Leave `Honeyaml` on `3000` and run `AgentPot` on **`4000,8000,11434`** (`LiteLLM`, `ChromaDB`/`vLLM`, `Ollama`).

## Repository Layout
- `docker/agentpot/` — T-Pot-formatted container build (`Dockerfile`, `docker-compose.yml`, `dist/agentpot.py`, `dist/test_agentpot.py`).
- `tpot-integration/` — Logstash input/filter snippet (`logstash_agentpot.conf`), [Suricata](https://suricata.io/) rules (`suricata_agentic.rules`), [Honeyaml](https://github.com/mmta/honeyaml) static YAML routes (`honeyaml_ai_routes.yml`), and [Kibana](https://www.elastic.co/kibana) dashboard (`kibana_agentpot_dashboard.ndjson`).
- See [HANDOFF.md](./HANDOFF.md) for T-Pot deployment steps, live validation, and the upstream PR checklist for `telekom-security/tpotce`.
- See [lab/README.md](./lab/README.md) for the isolated local LLM evaluation harness.
