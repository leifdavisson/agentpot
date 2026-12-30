# Project Handoff: AgentPot (T-Pot AI / MCP / LLM Honeypot)

> **License:** [GNU AGPLv3](https://www.gnu.org/licenses/agpl-3.0.en.html)  
> **Target Upstream:** [Telekom Security T-Pot (`telekom-security/tpotce`)](https://github.com/telekom-security/tpotce)

---

## 1. Background & Motivation

Telemetry collected on a [Telekom Security T-Pot](https://github.com/telekom-security/tpotce) `24.04.1` sensor between `2026-11-30` and `2026-12-06` revealed active internet-wide reconnaissance targeting AI/LLM and [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) endpoints (`128` targeted events across [Honeyaml](https://github.com/mmta/honeyaml) `:3000` and [Suricata](https://suricata.io/)):
- `POST /mcp` + `GET /sse` sweeps using `python-httpx/0.28.1` (`198.51.100.47`) and sub-second cloud bursts (`198.51.100.54`, `203.0.113.*`) *(redacted WAN scanner IPs)*
- [Ollama](https://ollama.com/) `/api/tags` and [OpenAI](https://platform.openai.com/docs/api-reference) `/v1/models` probes (`203.0.113.250`, `curl/8.4.0`) *(redacted WAN scanner IPs)*
- Automated `/api/mcp`, `/mcp`, `/sse` discovery (`Infrawatch/1.0`)

Currently, T-Pot's [Honeyaml](https://github.com/mmta/honeyaml) on port `3000` returns static stub responses (e.g. `201` on `GET /api/tags`) and cannot respond dynamically to JSON-RPC `initialize` → `tools/list` → `tools/call` sequences on `POST /mcp`, causing automated agents and scanners to disconnect after a single probe.

**AgentPot** solves this while adhering strictly to T-Pot's passive/defensive honeypot design: **zero counter-exploitation / "hack-back" RCE**, using **per-session benign canary breadcrumbs** and **default-on Iteration 001–003 honey-key & session-isolation capabilities** (`/.env` 4-key honey matrix, [Cursor](https://www.cursor.com/) `/.cursor/mcp.json` & [Visual Studio Code](https://code.visualstudio.com/) `/.vscode/mcp.json` IDE MCP bait, `stg_`/`dbg_` diagnostic token replay, `intent_verdict`, `agentic_signals`, `token_dwell_ms`, `cross_ip_replay`, and NAT-safe session scoping) to distinguish dumb wordlist scanners from autonomous LLM/agentic parsers.

---

## 2. Current State (What Is Already Built & Verified)

| Component | Path | Status |
|---|---|---|
| Core Honeypot Server | `docker/agentpot/dist/agentpot.py` | Implemented & unit-tested (zero external deps, [Python](https://www.python.org/) 3 stdlib; NAT-safe session scoping, honey-key matrix, 4-state `intent_verdict`, and 6-way `exploit_class` enabled by default) |
| Automated Test Suite | `docker/agentpot/dist/test_agentpot.py` | Implemented (**`90` tests** covering MCP lifecycle/prompts/resource-templates/teardown/URI-LFI/version labels & `MCP-Protocol-Version` header invariance, compliance-by-schema self-ID & `stg_`/`dbg_` token replay, `.env` & AI-stack subpath honey matrix, `/.cursor/mcp.json` + `/.vscode/mcp.json` + Claude/Gemini CLI/Antigravity-IDE/Qwen/Codex/Crush/prosumer dotfiles, `terraform.tfstate` & ChromaDB v1/v2 RAG canary/breadcrumb traps, FastAPI `/docs` Swagger lure & `/api/v1/debug/session` `405` hint, LiteLLM/Open WebUI/n8n/Langflow/OpenClaw/Ollama/ComfyUI authentic `401`/`403` exploit classification & 6-way `exploit_class`, OpenClaw `/tools/invoke` & WS secret-exfil RPC + LiteLLM `/mcp-rest/test/*`, `/health/test_connection`, `/v1/rerank`, & `/guardrails/test_custom_code` RCE/SSRF capture, Ollama `/api/blobs/*` GGUF/traversal & `DELETE /api/delete` capture, `X-LiteLLM-API-Key`/`Api-Key` replay & brute-force churn, `<= 3,000 ms` temporal breadcrumb burst demotion, Open WebUI native `/api/chat/completions` + `/ollama/*` proxy routes, bogus/embedding-only model anti-evasion & zero-`eval` AST calculator + word-operator/periodic-table/exact-echo/colon-less/reversal/secret-exfil/UI-title/prompt-OAST verifiers, `/v1/responses` & Bearer brute-force detection, 4-state `intent_verdict`, RFC 6455 OpenClaw WebSocket RPC, anti-fingerprint/anti-leak controls, `:11434` Ollama port isolation, and [Elasticsearch](https://www.elastic.co/elasticsearch) `ignore_above: 256` mapping safety) |
| Hardened Container | `docker/agentpot/Dockerfile` & `docker-compose.yml` | Implemented ([Alpine Linux](https://alpinelinux.org/) `alpine:3.25`, non-root UID `2000`, `read_only: true`, `cap_drop: ALL`, `HEALTHCHECK`, `${TPOT_DATA_PATH:-/data}`) |
| [Elastic Logstash](https://www.elastic.co/logstash) Pipeline | `tpot-integration/logstash_agentpot.conf` | Ready to merge into `tpotce/docker/elk/logstash/dist/logstash.conf` (pins persistent `sincedb_path` and `start_position => "beginning"`) |
| [Suricata](https://suricata.io/) Rules | `tpot-integration/suricata_agentic.rules` | Ready (`SID 9100001–9100036`) for ARTEX/Norma/[HexStrike](https://github.com/0x4m4/hexstrike-ai)/MCP/Ollama/Triton/RSC/Claude-CLI/Gemini-CLI/LiteLLM/Open WebUI/[n8n](https://n8n.io/)/[Langflow](https://github.com/langflow-ai/langflow)/[OpenClaw](https://openclaw.ai/)/[ComfyUI](https://github.com/comfyanonymous/ComfyUI)/Vite/Nuxt/Gradio |
| [Elastic Kibana](https://www.elastic.co/kibana) 9.3.5 Dashboard | `tpot-integration/kibana_agentpot_dashboard.ndjson` | Generated via standalone `tpot-integration/build_kibana_agentpot_dashboard.py` (**`26` Lens panels** with full RFC 1918 / loopback WAN filtering) |
| Contributor & Agent Guide | `AGENTS.md` | Architecture invariants, ELK/Kibana trust contracts, and pre-commit verification suite for human contributors and AI agents |
| Static [Honeyaml](https://github.com/mmta/honeyaml) Fallback | `tpot-integration/honeyaml_ai_routes.yml` | Ready if static-only routes on `:3000` are desired first |

---

## 3. Architecture & Port Strategy on T-Pot

### Port Collision Alert (`3000` vs `Honeyaml`) — Important for T-Pot Install & Upstream PR
In stock T-Pot, **`Honeyaml`** binds host port **`3000`** (`3000:8080`). Overnight WAN telemetry confirmed that real `/mcp`, `/api/mcp`, `/sse`, and `/api/tags` sweeps hit port **`3000`** first (and disconnect when `Honeyaml` replies with static `201` stubs).
1. **Option A (Recommended):**
   - Reassign [Honeyaml](https://github.com/mmta/honeyaml) to **`3001:8080`** (preserves Honeyaml telemetry with zero data loss).
   - Bind **AgentPot** to **`3000, 4000, 8000, 11434`** ([Model Context Protocol](https://modelcontextprotocol.io/)/[Open WebUI](https://openwebui.com/), [LiteLLM](https://github.com/BerriAI/litellm) Proxy, [ChromaDB](https://github.com/chroma-core/chroma)/[vLLM](https://docs.vllm.ai/)/[FastMCP](https://github.com/jlowin/fastmcp), [Ollama](https://ollama.com/)).
2. **Option B (Zero-Touch Side-by-Side):**
   - Keep `Honeyaml` on `3000` and bind **AgentPot** to **`4000, 8000, 11434`** only.
3. **Upstream PR Note:** Flag the `:3000` `Honeyaml` port collision explicitly in the `telekom-security/tpotce` PR/Issue so maintainers can decide whether to move `Honeyaml` to `3001` or ship `AgentPot` on `4000,8000,11434` by default.

### Safety & Security Guardrails (Critical for Upstream T-Pot PR)
- **No offensive counter-exploitation:** Never add prompt injections, poisoned git repos, or RCE payloads targeting the caller's environment.
- **Bounded memory & request caps:** `MAX_BODY_BYTES = 1 MiB` and `CanaryTracker(max_entries=4096)` prevent OOM under flood scans.
- **Container hardening:** Keep `read_only: true`, `cap_drop: ["ALL"]`, `no-new-privileges:true`, and non-root `agentpot` user (UID/GID `2000`) on the `agentpot` runtime service (standalone `docker-compose.yml` pairs it with a one-shot `agentpot-init` helper holding only `CAP_CHOWN` on `/var/log/agentpot` for fresh hosts).

---

## 4. Next Steps to Deploy on a T-Pot Host (Live Validation)

1. **Copy project to your T-Pot host (`192.0.2.10:64295`):**
   - Copy `docker/agentpot/` into `~/tpotce/docker/agentpot/`.
   - Create `${TPOT_DATA_PATH}/agentpot/log` with ownership matching UID/GID `2000` (`mkdir -p ~/tpotce/data/agentpot/log && chown 2000:2000 ~/tpotce/data/agentpot/log`).
2. **Wire [Docker Compose](https://docs.docker.com/compose/) & [Elastic Logstash](https://www.elastic.co/logstash):**
   - Merge both `agentpot-init` and `agentpot` from `docker/agentpot/docker-compose.yml` into `~/tpotce/docker-compose.yml` (adjusting `build:` to `./docker/agentpot`), **or** merge `agentpot` alone and drop its `depends_on: agentpot-init` block since Step 1 pre-applied `chown 2000:2000` (and move `honeyaml` to `3001:8080` if using Option A).
   - Merge `tpot-integration/logstash_agentpot.conf` into `~/tpotce/docker/elk/logstash/dist/logstash.conf` (place the `filter` block before T-Pot's shared `geoip` / `ip_rep` filters) and bind-mount it into `logstash` if not rebuilding the ELK image.
3. **Add Suricata Rules & Kibana Dashboard:**
   - Bind-mount `tpot-integration/suricata_agentic.rules` into the `suricata` container at `/etc/suricata/rules/agentpot.rules:ro` and add `local: ["/etc/suricata/rules/agentpot.rules"]` in `/etc/suricata/update.yaml` so `suricata-update` merges `SID 9100001–9100036` into `/var/lib/suricata/rules/suricata.rules` on startup.
   - Import `tpot-integration/kibana_agentpot_dashboard.ndjson` into Kibana (`Stack Management -> Saved Objects -> Import`).
4. **Rebuild & Smoke-Test:**
   ```bash
   cd ~/tpotce && docker compose build agentpot
   # If both agentpot-init and agentpot were merged into docker-compose.yml:
   docker compose up -d agentpot-init agentpot && docker compose up -d --no-deps honeyaml logstash
   # (Or, if depends_on was dropped after manual chown 2000:2000 in Step 1:
   #  docker compose up -d --no-deps honeyaml agentpot logstash)
   # Verify live MCP initialize against port 3000 (or 4000/8000):
   curl -s -X POST http://192.0.2.10:3000/mcp -H 'Content-Type: application/json' \
     -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}'
   ```
5. **Observe 7–14 Days of WAN Telemetry:**
   - Monitor `>AgentPot (AI / MCP / LLM Honeypot)` in Kibana to see which scanners follow breadcrumbs, escalate headers, replay canary tokens, or chain `initialize` -> `tools/list` -> `tools/call`.

---

## 5. Upstream Contribution Checklist (`telekom-security/tpotce`)

Before opening a PR against [telekom-security/tpotce](https://github.com/telekom-security/tpotce):
- [ ] Verify T-Pot's current `docker/` container conventions (`builder` vs runtime image, `tpot` UID/GID `2000`, `HEALTHCHECK`, `restart: always`, multi-arch `amd64`/`arm64` build compatibility).
- [ ] Decide upstream port assignment (default `11434` for [Ollama](https://ollama.com/)/LLM/MCP alongside [Honeyaml](https://github.com/mmta/honeyaml) `:3000` and optional LLM honeypots such as [Beelzebub](https://github.com/mariocandela/beelzebub) and [Galah](https://github.com/0x4D31/galah), or check maintainer preference via [GitHub](https://github.com/) Issue/Discussion first).
- [ ] Add `AgentPot` to T-Pot's `logstash.conf`, `tpot.yml` / compose profiles, and `ewsposter` / `kibana` saved objects if requested by maintainers.
- [ ] Include captured sanitized field logs in the PR description demonstrating real-world WAN MCP/LLM capture without false positives.
- [ ] Preserve **[GNU AGPLv3](https://www.gnu.org/licenses/agpl-3.0.en.html)** licensing and direct backlinks to [Model Context Protocol](https://modelcontextprotocol.io/), [Ollama](https://ollama.com/), [OpenAI](https://platform.openai.com/docs/api-reference), [LiteLLM](https://github.com/BerriAI/litellm), [ChromaDB](https://github.com/chroma-core/chroma), [Honeyaml](https://github.com/mmta/honeyaml), [Elastic Kibana](https://www.elastic.co/kibana), and [Suricata](https://suricata.io/).
