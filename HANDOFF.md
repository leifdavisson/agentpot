# Project Handoff: AgentPot (T-Pot AI / MCP / LLM Honeypot)

> **License:** [GNU AGPLv3](https://www.gnu.org/licenses/agpl-3.0.en.html)  
> **Target Upstream:** [Telekom Security T-Pot (`telekom-security/tpotce`)](https://github.com/telekom-security/tpotce)

---

## 1. Background & Motivation

Telemetry collected on **`hive`** (`172.16.1.10`, T-Pot `24.04.1`) between `2026-11-30` and `2026-12-06` revealed active internet-wide reconnaissance targeting AI/LLM and Model Context Protocol (MCP) endpoints (`128` targeted events across `Honeyaml` `:3000` and `Suricata`):
- `POST /mcp` + `GET /sse` sweeps using `python-httpx/0.28.1` (`185.226.197.47`) and sub-second AWS EC2 bursts (`18.97.26.54`, `44.220.188.*`)
- Ollama `/api/tags` and OpenAI `/v1/models` probes (`39.109.63.250`, `curl/8.4.0`)
- Automated `/api/mcp`, `/mcp`, `/sse` discovery (`Infrawatch/1.0`)

Currently, T-Pot's `Honeyaml` on port `3000` returns static stub responses (e.g. `201` on `GET /api/tags`) and cannot respond dynamically to JSON-RPC `initialize` → `tools/list` → `tools/call` sequences on `POST /mcp`, causing automated agents and scanners to disconnect after a single probe.

**AgentPot** solves this while adhering strictly to T-Pot's passive/defensive honeypot design: **zero counter-exploitation / "hack-back" RCE**, using **per-session benign canary breadcrumbs** instead to distinguish dumb wordlist scanners from autonomous LLM/agentic parsers (`agentic_signal`).

---

## 2. Current State (What Is Already Built & Verified)

| Component | Path | Status |
|---|---|---|
| Core Honeypot Server | `docker/agentpot/dist/agentpot.py` | Implemented & unit-tested (zero external deps, Python 3 stdlib) |
| Automated Test Suite | `docker/agentpot/dist/test_agentpot.py` | Implemented (`9` tests covering MCP lifecycle/clientInfo, compliance-by-schema self-ID, JS→403 header escalation, `pip`/`git` traps, AI discovery manifests, Ollama/OpenAI schemas, ES mapping safety) |
| Hardened Container | `docker/agentpot/Dockerfile` & `docker-compose.yml` | Implemented (`alpine:3.21`, non-root UID `2000`, `read_only: true`, `cap_drop: ALL`, `HEALTHCHECK`, `${TPOT_DATA_PATH:-/data}`) |
| Logstash Pipeline | `tpot-integration/logstash_agentpot.conf` | Ready to merge into `tpotce/docker/elk/logstash/dist/logstash.conf` |
| Suricata Rules | `tpot-integration/suricata_agentic.rules` | Ready (`SID 9100001–9100007`) for ARTEX/Norma/HexStrike/MCP/Ollama/AI discovery manifests |
| Kibana 9.3.5 Dashboard | `tpot-integration/kibana_agentpot_dashboard.ndjson` | Generated via standalone `tpot-integration/build_kibana_agentpot_dashboard.py` (`12` Lens panels) |
| Static Honeyaml Fallback | `tpot-integration/honeyaml_ai_routes.yml` | Ready if static-only routes on `:3000` are desired first |

---

## 3. Architecture & Port Strategy on `hive`

### Port Collision Alert (`3000` vs `Honeyaml`) — Important for T-Pot Install & Upstream PR
In stock T-Pot, **`Honeyaml`** binds host port **`3000`** (`3000:8080`). Overnight WAN telemetry on `hive` confirmed that real `/mcp`, `/api/mcp`, `/sse`, and `/api/tags` sweeps hit port **`3000`** first (and disconnect when `Honeyaml` replies with static `201` stubs).
1. **Option A (Recommended — Deployed on `hive`):**
   - Reassign `Honeyaml` to **`3001:8080`** (preserves Honeyaml telemetry with zero data loss).
   - Bind **AgentPot** to **`3000, 4000, 8000, 11434`** (MCP/Open WebUI, LiteLLM Proxy, ChromaDB/vLLM/FastMCP, Ollama).
2. **Option B (Zero-Touch Side-by-Side):**
   - Keep `Honeyaml` on `3000` and bind **AgentPot** to **`4000, 8000, 11434`** only.
3. **Upstream PR Note:** Flag the `:3000` `Honeyaml` port collision explicitly in the `telekom-security/tpotce` PR/Issue so maintainers can decide whether to move `Honeyaml` to `3001` or ship `AgentPot` on `4000,8000,11434` by default.

### Safety & Security Guardrails (Critical for Upstream T-Pot PR)
- **No offensive counter-exploitation:** Never add prompt injections, poisoned git repos, or RCE payloads targeting the caller's environment.
- **Bounded memory & request caps:** `MAX_BODY_BYTES = 1 MiB` and `CanaryTracker(max_entries=4096)` prevent OOM under flood scans.
- **Container hardening:** Keep `read_only: true`, `cap_drop: ["ALL"]`, `no-new-privileges:true`, and non-root `agentpot` user.

---

## 4. Next Steps to Deploy on `hive` (Live Validation)

1. **Copy project to `hive` (`172.16.1.10:64295`):**
   - Copy `docker/agentpot/` into `~/tpotce/docker/agentpot/`.
   - Create `/data/agentpot/log` with ownership matching UID `2000` (`chown -R 2000:2000 /data/agentpot`).
2. **Wire Docker Compose & Logstash:**
   - Add the `agentpot` service from `docker/agentpot/docker-compose.yml` to `~/tpotce/docker-compose.yml` (ensure `/data:/data` is mounted in `logstash`).
   - Merge `tpot-integration/logstash_agentpot.conf` into `~/tpotce/docker/elk/logstash/dist/logstash.conf` (place the `filter` block before T-Pot's shared `geoip` / `ip_rep` / `useragent` filters).
3. **Add Suricata Rules & Kibana Dashboard:**
   - Append `tpot-integration/suricata_agentic.rules` to T-Pot's local Suricata rules and reload Suricata.
   - Import `tpot-integration/kibana_agentpot_dashboard.ndjson` into Kibana (`Stack Management -> Saved Objects -> Import` or via `../import_kibana_dashboard.py --file ...`).
4. **Rebuild & Smoke-Test:**
   ```bash
   sudo systemctl stop tpot
   cd ~/tpotce && docker compose build agentpot
   sudo systemctl start tpot
   # Verify live MCP initialize & breadcrumb follow-up against port 11434 (or 3000):
   curl -s -X POST http://172.16.1.10:11434/mcp -H 'Content-Type: application/json' \
     -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}'
   ```
5. **Observe 7–14 Days of WAN Telemetry:**
   - Monitor `type.keyword: "AgentPot"` and `_exists_:agentic_signal` in Kibana to see which scanners follow `html_root` / `openapi` / `dotenv` breadcrumbs or chain `initialize` -> `tools/list` -> `tools/call`.

---

## 5. Upstream Contribution Checklist (`telekom-security/tpotce`)

Before opening a PR against [telekom-security/tpotce](https://github.com/telekom-security/tpotce):
- [ ] Verify T-Pot's current `docker/` container conventions (`builder` vs runtime image, `tpot` UID/GID `2000`, `HEALTHCHECK`, `restart: always`, multi-arch `amd64`/`arm64` build compatibility).
- [ ] Decide upstream port assignment (default `11434` for Ollama/LLM/MCP alongside `Honeyaml:3000`, or check maintainer preference via GitHub Issue/Discussion first).
- [ ] Add `AgentPot` to T-Pot's `logstash.conf`, `tpot.yml` / compose profiles, and `ewsposter` / `kibana` saved objects if requested by maintainers.
- [ ] Include captured sanitized field logs from `hive` in the PR description demonstrating real-world WAN MCP/LLM capture without false positives.
- [ ] Preserve **GNU AGPLv3** licensing and direct backlinks to [Model Context Protocol](https://modelcontextprotocol.io/) and [Suricata](https://suricata.io/).
