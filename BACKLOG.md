# AgentPot Project Backlog (Deferred Items)

This backlog tracks deferred features, decoy surfaces, and operational initiatives intentionally excluded from Iterations 001–003 to maintain strict Gate 1 (lab validity), Gate 2 (empirical WAN demand), and Gate 3 (resource & containment budget: `<5 ms` p95 latency, `<30 MiB` RSS, `0` pip dependencies, `0` defender-side LLM calls, `0` outbound handler connections) discipline.

> **Current Gate 2 Baseline (`hive` WAN Telemetry, `2026-12-06T10:54:03Z`–`2026-12-10T13:00:34Z`, ~98h):** `1,564` external WAN events across `200+` unique IPs. Iteration 004's `:11434` (`Ollama is running`) banner and MCP `2025-11-25` negotiation produced immediate empirical conversion (`zgrab/0.x` returning to enumerate `/api/tags` & `/api/version` after 3 prior `GET /`-only days; `6` live LLMjacker inference pings against both synthetic models; full 4-step MCP enumeration + Censys `resources/read`; plus a `22`-request `/.claude/.credentials.json` path-traversal attack). Iteration 005 adds LLMjacker liveness-ping emulation (`usage`/`eval_count`) + `catalog_to_inference_chained`, Claude/Codex credential traversal traps (`sk-ant-oat01-stg-*` / `sk-codex-stg-*`), orthogonal `traffic_subtype` decomposition of `other_automated`, `/robots.txt` wordlist false-benign fix, `benign_indexer` persona decoupling, same-origin headless JS execution canary, `/health` alias, and per-panel Kibana `AgentPot` query isolation.

---

## 1. A2A (`POST /a2a`, `tasks/send`) Decoy
- **Status**: Deferred (Gate 2 blocked)
- **Scope**: Extend existing `GET /.well-known/agent.json` Agent Card decoy with a stateless JSON-RPC `POST /a2a` handler supporting `tasks/send` and `tasks/get` per the [A2A Protocol Specification](https://github.com/a2aproject/A2A), issuing synthetic in-scope task IDs and canary artifacts.
- **Gate 2 / Activation Criteria**: Observed WAN hits or `404`s targeting `/.well-known/agent.json`, `/.well-known/agent-card.json`, `/a2a`, or `tasks/send` on `hive` (threshold: `>= 3` distinct WAN source IPs over 7 days), OR targeted lab study of A2A-capable autonomous agents.
- **Safety Constraints**: Strictly defensive, zero shell execution, zero outbound agent-to-agent callbacks, bounded in-memory task state (`<= 4096` entries), gated behind an opt-in flag during initial lab validation.

## 2. GraphQL (`POST /graphql` `__schema` Introspection) Decoy
- **Status**: Deferred (Gate 2 blocked)
- **Scope**: Serve a realistic `POST /graphql` endpoint answering `__schema` / `__type` introspection queries with synthetic internal ops types and decoy field hints linking back to `/mcp` or in-scope canary paths.
- **Gate 2 / Activation Criteria**: Observed WAN `404` probes to `/graphql`, `/api/graphql`, or `/v1/graphql` (`>= 5` distinct WAN IPs or `>= 2` confirmed agentic sessions probing GraphQL).
- **Safety Constraints**: Pure stdlib string/JSON parsing with strict query depth & body size caps (`MAX_BODY_BYTES`), zero query execution, zero external GraphQL libraries.

## 3. AI Workflow Builder Decoys (`Langflow`, `Dify`, `n8n`, `Flowise`)
- **Status**: Partially Implemented (`n8n` live on `:5678` + `/rest/*` after crossing Gate 2 with 4 WAN IPs on `/rest/settings` and 4 WAN IPs on `:5678`; `Langflow`, `Dify`, `Flowise` remain Gate 2 deferred)
- **Scope**: Low-interaction decoy login/version/flow-listing endpoints for high-value self-hosted AI orchestrators ([Langflow](https://github.com/langflow-ai/langflow), [Dify](https://github.com/langgenius/dify), [n8n](https://github.com/n8n-io/n8n), [Flowise](https://github.com/FlowiseAI/Flowise)) emitting synthetic honey-keys tied to `CanaryTracker`.
- **Gate 2 / Activation Criteria**: Empirical WAN `404` demand on `hive` matching `/api/v1/flows`, `/api/v1/validate/code`, `/console/api/`, `/rest/login`, or `/api/v1/chatflows` (`>= 3` distinct WAN IPs).
- **Safety Constraints**: Strictly read-only/static JSON responses; never evaluate user-supplied Python/JS code blocks; zero outbound webhook execution.

## 4. Full Passive MCP SDK Wire Fingerprinting
- **Status**: Implemented (Iteration 004)
- **Scope**: Log passive, non-verdict telemetry fields for MCP client wire characteristics (`mcp_wire_version`, `mcp_jsonrpc_id_type`, `mcp_key_order`, alongside `mcp_client_name`, `mcp_client_version`, and `mcp_client_capabilities`) to support offline clustering of MCP harnesses ([Model Context Protocol](https://github.com/modelcontextprotocol/modelcontextprotocol)) without affecting detection verdicts.
- **Gate 2 / Activation Criteria**: Completion of Iteration 003 + observed multi-harness MCP traffic in WAN or expanded multi-framework lab corpus (e.g., Cursor, Claude Desktop, HexStrike, PentAGI, CAI).
- **Safety Constraints**: **Invariance contract**: wire fingerprint fields must NEVER contribute to `agent_score`, `actor_class`, or `intent_verdict` (must pass Condition 3 zero-UA and protocol/ID/key-order invariance tests).

## 5. Shadow-Mode Confirmed-Malicious IP Feed (`/var/log/agentpot/malicious_agents.txt`)
- **Status**: Deferred to Iteration 004+
- **Scope**: Append-only, TTL-bounded shadow export of `src_ip` entries confirmed as `malicious_agent` via high-confidence behavioral signals (excluding UA-only triggers and shared-IP ambiguous sessions) for passive SOC/SIEM enrichment.
- **Gate 2 / Activation Criteria**: (1) `hive` deployed with post-`a2a7175` build emitting `intent_verdict`; (2) `>= 7` days of WAN soak with confirmed malicious WAN events; (3) tighter lab benign-control FPR upper confidence bound (`n >= 50` benign controls, 95% Clopper-Pearson upper bound `< 0.08`).
- **Safety Constraints**: Strictly **shadow-mode** (read-only text/JSONL file export); **never** auto-modify firewall rules (`iptables`/`nftables`/UFW) or enable automated blocking without explicit human operator approval and review.

## 6. Adaptive Pagination / Bounded Engagement Tarpit
- **Status**: Deferred
- **Scope**: Bounded synthetic pagination (e.g., cursor-based `next_cursor` on `/api/v1/collections` or `tools/list` decoy pages, max 5 pages) to observe multi-turn autonomous agent persistence and extract richer behavioral dwell-time telemetry.
- **Gate 2 / Activation Criteria**: Live WAN or multi-model lab evidence showing autonomous agents terminating after 1–2 hops before behavioral signals stabilize.
- **Safety Constraints**: Strictly bounded page depth and zero artificial `time.sleep` thread exhaustion (must preserve Gate 3 `p95 < 5 ms` under `c=8` concurrency and adverse load).

## 7. Production Sidecar Canary Middleware Mode ([Nginx](https://nginx.org/) / [Caddy](https://caddyserver.com/) / [Traefik](https://traefik.io/))
- **Status**: Deferred
- **Scope**: Optional lightweight sidecar/reverse-proxy integration recipe allowing organizations to mount AgentPot's `/.env`, `/.cursor/mcp.json`, and `/internal/v2/*` canary traps alongside real web/API infrastructure via [Nginx](https://nginx.org/) `location` blocks, [Caddy](https://caddyserver.com/) `handle`, or [Traefik](https://traefik.io/) routers.
- **Gate 2 / Activation Criteria**: Multi-day `hive` WAN soak confirming stability of the default-on honey-key matrix and session-isolation features.
- **Safety Constraints**: Strict path isolation (canary routes only), zero interference with production auth headers, documented X-Forwarded-For trust boundary to prevent header spoofing.

## 8. Upstream `telekom-security/tpotce` PR & 7–14 Day WAN Soak Readiness
- **Status**: Deferred (post-WAN soak)
- **Scope**: Prepare clean upstream contribution package for [telekom-security/tpotce](https://github.com/telekom-security/tpotce) (aligned alongside [Galah](https://github.com/0x4D31/galah) and [Beelzebub](https://github.com/mariocandela/beelzebub) as a zero-LLM, sub-5 ms AI/MCP honeypot): Dockerfile size audit (`46.21 MiB` Alpine Python baseline), [Elastic Logstash](https://www.elastic.co/logstash)/[Elastic Kibana](https://www.elastic.co/kibana) dashboard validation, and 7–14 day live WAN soak report.
- **Gate 2 / Activation Criteria**: (1) Iteration 001–003 features promoted to **default-on** (`2da10d6`, `28/28` unit tests passing); (2) 7–14 days continuous WAN soak on `hive` with zero crashes, bounded RSS (`< 50 MiB`), and verified Logstash ingestion; (3) explicit operator approval before any public PR or upstream submission.
- **Safety Constraints**: Full OPSEC scrub of logs/dashboards, [GNU AGPLv3](https://www.gnu.org/licenses/agpl-3.0.en.html) license headers verified, zero hardcoded credentials or LAN IPs.

## 9. Dependency & Base Image Maintenance (Dependabot)
- **Status**: Completed (`8833045`, `e2953f2`)
- **Scope**:
  - **PR [#1](https://github.com/leifdavisson/agentpot/pull/1)**: Bumped [Alpine Linux](https://alpinelinux.org/) base image from `3.23` to `3.25` in `/docker/agentpot` (merged).
  - **PR [#2](https://github.com/leifdavisson/agentpot/pull/2)**: Bumped `github-actions` workflow dependency group (10 updates, merged).
- **Gate 2 / Activation Criteria**: Next scheduled maintenance window or pre-release sweep; rebuild `/docker/agentpot` locally and re-verify container image size (`<= 50 MiB`), Python stdlib compatibility, and unit tests before merging.
- **Safety Constraints**: Verify Gate 3 budgets (`<5 ms` p95 latency, `<30 MiB` RSS, `0` pip dependencies) and clean CI runs on both PRs before merging into `main`.
