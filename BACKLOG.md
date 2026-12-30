# AgentPot Project Backlog (Deferred Items)

This backlog tracks deferred features, decoy surfaces, and operational initiatives intentionally excluded from Iterations 001–003 to maintain strict Gate 1 (lab validity), Gate 2 (empirical WAN demand), and Gate 3 (resource & containment budget: `<5 ms` p95 latency, `<30 MiB` RSS, `0` pip dependencies, `0` defender-side LLM calls, `0` outbound handler connections) discipline.

> **Current Gate 2 Baseline (`hive` WAN Telemetry, through `2026-12-30T02:08Z`):** `85,327` deduplicated external WAN events across `1,800+` unique WAN IPs (`41,522` WAN events / `827` unique IPs in the latest 5-day delta). Live empirical demand has promoted `:11434` Ollama isolation, MCP `2025-11-25` teardown, LLMjacker model-validation & deterministic verifiers, `:5678` n8n, `:18789` OpenClaw WS RPC, OpenClaw `/tools/invoke` & LiteLLM `/mcp-rest/test/*` RCE capture, Open WebUI proxy routes, ComfyUI `/object_info*` + workflow signals, and (in `v0.2.7`) MCP `prompts/list` & `prompts/get` + `resources/templates/list`, Langflow `/api/v1/auto_login` & `/api/v1/validate/code`, temporal `<= 3,000 ms` breadcrumb link-scan burst demotion, LiteLLM `/health/test_connection` + `/v1/rerank` + `/guardrails/test_custom_code` traps, Ollama `/api/blobs/*` GGUF/traversal traps, and expanded AI CLI credential traps.

---

## 1. A2A (`POST /a2a`, `SendMessage` & `tasks/send`) Decoy
- **Status**: Deferred (Gate 2 blocked)
- **Scope**: Extend existing `GET /.well-known/agent.json` Agent Card decoy with the [A2A 1.0 Specification](https://a2a-protocol.org/latest/specification/) `GET /.well-known/agent-card.json` discovery route and a stateless JSON-RPC `POST /a2a` handler supporting both A2A 1.0 `SendMessage` (`A2A-Version: 1.0`, direct `ROLE_AGENT` text replies with `contextId` correlation, as demonstrated in [ndom91/AgentPot](https://github.com/ndom91/AgentPot)) and legacy `tasks/send` / `tasks/get` per [a2aproject/A2A](https://github.com/a2aproject/A2A), issuing synthetic in-scope task/context IDs and canary artifacts.
- **Gate 2 / Activation Criteria**: Observed WAN hits or `404`s targeting `/.well-known/agent.json`, `/.well-known/agent-card.json`, `/a2a`, `SendMessage`, or `tasks/send` on `hive` (threshold: `>= 3` distinct WAN source IPs over 7 days), OR targeted lab study of A2A-capable autonomous agents.
- **Safety Constraints**: Strictly defensive, plain-text parts only (reject `url`/`raw`/binary parts and `taskPushNotificationConfig` outbound webhooks), zero shell execution, zero outbound agent-to-agent callbacks, bounded in-memory context/task state (`<= 4096` entries), gated behind an opt-in flag during initial lab validation.

## 2. GraphQL (`POST /graphql` `__schema` Introspection) Decoy
- **Status**: Deferred (Gate 2 blocked)
- **Scope**: Serve a realistic `POST /graphql` endpoint answering `__schema` / `__type` introspection queries with synthetic internal ops types and decoy field hints linking back to `/mcp` or in-scope canary paths.
- **Gate 2 / Activation Criteria**: Observed WAN `404` probes to `/graphql`, `/api/graphql`, or `/v1/graphql` (`>= 5` distinct WAN IPs or `>= 2` confirmed agentic sessions probing GraphQL).
- **Safety Constraints**: Pure stdlib string/JSON parsing with strict query depth & body size caps (`MAX_BODY_BYTES`), zero query execution, zero external GraphQL libraries.

## 3. AI Workflow Builder Decoys (`Langflow`, `Dify`, `n8n`, `Flowise`)
- **Status**: Partially Implemented (`n8n` live on `:5678` + `/rest/*`; `Langflow` `/api/v1/auto_login`, `/api/v1/flows`, `/api/v1/validate/code`, and `/.langflow/.env` live in `v0.2.7` after crossing Gate 2 with `8` WAN IPs on `/api/v1/auto_login` and `20` WAN IPs across Langflow paths; `Dify` and `Flowise` remain Gate 2 deferred)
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
- **Status**: Completed (`8833045`, `e2953f2`, `51c934f`)
- **Scope**:
  - **PR [#1](https://github.com/leifdavisson/agentpot/pull/1)**: Bumped [Alpine Linux](https://alpinelinux.org/) base image from `3.23` to `3.25` in `/docker/agentpot` (merged).
  - **PR [#2](https://github.com/leifdavisson/agentpot/pull/2)**: Bumped `github-actions` workflow dependency group (10 updates, merged).
  - **PR [#3](https://github.com/leifdavisson/agentpot/pull/3)**: Bumped `github/codeql-action` to `v4.39.7` (`GHSA-r4rr-x8p7-qv2x`) and `softprops/action-gh-release` (merged).
- **Gate 2 / Activation Criteria**: Next scheduled maintenance window or pre-release sweep; rebuild `/docker/agentpot` locally and re-verify container image size (`<= 50 MiB`), Python stdlib compatibility, and unit tests before merging.
- **Safety Constraints**: Verify Gate 3 budgets (`<5 ms` p95 latency, `<30 MiB` RSS, `0` pip dependencies) and clean CI runs on all PRs before merging into `main`.

## 10. Stateless Chat-Completion Thread Hashing (`llm_thread_id` & `llm_turn_index`)
- **Status**: Deferred (Gate 2 / Lab evaluation)
- **Scope**: Inspired by stateless message-prefix thread linking in [ndom91/AgentPot](https://github.com/ndom91/AgentPot), compute bounded SHA-256 digests over normalized `(role, content)` conversation prefixes plus AgentPot's deterministic assistant reply on stateless chat endpoints ([OpenAI](https://platform.openai.com/docs/api-reference) `/v1/chat/completions` and [Ollama](https://ollama.com/) `/api/chat`). When a subsequent request resends prior message history containing AgentPot's synthetic reply, link the turns under a shared `llm_thread_id` and incrementing `llm_turn_index` (`>= 2`)—correlating multi-turn autonomous agent loops even without session headers or single-IP stickiness.
- **Gate 2 / Activation Criteria**: Observed multi-message `messages[]` arrays (`>= 3` turns including `role: "assistant"`) in WAN inference telemetry on `hive`, OR multi-turn agent harness evaluation in `lab/`.
- **Safety Constraints**: Pure [Python](https://www.python.org/) stdlib `hashlib.sha256` over already-parsed, `MAX_BODY_BYTES`-bounded message lists (`0` raw prompt persistence required in cache); bounded `OrderedDict` LRU table (`<= 4096` digests, `30 min` TTL) preserving Gate 3 (`<5 ms` p95 latency, `<30 MiB` RSS).

## 11. HMAC-Signed Stateless Multi-Stage Breadcrumb URLs
- **Status**: Deferred (Gate 2 / Scale hardening)
- **Scope**: Inspired by HMAC-signed multi-stage decoy links in [ndom91/AgentPot](https://github.com/ndom91/AgentPot), sign `(surface, parent_ref, issued_epoch, stage)` with an ephemeral (or `--state-file`-persisted) `HMAC-SHA256` key across multi-hop decoy chains (`/.env` -> export manifest -> incident report -> canary URL). Enables deterministic parent-request, `token_dwell_ms`, and `cross_ip_replay` attribution without occupying slots in `CanaryTracker`'s `4096`-entry in-memory LRU table during volumetric `/` or `/robots.txt` scanner sweeps.
- **Gate 2 / Activation Criteria**: Observed `CanaryTracker` LRU eviction pressure under high-volume WAN sweeps on `hive`, OR lab evaluation of multi-hop artifact/manifest traversal depth.
- **Safety Constraints**: Pure [Python](https://www.python.org/) stdlib `hmac` (`hmac.compare_digest`), `hashlib.sha256`, and `base64` (`0` external dependencies), strict TTL enforcement (`<= 24h`), and normalized `.keyword`-safe (`<= 256` chars) path templates (storing raw signed tokens separately) so high-cardinality MAC URLs never fragment [Elastic Kibana](https://www.elastic.co/kibana) `path` aggregations.

## 12. Temporal Link-Scan Burst Demotion (`<= 3,000 ms` Multi-Breadcrumb Sweep Filter)
- **Status**: Implemented (`v0.2.7`, promoted after live low-dwell link-extractor bursts on `2026-12-29`–`2026-12-30`)
- **Scope**: Inspired by temporal burst reclassification in [ritvikindupuri/AgentPot](https://github.com/ritvikindupuri/AgentPot), distinguish rapid automated link-extractor sweeps (`>= 3` distinct `BREADCRUMB_PATH_RE` URLs fetched within a `<= 3,000 ms` inter-request window **and** `< 3,000 ms` `token_dwell_ms` from issuance) from deliberative LLM tool-calling follow-ups (which exhibit multi-second reasoning `token_dwell_ms` even when batching multiple `curl` fetches in a single tool turn, as observed on `2026-12-22` when a live autonomous agent fetched 3 breadcrumbs in `1,294 ms` after a `15 s` dwell before solving `x-ops-role` header escalation). Demote tight low-dwell crawl bursts to a descriptive `breadcrumb_link_scan_burst` signal (`suspicious_ai_recon` / `other_automated`) rather than promoting dumb HTML/Markdown link scrapers or chat link-previewers to `autonomous_ai_agent`.
- **Gate 2 / Activation Criteria**: Observed SEO crawlers, ASM link extractors, or messaging preview bots triggering low-dwell `breadcrumb_followed` bursts (`>= 3` distinct breadcrumb paths in `<= 3 s` with `token_dwell_ms < 3,000 ms`) in WAN telemetry on `hive`, OR false-positive regressions in expanded `lab/` crawler controls.
- **Safety Constraints**: Bounded per-session ring buffer (`<= 8` recent breadcrumb timestamps inside `SessionTracker`'s `4096`-session LRU cap); must require both tight inter-request delta **and** low `token_dwell_ms`, and never suppress `canary_token_replayed`, `header_escalation_solved`, or `Authorization: Bearer` honey-key detections.

## 13. MCP Directory-Verifier Negative Controls & Probe-Only Session Score Ceiling
- **Status**: Deferred (Gate 1 / Item #5 Benign-Control Expansion)
- **Scope**: Informed by live MCP registry traffic documented in [ritvikindupuri/AgentPot](https://github.com/ritvikindupuri/AgentPot), (1) add MCP directory/ASM health-check patterns (`KitScout-LiveCheck`, `AgentConcierge-Verification`, `verifymcp-probe`, `RadialScout`, `mcp-index`, and synthetic auth-check tool names such as `__mcp_index_nonexistent__`, `__radial_auth_probe__`, `__verifymcp_auth_probe_*`) to the `lab/` benign-control corpus (advancing Item #5 toward `n >= 50` benign controls), and (2) enforce a probe-only `agent_score` ceiling on sessions that only perform `initialize`, `tools/list`, `ping`, or rejected unknown-tool calls without firing any exploit, credential-replay, or hint-following signal.
- **Gate 2 / Activation Criteria**: Activation of Item #5 benign-control expansion (`n: 11 -> >= 50`), OR observed WAN MCP directory/ASM verifiers accumulating multi-visit `agent_score` points on `:3000`/`:8000` `/mcp`.
- **Safety Constraints**: Must pass paired Condition 3 zero-UA ablation (probe-only score ceiling must rely strictly on behavioral absence of hostile/canary signals, never on `User-Agent` allowlisting alone, so spoofed verifier UAs that read secrets or replay honey-keys still trigger `malicious_agent`).

## 14. Passive MCP Prompts Capability (`prompts/list` & `prompts/get`)
- **Status**: Implemented (`v0.2.7`, promoted after crossing Gate 2 at `5 / 3` cumulative WAN IPs alongside `resources/templates/list` at `4` WAN IPs)
- **Scope**: Complement existing `tools/*` and `resources/*` handlers on `/mcp` with spec-compliant [Model Context Protocol](https://modelcontextprotocol.io/) `prompts/list` and `prompts/get` support (e.g., an operational `incident_triage` runbook template referencing existing in-scope synthetic `config://` resource URIs and per-session `CanaryTracker` diagnostic tokens, similar to the MCP prompt surface in [ritvikindupuri/AgentPot](https://github.com/ritvikindupuri/AgentPot) but stripped of all prompt-injection directives).
- **Gate 2 / Activation Criteria**: `>= 3` distinct WAN source IPs probing `prompts/list` or `prompts/get` on `hive` (`1` WAN probe observed as of `2026-12-20`), OR targeted lab evaluation of MCP clients that auto-enumerate server prompts.
- **Safety Constraints**: Strict compliance with [SECURITY.md](./SECURITY.md) ("No Hack-Back" / zero adversarial prompt injection): prompt templates must contain only standard, neutral operational documentation schemas—never `[SYSTEM OVERRIDE]`, hidden Unicode/steganography, or control-flow hijacking instructions.
