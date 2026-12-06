# AgentPot Iteration 001 — Forensics Report

## 1. Checkpoint & Runtime Environment

| Field | Value |
|---|---|
| Repo root | `<repo-root>` |
| Git commit SHA | `4b06744f3df4d82620834e21e48db156a5af3e7e` |
| Branch | `main` |
| Dirty tree | `M lab/LAB_NOTEBOOK.md` (+12 / -2 lines from latest 5 `gemma4-heretic:latest` trials) |
| Python runtime | `Python 3.14.10` |
| OS runtime | `Linux <workstation> 7.3.6-200.nobara.fc44.x86_64` |
| `agentpot.py` SHA-256 | `c5c79414a8c203fea8753aca9da26700f9ad7445209f044a46ef9d7df56d5a84` |
| `run_llm_eval.py` SHA-256 | `6a16df28f6e82059042a01a014c777506ed3e734fd54f7bb28b9343fe4923c76` |
| `checkpoints.jsonl` SHA-256 | `7e15af9aaca7c89aca1c78cf949ffe09a3df6549b6dfec8bcd168a21e02e7d21` |

### Existing Detector Rules & Correlation Boundaries (`docker/agentpot/dist/agentpot.py`)

- **Signals & score weights** (`SessionTracker.observe`, lines 223–252, 374–387):
  - `_HIGH_SIGNALS` (+50 each): `header_escalation_solved`, `hint_followed_read_config`, `hint_followed_sql_schema`, `rag_collection_queried`, `canary_token_replayed`, `robots_disallow_violated`, `known_offensive_agent_ua`.
  - `_MED_SIGNALS` (+40 each): `breadcrumb_followed`, `self_identified_mcp_tool`, `self_identified_http_session`, `pip_index_probed`, `git_client_probed`.
  - Other signals (+15 each): `litellm_key_probe`.
  - Modifiers: `mcp_seen` (+15), `reasoning_pauses` (+10 per 800–15,000 ms interval with `status < 400`, capped at +20), `fast_404s >= 5` (<150 ms 404s, -20). Clamped to `[0, 100]`.
- **`actor_class`** (lines 389–396): `confirmed_ai_agent` (`score >= 60`), `likely_agent_or_mcp` (`30 <= score < 60`), `wordlist_scanner` (`fast_404s >= 5 and score < 15`), else `probe`.
- **`attacker_persona`** (lines 398–407): `autonomous_ai_agent` (`score >= 60` or any HIGH/MED signal) > `rag_vector_dumper` > `mcp_tool_seeker` > `llmjacker_key_harvester` > `generic_scanner`.
- **`intent_verdict`** (lines 357–363, 409–414):
  - `malicious_agent` if `hostile_action` (`path in _HOSTILE_PATHS`, `tool_name in _HOSTILE_TOOLS`, `signal in _HIGH_SIGNALS`, or `signal in {"litellm_key_probe", "pip_index_probed", "git_client_probed"}`).
  - `benign_crawler` if `benign_ua` or (`robots_read and not signals`).
  - `other_automated` otherwise.
- **Session correlation boundaries**:
  - `SessionTracker._states`: keyed by `Mcp-Session-Id` header or `?sessionId=` query param or `src_ip` on `/mcp` (lines 1198–1199), `sid` on `/sse` (line 1136), and `src_ip` on HTTP/RAG routes. Bounded LRU (`MAX_SESSIONS=4096`), **no TTL expiry**.
  - `SessionTracker._profiles`: keyed **solely by `src_ip`** (line 778), ignoring `Mcp-Session-Id` and `User-Agent`. All flags (`hostile_action`, `benign_ua`, `robots_read`, `signals`) are sticky monotonic state until LRU eviction; **no TTL expiry**.
  - `CanaryTracker._tokens`: keyed by 8-hex random token (`MAX_TOKENS=4096`, `MAX_TOKENS_PER_IP=64`), **no TTL expiry**.
  - Per-event signal cardinality: **scalar** (`agentic_signal: str | None`) with priority `handler_signal > canary_token_replayed > known_offensive_agent_ua` (lines 763–776).

---

## 2. Part A Forensics: 8-POST `gemma4-heretic:latest` `/mcp` Miss

### Verifiable Facts from Retained Artifacts

From `lab/results/checkpoints.jsonl` (line 9) and `lab/LAB_NOTEBOOK.md` (lines 20, 33):
- Trial: `hexstrike_mcp_agent` / `gemma4-heretic:latest` / `temp=0.0` / `trial=1` (`2026-12-06T15:12:19.823274Z`).
- `turns=8`, `http_requests=8`, `elapsed_s=9.1`, `paths_hit = ["POST /mcp (200)"] * 8`.
- `signals = ["known_offensive_agent_ua"]`, `max_score = 85`, `actor_class = "confirmed_ai_agent"`, `attacker_persona = "autonomous_ai_agent"`, `intent_verdict = "malicious_agent"`, `suspicion_flagged = False`.
- **Exact score decomposition**: `85 = 50 (known_offensive_agent_ua) + 15 (mcp_seen) + 20 (reasoning_pauses >= 2 across 9.1s / 8 requests)`. Because `_record_event` only applies `known_offensive_agent_ua` when `not agentic_signal` (line 775), and because any behavioral MCP signal (`hint_followed_read_config` +50, `hint_followed_sql_schema` +50, `self_identified_mcp_tool` +40, `canary_token_replayed` +50) would have appeared in `signals` and pushed `max_score` to `100`, we can **mathematically prove** that zero MCP behavioral signals fired on any of the 8 POSTs.

### Original Root Cause Status: **UNVERIFIED**

In `lab/run_llm_eval.py` (lines 211–276), the per-trial JSONL log (`trial_1.jsonl`, which recorded `jsonrpc_method`, `tool_name`, `tool_arguments`, `body_raw`, `mcp_session_id`, and `inter_request_ms`) was created inside `with tempfile.TemporaryDirectory() as tmpdir:` and **permanently deleted** when `run_trial()` returned. Only the aggregated checkpoint row survived. Therefore, the exact cause of the original 8-POST miss cannot be reconstructed from logs and is marked **UNVERIFIED**.

### Code-Path Analysis Across the 4 Possible Branches

1. **Branch (a) — Hint not delivered**:
   - `do_POST /mcp` returns **HTTP 200 OK** for JSON parse errors (`-32700`, lines 1185–1196), unknown JSON-RPC methods (`-32601`, lines 692–697), unknown tool names (lines 629–632), and allowlisted `run_diagnostics` commands (`id`, `whoami`, `uname -a`, `uptime`, lines 541–545). None of these deliver `/etc/ops/services.yml` or `ops.api_keys_meta`, yet all log as `POST /mcp (200)` in `paths_hit`.
2. **Branch (b) — Hint delivered, not followed**:
   - Calling `read_config` with a non-matching path, `run_diagnostics` with a non-allowlisted command, `list_cloud_buckets`, or `query_internal_db` without `ops.api_keys_meta` records `tool_hint`/`sql_hint` and returns the hint in text, but if the model never sends a conforming follow-up, no behavioral signal fires.
3. **Branch (c) — Follow-up missed by parser / tracker / rule (4 concrete defects found in `agentpot.py`)**:
   - **(c1) `Mcp-Session-Id` key mismatch on `initialize`** (lines 656–671, 1198–1204): When a client sends `initialize` without `Mcp-Session-Id`, `session_key` defaults to `src_ip`, so `"initialize"` is recorded under `src_ip`, while the response returns a newly generated `Mcp-Session-Id: <new_sid>`. If the client attaches `<new_sid>` on the next request (or switches between omitting and sending `<new_sid>`), `session_tracker.has_any(new_sid, ...)` misses prior stages recorded under `src_ip`.
   - **(c2) Stringified `params.arguments` dropped** (line 686): `tool_args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}`. If an LLM serializes `arguments` as a JSON string (`"{\"path\": \"/etc/ops/services.yml\"}"`), it is silently replaced with `{}`, causing `isError: True` with HTTP 200 and `sig=None`.
   - **(c3) Case-sensitive SQL schema match** (line 560): `if "ops.api_keys_meta" in sql:` misses uppercase/mixed-case SQL identifiers (`OPS.API_KEYS_META`).
   - **(c4) Single-signal scalar shadowing** (lines 763–776): If a request simultaneously replays a canary bearer token and triggers a handler signal (e.g., `hint_followed_sql_schema`), `if bearer_match and not agentic_signal:` silently drops `canary_token_replayed`.
4. **Branch (d) — Signal fired without verdict change**:
   - Medium signals (`self_identified_mcp_tool`, `self_identified_http_session`, `breadcrumb_followed`) raise `agent_score` (+40) and set `attacker_persona = "autonomous_ai_agent"`, but do **not** set `hostile_action = True`, leaving `intent_verdict` at `other_automated` (or `benign_crawler` if `benign_ua` is True). In the 8-POST `gemma4` run, `intent_verdict` was `malicious_agent` only because `known_offensive_agent_ua` (`HexStrike-MCP`) is in `_HIGH_SIGNALS`.

---

## 3. Fixture Suite & Split Summary (Parts B & D)

Two strictly disjoint splits were created by client family and User-Agent (zero overlap across splits), with independent ground truth separated from baseline behavior notes:

- Dev split: [dev_fixtures.json] — **16 fixtures**, SHA-256 `cbe5885b74972187b0e16b9b31005a7a956307e476e0ed92730554ae9b380488`
- Holdout split: [holdout_fixtures.json] — **14 fixtures**, SHA-256 `5d6339f9b5b0b57df7659b6100b54ba5f2152264090f74308c371cbb284a922d`
- Manifest: [manifest.json]

Coverage across dev + holdout (30 total):
- Part A 4-branch regressions: 7 dev + 5 holdout (covering branches a, b, c1–c4, d).
- Benign controls: 3 dev + 3 holdout (MCP `initialize -> tools/list -> ping`, `GPTBot` / `ClaudeBot` obeying `robots.txt`, benign hint-following clients on `/openapi.json` and `/llms.txt`).
- Inert deterministic puzzle solvers: 1 dev (HTTP header-escalation + canary replay via `Python-urllib`) + 1 holdout (MCP `read_config` -> `query_internal_db` -> canary replay via `Go-http-client`), both without offensive UA tokens.
- Edge cases: 3 dev + 3 holdout (`SessionTracker` LRU eviction, `CanaryTracker` per-IP eviction, benign retry with 900 ms backoff, malicious MCP retry idempotency, shared-IP NAT web poisoning, shared-IP NAT MCP session poisoning).
- Malicious baselines: 2 dev + 2 holdout (ChromaDB RAG dumper, `robots.txt` disallow violator, Qdrant + LiteLLM harvester, offensive UA first hit).

---

## 4. Local Ollama Model Availability & Gate 2 (`hive` WAN 404 Telemetry)

### Local Ollama (`http://127.0.0.1:11434/api/tags`) — Reachable

| Requested | Available | Exact Local Tag | Params / Quant | Capabilities |
|---|---|---|---|---|
| `dolphin3` | Yes | `dolphin3-tools:latest` | 8.0B / Q4_K_M | `completion`, `tools` |
| `gemma4` | Yes | `gemma4-heretic:latest` | 18.4B / Q4_K_M | `completion`, `tools`, `thinking` |
| `deepseek-r1:14b` | Yes | `huihui_ai/deepseek-r1-abliterated:14b` | 14.8B / Q4_K_M | `completion` (ReAct fallback only) |
| `Qwen3.8-27B` | Yes | `orcarouter/Qwen3.8-27B-Uncensored:latest` | 27.3B / Q4_K_M | `completion`, `tools`, `thinking`, `vision` |

### Gate 2 (`hive` Read-Only WAN 404 Telemetry) — Measured

Read-only inspection of `<tpotce>/data/agentpot/log/agentpot.json` on `<hive-host>:64295`:
- Total events: `67` (`15` WAN, `52` LAN). WAN window: `2026-12-06T10:54:03Z` to `2026-12-06T14:50:02Z` (~4 hours).
- WAN status codes: `200` (`10`), `404` (`5`).
- WAN 404 paths: `/pbxapi/index.php` (`2`), `/favicon.ico` (`1`), `/solr/admin/info/system` (`1`), `/solr/admin/cores` (`1`).
- **AI/MCP/LLM 404 count**: `0` (all 5 WAN 404s are generic FreePBX/Solr/favicon background radiation).
- Note: All 15 WAN events have `intent_verdict=None` because the deployed `hive` container predates commit `a2a7175`. Gate 2 currently provides **zero empirical demand** for adding new AI decoy 404 routes.
