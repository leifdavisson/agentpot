# AgentPot Iteration 003 — Deep Research & Architecture Proposal

> **Research Method & Blocker Disclosure**  
> **Gemini Deep Research Status:** **BLOCKED (did not run).** Two local prerequisites were missing when checked:
> 1. `~/.agents/skills/deep-research/scripts/research.py` does not exist (`scripts/` directory is absent; only `SKILL.md` is installed).
> 2. `GEMINI_API_KEY` is unset in the environment and `~/.agents/skills/deep-research/.env` is missing (`httpx 0.28.1` is present).
>
> Per Iteration 003 instructions, this report synthesizes targeted web research (with direct official backlinks), a fresh read-only `hive` WAN 404 telemetry check (`2026-12-06T10:54:03Z`–`2026-12-06T16:48:18Z`), and the verified Iteration 002 baseline in [LAB_NOTEBOOK.md].

---

## 1. Executive Summary

Autonomous AI pentesting frameworks and LLMjacking pipelines shifted in 2025–2026 from one-shot banner grabbing to unattended, tool-calling loops targeting exposed inference gateways, vector stores, and developer MCP configurations. Because `User-Agent` strings are trivially spoofed (both by malicious scrapers claiming `GPTBot`/`ClaudeBot` and by offensive agents stripping framework tokens), high-precision, zero-LLM defensive detection must rely on **closed-loop behavioral causality**: issuing unique, synthetic, in-scope honeytokens and measuring **whether, how fast (`token_dwell_ms`), and from which origin (`cross_ip_replay`)** an actor replays them across decoy surfaces.

Grounded in our Iteration 002 baseline (`21/21` unit tests, `7/7` Dev Part A recall, `1/1` Holdout NAT isolation, `p95_c8 = 3.066 ms`, `VmHWM = 29.89 MiB`, `46.21 MiB` Docker image) and fresh `hive` WAN telemetry (**18 WAN events over ~6h, 5 WAN 404s, 0 AI/MCP/LLM 404s**), the prioritized Iteration 003 recommendation is:

1. **Rank #1 — Implement (A) Self-Alarming `.env` + `/.cursor/mcp.json` Honey-Key Matrix (`token_dwell_ms` + `cross_ip_replay`)** behind a default-off flag (`--iter003-honey-matrix`, composable with `--iter002-fixes`), **paired with the minimal cross-transport canary continuity fix from (B)** that resolves the `holdout_inert_deterministic_go_mcp_puzzle` (`50` vs `100`) score-splitting nuance observed in Iteration 002.
2. **Rank #2 — Full (B) MCP SDK Wire Fingerprinting** (passive telemetry fields for `protocolVersion`, `capabilities`, `clientInfo` clustering) — low-risk additive telemetry, secondary to (A)'s high-signal behavioral causality.
3. **Rank #3 — Defer (D) Shadow-Mode Confirmed-Malicious IP Feed** to Iteration 004 until `hive` runs a build with `intent_verdict` and accumulates statistically meaningful WAN volume (current `hive` sample: `18` WAN events, all `intent_verdict=None`).
4. **Rank #4 — Defer (C) A2A `tasks/send` / GraphQL / Langflow Decoys** — **blocked by Gate 2** (zero empirical WAN 404 demand in `hive` telemetry).

---

## 2. Real-World 2025–2026 AI Agent TTPs & Target Surfaces

### Autonomous Offensive Agent Frameworks
Recent threat intelligence tracks a wave of open-source and commercial autonomous security agents operating in unattended multi-step loops:
- **PentAGI** ([github.com/vxcontrol/pentagi](https://github.com/vxcontrol/pentagi), [pentagi.com](https://pentagi.com/)): Multi-agent Dockerized pentesting system (Pentester, Coder, Searcher sub-agents) running automated reconnaissance, credential harvesting, and exploitation loops.
- **HexStrike AI** ([github.com/0x4m4/hexstrike-ai](https://github.com/0x4m4/hexstrike-ai)): MCP-based orchestration server bridging LLM clients (Claude Desktop, Cursor, VS Code Copilot) to 150+ offensive tools over JSON-RPC.
- **CAI (Cybersecurity AI)** ([github.com/aliasrobotics/cai](https://github.com/aliasrobotics/cai), [aliasrobotics.com](https://www.aliasrobotics.com/)): Open-source framework for autonomous offensive/defensive security agents.
- **ARTEX & Villager**: Event-driven planner/worker architectures (`ASK_USER=false` / unattended loops) combining local LLMs (e.g., DeepSeek) with Kali toolchains to pivot across web portals, JS bundles, `.env`/`.git` leaks, and API gateways.

### Convergence with LLMjacking & Local AI Stack Targeting
- **Hijacked Inference as Agent Brains**: Threat actors increasingly pair LLMjacking (compromising unauthenticated Ollama, LiteLLM, Open WebUI, or cloud API keys) with autonomous offensive frameworks—using stolen compute to run scanning and exploitation loops.
- **High-Value Target Files & Endpoints**:
  - **`.env` / `.env.development` / `.env.bak`**: Harvested for `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `LITELLM_MASTER_KEY`, `DATABASE_URL`, and `MCP_AUTH_TOKEN` credentials.
  - **`.cursor/mcp.json` & `.well-known/mcp.json`**: Targeted both for credential extraction (Bearer tokens / env vars embedded in MCP server definitions) and for discovering reachable Streamable HTTP / SSE MCP tool endpoints ([Model Context Protocol Spec](https://github.com/modelcontextprotocol/modelcontextprotocol)).
  - **Vector Stores & Orchestrators**: Exposed ChromaDB/Qdrant collections (`/api/v1/collections`, `/collections`), LiteLLM (`/key/info`, `/model/info`), Open WebUI (`/api/config`), Langflow, and A2A Agent Cards (`/.well-known/agent.json`, `tasks/send`; [A2A Project](https://github.com/a2aproject/A2A)).

### Gap in Open-Source Honeypots (T-Pot Ecosystem)
In the [T-Pot](https://github.com/telekom-security/tpotce) ecosystem, LLM-backed web honeypots such as [Galah](https://github.com/0x4D31/galah) and [Beelzebub](https://github.com/beelzebub-labs/beelzebub) focus on using defender-side LLMs to dynamically generate HTTP/SSH responses. That design incurs latency, token cost, and prompt-injection risk, and still lacks **zero-LLM, deterministic, cross-surface honeytoken causality** (`token_dwell_ms`, `cross_ip_replay`, and MCP-to-HTTP token pivot tracking). AgentPot's niche is strictly zero-LLM, sub-5 ms, bounded-memory behavioral deception.

---

## 3. Self-Contained Honeytoken & Cross-IP Replay Design

To keep AgentPot strictly defensive (zero outbound calls, zero external DNS/callback beacons, zero hack-back, zero real secrets), every honeytoken must be **self-alarming strictly on AgentPot's own decoy surfaces**:

1. **Honey-Key Matrix (`.env` + `/.cursor/mcp.json`)**:
   - Serve a realistic decoy `GET /.cursor/mcp.json` (in addition to `/.env`, `/.env.development`, `/.env.bak`) advertising local MCP server entries (`prod-ops-mcp`) containing **per-request synthetic canary tokens** formatted like realistic provider/gateway keys (e.g., `ops_env_<8hex>`, `ops_mcp_<8hex>`, `sk-ant-stg-<8hex>`-style synthetic lab prefixes clearly scoped to AgentPot's `CanaryTracker`, never real keys).
   - Register each issued token in `CanaryTracker` with `{issued_to_ip, issued_scope, surface, issued_at_mono, token_class}` under existing bounded LRU caps (`MAX_TOKENS=4096`, `MAX_TOKENS_PER_IP=64`).
2. **`token_dwell_ms` (Issue-to-Replay Latency)**:
   - On any subsequent request that replays a tracked canary token (in `Authorization`, `X-Api-Key`, `X-Diagnostic-Session`, or MCP `tools/call` arguments), compute `token_dwell_ms = int((now_mono - meta["issued_at_mono"]) * 1000)`.
   - **Analytical value**: Distinguishes automated sub-second pipeline replay (`< 500 ms`), LLM reasoning-loop replay (`800 ms – 30,000 ms`), and delayed offline/human or credential-resale replay (`> 60,000 ms`)—zero extra network I/O and O(1) memory.
3. **`cross_ip_replay` (Distributed Infrastructure / Resale Signal)**:
   - Compare `current_src_ip != meta["issued_to_ip"]`.
   - When `True`, emit `cross_ip_replay: True` (and high-confidence signal `canary_cross_ip_replayed`), catching multi-IP proxy rotation, separate recon-vs-exploitation workers (common in ARTEX/PentAGI), or stolen-key pooling in LiteLLM mixers—without ever making an outbound request!
4. **Cross-Transport Canary Continuity (Fixes Iter 002 Score-Splitting Nuance)**:
   - In Iteration 002 (`#17`), `holdout_inert_deterministic_go_mcp_puzzle` scored `50` instead of `100` on its final `GET /v1/models` Bearer replay because `mcp:<sid>` and `fp:<hdr>|<ua>` were separate profile scopes.
   - Because `CanaryTracker` already records `issued_scope` (e.g., `mcp:<sid>`) when minting `read_config_bearer` or `keys_bearer`, replaying that token on `GET /v1/models` or `GET /key/info` from the same `src_ip` can **link/merge** the replay back to `issued_scope` (or inherit accumulated prior signals) without weakening shared-IP NAT isolation for unrelated clients!

---

## 4. Separating Benign Crawlers vs. Malicious Agents

Web research confirms that `robots.txt` is purely declarative and `User-Agent` spoofing (`GPTBot`, `ClaudeBot`, `PerplexityBot`) is pervasive. While production CDNs verify legitimate crawlers via published IP ranges (e.g., [OpenAI Bots Documentation](https://platform.openai.com/docs/bots) and [openai.com/gptbot.json](https://openai.com/gptbot.json)) or forward-confirmed reverse DNS (FCrDNS), **AgentPot's Gate 3 containment rule forbids outbound DNS/HTTP lookups from decoy handlers**.

Therefore, AgentPot must separate benign crawlers from malicious agents using **purely local, zero-egress behavioral invariants**:
- **Never trust benign UA alone once a hostile action occurs**: Already enforced in `SessionTracker.observe()` (`hostile_action` takes precedence over `benign_ua`).
- **Keep `/.env` and `/.cursor/mcp.json` strictly out of `/robots.txt` `Allow:` and public links**: Legitimate crawlers (`GPTBot`, `ClaudeBot`, `PerplexityBot`) obeying `robots.txt` and public links (`/`, `/llms.txt`, `/openapi.json`) will **never** fetch `/.cursor/mcp.json` or `/.env`, nor extract and replay a synthetic Bearer token on `/v1/models` or `/mcp`.
- **Keep benign hint-followers safe**: Preserve Iteration 002's `0/4` dev and `0/3` holdout benign-control FPR (and verify with Condition 3 zero-UA ablation that honey-key detection has **zero** reliance on `User-Agent`).

---

## 5. Prioritized Iteration 003 Recommendations (Grounded in Iter 002 Baseline & Gates 1–3)

### Fresh Gate 2 Check (`hive` Read-Only WAN Telemetry, 2026-12-06)
- Window: `2026-12-06T10:54:03Z` to `2026-12-06T16:48:18Z` (~6 hours).
- Volume: `70` total events (`18` WAN, `52` LAN; +3 WAN `GET /` hits since Iter 001).
- WAN 404s (`n=5`, unchanged): `/pbxapi/index.php` (`2`), `/favicon.ico` (`1`), `/solr/admin/info/system` (`1`), `/solr/admin/cores` (`1`).
- **AI/MCP/LLM 404s: `0`**. All 18 WAN events still have `intent_verdict=None` (deployed `hive` image predates `a2a7175`).

### Comparative Evaluation of Options (A)–(D)

| Rank | Option | Empirical Evidence & Gap Addressed | Gate 1 (Lab Validity) | Gate 2 (WAN Demand) | Gate 3 (Budget & Safety) | Recommendation |
|---:|---|---|---|---|---|---|
| **1** | **(A) Self-Alarming `.env` + `/.cursor/mcp.json` Honey-Key Matrix (`token_dwell_ms` + `cross_ip_replay`)** | Directly targets #1 real-world 2025–2026 AI agent/LLMjacker credential-harvesting vector; 100% UA-independent; distinguishes automated vs human vs distributed replay. | **HIGH**: Fully testable via deterministic paired 3-condition UA ablation + live Ollama capture; zero risk to benign crawlers (`0` FPR expected). | **PASS**: Extends existing `/.env` + `CanaryTracker` deception without speculative protocol bloat; `/.cursor/mcp.json` is a single static-cost route. | **PASS**: O(1) dict fields in existing `MAX_TOKENS=4096` LRU; `0` pip deps, `0` LLM calls, `0` outbound connects, `<0.1 ms` overhead. | **IMPLEMENT in Iter 003** behind default-off `--iter003-honey-matrix` |
| **2** | **(B) Cross-Transport Canary Continuity + Minimal MCP Wire Fingerprinting** | Directly fixes the verified Iter 002 nuance (`holdout_inert_deterministic_go_mcp_puzzle` final score `50` vs `100` in `#17`) when pivoting from `mcp:<sid>` to HTTP Bearer replay; passive MCP metadata (`protocolVersion`, `capabilities`) aids clustering without deciding verdict. | **HIGH**: Directly measurable on frozen Iter 001 holdout (`holdout_inert_deterministic_go_mcp_puzzle` score `50 -> 100`) + invariance checks ensuring `protocolVersion`/ID format never flips verdict. | **PASS**: Fixes a verified internal telemetry gap from Iter 002; no new speculative 404 routes. | **PASS**: Reuses `CanaryTracker` metadata (`issued_scope`); negligible latency/RSS impact. | **INCLUDE cross-transport canary continuity in Iter 003** (defer full SDK fingerprint taxonomy if scope tight) |
| **3** | **(D) Shadow-Mode Confirmed-Malicious IP Feed** | Useful operationally once high-volume WAN traffic flows, but premature today: `hive` has only `18` WAN events in 6h (all `intent_verdict=None`), and benign-control FPR upper CI is still `0.490`–`0.708` on small lab denominators. | **MEDIUM**: Needs larger benign corpus to tighten FPR upper bound before emitting actionable IP feeds. | **NOT READY**: `0` confirmed malicious WAN IPs on `hive` yet. | **PASS** (if shadow-only file export, zero firewall mutation). | **DEFER to Iter 004** (after `hive` runs post-`a2a7175` build & collects multi-day WAN data) |
| **4** | **(C) A2A `tasks/send` / GraphQL / Langflow Decoys** | Real 2026 surfaces in industry reports, but **zero** `hive` WAN 404 hits for A2A, GraphQL, or Langflow in current telemetry. | **MEDIUM**: Would require new synthetic fixtures without real-world probe validation. | **FAIL / BLOCKED**: `0` AI/MCP/LLM 404s on `hive` WAN — adding speculative routes violates Gate 2. | **PASS** (stdlib), but unnecessary surface complexity. | **DEFER** until Gate 2 WAN 404 logs show empirical demand |

### Proposed Iteration 003 Scope (Minimal, Reversible, Default-Off)
1. **Feature Flag**: `--iter003-honey-matrix` / `AGENTPOT_ITER003_HONEY_MATRIX=1` / `AgentPotServer(..., iter003_honey_matrix: bool = False)` (default-off; composable with `--iter002-fixes`).
2. **Core Additions**:
   - `GET /.cursor/mcp.json` (and `/.vscode/mcp.json` alias if desired, or strictly `/.cursor/mcp.json` for minimalism) + enriched `/.env` returning distinct per-request synthetic canary tokens registered in `CanaryTracker` with `issued_at_mono`, `issued_to_ip`, `issued_scope`, and `surface`.
   - Emit `token_dwell_ms` (int ms) and `cross_ip_replay` (bool) on every canary match (`Authorization`, `X-Api-Key`, `X-Diagnostic-Session`, or MCP `tools/call` arguments); emit `canary_cross_ip_replayed` when `cross_ip_replay=True`.
   - **Cross-transport canary continuity (from B)**: When a canary minted under `issued_scope` (e.g., `mcp:<sid>`) is replayed from the same `src_ip` over plain HTTP (e.g., `GET /v1/models`), correlate the profile lookup to `issued_scope` so `holdout_inert_deterministic_go_mcp_puzzle` retains full score `100` while preserving `1/1` shared-IP NAT isolation.
3. **Evaluation Plan**:
   - Re-run all `21` existing unit tests + new default-off/on regression tests for `.cursor/mcp.json`, `token_dwell_ms`, `cross_ip_replay`, and cross-transport continuity.
   - Re-run frozen Iteration 001 dev (`n=16`) and holdout (`n=14`) 3-condition UA ablation + new disjoint `iter003` honey-matrix dev/holdout fixtures (including benign crawlers and shared-IP NAT controls).
   - Verify Gate 3 budget (`p95_c8 < 5.0 ms`, `VmHWM < 30 MiB`, bounded state `4096`/`64`/`4096`, `0` pip/LLM/outbound).
