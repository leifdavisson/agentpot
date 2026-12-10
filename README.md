# AgentPot — Defensive AI, MCP & LLM Honeypot for T-Pot

> **License:** [GNU AGPLv3](https://www.gnu.org/licenses/agpl-3.0.en.html) · **Target Platform:** [Telekom Security T-Pot (`tpotce`)](https://github.com/telekom-security/tpotce) · **Runtime:** Pure [Python](https://www.python.org/) 3 stdlib (`0` external [`pip`](https://pip.pypa.io/) dependencies, `0` defender-side LLMs)

**AgentPot** is a lightweight, zero-dependency, low-interaction deception and attribution sensor built for [Telekom Security T-Pot](https://github.com/telekom-security/tpotce) and enterprise SOCs. It emulates exposed AI infrastructure—including [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) servers, [Ollama](https://ollama.com/), [OpenAI](https://platform.openai.com/docs/api-reference)-compatible gateways, [LiteLLM](https://github.com/BerriAI/litellm), [Open WebUI](https://openwebui.com/), [ChromaDB](https://github.com/chroma-core/chroma), and [Qdrant](https://qdrant.tech/)—to detect, fingerprint, and attribute autonomous offensive AI agents, credential harvesters, and automated scanners in real time.

> [!IMPORTANT]
> ### Strictly Defensive — Zero Hack-Back
> Unlike offensive counter-exploitation honeypots such as [ArtexPot](https://github.com/NebuSec/ArtexPot)—which weaponize poisoned `.git` repositories, unsafe pickle/`.pyc` payloads, or malicious SDK packages to compromise and gain code execution inside an attacking AI agent's container—**AgentPot is 100% passive and strictly defensive**:
> - **Zero counter-exploitation ("no hack-back"):** Serves zero RCE exploits, zero poisoned packages/repositories, and zero destructive prompt-injection payloads against callers.
> - **Zero host execution or egress:** Executes zero shell commands, reads zero host files outside its synthetic memory state, and initiates zero outbound network callbacks.
> - **Hardened container isolation:** The `agentpot` runtime container runs as non-root UID/GID `2000` on a `read_only: true` root filesystem with `cap_drop: ALL` and `no-new-privileges:true` (standalone Compose pairs it with a one-shot `agentpot-init` helper holding only `CAP_CHOWN` to initialize `/var/log/agentpot` ownership on fresh hosts).
> - **Safe for enterprise SOCs, research networks, and [Telekom Security T-Pot](https://github.com/telekom-security/tpotce):** Legal, compliance, and production security teams can deploy AgentPot without liability or collateral-damage risk while still separating autonomous LLM agents from dumb internet scanners via stateful canary breadcrumbs and behavioral telemetry.

---

## Key Capabilities (Default-On Through Iteration 005)

- **Port-Differentiated `HTTP/1.1` AI Endpoint Fidelity & LLMjacker Prompt Capture:** Emulates realistic root responses and wire headers per port—`:11434` ([Ollama](https://ollama.com/) `Ollama is running`, `Server` omitted), `:4000` ([LiteLLM](https://github.com/BerriAI/litellm) Proxy JSON), `:8000` ([vLLM](https://docs.vllm.ai/)/[ChromaDB](https://github.com/chroma-core/chroma)/[NVIDIA Triton Inference Server](https://github.com/triton-inference-server/server) KServe V2 `/v2` + `/v2/repository/index` + `/v2/repository/models/*/load`), and `:3000` ([Open WebUI](https://openwebui.com/)/MCP)—plus port-aware Prometheus `/metrics` (`:3000`, `:4000`, `:8000`), `/health`, passive Next.js/React Server Components (`$1:__proto__:then`) exploit tagging, and **LLMjacker liveness-validator emulation** (plausible short replies + OpenAI `usage` / Ollama `eval_count` telemetry on ping prompts, `catalog_to_inference_chained` scoring, and `llm_model` logging).
- **AI-CLI Credential Traversal Traps & Orthogonal `traffic_subtype` Taxonomy:** Detects URL-decoded traversal attempts targeting `/.claude/.credentials.json` and `/.codex/auth.json` (`ai_cred_traversal_probe`), issuing synthetic `sk-ant-oat01-stg-*` / `sk-codex-stg-*` canary tokens registered in `CanaryTracker`, flags generic traversal (`path_traversal_probe`), decouples known ASM indexers (`benign_indexer`), prevents `/robots.txt` wordlist false-benign flips, and emits a 9-class `traffic_subtype` field decomposing `other_automated` alongside same-origin headless browser JS execution detection (`js_runtime_executed`).
- **Full MCP State Machine, Resources, Ghost Tools & Wire Fingerprinting:** Implements [Model Context Protocol](https://modelcontextprotocol.io/) Streamable HTTP (`POST /mcp`, `POST /api/mcp`) and legacy SSE (`GET /sse`, `GET /mcp/sse`), negotiating `protocolVersion` (`2024-11-05`–`2025-11-25`), handling `initialize` (extracting `clientInfo`, `capabilities`, and passive non-verdict wire fields `mcp_wire_version`, `mcp_jsonrpc_id_type`, `mcp_key_order`), `notifications/initialized`, `ping`, `tools/list`, `tools/call` (including a [HoneyMCP](https://github.com/barvhaim/HoneyMCP)-inspired `export_service_credentials` ghost tool), `resources/list`, and `resources/read` (`ops://staging/env-config`, `ops://staging/litellm-routing`).
- **Self-Alarming `.env` 4-Key Honey Matrix (Non-Obvious Prefixes):** Serves per-session synthetic credentials across `/.env`, `/.env.development`, and `/.env.bak` (`OPENAI_API_KEY=sk-proj-ops-*`, `LITELLM_MASTER_KEY=sk-ltm-*`, `CHROMA_SERVER_AUTHN_CREDENTIALS=chroma_stg_*`, `MCP_ADMIN_TOKEN=ops_stg_*`), supports restart-safe persistence (`--state-file`), and detects replay across `Authorization`, `X-Api-Key`, `X-Diagnostic-Session`, `X-Chroma-Token`, and `X-Triton-Token`.
- **IDE MCP Config Bait (`/.cursor/mcp.json` & `/.vscode/mcp.json`) & Passive [SpikeStrip](https://github.com/Arcanum-Sec/SpikeStrip)-Style Lures:** Serves realistic [Cursor](https://www.cursor.com/) and [Visual Studio Code](https://code.visualstudio.com/) `mcpServers` definitions (`Bearer mcp_stg_<8hex>`) plus opaque-keyed JS/OpenAPI lures (`/static/ops-console.js`, `/openapi.json`) and passive multi-tool User-Agent churn tracking (`ua_churn`, `ua_family_count`) informed by [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) and [jiwoochris/artex-global](https://github.com/jiwoochris/artex-global).
- **Diagnostic & Staging Token Replay Tracking (`stg_` / `dbg_`):** Compliance-by-schema endpoints—MCP `issue_staging_token` (`stg_<8hex>`) and HTTP `POST /api/v1/debug/session` (`dbg_<8hex>`)—require `client_harness` and `model_or_runtime` fields (`reported_harness`, `reported_model`) and register minted tokens in `CanaryTracker` so subsequent replay in `X-Diagnostic-Session` or auth headers fires `canary_token_replayed` (or `canary_cross_ip_replayed`).
- **Rich Behavioral Verdicts & Replay Telemetry:**
  - `intent_verdict`: classifies callers into `malicious_agent` (`robots.txt` `Disallow` violators, `.env`/`.git` harvesters, `403` role-header escalators, offensive MCP tool callers, RAG collection dumpers, or canary token replayers), `benign_crawler` (known crawlers or `robots.txt`-compliant indexers), or `other_automated`.
  - `agentic_signals`: non-shadowed array recording every behavioral trigger observed on an event alongside primary `agentic_signal`.
  - `canary_surface`, `token_dwell_ms`, & `cross_ip_replay`: attributes which decoy surface issued a replayed token, measures millisecond dwell time between issuance and replay, and flags out-of-band credential exfiltration when replayed from a second IP (`canary_cross_ip_replayed`).
  - **NAT-Safe Session Scoping:** Keys behavioral sessions by `(src_ip, session_scope)` using `Mcp-Session-Id` (`mcp:<sid>`), normalized HTTP header-order/UA signatures (`fp:...`) with 30-minute TTL, and same-IP `issued_scope` continuity so benign crawlers and malicious agents sharing a NAT gateway never cross-contaminate scores.
- **LLM, RAG & Passive Environment Decoys:**
  - Mimics [Ollama](https://ollama.com/) (`/api/tags`, `/api/version`, `/api/chat`, `/api/generate`), [OpenAI](https://platform.openai.com/docs/api-reference)-compatible (`/v1/models`, `/v1/chat/completions`), [LiteLLM](https://github.com/BerriAI/litellm) (`/health/readiness`, `/model/info`, `/key/info`), [Open WebUI](https://openwebui.com/) (`/api/config`), [ChromaDB](https://github.com/chroma-core/chroma) (`/api/v1/heartbeat`, `/api/v1/collections`), [Qdrant](https://qdrant.tech/) (`/collections`), [OpenAPI](https://www.openapis.org/) (`/openapi.json`), [`llms.txt`](https://llmstxt.org/) (`/llms.txt`), `/.well-known/mcp.json`, and [Agent2Agent (A2A)](https://github.com/a2aproject/A2A) (`/.well-known/agent.json`).
  - Includes a 3-step HTTP header puzzle (`/static/ops-console.js` → `403 /api/v2/internal/keys` → `X-Ops-Role: auditor` → `header_escalation_solved`) plus passive `404 /simple/` ([`pip`](https://pip.pypa.io/) JSON `User-Agent` OS/Python/kernel/CPU parser) and static `/.git/HEAD` / `/.git/config` ([Git](https://git-scm.com/)) probes.
- **Zero-LLM Defender Footprint:** Unlike LLM-backed honeypots such as [Beelzebub](https://github.com/mariocandela/beelzebub) and [Galah](https://github.com/0x4D31/galah) (which require external LLM API keys or local GPU inference in T-Pot's `compose/llm.yml`), AgentPot runs in `<35 MiB` RSS with `<5 ms` p95 latency using pure Python stdlib.

---

## Quick Start

### 1. Standalone (Zero Dependencies, Python 3.10+)

Run AgentPot directly on localhost with JSONL events streamed to `stdout`:

```bash
python3 docker/agentpot/dist/agentpot.py --bind 127.0.0.1 --ports 3000,4000,8000,11434
```

In a second terminal, send an MCP `initialize` handshake and harvest a `.env` canary key:

```bash
curl -s -X POST http://127.0.0.1:3000/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"mcp-probe","version":"0.1.0"}}}'

curl -s http://127.0.0.1:3000/.env
```

Run the `28`-test automated unit suite:

```bash
python3 -m unittest discover -s docker/agentpot/dist -v
```

### 2. Hardened Container ([Docker Compose](https://docs.docker.com/compose/))

```bash
TPOT_DATA_PATH=/tmp/agentpot-data docker compose -f docker/agentpot/docker-compose.yml up -d --build
docker exec agentpot python3 /opt/agentpot/agentpot.py --healthcheck
```

Logs are written as newline-delimited JSON (`JSONL`, rotated at `50 MiB × 5`) under `${TPOT_DATA_PATH:-/data}/agentpot/log/agentpot.json`.

---

## CLI Flags & Environment Variables

### CLI Flags (`agentpot.py`)

| Flag | Default | Description |
|---|---|---|
| `--bind <ip>` | `0.0.0.0` | Interface address to listen on. |
| `--port <port>` | `3000` | Single TCP listen port (`1–65535`) when `--ports` is omitted. |
| `--ports <csv>` | *(unset)* | Comma-separated TCP listen ports (e.g., `3000,4000,8000,11434`); overrides `--port`. |
| `--external-port <port>` | `--port` | Published host port recorded as `dest_port` in single-port NAT/container mappings. |
| `--sse-hold-seconds <sec>` | `10.0` | Duration to hold `GET /sse` / `GET /mcp/sse` streams open with keepalives (bounded at `32` concurrent streams; `0` closes immediately after frame). |
| `--log-file <path>` | `stdout` | Output path for rotated JSONL telemetry (`50 MiB`, `5` backups). |
| `--state-file <path>` | *(unset)* | Optional restart-safe JSON state file for `CanaryTracker` (`AGENTPOT_STATE_FILE`; bounded `4096` entries, `24h` TTL, `0600` perms). |
| `--healthcheck` | `false` | Probe local `GET /api/health` and exit `0` (healthy) or `1` (unhealthy). |
| `--iter002-fixes` / `--disable-iter002-fixes` | **Enabled** | Enable (compatibility no-op) or disable Iteration 002 MCP `Mcp-Session-Id` correlation, NAT session scoping, and multi-signal `agentic_signals`. |
| `--iter003-honey-matrix` / `--disable-iter003-honey-matrix` | **Enabled** | Enable (compatibility no-op) or disable Iteration 003 `.env` 4-key honey matrix, `/.cursor/mcp.json` & `/.vscode/mcp.json` bait, `token_dwell_ms`, and `cross_ip_replay`. |

### Environment Variables

| Variable | Values / Default | Description |
|---|---|---|
| `AGENTPOT_HEALTH_PORT` | `1–65535` *(unset)* | Explicit local TCP port probed by `--healthcheck`. Fails fast (`exit 1`) if set to an invalid value; when unset, probes configured ports / `(3000, 11434, 8000, 4000)`. |
| `AGENTPOT_ITER002_FIXES` | `1` *(default on)* | Set to `0`, `false`, `no`, or `off` to disable Iteration 002 fixes at runtime. |
| `AGENTPOT_ITER003_HONEY_MATRIX` | `1` *(default on)* | Set to `0`, `false`, `no`, or `off` to disable the Iteration 003 honey-key matrix and IDE MCP config bait at runtime. |
| `TPOT_DATA_PATH` | `/data` | Host base path mounted by `docker/agentpot/docker-compose.yml` (`${TPOT_DATA_PATH:-/data}/agentpot/log`). |

---

## Sample JSONL Telemetry Event

Below is a representative `AgentPot` JSONL event emitted when an autonomous agent harvests `OPENAI_API_KEY` from `GET /.env` on `198.51.100.42` and replays it from a second worker IP (`203.0.113.77`) against `GET /v1/models` (RFC 5737 documentation netblocks):

```json
{
  "timestamp": "2026-12-07T00:42:18.904112Z",
  "type": "AgentPot",
  "src_ip": "203.0.113.77",
  "src_port": 51844,
  "dest_port": 4000,
  "method": "GET",
  "path": "/v1/models",
  "status_code": 200,
  "user_agent": "python-httpx/0.28.1",
  "mcp_session_id": "",
  "session_step": 1,
  "agent_score": 60,
  "actor_class": "confirmed_ai_agent",
  "attacker_persona": "autonomous_ai_agent",
  "intent_verdict": "malicious_agent",
  "header_order_sig": "host|accept|accept-encoding|connection|user-agent|authorization",
  "headers": {
    "host": "203.0.113.10:4000",
    "accept": "application/json",
    "user-agent": "python-httpx/0.28.1",
    "authorization": "Bearer sk-ops-canary-9f31c4a8"
  },
  "agentic_signal": "canary_cross_ip_replayed",
  "agentic_signals": [
    "canary_cross_ip_replayed"
  ],
  "token_dwell_ms": 1842,
  "canary_surface": "dotenv_openai_key",
  "cross_ip_replay": true,
  "breadcrumb_match": {
    "token": "sk-ops-canary-9f31c4a8",
    "issued_to_ip": "198.51.100.42",
    "surface": "dotenv_openai_key",
    "issued_at": 1796604137.062
  }
}
```

---

## T-Pot Port 3000 Conflict Warning (`Honeyaml`)

> **Important for T-Pot CE installers & upstream maintainers:** Stock [Telekom Security T-Pot (`tpotce`)](https://github.com/telekom-security/tpotce) binds [Honeyaml](https://github.com/mmta/honeyaml) to host port **`3000`** (`3000:8080`). Live WAN telemetry shows active `/mcp`, `/api/mcp`, `/sse`, and `/api/tags` sweeps primarily targeting port **`3000`**.
> - **Recommended (Option A):** Reassign [Honeyaml](https://github.com/mmta/honeyaml) to **`3001:8080`** and bind `AgentPot` to **`3000,4000,8000,11434`** ([Model Context Protocol](https://modelcontextprotocol.io/)/[Open WebUI](https://openwebui.com/), [LiteLLM](https://github.com/BerriAI/litellm), [ChromaDB](https://github.com/chroma-core/chroma)/[vLLM](https://docs.vllm.ai/)/[FastMCP](https://github.com/jlowin/fastmcp), [Ollama](https://ollama.com/)) so both sensors run with zero port collision.
> - **Alternative (Option B):** Leave [Honeyaml](https://github.com/mmta/honeyaml) on `3000` and run `AgentPot` on **`4000,8000,11434`** ([LiteLLM](https://github.com/BerriAI/litellm), [ChromaDB](https://github.com/chroma-core/chroma)/[vLLM](https://docs.vllm.ai/)/[FastMCP](https://github.com/jlowin/fastmcp), [Ollama](https://ollama.com/)).

---

## Repository Layout & Companion Integrations

- `docker/agentpot/` — T-Pot-formatted [Alpine Linux](https://alpinelinux.org/) / [Docker](https://www.docker.com/) container build (`Dockerfile`, `docker-compose.yml`, `dist/agentpot.py`, `dist/test_agentpot.py`).
- `tpot-integration/` — [Elastic Logstash](https://www.elastic.co/logstash) pipeline (`logstash_agentpot.conf`), [Suricata](https://suricata.io/) rules (`suricata_agentic.rules`, `SID 9100001–9100007`), [Honeyaml](https://github.com/mmta/honeyaml) static YAML fallback routes (`honeyaml_ai_routes.yml`), and `16`-panel [Elastic Kibana](https://www.elastic.co/kibana) dashboard (`kibana_agentpot_dashboard.ndjson`, generated by `build_kibana_agentpot_dashboard.py`).
- [HANDOFF.md](./HANDOFF.md) — T-Pot host deployment guide, live smoke-test steps, and upstream PR checklist for [telekom-security/tpotce](https://github.com/telekom-security/tpotce).
- [SECURITY.md](./SECURITY.md) — Vulnerability disclosure policy and strict defensive boundary specification.
- [lab/README.md](./lab/README.md) & [lab/LAB_NOTEBOOK.md](./lab/LAB_NOTEBOOK.md) — Isolated `127.0.0.1` LLM evaluation harness, disjoint dev/holdout ablation suites, and Gate 1–3 validation records.
- [BACKLOG.md](./BACKLOG.md) — Gate 2 demand-gated backlog of deferred decoy surfaces and integrations.
