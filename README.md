# AgentPot — Passive AI, MCP & LLM Honeypot for T-Pot

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-3b82f6.svg)](https://www.gnu.org/licenses/agpl-3.0.en.html)
[![Project Page](https://img.shields.io/badge/Technolust_Docs-GitHub_Pages-10b981)](https://leifdavisson.github.io/agentpot/)
[![LLMs.txt](https://img.shields.io/badge/AI_Context-llms.txt-a855f7)](https://leifdavisson.github.io/agentpot/llms.txt)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-Fuel_the_Lab-FF5E5B?logo=ko-fi&logoColor=white)](https://ko-fi.com/leifdavisson)

> **License:** [GNU AGPLv3](https://www.gnu.org/licenses/agpl-3.0.en.html) · **Target Platform:** [Telekom Security T-Pot (`tpotce`)](https://github.com/telekom-security/tpotce) · **Runtime:** Pure [Python](https://www.python.org/) 3 stdlib (`0` external [`pip`](https://pip.pypa.io/) dependencies, `0` defender-side LLMs)

## What AgentPot Is

**AgentPot** is a lightweight, strictly passive honeypot built for [Telekom Security T-Pot](https://github.com/telekom-security/tpotce) and enterprise SOC teams. It presents realistic, low-interaction decoys of commonly exposed AI infrastructure—including [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) endpoints, [Ollama](https://ollama.com/), [OpenAI](https://platform.openai.com/docs/api-reference)-compatible inference gateways, [LiteLLM](https://github.com/BerriAI/litellm), [Open WebUI](https://openwebui.com/), [n8n](https://n8n.io/), [OpenClaw](https://openclaw.ai/) Gateway (HTTP + RFC 6455 WebSocket RPC), [vLLM](https://docs.vllm.ai/), [NVIDIA Triton Inference Server](https://github.com/triton-inference-server/server), [ChromaDB](https://github.com/chroma-core/chroma), and [Qdrant](https://qdrant.tech/).

Its purpose is straightforward: **give defenders visibility into who is scanning, hijacking, and probing AI services on the internet**, and separate routine internet background noise from targeted credential harvesters, LLMjackers, and autonomous AI agents—without running an expensive GPU or calling external LLM APIs on the defender side.

> [!IMPORTANT]
> ### Strictly Defensive — Zero Hack-Back
> Unlike active counter-exploitation projects such as [ArtexPot](https://github.com/NebuSec/ArtexPot), **AgentPot is 100% passive and defensive**:
> - **No counter-exploitation:** Never serves RCE exploits, poisoned packages/repositories, or destructive payloads against callers.
> - **No host execution or egress:** Executes zero shell commands, reads zero real host files, and makes zero outbound network callbacks.
> - **Hardened runtime:** Runs as non-root UID/GID `2000` on a `read_only: true` root filesystem with `cap_drop: ALL` and `no-new-privileges:true` (standalone Compose uses a one-shot `agentpot-init` helper with only `CAP_CHOWN` to initialize `/var/log/agentpot` on fresh hosts).
> - **Enterprise & SOC safe:** Designed for production security teams, research labs, and [Telekom Security T-Pot](https://github.com/telekom-security/tpotce) deployments with minimal operational risk.

---

## Why Run AgentPot?

- **Realistic AI Service Footprint:** Listens across 6 common AI & agent service ports (`3000`, `4000`, `5678`, `8000`, `11434`, `18789`) with protocol-accurate `HTTP/1.1` and RFC 6455 WebSocket responses so scanners and autonomous tools engage beyond a single probe.
- **Signal Over Noise:** Classifies incoming activity into a normalized `signal_tier` (`tier1_confirmed_ai`, `tier2_ai_targeted`, `tier3_generic_noise`), a 4-state `intent_verdict` (`malicious_agent`, `suspicious_ai_recon`, `benign_crawler`, `other_automated`), refined `attacker_persona` roles, and 6 `exploit_class` threat families—separating search/ASM indexers and commodity `win.ini` noise from AI platform RCE/SSRF, credential harvesting, LLM inference abuse, and multi-step agent activity.
- **Stateful Attribution:** Tracks per-session synthetic breadcrumbs, credential replays (including cross-IP reuse), and multi-turn MCP interactions—with optional restart-safe state persistence (`--state-file`) and NAT-aware session isolation so shared gateways do not cross-contaminate scores.
- **Minimal Defender Footprint:** Unlike LLM-backed honeypots such as [Beelzebub](https://github.com/mariocandela/beelzebub) and [Galah](https://github.com/0x4D31/galah), AgentPot uses pure Python stdlib (`< 35 MiB` CI burst RSS / `< 50 MiB` WAN soak RSS, `< 5 ms` p95 latency, `0` defender-side LLM API costs).
- **Ready for ELK & Suricata:** Ships with [Elastic Logstash](https://www.elastic.co/logstash) ingestion config, a `26`-panel [Elastic Kibana](https://www.elastic.co/kibana) dashboard (with built-in RFC 1918 / loopback WAN filtering), and companion [Suricata](https://suricata.io/) rules (`SID 9100001–9100035`).

---

## Empirical Field Research (18.7-Day Live WAN Study)

We published our **18.70-day T-Pot measurement study** (`43,805` clean WAN events across `1,481` public IPv4 hosts, cross-correlated across co-hosted T-Pot honeypots and passive `1–64000` wire telemetry and passively enriched across [GreyNoise](https://www.greynoise.io/), [Shodan](https://www.shodan.io/), [Censys](https://censys.com/), [AbuseIPDB](https://www.abuseipdb.com/), [IPinfo](https://ipinfo.io/), [VirusTotal](https://www.virustotal.com/), and [abuse.ch ThreatFox](https://threatfox.abuse.ch/)) in two companion editions on GitHub Pages:

1. **Plain-English Edition (Graduate Walkthrough):** [Web View (`https://leifdavisson.github.io/agentpot/research/`)](https://leifdavisson.github.io/agentpot/research/) · [Markdown Source (`docs/research/plain-english.md`)](docs/research/plain-english.md)
2. **Technical & Empirical Reference Edition:** [Web View (`https://leifdavisson.github.io/agentpot/research/technical.html`)](https://leifdavisson.github.io/agentpot/research/technical.html) · [Markdown Source (`docs/research/technical.md`)](docs/research/technical.md)

---

## Quick Start

### 1. Standalone (Zero Dependencies, Python 3.10+)

Run AgentPot locally with JSONL events streamed to `stdout`:

```bash
python3 docker/agentpot/dist/agentpot.py --bind 127.0.0.1 --ports 3000,4000,5678,8000,11434,18789
```

Verify basic service health and MCP responsiveness in a second terminal:

```bash
curl -s http://127.0.0.1:11434/
curl -s -X POST http://127.0.0.1:3000/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"smoke-test","version":"0.1.0"}}}'
```

Run the `86`-test automated unit suite:

```bash
python3 -m unittest discover -s docker/agentpot/dist -v
```

### 2. Hardened Container ([Docker Compose](https://docs.docker.com/compose/))

```bash
TPOT_DATA_PATH=/tmp/agentpot-data docker compose -f docker/agentpot/docker-compose.yml up -d --build
docker exec agentpot python3 /opt/agentpot/agentpot.py --healthcheck
```

Structured telemetry is written as newline-delimited JSON (`JSONL`, rotated at `50 MiB × 5`) to `${TPOT_DATA_PATH:-/data}/agentpot/log/agentpot.json`.

---

## CLI Flags & Environment Variables

### CLI Flags (`agentpot.py`)

| Flag | Default | Description |
|---|---|---|
| `--bind <ip>` | `0.0.0.0` | Interface address to listen on. |
| `--port <port>` | `3000` | Single TCP listen port (`1–65535`) when `--ports` is omitted. |
| `--ports <csv>` | *(unset)* | Comma-separated TCP listen ports (e.g., `3000,4000,8000,11434`); overrides `--port`. |
| `--external-port <port>` | `--port` | Published host port recorded as `dest_port` in single-port NAT/container mappings. |
| `--sse-hold-seconds <sec>` | `10.0` | Duration to hold SSE streams open with keepalives (bounded at `32` concurrent streams; `0` closes immediately). |
| `--log-file <path>` | `stdout` | Output path for rotated JSONL telemetry (`50 MiB`, `5` backups). |
| `--state-file <path>` | *(unset)* | Optional restart-safe JSON state file (`AGENTPOT_STATE_FILE`; bounded `4096` entries, `24h` TTL, `0600` perms). |
| `--healthcheck` | `false` | Probe local health endpoint and exit `0` (healthy) or `1` (unhealthy). |

### Environment Variables

| Variable | Values / Default | Description |
|---|---|---|
| `AGENTPOT_HEALTH_PORT` | `1–65535` *(unset)* | Explicit local TCP port probed by `--healthcheck` (fails fast if invalid; defaults to configured ports). |
| `AGENTPOT_STATE_FILE` | *(unset)* | Path to restart-safe token state file (overridden by `--state-file`). |
| `TPOT_DATA_PATH` | `/data` | Host base path mounted by `docker/agentpot/docker-compose.yml` (`${TPOT_DATA_PATH:-/data}/agentpot/log`). |

---

## Telemetry Schema & Classification Taxonomy

Every request emits a single ECS-friendly JSONL record (`type: "AgentPot"`, with `.keyword`-safe `<= 256`-character bounds on aggregated fields):

- **Network & HTTP context:** `timestamp`, `src_ip`, `src_port`, `dest_port`, `method`, `path`, `query_string` *(when present)*, `status_code`, `user_agent`, `headers` *(renamed to `http_headers` in Logstash)*, `extra_header_names`, `header_order_sig`, `inter_request_ms`, `ua_family_count`, `ua_churn`, `bearer_distinct_count`, `bearer_churn`.
- **Triage & Verdict Fields:**
  - `signal_tier`: `tier1_confirmed_ai` (confirmed agentic traps, canary replays, AI/cloud secret LFI, AI platform RCE/SSRF/signup, inference chaining, headless JS execution), `tier2_ai_targeted` (MCP/LLM/RAG probes & AI-UI/dev-server LFI), or `tier3_generic_noise` (commodity background scans).
  - `intent_verdict`: `malicious_agent`, `suspicious_ai_recon` (focused non-wordlist MCP/LLM/RAG/JS reconnaissance), `benign_crawler` (known research/ASM indexers & `robots.txt`-compliant bots), or `other_automated`.
  - `attacker_persona`: `autonomous_ai_agent`, `ai_platform_exploiter`, `ai_cred_harvester`, `llm_inference_hijacker`, `mcp_tool_seeker`, `rag_vector_dumper`, `headless_js_crawler`, `web_exploit_scanner`, `benign_indexer`, or `generic_scanner`.
  - `traffic_subtype`: `ai_inference_hijacker`, `ai_cred_harvester`, `exploit_probe`, `headless_browser_recon`, `ua_rotating_scanner`, `mcp_or_api_discoverer`, `wordlist_vuln_scanner`, `asm_or_internet_survey`, `banner_grabber`, `tls_or_binary_probe`, `http_proxy_probe`, or `unclassified_web_probe`.
  - `exploit_class` *(when an exploit/LFI probe is detected)*: `ai_platform_rce_ssrf` ([LiteLLM](https://github.com/BerriAI/litellm) SSRF, [Open WebUI](https://openwebui.com/) RCE, [NVIDIA Triton](https://github.com/triton-inference-server/server) model load, [n8n](https://n8n.io/) workflow exec, [OpenClaw](https://openclaw.ai/) `system.run`/`node.invoke`/`exec.run`, [Ollama](https://ollama.com/) model mutation), `ai_auth_takeover` (Open WebUI signup/signin/config-export, n8n login, `Authorization: Bearer` dictionary brute-force), `cloud_and_ai_secret_lfi` (`/.claude`, `/.codex`, `/.openclaw`, `/.n8n`, `/.cache/huggingface/token`, OpenClaw secret/transcript RPC probes, AWS/GCP/OCI/env LFI), `ai_ui_and_devserver_lfi` ([Gradio](https://www.gradio.app/), MLflow `/get-artifact`, Vite/Next/Nuxt/Webpack LFI), `framework_proto_rce` (RSC Flight & Vite `/@id/__vite-browser-external:` RCE), or `commodity_os_cms_lfi` (`win.ini`, `/etc/passwd`, Metabase, legacy CMS/appliance scans).
- **MCP & LLM Protocol Metadata (when present):**
  - **Descriptive MCP fields (non-verdict invariant):** `mcp_version_label` (maps `2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25` to their protocol capabilities), `mcp_lifecycle_action` (Handshake, Discovery, Resource Collection, Tool Execution, or `DELETE /mcp` Session Teardown), `mcp_wire_version`, `jsonrpc_method`, `mcp_session_id`, `mcp_client_name`, `mcp_client_version`, `tool_name`, `tool_arguments`.
  - **LLM verification & prompt fields:** `llm_model`, `llm_probe_type` (`tool_call_probe`, `identity_math_check`, `arithmetic_verification_check`, `sequence_verification_check`, `knowledge_verification_check`, `model_identity_check`, `json_format_verification_check`, `bogus_model_probe`, `embedding_model_chat_mismatch`, `unadvertised_model_probe`, `invalid_model_request`, `context_padding_probe`, `liveness_ping`, `substantive_prompt`), `llm_has_tools`, `llm_tool_names`, `llm_stream`, `llm_prompt_chars`, `llm_messages`, `llm_prompt`, `llm_prompt_preview`, `prompt_words`, plus canary replay metrics (`canary_surface`, `token_dwell_ms`, `cross_ip_replay`).

---

## T-Pot Port 3000 Conflict Note (`Honeyaml`)

> **Important for T-Pot CE deployments:** Stock [Telekom Security T-Pot (`tpotce`)](https://github.com/telekom-security/tpotce) binds [Honeyaml](https://github.com/mmta/honeyaml) to host port **`3000`** (`3000:8080`), which is also heavily targeted by AI/MCP scanners.
> - **Option A (Recommended):** Move [Honeyaml](https://github.com/mmta/honeyaml) to **`3001:8080`** and run `AgentPot` on **`3000,4000,8000,11434`** so both sensors remain active with zero conflict.
> - **Option B (Side-by-Side):** Keep [Honeyaml](https://github.com/mmta/honeyaml) on `3000` and bind `AgentPot` to **`4000,8000,11434`**.

---

## Repository Layout & Companion Integrations

- `docker/agentpot/` — Hardened [Alpine Linux](https://alpinelinux.org/) / [Docker](https://www.docker.com/) build (`Dockerfile`, `docker-compose.yml`, `dist/agentpot.py`, `dist/test_agentpot.py`).
- `tpot-integration/` — [Elastic Logstash](https://www.elastic.co/logstash) config (`logstash_agentpot.conf` with persistent `sincedb_path`), [Suricata](https://suricata.io/) rules (`suricata_agentic.rules`, `SID 9100001–9100035`), [Honeyaml](https://github.com/mmta/honeyaml) static fallback routes (`honeyaml_ai_routes.yml`), and a `26`-panel [Elastic Kibana](https://www.elastic.co/kibana) dashboard (`kibana_agentpot_dashboard.ndjson`, generated by `build_kibana_agentpot_dashboard.py`).
- [CHANGELOG.md](./CHANGELOG.md) — Versioned release notes and upgrade history.
- [AGENTS.md](./AGENTS.md) — Architecture invariants, ELK/Kibana pipeline trust contracts, and verification checklist for coding agents and contributors.
- [HANDOFF.md](./HANDOFF.md) — T-Pot host deployment guide and upstream contribution checklist for [telekom-security/tpotce](https://github.com/telekom-security/tpotce).
- [SECURITY.md](./SECURITY.md) — Vulnerability disclosure policy and defensive boundary specification.
- [BACKLOG.md](./BACKLOG.md) — Demand-gated roadmap of future surfaces and integrations.
- [FUNDING.md](./FUNDING.md) — Lab sponsorship terms and [Ko-fi (`ko-fi.com/leifdavisson`)](https://ko-fi.com/leifdavisson) support details.
- [lab/README.md](./lab/README.md) & [lab/LAB_NOTEBOOK.md](./lab/LAB_NOTEBOOK.md) — Local `127.0.0.1` evaluation harness and validation records.

---

## Fuel the Lab (Sponsorship)

AgentPot is maintained independently under [GNU AGPLv3](./LICENSE). If AgentPot helps your SOC, research lab, or [Telekom Security T-Pot](https://github.com/telekom-security/tpotce) sensor fleet separate real MCP/LLM attacker tradecraft from internet background radiation, consider fueling ongoing sensor hosting and decoy research via **[Ko-fi (`https://ko-fi.com/leifdavisson`)](https://ko-fi.com/leifdavisson)** (see [FUNDING.md](./FUNDING.md)).

---

## Related Projects & References

- [Telekom Security T-Pot (`tpotce`)](https://github.com/telekom-security/tpotce) · [Model Context Protocol](https://modelcontextprotocol.io/) · [Ollama](https://ollama.com/) · [Open WebUI](https://openwebui.com/) · [LiteLLM](https://github.com/BerriAI/litellm) · [n8n](https://n8n.io/) · [OpenClaw](https://openclaw.ai/) · [vLLM](https://docs.vllm.ai/) · [NVIDIA Triton Inference Server](https://github.com/triton-inference-server/server) · [ChromaDB](https://github.com/chroma-core/chroma) · [Qdrant](https://qdrant.tech/) · [Beelzebub](https://github.com/mariocandela/beelzebub) · [Galah](https://github.com/0x4D31/galah) · [SpikeStrip](https://github.com/Arcanum-Sec/SpikeStrip) · [HoneyMCP](https://github.com/barvhaim/HoneyMCP) · [ArtexPot](https://github.com/NebuSec/ArtexPot)
