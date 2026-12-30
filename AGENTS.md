# AGENTS.md — Contributor & Coding Agent Guide for AgentPot

> **License:** [GNU AGPLv3](https://www.gnu.org/licenses/agpl-3.0.en.html) · **Upstream Target:** [Telekom Security T-Pot (`telekom-security/tpotce`)](https://github.com/telekom-security/tpotce)

This guide defines the architectural invariants, data-pipeline trust contracts, deception-realism rules, and verification steps required when modifying **AgentPot**—whether you are a human contributor or an autonomous coding agent.

---

## 1. Repository Map

| Path | Responsibility |
|---|---|
| `docker/agentpot/dist/agentpot.py` | Single-file sensor implementation ([Python](https://www.python.org/) 3.10+ stdlib only; zero third-party dependencies). |
| `docker/agentpot/dist/test_agentpot.py` | Isolated [`unittest`](https://docs.python.org/3/library/unittest.html) suite (`127.0.0.1:0` ephemeral ports + `tempfile.TemporaryDirectory()`; never touches live logs). |
| `docker/agentpot/Dockerfile` & `docker-compose.yml` | Hardened [Alpine Linux](https://alpinelinux.org/) container (`UID/GID 2000`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`). |
| `tpot-integration/logstash_agentpot.conf` | [Elastic Logstash](https://www.elastic.co/logstash) `file` input (with persistent `sincedb_path` and `start_position => "beginning"`) and JSON filter. |
| `tpot-integration/build_kibana_agentpot_dashboard.py` | Deterministic generator for `tpot-integration/kibana_agentpot_dashboard.ndjson` ([Elastic Kibana](https://www.elastic.co/kibana) Saved Objects). |
| `tpot-integration/suricata_agentic.rules` | Companion [Suricata](https://suricata.io/) HTTP IDS rules (`SID 9100001–9100036`). |
| `lab/` | Offline `127.0.0.1` ablation scripts and synthetic evaluation fixtures. |
| `SECURITY.md` & `BACKLOG.md` | Strict defensive boundary specification and Gate 1/2/3 feature backlog. |

---

## 2. Non-Negotiable Architecture & Safety Invariants

1. **Zero External Dependencies & Resource Budget (Gate 3):**
   - `agentpot.py` must run on pure [Python](https://www.python.org/) 3.10+ standard library (`0` [`pip`](https://pip.pypa.io/) packages, `0` defender-side LLM calls).
   - Memory and CPU must remain bounded under volumetric internet scanning (`< 35 MiB` CI burst RSS / `< 50 MiB` multi-day WAN soak RSS, `< 5 ms` p95 handler latency, `MAX_BODY_BYTES = 1 MiB`, bounded `OrderedDict` LRU caps on `CanaryTracker` and `SessionTracker`).
2. **Strict Passive / "No Hack-Back" Boundary (`SECURITY.md`):**
   - **Never** execute shell commands (`subprocess`, `os.system`, `os.popen`), evaluate code (`eval`, `exec`), read real host files outside `--state-file`, leak `os.environ` variables, or initiate outbound network/DNS/webhook requests.
   - **Never** return offensive prompt injections, poisoned [Git](https://git-scm.com/) packs, or executable packages.
3. **Authentic `401`/`403` Errors Beat Fake `200` SSRF/RCE Decoys:**
   - When handling active exploit probes that expect an out-of-band callback (such as [LiteLLM](https://github.com/BerriAI/litellm) `/utils/transform_request` OAST/SSRF) or arbitrary code execution ([Open WebUI](https://openwebui.com/) `/api/v1/utils/code*`), **return the target platform's exact `401`/`403` authentication/disabled JSON response** rather than a fake `200 OK`. Returning `200 OK` when no OAST callback arrives immediately exposes a sandboxed honeypot, whereas an authentic auth rejection explains why execution did not occur while still capturing the full payload.
4. **Port Personality, Model Validation & Deterministic LLM Verifications:**
   - Never allow requests (including `PUT`, `DELETE`, `PATCH`, exotic verbs like `PROPFIND`, or malformed HTTP lines) to fall through to `BaseHTTPRequestHandler`'s default HTML `send_error()` template.
   - Port `11434` emulates [Ollama](https://ollama.com/): suppress the `Server` header, return plain-text `404 page not found` on non-Ollama product routes (such as Triton `/v2`, Chroma `/api/v1/collections`, LiteLLM `/model/info`, or Open WebUI `/api/config`), and still record every probe to JSONL.
   - Ports `3000`, `4000`, and `8000` emulate `uvicorn`/FastAPI gateways (`Server: uvicorn`, JSON `{"detail": ...}` error bodies, [OpenAI Responses API](https://platform.openai.com/docs/api-reference/responses) `POST /v1/responses`, and spec-compliant `204 No Content` on `DELETE /mcp` Streamable HTTP session teardown).
   - Port `5678` emulates [n8n](https://n8n.io/) (suppresses `Server: uvicorn`, serves authentic `/rest/settings`, `/healthz`, `401` `/rest/login` & `/api/v1/workflows`). Port `18789` emulates [OpenClaw](https://openclaw.ai/) Gateway (suppresses `Server: uvicorn`, serves Control UI HTML, `/health`, and bounded RFC 6455 WebSocket `connect.challenge` -> `hello-ok` RPC with passive `UNAUTHORIZED` exec/secret rejection).
   - **Model Existence & Capability Enforcement:** Inference endpoints (`/v1/chat/completions`, `/v1/responses`, `/api/chat`, `/api/generate`, `/v1/embeddings`, `/api/embeddings`, `/api/embed`) must strictly enforce `OLLAMA_CHAT_MODELS` / `GATEWAY_CHAT_MODELS` vs `ADVERTISED_EMBEDDING_MODELS`, returning authentic `404`/`400` errors on unadvertised or embedding-only models and flagging negative-control bogus-model checks (`bogus_model_honeypot_check`).
   - **Bounded Deterministic LLM Verifiers Only:** Answer automated scanner liveness checks (tool-call schema probes, bounded zero-`eval` `ast` arithmetic, `<= 100`-item counting sequences, canonical trivia, multilingual model self-introductions/greetings, and `format="json"` / `response_format` JSON-mode checks) deterministically, while always returning the static busy stub on substantive code-gen, creative-writing, or jailbreak prompts (`0` free compute or payload generation for callers).
5. **MCP Passive Wire Invariance Contract (`BACKLOG.md` #4):**
   - Passive [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) wire fields (`mcp_wire_version`, `mcp_version_label`, `mcp_lifecycle_action`, `mcp_jsonrpc_id_type`, `mcp_key_order`) exist strictly for descriptive clustering and analyst visibility. They must **never** alter `agent_score`, `actor_class`, or `intent_verdict`.

---

## 3. Data-Pipeline & Kibana Trust Contracts

To preserve 100% trustworthiness from raw socket capture to [Elastic Kibana](https://www.elastic.co/kibana) panels:

1. **Zero Silent Drops at Gathering:**
   - Every HTTP request (except local `127.0.0.1` / `::1` Docker `--healthcheck` polls on `/api/health`) must emit exactly one JSONL record—including `send_error()` paths (`400`, `414`, `501`).
   - Keep `path` normalized (`urlparse(self.path).path[:256]`) so path aggregations stay clean, and record `query_string` (`[:512]`) separately whenever query parameters exist. Also inspect the URL-decoded full request target (`path + query`) for traversal/LFI markers.
2. **[Elastic Elasticsearch](https://www.elastic.co/elasticsearch) Dynamic Mapping & `ignore_above: 256` Safety:**
   - T-Pot maps string fields dynamically as `text` + `.keyword (ignore_above: 256)`. Any string longer than `256` characters has its `.keyword` value **silently dropped** from Kibana Lens aggregations and filters.
   - Every string field aggregated in Kibana (`path`, `method`, `user_agent`, `header_order_sig`, `intent_verdict`, `attacker_persona`, `traffic_subtype`, `exploit_class`, `signal_tier`, `mcp_version_label`, `mcp_lifecycle_action`, `llm_probe_type`, `llm_model`, `tool_name`) **must be explicitly capped to `<= 256` characters** before emission.
   - Never emit a field whose JSON type varies across events (e.g., string vs. object/array), and only allowlist known HTTP headers into `headers` (`http_headers` in Logstash) while recording unknown header names in `extra_header_names`.
3. **[Elastic Logstash](https://www.elastic.co/logstash) Rotation & Restart Safety:**
   - `tpot-integration/logstash_agentpot.conf` must always pin both `sincedb_path => "/data/agentpot/log/.sincedb_agentpot"` (persisted on T-Pot's `/data` volume) and `start_position => "beginning"` so `RotatingFileHandler` `50 MiB` rollovers and daily T-Pot reboots never lose lines.
4. **Kibana Metric Honesty & Plural Signal Rule:**
   - Never edit `kibana_agentpot_dashboard.ndjson` by hand; always edit `tpot-integration/build_kibana_agentpot_dashboard.py` and regenerate the NDJSON artifact.
   - Always aggregate **`agentic_signals.keyword` (plural array)** rather than singular `agentic_signal.keyword` so multi-signal events (such as `litellm_key_probe` + `canary_token_replayed`) never lose their secondary signal.
   - Whenever adding a high-volume scanner signal (like `path_traversal_probe`), verify that headline KPI cards (such as `p-ag-signals`) explicitly exclude commodity background noise so panel titles never misrepresent underlying counts.
   - Maintain the full RFC 1918 (`10.*`, `172.16.*`–`172.31.*`, `192.168.*`), loopback (`127.*`, `::1`), link-local (`169.254.*`, `fe80\:*`), and IPv6 ULA (`fc*`, `fd*`) exclusion in `AGENTPOT_BASE_QUERY` and `NON_RFC1918_DASHBOARD_FILTER` so LAN smoke tests never contaminate WAN dashboards. Always backslash-escape literal colons inside unquoted KQL wildcard tokens (`fe80\:*`, enforced by `validate_kql_expression`), because unescaped `:` is a reserved KQL field-value operator that breaks Kibana rendering even when Saved Object `_import` returns HTTP `200`.

---

## 4. OPSEC & Documentation Hygiene

- Never commit real WAN sensor IPs, private homelab addresses, local usernames, absolute user home directory paths, or local file-scheme URLs into source files, test fixtures, or Markdown docs.
- All tests, examples, and documentation must exclusively use **RFC 5737** documentation IPv4 ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and **RFC 2606 / RFC 6761** reserved domains (`*.example.org`, `*.example.edu`, `*.invalid`).
- Preserve **[GNU AGPLv3](https://www.gnu.org/licenses/agpl-3.0.en.html)** license headers and provide direct backlinks when referencing external projects or protocols.

---

## 5. Mandatory Verification Checklist (Run Before Every Commit / PR)

Execute the exact checks enforced by `.github/actions/verify-suite/action.yml`, `.github/workflows/ci.yml` ([Aqua Trivy](https://github.com/aquasecurity/trivy), [Gitleaks](https://github.com/gitleaks/gitleaks), [Suricata](https://suricata.io/), and Gate 3 concurrency/RSS checks), and `.github/workflows/codeql.yml` ([GitHub CodeQL](https://github.com/github/codeql-action)):

```bash
# 1. Bytecode syntax check across all modules
python3 -m py_compile docker/agentpot/dist/*.py tpot-integration/*.py lab/*.py lab/iter*/*.py

# 2. Full isolated unit test suite (including anti-leak, anti-fingerprint, and negative controls)
python3 -m unittest discover -s docker/agentpot/dist -v

# 3. Clean working-directory import & public CLI flag hygiene check
python3 docker/agentpot/dist/agentpot.py --help
(cd /tmp && PYTHONPATH="$OLDPWD/docker/agentpot/dist" python3 -c "import agentpot; print('import ok')")

# 4. Regenerate Kibana Saved Objects NDJSON and verify zero drift
python3 tpot-integration/build_kibana_agentpot_dashboard.py
git diff --exit-code tpot-integration/kibana_agentpot_dashboard.ndjson

# 5. Validate Docker Compose schemas, Suricata IDS rules, and git secret history
docker compose -f docker/agentpot/docker-compose.yml config -q
docker compose -f lab/docker-compose.lab.yml config -q
docker run --rm -v "$PWD/tpot-integration/suricata_agentic.rules:/tmp/agentpot.rules:ro" \
  jasonish/suricata:latest -T -S /tmp/agentpot.rules -l /tmp
docker run --rm -v "$PWD:/repo:ro" \
  ghcr.io/gitleaks/gitleaks:v8.30.1 git /repo --config /repo/.gitleaks.toml --no-banner --redact
```
