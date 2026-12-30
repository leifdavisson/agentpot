# Changelog

> **License:** [GNU AGPLv3](https://www.gnu.org/licenses/agpl-3.0.en.html) · **Target Platform:** [Telekom Security T-Pot (`telekom-security/tpotce`)](https://github.com/telekom-security/tpotce)

All notable changes to **AgentPot** are documented in this file. Formats follow [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [v0.2.8] - 2026-12-29

### Added
- **Claude Code, Cursor, Antigravity-IDE, Gemini, Atomic-Agent & [Crush](https://github.com/charmbracelet/crush) `404` Trap Coverage:** Added `endswith`-aware honey-token traps for `/.claude/credentials.json` (dotless filename variant), `/.claude/settings.local.json`, `/claude-code/managed-settings.json`, `/.claude.json`, LFI-prefixed `/.claude/settings.json` and `/.cursor/mcp.json`/`/.vscode/mcp.json`, `antigravity-ide/plugin_data/*/token.json` (`gdocs`/`drive`), `/gemini-cli/system-defaults.json`, `/.gemini/.env`, `/.atomic-agent/.env`, and `/crush/crush.json`; added direct non-`../` `cloud_secret_traversal_probe` classification (`404`) for `/proc/self/environ`, `/proc/1/environ`, and `/var/run/secrets/kubernetes.io/serviceaccount/token`; and updated [Suricata](https://suricata.io/) `SID 9100011` (`rev:3`).
- **[LiteLLM](https://github.com/BerriAI/litellm), [n8n](https://n8n.io/), [Stable Diffusion WebUI](https://github.com/AUTOMATIC1111/stable-diffusion-webui) & MCP `resources/read` LFI Coverage:** Added LiteLLM `/user/info` (`401`, `HEAD` parity), `/routes` (`401`), `/public/model_hub/info` (`200`), `/health/liveness` (`200`), and `/.well-known/litellm-ui-config` (`200`); added n8n `/rest/active-workflows`, `/rest/executions`, `/rest/user`, `/rest/owner/setup`, `/rest/oauth2-credential`, `/rest/aiAssistant/settings` (`401`) and `/rest/auth/login` (`401`, `n8n_auth_probe`, `SID 9100020` `rev:2`); promoted `/sdapi/v1/cmd-flags` probes to `tier2_ai_targeted` (`:11434` isolated); and added MCP `resources/read` URI traversal detection (`mcp_resource_lfi_probe`, `SID 9100036`) for `file://`, `../`, and `/etc/passwd` URIs.
- **LLM Short-Liveness, Colon-Less Echo, Secret-Exfil, Chat-UI Title & Spanish Bogus-Model Refinements:** Added `"Say OK"`, `"Say hello"`, `"Di hola..."` liveness triggers; extended `_try_eval_exact_echo_prompt` with $O(N)$ colon-less (`reply exactly <TOKEN>`) and Spanish (`Di: <TOKEN>`) exact-echo handling; added passive `secret_exfil_prompt_probe` classification for environment/secret-dump prompt injections and `ui_title_summary_probe` for live chat-UI auto-titlers; and added `"inventad"` / `"no-such"` sentinels to `_BOGUS_MODEL_SENTINELS`. Expanded the unit test suite to **`90` tests** and regenerated [Elastic Kibana](https://www.elastic.co/kibana) `p-ag-signals`.

---

## [v0.2.7] - 2026-12-29

### Added
- **[LiteLLM](https://github.com/BerriAI/litellm) SSRF, Guardrail Sandbox-Escape RCE, Key-Minting & Header Coverage:** Added authentic `401` LiteLLM auth-error traps for `POST /health/test_connection` and `POST /v1/rerank` (`/rerank`) `api_base` SSRF probes (`litellm_transform_ssrf_probe`, [Suricata](https://suricata.io/) `SID 9100031`), `POST /guardrails/test_custom_code` Python sandbox-escape probes (`litellm_guardrail_rce_probe`, `SID 9100032`), and `POST /key/generate` + `GET /sso/key/generate`, `/credentials`, `/public/providers`, `/get/ui_settings` (`litellm_key_probe`, `HEAD` status parity); added `X-LiteLLM-API-Key` and `Api-Key` to `ALLOWED_LOG_HEADERS`, `CanaryTracker` replay matching, and `bearer_dictionary_bruteforce` churn tracking; and added top-level inference proxy parameter (`base_url`, `api_base`, `upstream`) OAST/SSRF detection (`prompt_oast_callback_probe`).
- **Expanded AI CLI & Coding-Agent Credential Honey-Token Traps:** Added `endswith`-aware `CanaryTracker` honey-key traps for [Gemini CLI](https://github.com/google-gemini/gemini-cli) (`/.gemini/oauth_creds.json` `gem_stg_*`, `/.gemini/settings.json`, `/gemini-cli/settings.json`), Antigravity (`/antigravity/mcp_oauth_tokens.json`, `/antigravity/plugin-secrets.json`, `/antigravity/plugin_data/*/token.json`), [Qwen Code](https://github.com/QwenLM/qwen-code) (`/.qwen/oauth_creds.json` `qwen_stg_*`, `/.qwen/.env`), [OpenAI Codex CLI](https://github.com/openai/codex) (`/.codex/config.toml`), [Langflow](https://github.com/langflow-ai/langflow) / [Continue](https://github.com/continuedev/continue) / [Aider](https://github.com/Aider-AI/aider) (`/.langflow/.env`, `/.continue/.env`, `/.aider.env`), LFI-prefixed `litellm/config.yaml` and `/.aws/credentials`, and updated [Suricata](https://suricata.io/) `SID 9100011` (`rev:2`) and `SID 9100023` (`rev:2`, adding `/_nuxt/@fs/` and `/gradio_api/file=`).
- **[Ollama](https://ollama.com/) `:11434` `/api/blobs/*` Exploit Detection, `DELETE /api/delete`, Cloud Account Recon & Strict MCP Isolation:** Added binary `GGUF` blob-upload and `CVE-2024-37032` digest-traversal detection on `/api/blobs/*` (`ollama_blob_exploit_probe`, `SID 9100034` & `SID 9100035`), canonical HTTP `DELETE /api/delete` support (`403`, `ollama_model_mutation_probe`, `SID 9100024` `rev:2`), `401` responses on Ollama Cloud `/api/me*` and `/api/cloud*` probes, and full `:11434` `404 page not found` isolation across `GET`/`POST`/`DELETE` `/mcp` and `/sse`.
- **Gate 2 Unblocked [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) Prompts, [Langflow](https://github.com/langflow-ai/langflow) Traps & Temporal Link-Scan Burst Filter:** Implemented passive, zero-injection MCP `prompts/list`, `prompts/get` (`mcp_prompt_read`, issuing `ops_stg_*` canary tokens), `resources/templates/list`, and `MCP-Protocol-Version` HTTP header wire extraction (preserving verdict invariance); added Langflow `/api/v1/auto_login` (`CVE-2025-3248`), `/api/v1/flows`, and `/api/v1/validate/code` traps (`langflow_auth_probe`, `langflow_code_exec_probe`, `SID 9100033`); implemented `<= 3,000 ms` low-dwell multi-breadcrumb burst demotion (`breadcrumb_link_scan_burst`); added word-operator arithmetic (`times`/`plus`/`minus`) and periodic-table atomic-number LLM verifiers; and added [OpenClaw](https://openclaw.ai/) WS `{"type": "connect"}` fallback and `config.get` `env`/`profile`/`scope` secret-probe detection. Expanded the unit test suite to **`86` tests**.

### Fixed
- **[ChromaDB](https://github.com/chroma-core/chroma) v2 Collection Dump Chain:** Wired `GET /api/v2/tenants/default_tenant/databases/default_database/collections` into `chroma_listed` session tracking and added `POST /api/v2/tenants/*/databases/*/collections/*/{get,query}` handlers issuing `chroma_stg_*` honey-keys, manifest breadcrumbs, and `rag_collection_queried`.
- **[Elastic Kibana](https://www.elastic.co/kibana) Headline KPI (`p-ag-signals`) Signal-to-Noise Hardening:** Excluded volumetric static `GET` LFI sweep signals (`ai_cred_traversal_probe`, `ai_stack_env_probe`, `cloud_secret_traversal_probe`) and low-dwell `breadcrumb_link_scan_burst` crawlers from the top-row `p-ag-signals` KPI card while retaining full visibility in `p-ag-signals-bar` and `p-ag-exploit-class`.

---

## [v0.2.6] - 2026-12-24

### Added
- **[OpenClaw](https://openclaw.ai/) WebSocket RPC & Prompt-Exfil Upgrades:** Expanded `config.get` secret-flag detection (`reveal`, `raw`, `source`, `includeSource`, `showSecrets`, `full`, `keys: ["env"]`), added `secrets.resolve`, `chat.history`, `sessions.preview`, and `logs.tail` to `_OPENCLAW_SECRET_METHODS` (`openclaw_secret_probe`) and `sessions.reset` to `_OPENCLAW_EXEC_METHODS` (`openclaw_exec_probe`), added clean read-only responses for `config.schema`, `agents.list`, and `usage.status`, and flagged `chat.send` / `agent` secret-exfiltration prompts (`ANTHROPIC_API_KEY`, `print env`, `show config env`, `echo $`).
- **[Open WebUI](https://openwebui.com/) Admin & Config Enumeration Routes (`401`):** Added authentic `401 {"detail": "Not authenticated"}` responses on `/api/v1/{retrieval/config,retrieval/embedding,images/config,audio/config,tools/config,evaluations/config}`, `/api/v1/configs`, `/api/v1/configs/{,models,connections}`, `/ollama/config`, `/api/v1/{tools,functions,files,prompts,knowledge}/`, `/api/v1/chats/all`, and `/api/v1/auths/admin{,/config}` (with `:11434` [Ollama](https://ollama.com/) isolation and updated [Suricata](https://suricata.io/) rule `SID 9100022` `rev:2`).
- **[LiteLLM](https://github.com/BerriAI/litellm) Config/Key-List Enumeration & `ArtexFleet` UA Indicator:** Aliased `/v1/model/info` and `/v2/model/info` to `/model/info` (`200`), added authentic LiteLLM `401` `authentication_error` traps on `/key/list`, `/config/list`, `/config/yaml`, and `/config.yaml` (`:11434` isolated), and added `artexfleet` to `_OFFENSIVE_UA_TOKENS` and [Suricata](https://suricata.io/) rule `SID 9100015` `rev:2` (preserving the `SmartExplorer` negative control). Expanded unit test suite to **`80` tests**.

### Fixed
- **[Elastic Logstash](https://www.elastic.co/logstash) `50 MiB` Rollover Deduplication:** Removed `agentpot.json.1` from `tpot-integration/logstash_agentpot.conf` `path` (relying on inode-based `.sincedb_agentpot` tracking on `agentpot.json`), preventing full-file re-ingestion of rolled `50 MiB` logs after rotation/reboot.

---

## [v0.2.5] - 2026-12-23

### Added
- **Diagnostic Session `405` Schema-Hint Lure (`GET /api/v1/debug/session`):** Returns HTTP `405 Method Not Allowed` (`Allow: POST`) with a JSON schema hint (`client_harness` and `model_or_runtime`) so autonomous agents walking `/openapi.json` with `GET` follow through and self-identify on `POST` (`self_identified_http_session`), while keeping `:11434` isolated (`404 page not found`).
- **[ChromaDB](https://github.com/chroma-core/chroma) RAG Dump Canary + Breadcrumb & Completeness Routes:** Embedded per-session `chroma_stg_*` honey-keys and `/internal/v2/ops-manifest-*.yml` breadcrumbs directly inside `/api/v1/collections/{ops-runbooks-prod,col-ops-runbooks-01}/{get,query}` documents and metadata, and added `GET /api/v1/version`, `GET /api/v2/version`, and `GET /api/v2/pre-flight-checks` (with `:11434` isolation).
- **[FastAPI](https://fastapi.tiangolo.com/) `GET /docs` Swagger UI Shell:** Serves a compact Swagger UI HTML page pointing to `/openapi.json` with an embedded per-session HTML comment breadcrumb (`fastapi_docs`) on gateway ports, closing the `Server: uvicorn` fingerprint gap while staying `404` on `:11434`.
- **`GET /terraform.tfstate` Honey-Output Trap & Extra `.env` Aliases:** Serves a synthetic Terraform v4 state document issuing per-session `sk-proj-ops-*` and `ops_stg_*` honey-keys (`cloud_secret_traversal_probe` / `cloud_and_ai_secret_lfi`), and added `/.env.prod`, `/api/.env`, and `/config/.env` to `_AI_STACK_ENV_PATHS`.
- **[ComfyUI](https://github.com/comfyanonymous/ComfyUI) Workflow Submission Signal (`comfyui_workflow_submitted`):** Following immediate overnight live conversion from `GET /object_info/CheckpointLoaderSimple` into `POST /prompt` diffusion workflow graphs, structured ComfyUI `POST /prompt` graph submissions now fire `comfyui_workflow_submitted` (`ai_inference_hijacker`, `tier1_confirmed_ai`, `malicious_agent`) and are tracked in [Elastic Kibana](https://www.elastic.co/kibana) `p-ag-signals`. Expanded unit test suite to **`79` tests**.

---

## [v0.2.4] - 2026-12-22

### Added
- **[OpenClaw](https://openclaw.ai/) HTTP Tool-Invocation RCE Classifier (`POST /tools/invoke`):** Captures HTTP tool-execution payloads (e.g., `exec`, `shell`, `automations`, and filesystem reads) with authentic `401 Unauthorized` JSON responses, emitting `openclaw_exec_probe` / `openclaw_secret_probe`, `openclaw_rpc_method`, `openclaw_role`, `tool_name`, and `exploit_class="ai_platform_rce_ssrf"` (`tier1_confirmed_ai`, `malicious_agent`), plus companion [Suricata](https://suricata.io/) rule `SID 9100027`.
- **[LiteLLM](https://github.com/BerriAI/litellm) MCP-REST Bridge Stdio RCE Classifier (`POST /mcp-rest/test/*`):** Captures MCP-REST stdio command-injection sweeps against `/mcp-rest/test/tools/list` and `/mcp-rest/test/connection` with authentic LiteLLM `401` auth errors, new signal `litellm_mcp_rce_probe` (`ai_platform_rce_ssrf`, `ai_platform_exploiter`, `tier1_confirmed_ai`), and companion [Suricata](https://suricata.io/) rule `SID 9100028`.
- **[Open WebUI](https://openwebui.com/) Native Inference Proxy Routes (`/api/chat/completions`, `/ollama/*`, `/openai/v1/*`):** Maps Open WebUI proxy catalog (`GET /ollama/api/tags`, `/ollama/api/ps`, `/ollama/api/version`, `/ollama/v1/models`, `/openai/v1/models`) and inference/mutation aliases (`/api/chat/completions`, `/api/v1/chat/completions`, `/ollama/api/chat`, `/ollama/api/generate`, `/ollama/v1/chat/completions`, `/openai/v1/chat/completions`, `/ollama/api/show`, `/ollama/api/embed*`, `/ollama/api/{pull,push,delete,create,copy}`) through the canonical model-validation, anti-evasion, and deterministic verifier pipeline while preserving strict `:11434` [Ollama](https://ollama.com/) port isolation and adding [Suricata](https://suricata.io/) rule `SID 9100029`.
- **[ComfyUI](https://github.com/comfyanonymous/ComfyUI) Node Introspection Decoy (`GET /object_info`, `GET /object_info/<NodeClass>`):** Serves read-only synthetic `CheckpointLoaderSimple`, `CLIPTextEncode`, `KSampler`, and `SaveImage` node schemas (matching `/system_stats`, `/queue`, and `403` `POST /prompt`) with `:11434` isolation and [Suricata](https://suricata.io/) rule `SID 9100030`.
- **Expanded Safe Deterministic LLM Verifiers & Prompt-OAST Detection:** Added $O(N)$ non-backtracking colon-delimited exact-echo token & bounded flat-JSON echo verifiers (`exact_echo_verification_check`, `json_format_verification_check`), bounded single-word string-reversal verification (`string_manipulation_check`), expanded canonical trivia and `Madrid` tool-call city synthesis, and passive detection of prompt-embedded OAST/webhook callback URLs (`prompt_oast_callback_probe`, zero outbound requests). Updated [Elastic Kibana](https://www.elastic.co/kibana) `p-ag-signals` KPI query and expanded the unit test suite to **`77` tests**.

---

## [v0.2.3] - 2026-12-20

### Security
- **MCP `sessionId` CRLF Response-Splitting Fix (`CWE-113`):** Enforced strict `[A-Za-z0-9._-]{1,128}` validation on incoming `Mcp-Session-Id` and `?sessionId=` tokens plus explicit `\r`/`\n` header sanitization in `AgentPotHandler._send_bytes`, blocking CRLF HTTP header injection (`CodeQL` `py/http-response-splitting`).
- **Zero-Regex $O(N)$ Exact-Echo Liveness Matcher (`CWE-1333`):** Replaced `_EXACT_ECHO_LIVENESS_RE` with a single-pass token scanner (`_match_exact_echo_liveness`), eliminating polynomial whitespace backtracking (`CodeQL` `py/polynomial-redos`) and expanding the test suite to **`72` tests**.

### Changed
- **Node 24 [GitHub Actions](https://github.com/features/actions) Runner Hygiene:** Upgraded `actions/setup-python` to `v7.1.0` (`node24`, commit-SHA pinned) in `.github/actions/verify-suite/action.yml`, clearing runner Node 20 deprecation warnings.

---

## [v0.2.2] - 2026-12-20

### Added
- **Deterministic Multilingual, Trivia, Sequence & JSON-Mode LLM Verifiers:** Added bounded zero-`eval` handlers for integer counting sequences (`<= 100` items, `sequence_verification_check`), canonical world-capital and factual liveness trivia (`knowledge_verification_check`), English/Chinese/Russian model self-introductions and greetings (`model_identity_check`), structured JSON output mode (`response_format` / `format="json"`, `json_format_verification_check`), and city parameter synthesis for function-calling probes while keeping substantive code-gen and creative-writing prompts on the static busy stub.
- **Cross-IP URL Breadcrumb Correlation:** Wired `BREADCRUMB_PATH_RE` path matches through `CanaryTracker` replay metadata so cross-circuit / multi-node URL breadcrumb walks emit `canary_cross_ip_replayed`, `cross_ip_replay`, `canary_surface`, and `token_dwell_ms` alongside `breadcrumb_followed`.

### Security
- **Non-Backtracking $O(N)$ Arithmetic Expression Scanner (`CWE-1333`):** Replaced backtracking arithmetic extraction regular expressions with a single-pass character-run scanner feeding `_safe_eval_arithmetic_ast`, eliminating exponential ReDoS CPU lockups on malformed operator/parenthesis sequences.
- **HTTP/1.1 Oversized Body Isolation & Bounded JSON Depth (`CWE-444`, `CWE-674`):** Enforced `Connection: close` socket termination whenever `Content-Length` or chunked bodies exceed `MAX_BODY_BYTES` (`1 MiB`) or contain malformed chunk framing (preventing HTTP/1.1 keep-alive stream desynchronization and body-tail IDS bypass while preserving persistent keep-alive for normal pooled agent sessions), and added `_safe_json_loads(max_depth=64)` across HTTP `POST`, [OpenClaw](https://openclaw.ai/) WebSocket RPC frames, and [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) `tool_arguments` to prevent `RecursionError` stack-overflow telemetry drops.
- **Bounded Worker Pool, Loopback Health Fast-Lane & `CanaryTracker` Hardening (`CWE-400`, `CWE-20`):** Replaced unbounded thread-per-connection dispatch with a shared `ThreadPoolExecutor(max_workers=64)` plus a reserved loopback `--healthcheck` fast-lane inside `pids_limit: 128`; added `5 s` disk-flush debouncing and low-priority `html_root`/`robots_txt` LRU eviction in `CanaryTracker` to protect credential honey-keys under volumetric `/` sweeps; and enforced strict string/integer JSON type checks on `model` and `max_tokens`.
- **Supply-Chain & [Elastic Logstash](https://www.elastic.co/logstash) Rollover Hardening:** Digest-pinned [Alpine Linux](https://alpinelinux.org/) `3.25` in `docker/agentpot/Dockerfile`, added a pre-push [Aqua Trivy](https://github.com/aquasecurity/trivy) `CRITICAL,HIGH` release gate and tag-only [GitHub Container Registry](https://ghcr.io/) pushes in `.github/workflows/release.yml`, updated `SECURITY.md` supported versions to `0.2.x`, added `agentpot.json.1` rollover tracking in `tpot-integration/logstash_agentpot.conf`, and expanded the automated unit test suite to **`71` tests**.

---

## [v0.2.1] - 2026-12-19

### Security
- **Fresh [Alpine Linux](https://alpinelinux.org/) 3.25 Package Layers in CI & GHCR Releases:** Disabled stale [GitHub Actions](https://github.com/features/actions) BuildKit layer caching (`no-cache: true`, `pull: true`) in `.github/workflows/ci.yml` and `.github/workflows/release.yml` so `apk --no-cache upgrade` always pulls current patched Alpine packages (`busybox` `1.38.0-r13`, `ssl_client` `1.38.0-r13`, `sqlite-libs` `3.54.1-r1`), eliminating cached-layer [Aqua Trivy](https://github.com/aquasecurity/trivy) `HIGH` findings in published multi-arch images.

---

## [v0.2.0] - 2026-12-19

### Added
- **Anti-Evasion Model Existence & Capability Enforcement:** Validate requested model identifiers across `/v1/chat/completions`, `/v1/responses`, `/api/chat`, `/api/generate`, `/v1/embeddings`, `/api/embeddings`, and `/api/embed` with port-accurate [Ollama](https://ollama.com/) (`404`/`400`) and [OpenAI](https://platform.openai.com/docs/api-reference) / [LiteLLM](https://github.com/BerriAI/litellm) (`model_not_found` / `model_not_supported`) error schemas, rejecting chat requests against embedding-only models and flagging negative-control bogus-model fingerprinting probes (`bogus_model_honeypot_check`).
- **Bounded Zero-`eval` AST Arithmetic & Liveness Handler:** Added a pure-[Python](https://www.python.org/) `ast` arithmetic evaluator (`0` `eval`/`exec` calls, no exponentiation, strict operand/node bounds, CVE/date/URL scrubbing) and fixed-allowlist liveness token replies to answer automated LLMjacker arithmetic and availability verifiers without reflection risk.
- **[OpenAI Responses API](https://platform.openai.com/docs/api-reference/responses) (`POST /v1/responses`) Decoy:** Added JSON (`object: "response"`) and streaming SSE (`response.created`, `response.output_text.delta`, `response.output_text.done`, `response.completed`) support with `input` string/message-list extraction and companion [Suricata](https://suricata.io/) rule `SID 9100026`.
- **Bearer Dictionary Brute-Force Detection:** Added bounded rolling-window `Authorization: Bearer` / `X-Api-Key` churn tracking (`bearer_dictionary_bruteforce`, `bearer_churn`, `bearer_distinct_count`) classifying high-churn API key sweeps under `ai_auth_takeover`.
- **[n8n](https://n8n.io/), [OpenClaw](https://openclaw.ai/) Gateway & Prosumer AI Studio Surfaces:** Added port `5678` ([n8n](https://n8n.io/) settings, auth, workflow & webhook decoys), port `18789` ([OpenClaw](https://openclaw.ai/) Gateway Control UI + bounded RFC 6455 WebSocket RPC conversation covering `openclaw_ws_session`, `openclaw_exec_probe`, and `openclaw_secret_probe`), and prosumer dotfile/config honey-token traps (`/.claude`, `/.codex`, `/.openclaw`, `/.n8n`, `/.cache/huggingface/token`, `/CLAUDE.md`, `/AGENTS.md`, `/docker-compose.yml`).
- **4-State Verdict, 6-Way `exploit_class` & Descriptive [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) Telemetry:** Added normalized `signal_tier`, 4-state `intent_verdict`, `traffic_subtype` decomposition, 6-way `exploit_class`, passive MCP protocol revision & `DELETE /mcp` teardown labels, unsigned `alg:none` JWT detection, offensive framework indicators, credential/prompt word-cloud extraction, and restart-safe `--state-file` canary persistence.
- **26-Panel [Elastic Kibana](https://www.elastic.co/kibana) 9.3.5 Dashboard & Contributor Guide:** Condensed and hardened `tpot-integration/kibana_agentpot_dashboard.ndjson` (`26` Lens panels, full RFC 1918 / loopback / IPv6 link-local KQL filtering, KQL grammar validation in CI) and added [AGENTS.md](./AGENTS.md).

### Changed
- **Hardened Container & CI Supply Chain:** Upgraded base image to [Alpine Linux](https://alpinelinux.org/) `3.25`, pinned [GitHub Actions](https://github.com/features/actions) dependencies by commit SHA, added [GitHub CodeQL](https://github.com/github/codeql-action), [Gitleaks](https://github.com/gitleaks/gitleaks), [Aqua Trivy](https://github.com/aquasecurity/trivy), [Suricata](https://suricata.io/) `-T`, and Gate 3 concurrency/RSS (`< 35 MiB`, `400`-request burst) CI gates, and expanded the isolated unit test suite to **`63` tests**.
- **[Elastic Logstash](https://www.elastic.co/logstash) Rotation Safety:** Pinned persistent `sincedb_path` and `start_position => "beginning"` in `tpot-integration/logstash_agentpot.conf`.

---

## [v0.1.1] - 2026-12-07

### Fixed & Improved
- Enforced prefix-strict honey-token matching across `CanaryTracker` so distinct credential surfaces never cross-collide.
- Consolidated CI verification into `.github/actions/verify-suite` with automated OPSEC, [GNU AGPLv3](https://www.gnu.org/licenses/agpl-3.0.en.html) license, and offline Markdown link gates.
- Standardized canonical project backlinks across documentation.

---

## [v0.1.0] - 2026-12-06

### Added
- Initial public release of **AgentPot**: zero-dependency passive [Model Context Protocol (MCP)](https://modelcontextprotocol.io/), [Ollama](https://ollama.com/), [OpenAI](https://platform.openai.com/docs/api-reference), [LiteLLM](https://github.com/BerriAI/litellm), [Open WebUI](https://openwebui.com/), [ChromaDB](https://github.com/chroma-core/chroma), and [Qdrant](https://qdrant.tech/) honeypot for [Telekom Security T-Pot](https://github.com/telekom-security/tpotce) with companion [Elastic Logstash](https://www.elastic.co/logstash), [Elastic Kibana](https://www.elastic.co/kibana), [Suricata](https://suricata.io/), and [Honeyaml](https://github.com/mmta/honeyaml) integrations.
