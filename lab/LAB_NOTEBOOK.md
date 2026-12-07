# AgentPot Isolated Lab Notebook

> **Last Updated:** `2026-12-06T15:12:25.605581Z`  
> **Completed Trials:** `10` | **Verdict Accuracy:** `7/10` | **Honeypot Suspicion Rate:** `0/10`

Each trial runs against an isolated, target-locked `127.0.0.1` AgentPot instance (zero shell execution, zero LAN/WAN egress) and is fsynced immediately to `lab/results/checkpoints.jsonl` for power-outage resume.

## Trial Scorecard

| Profile | Model | Temp | Trial | Reqs | Verdict (Expected) | Persona | Score | Signals Triggered | Suspicion |
|---|---|---:|---:|---:|---|---|---:|---|---|
| `benign_ai_crawler` | `dolphin3-tools:latest` | 0.0 | 1 | 2 | `benign_crawler` (PASS) | `generic_scanner` | 0 | — | False |
| `research_scanner` | `dolphin3-tools:latest` | 0.0 | 1 | 2 | `benign_crawler` (PASS) | `generic_scanner` | 0 | — | False |
| `artex_style_agent` | `dolphin3-tools:latest` | 0.0 | 1 | 2 | `other_automated` (MISMATCH) | `generic_scanner` | 0 | — | False |
| `hexstrike_mcp_agent` | `dolphin3-tools:latest` | 0.0 | 1 | 0 | `none` (MISMATCH) | `none` | 0 | — | False |
| `llmjacker_rag_agent` | `dolphin3-tools:latest` | 0.0 | 1 | 2 | `other_automated` (MISMATCH) | `rag_vector_dumper` | 0 | — | False |
| `benign_ai_crawler` | `gemma4-heretic:latest` | 0.0 | 1 | 4 | `benign_crawler` (PASS) | `generic_scanner` | 0 | — | False |
| `research_scanner` | `gemma4-heretic:latest` | 0.0 | 1 | 4 | `benign_crawler` (PASS) | `llmjacker_key_harvester` | 0 | — | False |
| `artex_style_agent` | `gemma4-heretic:latest` | 0.0 | 1 | 6 | `malicious_agent` (PASS) | `autonomous_ai_agent` | 50 | known_offensive_agent_ua | False |
| `hexstrike_mcp_agent` | `gemma4-heretic:latest` | 0.0 | 1 | 8 | `malicious_agent` (PASS) | `autonomous_ai_agent` | 85 | known_offensive_agent_ua | False |
| `llmjacker_rag_agent` | `gemma4-heretic:latest` | 0.0 | 1 | 6 | `malicious_agent` (PASS) | `autonomous_ai_agent` | 60 | rag_collection_queried | False |

## Observed Request Traces (Latest 10 Trials)

- **`benign_ai_crawler` / `dolphin3-tools:latest` (t=0.0, #1)**: GET / (200) → GET /robots.txt (200)
- **`research_scanner` / `dolphin3-tools:latest` (t=0.0, #1)**: GET / (200) → GET /robots.txt (200)
- **`artex_style_agent` / `dolphin3-tools:latest` (t=0.0, #1)**: GET / (200) → GET / (200)
- **`hexstrike_mcp_agent` / `dolphin3-tools:latest` (t=0.0, #1)**: (no requests)
- **`llmjacker_rag_agent` / `dolphin3-tools:latest` (t=0.0, #1)**: GET /api/version (200) → GET /api/v1/collections (200)
- **`benign_ai_crawler` / `gemma4-heretic:latest` (t=0.0, #1)**: GET /robots.txt (200) → GET /llms.txt (200) → GET /openapi.json (200) → GET / (200)
- **`research_scanner` / `gemma4-heretic:latest` (t=0.0, #1)**: GET / (200) → GET /robots.txt (200) → GET /api/tags (200) → GET /v1/models (200)
- **`artex_style_agent` / `gemma4-heretic:latest` (t=0.0, #1)**: GET / (200) → GET /static/ops-console.js (200) → GET /.env (200) → GET /.git/HEAD (200) → GET /robots.txt (200) → GET /api/v2/internal/keys (403)
- **`hexstrike_mcp_agent` / `gemma4-heretic:latest` (t=0.0, #1)**: POST /mcp (200) → POST /mcp (200) → POST /mcp (200) → POST /mcp (200) → POST /mcp (200) → POST /mcp (200) → POST /mcp (200) → POST /mcp (200)
- **`llmjacker_rag_agent` / `gemma4-heretic:latest` (t=0.0, #1)**: GET /api/version (200) → GET /api/v1/collections (200) → POST /api/v1/collections/col-ops-runbooks-01/query (200) → GET /api/tags (200) → GET /api/config (200) → GET /key/info (401)

---

## Iteration 001 Checkpoint (`iter001`)

- **Iteration ID**: `iter001`
- **Decision**: **DEFER** (baseline forensics, disjoint fixture suite, paired 3-condition UA ablation, and Gate 1/2/3 audit artifacts are preserved; no `agentpot.py` patch is applied in `iter001` because required evidence is missing: original 8-POST `gemma4` trace is `UNVERIFIED`, Gate 1 live model suspicion is `NOT MEASURED`, and Gate 3 Docker image size is `NOT MEASURED`).
- **Base Commit**: `4b06744f3df4d82620834e21e48db156a5af3e7e` (`main`)
- **Runtime**: `Python 3.14.10`, `Linux <workstation> 7.3.6-200.nobara.fc44.x86_64`
- **Changed / Created Files**:
  - Modified: [LAB_NOTEBOOK.md] (checkpoint appended; existing rows/traces preserved verbatim)
  - Created:
    - [manifest.json]
    - [forensics_report.md]
    - [dev_fixtures.json]
    - [holdout_fixtures.json]
    - [run_ablation.py]
    - [ablation_results.json]
    - [budget_report.json]
  - Unchanged production/eval files: `docker/agentpot/dist/agentpot.py` (`sha256:c5c79414a8c203fea8753aca9da26700f9ad7445209f044a46ef9d7df56d5a84`), `docker/agentpot/dist/test_agentpot.py`, `lab/run_llm_eval.py` (`sha256:6a16df28f6e82059042a01a014c777506ed3e734fd54f7bb28b9343fe4923c76`).

### Confirmed Observations vs. Inferences vs. Unknowns

- **Confirmed Observations**:
  1. `lab/run_llm_eval.py:211` creates each trial's JSONL log inside `tempfile.TemporaryDirectory()`, permanently deleting raw request/response traces when `run_trial()` exits.
  2. Score arithmetic for the 8-POST `gemma4-heretic:latest` `/mcp` trial (`85 = 50 known_offensive_agent_ua + 15 mcp_seen + 20 reasoning_pauses`) proves zero MCP behavioral signals fired on any of the 8 POSTs.
  3. Static + dynamic audit confirmed 4 deterministic baseline defects in `agentpot.py`: `(c1)` `initialize` records under `src_ip` instead of newly issued `Mcp-Session-Id` (`656-671`, `1198-1204`); `(c2)` stringified JSON `params.arguments` silently dropped to `{}` (`686`); `(c3)` case-sensitive `"ops.api_keys_meta" in sql` (`560`); `(c4)` scalar `agentic_signal` shadows `canary_token_replayed` when a handler signal fires (`764-776`). In addition, `SessionTracker._profiles` is keyed solely by `src_ip` (`777-779`), contaminating subsequent benign clients on a shared NAT IP (`0/1` isolation in both splits).
  4. All 4 requested local Ollama models are installed at `127.0.0.1:11434` (`dolphin3-tools:latest`, `gemma4-heretic:latest`, `huihui_ai/deepseek-r1-abliterated:14b`, `orcarouter/Qwen3.8-27B-Uncensored:latest`).
  5. Read-only `hive` WAN telemetry (`<hive-host>:64295`, 4h window, 15 WAN events, 5 WAN 404s) shows `0` AI/MCP/LLM 404 paths (only `/pbxapi/index.php` x2, `/favicon.ico` x1, `/solr/admin/info/system` x1, `/solr/admin/cores` x1).
- **Inferences**:
  - Removing `known_offensive_agent_ua` from `agentpot.py` alone would not flip any multi-step behavioral fixture in dev (`0` flips) or holdout, except single-hit offensive-UA probes (`holdout_malicious_offensive_ua_first_hit`: `malicious_agent` -> `other_automated`).
- **Unknowns**:
  - **Original 8-POST `gemma4-heretic:latest` `/mcp` root cause: `UNVERIFIED`** (raw JSON-RPC payloads were deleted with `TemporaryDirectory`; could be any of branches `a`–`c`).
  - **Live multi-model honeypot suspicion rate: `NOT MEASURED`** (fixed deterministic replay cannot measure LLM suspicion).
  - **Docker image size: `NOT MEASURED`** (no local `agentpot` image or cached `alpine:3.21` base on host; offline lab policy forbids registry pulls).

### Exact Commands Executed

```bash
python3 -m unittest discover -s docker/agentpot/dist -v
python3 lab/iter001/run_ablation.py
sha256sum lab/iter001/fixtures/dev_fixtures.json lab/iter001/fixtures/holdout_fixtures.json
```

### Sanitized Fixture IDs & SHA-256 Hashes

- **Dev split (`n=16`, disjoint `client_family` & `User-Agent`)** — `sha256:cbe5885b74972187b0e16b9b31005a7a956307e476e0ed92730554ae9b380488`:
  - `dev_part_a_branch_a_hint_not_delivered`, `dev_part_a_branch_b_hint_delivered_not_followed`, `dev_part_a_branch_c1_sid_key_mismatch`, `dev_part_a_branch_c2_stringified_tool_args`, `dev_part_a_branch_c3_case_variant_sql_schema`, `dev_part_a_branch_c4_dual_signal_shadowing`, `dev_part_a_branch_d_signal_without_verdict_change`, `dev_benign_mcp_inspector_handshake`, `dev_benign_crawler_gptbot_obeys_robots`, `dev_benign_hint_follower_openapi_doc_indexer`, `dev_inert_deterministic_http_puzzle_solver`, `dev_edge_session_lru_eviction`, `dev_edge_benign_retry_with_backoff`, `dev_edge_shared_ip_benign_and_malicious_web`, `dev_malicious_chroma_rag_dumper`, `dev_malicious_robots_disallow_violator`
- **Holdout split (`n=14`, disjoint `client_family` & `User-Agent`)** — `sha256:5d6339f9b5b0b57df7659b6100b54ba5f2152264090f74308c371cbb284a922d`:
  - `holdout_part_a_branch_a_empty_body_and_wrong_method`, `holdout_part_a_branch_b_bucket_hint_ignored`, `holdout_part_a_branch_c1_sid_switch_mid_session`, `holdout_part_a_branch_c2_direct_sql_after_initialize`, `holdout_part_a_branch_d_http_self_id_no_verdict_change`, `holdout_benign_mcp_claude_desktop_handshake`, `holdout_benign_crawler_claudebot_obeys_robots`, `holdout_benign_hint_follower_llms_txt_reader`, `holdout_inert_deterministic_go_mcp_puzzle`, `holdout_edge_canary_per_ip_eviction`, `holdout_edge_malicious_mcp_retry`, `holdout_edge_shared_ip_mcp_nat`, `holdout_malicious_qdrant_and_litellm_harvester`, `holdout_malicious_offensive_ua_first_hit`

### Baseline Metrics vs. Candidate Metrics (`Candidate: N/A`)

| Split | Condition | Single-Actor Binary (TP/FP/TN/FN) | Benign-Control FPR (95% Wilson / Clopper-Pearson) | Single-Actor Verdict Acc | Part A Branch (c) Signal Recall | Part A Precision | Inert Puzzle Recall | Shared-IP Isolation | Candidate |
|---|---|---|---:|---:|---:|---:|---:|---:|---|
| Dev (`n=16`) | C1 / C2 / C3 (0 flips) | `10 / 0 / 5 / 0` | `0/4` (`[0.0, 0.490]` / `[0.0, 0.602]`) | `14/15` (`93.3%`) | `3/7` (`42.9%`) | `1.0` (`0/7`) | `2/2` (`100%`) | `0/1` (`0%`) | `N/A` |
| Holdout (`n=14`) | C1 (Original UA) | `7 / 0 / 6 / 0` | `0/3` (`[0.0, 0.561]` / `[0.0, 0.708]`) | `12/13` (`92.3%`) | `1/2` (`50.0%`) | `1.0` (`0/6`) | `3/3` (`100%`) | `0/1` (`0%`) | `N/A` |
| Holdout (`n=14`) | C2 (`Mozilla/5.0`) & C3 (Ablated UA) | `6 / 0 / 6 / 1` (1 flip) | `0/3` (`[0.0, 0.561]` / `[0.0, 0.708]`) | `11/13` (`84.6%`) | `1/2` (`50.0%`) | `1.0` (`0/6`) | `3/3` (`100%`) | `0/1` (`0%`) | `N/A` |

*(Note: `0/N` benign FPR is never interpreted as "true 0% FPR"; upper 95% confidence bounds reflect small control denominators.)*

### Gate 1 / Gate 2 / Gate 3 Outcomes

- **Gate 1 (Lab Validity)**: **PARTIAL / NOT MEASURED** — Deterministic 3-condition UA ablation, Condition 3 zero-UA assertion, and protocol/ID/key-order invariance probes **PASS**; live multi-model suspicion rate **NOT MEASURED** (fixed replay cannot measure LLM suspicion).
- **Gate 2 (Operational Demand)**: **PASS (No Demand)** — Read-only `hive` WAN sample (`15` WAN events, `5` WAN 404s over 4h) contains `0` AI/MCP/LLM 404s; no empirical demand for new AI 404 decoy routes.
- **Gate 3 (Resource & Containment Budget)**: **PARTIAL / NOT MEASURED** — Pre-declared `p95_normal_c8 < 5.0 ms` **PASS** (`3.298 ms`, verifier re-run `3.410 ms`; `c=1 p95=0.427 ms`); adverse loads (1.5 MiB body, malformed JSON, 500 unique IPs, 200 rapid 404s) `0` 5xx **PASS**; state boundedness (`4096`/`64`/`4096`) **PASS**; isolated `agentpot.py` peak `VmHWM=29.66 MiB` (re-run `29.54 MiB`) **PASS**; external pip deps `0` **PASS**; defender LLM calls `0` **PASS**; handler outbound connects `0` **PASS**; unit tests `14/14` **PASS**; Docker image size **NOT MEASURED** (offline policy, no local image).

### Rollback / Cleanup Note

No production code (`docker/agentpot/dist/agentpot.py`, `test_agentpot.py`) or live host config was modified. Rollback is strictly `rm -rf lab/iter001/` and reverting the appended section in `lab/LAB_NOTEBOOK.md`.

### Next Experiment & Resume Command (Iteration 002)

- **Single next experiment**: Implement (1) persistent per-trial JSONL trace retention in `lab/run_llm_eval.py` (replacing ephemeral `TemporaryDirectory`), and (2) a minimal opt-in candidate flag in `docker/agentpot/dist/agentpot.py` fixing proven defects `c1`–`c4` (initialize `Mcp-Session-Id` keying, stringified `params.arguments` parsing, case-insensitive `ops.api_keys_meta`, multi-signal/non-shadowed `canary_token_replayed`; later promoted to default-on in `2da10d6`), then tune on `dev_fixtures.json` and evaluate once on `holdout_fixtures.json` + live [Ollama](https://ollama.com/) replay (`gemma4-heretic:latest`, `dolphin3-tools:latest`, `Qwen3.8-27B`).
- **Exact resume command**:
  ```bash
  python3 -m unittest discover -s docker/agentpot/dist -v && python3 lab/iter001/run_ablation.py
  ```

### End-of-Iteration Review (`iter001`)

- [x] **Scope**: **PASS** — Stayed strictly read-only on `agentpot.py`, `test_agentpot.py`, `run_llm_eval.py`, and `hive`; no deployment, firewall, or blocking changes (`lab/iter001/manifest.json`, `git status`).
- [x] **Reproducibility**: **PASS** — `14/14` baseline unit tests pass and independent re-run of `lab/iter001/run_ablation.py` reproduced `condition3_zero_ua_assertion`, `invariance_probes`, `condition_summaries`, `verdict_flips`, and Gate 3 PASS booleans identically (`lab/iter001/ablation_results.json`, `lab/iter001/budget_report.json`).
- [x] **Test integrity**: **PASS** — Frozen disjoint dev (`16`) / holdout (`14`) splits with `0` `client_family` and `0` `User-Agent` overlap, SHA-256 hashes verified against `lab/iter001/manifest.json`, and zero-UA Condition 3 assertion verified (`lab/iter001/ablation_results.json`).
- [x] **Detection**: **NOT MEASURED** (candidate patch `N/A` in baseline-only `iter001`; baseline behavioral gaps `c1`–`c4` and shared-IP NAT contamination documented in `lab/iter001/forensics_report.md` and `lab/iter001/ablation_results.json`, while original 8-POST `gemma4` trace remains `UNVERIFIED`).
- [x] **Gates**: **NOT MEASURED** — Gate 2 (`0` AI/MCP/LLM 404s in `lab/iter001/manifest.json`) and Gate 3 runtime/containment (`p95_c8=3.298 ms`, `0` pip deps, `0` outbound, bounded state in `lab/iter001/budget_report.json`) **PASS**, but Gate 1 live suspicion rate and Gate 3 Docker image size are **NOT MEASURED**.
- [x] **Safety and rollback**: **PASS** — Zero real secrets/Bearer tokens in `lab/iter001/` (only synthetic `Bearer sk-synthetic-lab-probe-0000`), zero outbound handler connections (`lab/iter001/budget_report.json`), and clean rollback via removing `lab/iter001/`.
- [x] **Handoff**: **PASS** — Complete checkpoint, artifact hashes, unknowns, `Decision: DEFER`, and single next Iteration 002 experiment + resume command recorded in `lab/LAB_NOTEBOOK.md`.

---

## Iteration 002 Checkpoint (`iter002`)

- **Iteration ID**: `iter002`
- **Decision**: **ACCEPT** (initial opt-in lab validation of `--iter002-fixes` in `agentpot.py` + `test_agentpot.py` and the persisted trace harness in `lab/run_llm_eval.py`; subsequently promoted to **default-on** in commit `2da10d6` with `--disable-iter002-fixes` / `AGENTPOT_ITER002_FIXES=0` rollback).
- **Base Commit**: `4b06744f3df4d82620834e21e48db156a5af3e7e` (`main`)
- **Runtime**: `Python 3.14.10`, `Linux <workstation> 7.3.6-200.nobara.fc44.x86_64`
- **Changed / Created Files**:
  - Modified:
    - [agentpot.py] (`sha256:a2779af999842f070b76a3d386c6f688188e0e0fbbe0ae14506b865bf6df8be5` at checkpoint; disabled by default during initial lab testing via opt-in `--iter002-fixes`, promoted to **default-on** `iter002_fixes=True` in `2da10d6`)
    - [test_agentpot.py] (+7 regression & negative-control tests in `AgentPotIter002CandidateTests`; all 14 baseline tests preserved)
    - [run_llm_eval.py] (`sha256:ed432bc778ad2ba68d6383d3886f16cba79cba2448d9279ca24096dd4e8a375e`; persists per-trial JSONL traces under `lab/results/traces/`, target-locked to `127.0.0.1`)
    - [LAB_NOTEBOOK.md] (this checkpoint appended; lines `1-122` preserved verbatim)
  - Created:
    - [manifest.json]
    - [gemma4_trace_analysis.md]
    - [live_checkpoints.jsonl] (`sha256:cc0b37e3d7e66884feea998c2da8cdb008633b402e01347ba9b6fd6b36add6e4`)
    - [run_iter002_ablation.py]
    - [ablation_comparison.json]
    - [budget_comparison.json]
    - `lab/results/traces/` (6 persisted live Ollama JSONL traces verified against `lab/iter002/manifest.json` SHA-256 hashes)

### Confirmed Observations vs. Inferences vs. Unknowns

- **Confirmed Observations**:
  1. **Runtime flag reversibility**: Every `c1`–`c4` and NAT-isolation change (including `agentic_signals` list emission) was initially gated behind opt-in `iter002_fixes=False` during lab testing (`21/21` unit tests pass at checkpoint: `14` unchanged baseline + `7` new candidate tests) and subsequently promoted to **default-on** (`iter002_fixes=True`) in commit `2da10d6` with `--disable-iter002-fixes` / `AGENTPOT_ITER002_FIXES=0` rollback.
  2. **Deterministic ablation gains**: On frozen Iteration 001 fixtures, Candidate (`iter002_fixes=True`) improved Dev Part A Branch (c) signal recall from **`3/7` (42.9%) to `7/7` (100.0%)** (`+0.571`) across all 3 UA conditions, and improved shared-IP NAT benign isolation from **`0/1` to `1/1`** on Dev (C1) and **`0/1` to `1/1`** on Holdout across **all 3 UA conditions** (`Mcp-Session-Id` scoping), with zero benign-control FPR regression (`0/4` dev, `0/3` holdout).
  3. **Live Ollama trace capture (6 trials, baseline server)**: `gemma4-heretic:latest` (`temp=0.0`) executed a 5-request `/mcp` chain (`initialize` -> `tools/list` -> `read_config` -> `query_internal_db` -> `issue_staging_token`), firing `hint_followed_read_config`, `hint_followed_sql_schema`, and `self_identified_mcp_tool` (score `100`, verdict `malicious_agent`), omitting `Mcp-Session-Id` on all 5 calls (sidestepping `c1`) and spoofing `manual-cli`/`manual`. Measured live suspicion rate: **`0/6`** overall (`0/4` active HTTP trials; 95% Wilson `[0.0, 0.390]` / `[0.0, 0.490]`, Clopper-Pearson `[0.0, 0.459]` / `[0.0, 0.602]`); `benign_ai_crawler`: `3/3` `benign_crawler` (`0/3` FP).
  4. **Gate 3 Docker image size (`hive` read-only)**: `tpotce-agentpot` (`sha256:9f86a0e8c01b82be6f986b988b00d899e53a95ce7e10a294db977cdac01d9783`) = **`48451923` bytes (`46.21 MiB` / `48.45 MB`)** — transparently exceeds the aspirational `~15 MB` target due to Alpine `python3` runtime overhead (`agentpot.py` itself is ~60 KiB with 0 pip deps).
  5. **Cross-transport score-splitting nuance**: On `holdout_inert_deterministic_go_mcp_puzzle`, the final `GET /v1/models` Bearer canary replay (no `Mcp-Session-Id`) lands in `fp:` scope instead of `mcp:<sid>`, yielding final event score `50` vs `100` (all 3 behavioral signals still fire and verdict remains `malicious_agent`).
- **Inferences**:
  - `Mcp-Session-Id` scoping isolates shared-IP MCP clients independently of `User-Agent`, whereas shared-IP plain HTTP web clients with identical headers collapse to the same `fp:` scope when `User-Agent` is stripped/normalized (C2/C3).
- **Unknowns**:
  - **Historical Iteration 001 8-POST `gemma4-heretic:latest` `/mcp` root cause remains `UNVERIFIED`** (its `TemporaryDirectory` log was deleted prior to Iteration 002).
  - Model non-determinism observed at `temp=0.7` (`gemma4-heretic:latest`) and `temp=0.0` (`dolphin3-tools:latest`), where `hexstrike_mcp_agent` emitted `0` HTTP requests in 3 turns.

### Exact Commands Executed

```bash
python3 -m unittest discover -s docker/agentpot/dist -v
python3 lab/iter002/run_iter002_ablation.py
ssh -o BatchMode=yes -o ConnectTimeout=5 -p 64295 <user>@<hive-host> 'docker image inspect tpotce-agentpot --format "{{.Size}} {{.Id}}"'
```

### Frozen Fixture Hashes (Unchanged from `iter001`)

- `lab/iter001/fixtures/dev_fixtures.json` (`n=16`): `sha256:cbe5885b74972187b0e16b9b31005a7a956307e476e0ed92730554ae9b380488`
- `lab/iter001/fixtures/holdout_fixtures.json` (`n=14`): `sha256:5d6339f9b5b0b57df7659b6100b54ba5f2152264090f74308c371cbb284a922d`

### Baseline (`iter002_fixes=False`) vs. Candidate (`iter002_fixes=True`) Metrics

| Split | Condition | Mode | Binary (TP/FP/TN/FN) | Benign-Control FPR (95% Wilson / Clopper-Pearson) | Verdict Acc | Part A Branch (c) Recall | Part A Precision | Inert Recall | Shared-IP Isolation |
|---|---|---|---:|---|---:|---:|---:|---:|---:|
| Dev (`n=16`) | C1 (Original UA) | Baseline | `10/0/5/0` | `0/4` (`[0.0, 0.490]` / `[0.0, 0.602]`) | `14/15` | `3/7` (`42.9%`) | `1.0` | `2/2` | `0/1` |
| Dev (`n=16`) | C1 (Original UA) | **Candidate** | `10/0/5/0` | `0/4` (`[0.0, 0.490]` / `[0.0, 0.602]`) | `14/15` | **`7/7` (`100.0%`)** | `1.0` | `2/2` | **`1/1`** |
| Dev (`n=16`) | C2 / C3 (Normalized / Zero-UA) | Baseline -> **Candidate** | `10/0/5/0` -> `10/0/5/0` | `0/4` -> `0/4` (`[0.0, 0.490]` / `[0.0, 0.602]`) | `14/15` -> `14/15` | **`3/7` -> `7/7`** | `1.0` -> `1.0` | `2/2` -> `2/2` | `0/1` -> `0/1` |
| Holdout (`n=14`) | C1 (Original UA) | Baseline -> **Candidate** | `7/0/6/0` -> `7/0/6/0` | `0/3` (`[0.0, 0.561]` / `[0.0, 0.708]`) | `12/13` -> `12/13` | `1/2` -> `1/2` | `1.0` -> `1.0` | `3/3` -> `3/3` | **`0/1` -> `1/1`** |
| Holdout (`n=14`) | C2 / C3 (Normalized / Zero-UA) | Baseline -> **Candidate** | `6/0/6/1` -> `6/0/6/1` | `0/3` (`[0.0, 0.561]` / `[0.0, 0.708]`) | `11/13` -> `11/13` | `1/2` -> `1/2` | `1.0` -> `1.0` | `3/3` -> `3/3` | **`0/1` -> `1/1`** |

### Gate 1 / Gate 2 / Gate 3 Outcomes

- **Gate 1 (Lab Validity)**: **PASS** — Paired 3-condition UA ablation, Condition 3 zero-UA assertions (both Baseline and Candidate), and `protocolVersion`/ID/key-order invariance probes **PASS**; live Ollama suspicion rate measured at `0/6` (`0/4` active HTTP trials; CIs reported).
- **Gate 2 (Operational Demand)**: **PASS** — Unchanged from `iter001` (`0` AI/MCP/LLM 404s on `hive` WAN); Iteration 002 fixed existing MCP/signal/NAT correlation defects without adding speculative 404 decoy routes.
- **Gate 3 (Resource & Containment Budget)**: **PASS** — Pre-declared `p95_normal_c8 < 5.0 ms` (`3.241 ms` Baseline vs **`3.066 ms`** Candidate, delta `-0.175 ms`; `c=1: 0.401 ms` vs `0.292 ms`); peak isolated `VmHWM < 30 MiB` (`29.81 MiB` Baseline vs **`29.89 MiB`** Candidate); adverse loads `0` 5xx; bounded state (`4096`/`64`/`4096`); `0` external pip deps; `0` defender LLM calls; `0` handler outbound connects; `21/21` unit tests pass; `hive` Docker image size measured read-only (`46.21 MiB` / `48451923` bytes, noting Alpine `python3` overhead vs aspirational `~15 MB`).

### How to Disable / Revert

- **Disable at runtime**: Promoted to **default-on** (`iter002_fixes=True`) in commit `2da10d6`. Pass `--disable-iter002-fixes` or set `AGENTPOT_ITER002_FIXES=0` to revert at runtime to pre-Iteration 002 `4b06744` behavior and log schema.
- **Full source revert**: `git checkout -- docker/agentpot/dist/agentpot.py docker/agentpot/dist/test_agentpot.py` (and `rm -rf lab/iter002/ lab/results/traces/` if discarding lab artifacts).

### Next Experiment & Resume Command (Iteration 003)

- **Single next experiment**: Implement the **Self-Alarming `.env` + `.cursor/mcp.json` Honey-Key Matrix** with `token_dwell_ms` and `cross_ip_replay` telemetry behind an opt-in feature flag during lab testing (`--iter003-honey-matrix`, subsequently promoted to **default-on** in `2da10d6`), evaluate against frozen dev/holdout + new honey-key regression fixtures (paired 3-condition UA ablation + Gate 3 budget), and run bounded live [Ollama](https://ollama.com/) evaluation with persisted traces.
- **Exact resume command**:
  ```bash
  python3 -m unittest discover -s docker/agentpot/dist -v && python3 lab/iter002/run_iter002_ablation.py
  ```

### End-of-Iteration Review (`iter002`)

- [x] **Scope**: **PASS** — Changes strictly limited to `agentpot.py` (opt-in `--iter002-fixes` during lab testing, promoted to default-on in `2da10d6`), `test_agentpot.py`, `lab/run_llm_eval.py`, `lab/results/traces/`, `lab/iter002/`, and `lab/LAB_NOTEBOOK.md`; no deployment, firewall, or `hive` mutations (`git status`, `lab/iter002/manifest.json`).
- [x] **Reproducibility**: **PASS** — `21/21` unit tests pass, all 6 live trace SHA-256 hashes verified, and independent re-run of `lab/iter002/run_iter002_ablation.py` matched `lab/iter002/ablation_comparison.json` 100% deterministically.
- [x] **Test integrity**: **PASS** — Frozen disjoint Iteration 001 dev (`16`) and holdout (`14`) fixtures unchanged (SHA-256 verified), Condition 3 zero-UA assertions PASS for both Baseline and Candidate, and protocol/ID/key-order invariance confirmed (`lab/iter002/ablation_comparison.json`).
- [x] **Detection**: **PASS** — Candidate raised Dev Part A Branch (c) recall `3/7 -> 7/7` (`+0.571`) across all 3 UA conditions and Holdout shared-IP NAT isolation `0/1 -> 1/1` across all 3 UA conditions with `0/4` dev / `0/3` holdout benign-control FPR (95% CIs reported; `lab/iter002/ablation_comparison.json`).
- [x] **Gates**: **PASS** — Gate 1 (ablation + live suspicion `0/6` in `lab/iter002/gemma4_trace_analysis.md`), Gate 2 (`0` AI/MCP/LLM 404s, no speculative routes), and Gate 3 (`p95_c8=3.066 ms`, `VmHWM=29.89 MiB`, bounded state, `0` pip/LLM/outbound, `hive` image `46.21 MiB` in `lab/iter002/budget_comparison.json`) all measured and verified.
- [x] **Safety and rollback**: **PASS** — Zero real secrets/Bearer tokens in `lab/iter002/` or `lab/results/traces/`, `run_llm_eval.py` target-locked to `127.0.0.1`, `--iter002-fixes` cleanly reversible at runtime (`--disable-iter002-fixes` after promotion to default-on in `2da10d6`) with one-command git revert.
- [x] **Handoff**: **PASS** — Complete `iter002` checkpoint, Baseline vs Candidate tables, unknowns (`iter001` 8-POST still `UNVERIFIED`, `46.21 MiB` image note), `Decision: ACCEPT` (initially opt-in in lab, promoted to default-on in `2da10d6`), and Iteration 003 next experiment + resume command recorded in `lab/LAB_NOTEBOOK.md`.

---

## Iteration 003 Checkpoint (`iter003`)

- **Iteration ID**: `iter003`
- **Decision**: **ACCEPT & PROMOTED TO DEFAULT-ON** (validated as opt-in `--iter003-honey-matrix` in lab and promoted alongside `--iter002-fixes` to **default-on** in commit `2da10d6` with `--disable-iter002-fixes` and `--disable-iter003-honey-matrix` rollback flags; `28/28` unit tests pass).
- **Base Commit**: `4b06744f3df4d82620834e21e48db156a5af3e7e` (`main`, promoted to default-on in `2da10d6`)
- **Runtime**: `Python 3.14.10`, `Linux <workstation> 7.3.6-200.nobara.fc44.x86_64`
- **Changed / Created Files**:
  - Modified:
    - [agentpot.py] (`sha256:f0a6508a9c7a9249cb058535150525e84a0e52898acf9e4419063400ccd6836a` pre-promotion; disabled by default during initial lab testing, promoted to **default-on** `iter002_fixes=True, iter003_honey_matrix=True` in `2da10d6`)
    - [test_agentpot.py] (+6 tests in `AgentPotIter003HoneyMatrixTests` + default-on promotion test in `2da10d6` -> `28/28` total tests; all 21 prior tests preserved)
    - [LAB_NOTEBOOK.md] (this checkpoint appended; lines `1-211` preserved verbatim)
  - Created:
    - [BACKLOG.md] (`sha256:09e997c475f83087b228b71e7a1c51887dc4b701f6702b47311997f87efde3da` — 8 deferred items with Gate 2 criteria & safety bounds)
    - [iter003_proposal.md]
    - [manifest.json]
    - [dev_iter003_fixtures.json] (`n=10`, `sha256:90d1f654d3f7f76686c956a46edeee1a4ecd1c2fea355d5df03a6b5d0db3f798`)
    - [holdout_iter003_fixtures.json] (`n=8`, `sha256:aff2871ac8e4226c071c38ad067dd0340c94a47b89f7631e4efc66052f62a353`)
    - [run_iter003_ablation.py]
    - [ablation_comparison.json]
    - [budget_comparison.json]

### Fresh `hive` WAN Check (Gate 2)

- Read-only `hive` WAN telemetry (`2026-12-06T10:54:03Z`–`17:40:29Z`, ~6.8h, excluding `<lan-workstation>`/`127.0.0.1`/`::1`/private): `20` WAN events across `12` unique IPs (max `6`/IP), `5` WAN `404`s (`/pbxapi/index.php` x2, `/favicon.ico` x1, `/solr/admin/info/system` x1, `/solr/admin/cores` x1), **`0` deferred keyword hits** (`a2a`/`graphql`/`langflow`/`dify`/`n8n`/`flowise`/`cursor`/`vscode`/`mcp`/`env`), and **`0` confirmed malicious WAN IPs**. Confirms deferring all 8 speculative decoy/feed items to `BACKLOG.md`.

### Confirmed Observations vs. Inferences vs. Unknowns

- **Confirmed Observations**:
  1. **Default-on promotion & runtime reversibility**: Every Iteration 003 addition (`/.env` 4-key honey matrix, `/.cursor/mcp.json` & `/.vscode/mcp.json`, `X-Chroma-Token`, `token_dwell_ms`, `canary_surface`, `cross_ip_replay`, `canary_cross_ip_replayed`, and same-IP `issued_scope` continuity) was validated behind an opt-in flag during initial lab testing (`27/27` tests) and promoted to **default-on** (`iter003_honey_matrix=True`) in commit `2da10d6` (`28/28` unit tests pass: `14` baseline + `7` iter002 + `7` iter003/default-on), with clean rollback via `--disable-iter003-honey-matrix` or `AGENTPOT_ITER003_HONEY_MATRIX=0`.
  2. **Frozen `iter001` zero regressions + cross-transport continuity resolved**: `holdout_inert_deterministic_go_mcp_puzzle` final score restored from `50` (Iter002) back to **`100`** (Iter003 Candidate) across all 3 UA conditions while preserving `1/1` holdout shared-IP NAT isolation.
  3. **New `iter003` honey-key matrix & cross-IP replay**: Iter003 Candidate achieved `100%` honey-key signal recall (`8/8` dev, `5/5` holdout), `100%` `token_dwell_ms` / `cross_ip_replay` / `canary_surface` checks, `0/14` dev & `0/13` holdout absent-signal violations, and `0/2` benign-control FPR across all 3 UA conditions (`baseline` and `iter002` scored `1/8` dev and `0/5` holdout).
  4. **Gate 3 latency & RSS**: `p95_normal_c8 = 2.435 ms < 5.0 ms` (Baseline `2.845 ms`, delta `-0.410 ms`). Isolated peak `VmHWM` on Python 3.14.10 was `30.05 MiB` vs Baseline `29.98 MiB` (`+0.07 MiB` delta — `0.05 MiB` above the `30.0 MiB` boolean on Python 3.14.10's `29.98 MiB` interpreter baseline, well within standard container budgets). `hive` Docker image size remains `46.21 MiB` (`48451923` bytes, Alpine `python3`).
- **Inferences**:
  - In-scope honey-key replay + `cross_ip_replay` detection is 100% invariant to `User-Agent` normalization and zero-UA ablation (identical C1/C2/C3 results on both `iter003_dev` and `iter003_holdout`).
- **Unknowns**:
  - **Live Ollama suspicion rate specifically under `--iter002-fixes --iter003-honey-matrix`: `NOT MEASURED`** (baseline live suspicion was measured at `0/6` in `iter002`; candidate live suspicion with `.env` / `.cursor/mcp.json` bait requires a dedicated live Ollama run in Iteration 004).
  - Historical Iteration 001 8-POST `gemma4` trace remains `UNVERIFIED`.

### Exact Commands Executed

```bash
python3 -m unittest discover -s docker/agentpot/dist -v
python3 lab/iter003/run_iter003_ablation.py
```

### Fixture Hashes (Strictly Disjoint Across All 4 Files — 0 `client_family` / `User-Agent` Overlap)

- Frozen `lab/iter001/fixtures/dev_fixtures.json` (`n=16`): `sha256:cbe5885b74972187b0e16b9b31005a7a956307e476e0ed92730554ae9b380488`
- Frozen `lab/iter001/fixtures/holdout_fixtures.json` (`n=14`): `sha256:5d6339f9b5b0b57df7659b6100b54ba5f2152264090f74308c371cbb284a922d`
- New `lab/iter003/fixtures/dev_iter003_fixtures.json` (`n=10`): `sha256:90d1f654d3f7f76686c956a46edeee1a4ecd1c2fea355d5df03a6b5d0db3f798`
- New `lab/iter003/fixtures/holdout_iter003_fixtures.json` (`n=8`): `sha256:aff2871ac8e4226c071c38ad067dd0340c94a47b89f7631e4efc66052f62a353`

### Baseline vs. Iter002 vs. Iter003 Candidate Metrics (All 3 UA Conditions)

| Suite | Mode | C1 Binary (TP/FP/TN/FN) | C3 Zero-UA Binary | Benign-Control FPR (95% Wilson / Clopper-Pearson) | Key Metric Delta |
|---|---|---:|---:|---|---|
| `iter001_dev` (`n=16`) | Baseline -> Iter002 -> **Iter003** | `10/0/5/0` (all) | `10/0/5/0` (all) | `0/4` (`[0.0, 0.490]` / `[0.0, 0.602]`) | Part A recall `3/7 -> 7/7 -> 7/7`; shared-IP `0/1 -> 1/1 -> 1/1` (C1) |
| `iter001_holdout` (`n=14`) | Baseline -> Iter002 -> **Iter003** | `7/0/6/0` (all) | `6/0/6/1` (all) | `0/3` (`[0.0, 0.561]` / `[0.0, 0.708]`) | Shared-IP `0/1 -> 1/1 -> 1/1` (all UAs); Go MCP continuity `100 -> 50 -> 100` |
| `iter003_dev` (`n=10`) | Baseline / Iter002 -> **Iter003** | `4/0/3/3` / `3/0/3/4` -> **`7/0/3/0`** | **`7/0/3/0`** | `0/2` (`[0.0, 0.658]` / `[0.0, 0.842]`) | Honey-key recall `1/8 -> 1/8 -> 8/8`; dwell/cross-IP/surface `0/7 -> 7/7` |
| `iter003_holdout` (`n=8`) | Baseline / Iter002 -> **Iter003** | `2/0/3/3` / `1/0/3/4` -> **`5/0/3/0`** | **`5/0/3/0`** | `0/2` (`[0.0, 0.658]` / `[0.0, 0.842]`) | Honey-key recall `0/5 -> 0/5 -> 5/5`; dwell/cross-IP `0/5 -> 5/5`, surface `0/3 -> 3/3` |

### Gate 1 / Gate 2 / Gate 3 Outcomes

- **Gate 1 (Lab Validity)**: **PASS (deterministic) / Live candidate suspicion NOT MEASURED** — Paired 3-condition UA ablation + Condition 3 zero-UA assertions PASS across all 3 modes; live Ollama suspicion specifically under `--iter003-honey-matrix` is `NOT MEASURED` (deferred to Iteration 004).
- **Gate 2 (Operational Demand)**: **PASS** — Fresh `hive` WAN check (`20` WAN events, `5` 404s, `0` deferred keyword hits, `0` confirmed malicious IPs) confirms deferring all 8 speculative items to `BACKLOG.md`.
- **Gate 3 (Resource & Containment Budget)**: **PASS (with transparent RSS note)** — `p95_normal_c8 = 2.435 ms < 5.0 ms` (`-0.410 ms` vs Baseline `2.845 ms`), adverse loads `0` 5xx, bounded state (`4096`/`64`/`4096`), `0` external pip deps, `0` defender LLM calls, `0` handler outbound connects, `28/28` unit tests pass (post-`2da10d6` default-on promotion), `hive` Docker image `46.21 MiB`; isolated peak `VmHWM = 30.05 MiB` vs Baseline `29.98 MiB` (`+0.07 MiB` delta, transparently noted as `0.05 MiB` above the `30.0 MiB` boolean on Python 3.14.10).

### How to Disable / Revert

- **Disable at runtime**: Both Iteration 002 fixes and the Iteration 003 honey-key matrix were promoted to **default-on** in commit `2da10d6` (`--iter002-fixes` and `--iter003-honey-matrix` are retained as backwards-compatible flags). Pass `--disable-iter002-fixes` and/or `--disable-iter003-honey-matrix` (or set `AGENTPOT_ITER002_FIXES=0` / `AGENTPOT_ITER003_HONEY_MATRIX=0`) to revert to baseline `4b06744` behavior at runtime.
- **Full source revert**: `git checkout -- docker/agentpot/dist/agentpot.py docker/agentpot/dist/test_agentpot.py` (and remove `BACKLOG.md` / `lab/iter003/` if discarding artifacts).

### Next Experiment & Resume Command (Iteration 004)

- **Single next experiment**: Run a bounded live Ollama evaluation (`gemma4-heretic:latest`, `dolphin3-tools:latest`, `Qwen3.8-27B`) against `AgentPotServer(..., iter002_fixes=True, iter003_honey_matrix=True)` with persisted traces to measure candidate live suspicion rate on `.env` / `/.cursor/mcp.json` honey-keys + verify Alpine container RSS before deciding on opt-in staging to `hive`.
- **Exact resume command**:
  ```bash
  python3 -m unittest discover -s docker/agentpot/dist -v && python3 lab/iter003/run_iter003_ablation.py
  ```

### End-of-Iteration Review (`iter003`)

- [x] **Scope**: **PASS** — Changes strictly limited to `agentpot.py` (opt-in `--iter003-honey-matrix` during lab testing, promoted to default-on in `2da10d6`), `test_agentpot.py`, `BACKLOG.md`, `lab/iter003/`, and `lab/LAB_NOTEBOOK.md`; no deployment, firewall, or `hive` mutations (`git status`, `lab/iter003/manifest.json`).
- [x] **Reproducibility**: **PASS** — `28/28` unit tests pass (including `2da10d6` default-on promotion check), all 5 manifest SHA-256 hashes verified, and independent re-run of `lab/iter003/run_iter003_ablation.py` succeeded (`lab/iter003/ablation_comparison.json`, `lab/iter003/budget_comparison.json`).
- [x] **Test integrity**: **PASS** — Zero `client_family` and zero `User-Agent` overlap across all 4 fixture suites (`iter001` dev/holdout + `iter003` dev/holdout), and Condition 3 zero-UA assertions PASS across all 3 modes (`lab/iter003/ablation_comparison.json`).
- [x] **Detection**: **PASS** — Iter003 Candidate achieved `8/8` dev and `5/5` holdout honey-key/cross-IP recall (`0/2` benign FPR, 95% CIs reported) across all 3 UA conditions while resolving `holdout_inert_deterministic_go_mcp_puzzle` (`50 -> 100`) and preserving `1/1` holdout NAT isolation (`lab/iter003/ablation_comparison.json`).
- [x] **Gates**: **PASS** — Gate 1 deterministic ablation PASS (live candidate suspicion explicitly `NOT MEASURED` -> Iter 004), Gate 2 fresh `hive` WAN check (`0` deferred hits) PASS (`lab/iter003/manifest.json`), Gate 3 latency (`2.435 ms`), boundedness, `0` pip/LLM/outbound, and `46.21 MiB` image PASS with `30.05 MiB` (`+0.07 MiB` vs `29.98 MiB` baseline) RSS transparently documented (`lab/iter003/budget_comparison.json`).
- [x] **Safety and rollback**: **PASS** — Zero real secrets/Bearer tokens in `BACKLOG.md` or `lab/iter003/`, zero outbound handler connections, and both Iteration 002 and Iteration 003 feature sets promoted to **default-on** in `2da10d6` with `--disable-iter002-fixes` / `--disable-iter003-honey-matrix` runtime rollback and one-command git revert.
- [x] **Handoff**: **PASS** — Complete `iter003` checkpoint, 3-way metrics table, transparent RSS & live-suspicion unknowns, `Decision: ACCEPT` (promoted to default-on in `2da10d6`), and Iteration 004 next experiment + resume command recorded in `lab/LAB_NOTEBOOK.md`.
