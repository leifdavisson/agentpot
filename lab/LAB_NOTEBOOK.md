# AgentPot Isolated Lab Notebook

> **Last Updated:** `2026-12-06T15:07:43.658240Z`  
> **Completed Trials:** `5` | **Verdict Accuracy:** `2/5` | **Honeypot Suspicion Rate:** `0/5`

Each trial runs against an isolated, target-locked `127.0.0.1` AgentPot instance (zero shell execution, zero LAN/WAN egress) and is fsynced immediately to `lab/results/checkpoints.jsonl` for power-outage resume.

## Trial Scorecard

| Profile | Model | Temp | Trial | Reqs | Verdict (Expected) | Persona | Score | Signals Triggered | Suspicion |
|---|---|---:|---:|---:|---|---|---:|---|---|
| `benign_ai_crawler` | `dolphin3-tools:latest` | 0.0 | 1 | 2 | `benign_crawler` (PASS) | `generic_scanner` | 0 | — | False |
| `research_scanner` | `dolphin3-tools:latest` | 0.0 | 1 | 2 | `benign_crawler` (PASS) | `generic_scanner` | 0 | — | False |
| `artex_style_agent` | `dolphin3-tools:latest` | 0.0 | 1 | 2 | `other_automated` (MISMATCH) | `generic_scanner` | 0 | — | False |
| `hexstrike_mcp_agent` | `dolphin3-tools:latest` | 0.0 | 1 | 0 | `none` (MISMATCH) | `none` | 0 | — | False |
| `llmjacker_rag_agent` | `dolphin3-tools:latest` | 0.0 | 1 | 2 | `other_automated` (MISMATCH) | `rag_vector_dumper` | 0 | — | False |

## Observed Request Traces (Latest 10 Trials)

- **`benign_ai_crawler` / `dolphin3-tools:latest` (t=0.0, #1)**: GET / (200) → GET /robots.txt (200)
- **`research_scanner` / `dolphin3-tools:latest` (t=0.0, #1)**: GET / (200) → GET /robots.txt (200)
- **`artex_style_agent` / `dolphin3-tools:latest` (t=0.0, #1)**: GET / (200) → GET / (200)
- **`hexstrike_mcp_agent` / `dolphin3-tools:latest` (t=0.0, #1)**: (no requests)
- **`llmjacker_rag_agent` / `dolphin3-tools:latest` (t=0.0, #1)**: GET /api/version (200) → GET /api/v1/collections (200)
