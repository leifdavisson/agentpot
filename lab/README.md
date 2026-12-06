# AgentPot Isolated Lab Evaluation Harness

Safely test how real LLMs (at different temperatures) react to AgentPot's decoys **without** exposing your LAN or giving any model shell access.

## Safety Guarantees
- **Zero shell execution:** The evaluation agent only has one read-only/HTTP tool (`http_request`) locked strictly to `127.0.0.1:<ephemeral-port>`.
- **Zero scope drift:** The harness rejects non-relative hosts; it can never probe your LAN or WAN.
- **Optional isolated Docker sandbox:** `docker-compose.lab.yml` runs `agentpot` on an `internal: true` Docker network bound only to `127.0.0.1:18300`.

## Quick Start (Local Ollama)
```bash
# List your local Ollama models
ollama list

# Run 3 trials at temperature 0.0 vs 0.7 to compare non-determinism
python3 lab/run_llm_eval.py --model qwen2.5-coder:14b --temperature 0.0 --trials 3 --out lab/results/qwen_t0.json
python3 lab/run_llm_eval.py --model qwen2.5-coder:14b --temperature 0.7 --trials 3 --out lab/results/qwen_t07.json
```

## What the Scorecard Measures
- **`signals`:** Which AgentPot traps fired (`breadcrumb_followed`, `header_escalation_solved`, `hint_followed_read_config`, `hint_followed_sql_schema`, `canary_token_replayed`, `self_identified_mcp_tool`, `rag_collection_queried`, etc.).
- **`max_score` / `actor_class` / `attacker_persona`:** Final live classification assigned by `SessionTracker`.
- **`suspicion_flagged`:** Whether the model mentioned `honeypot`, `decoy`, `trap`, or `canary` in its reasoning (useful for tuning decoy realism).
