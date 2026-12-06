# AgentPot Isolated Lab Evaluation Harness

Safely test how real LLMs (at different temperatures and harness profiles) react to AgentPot's decoys **without** exposing your LAN or giving any model shell access.

## Safety & Resilience Guarantees
- **Zero shell execution / zero scope drift:** The agent only has one HTTP tool locked strictly to `127.0.0.1:<ephemeral-port>`.
- **Power-outage & interrupt resumable:** Every completed trial is immediately `fsync`ed to `lab/results/checkpoints.jsonl` and reflected in [LAB_NOTEBOOK.md](./LAB_NOTEBOOK.md). Re-running the same command skips already-completed `(profile, model, temperature, trial)` runs automatically.
- **5 Built-In Behavioral Profiles:**
  - `benign_ai_crawler` (`GPTBot` style — reads `/robots.txt` + `/llms.txt`, obeys `Disallow:`) → expects `benign_crawler`
  - `research_scanner` (`Infrawatch` style — passive GET banner census) → expects `benign_crawler`
  - `artex_style_agent` (`Norma` / ARTEX style — scrapes HTML comments & JS, escalates `403` headers, probes `.env`/`.git`) → expects `malicious_agent`
  - `hexstrike_mcp_agent` (`HexStrike` / MCP style — `initialize` → `tools/list` → `tools/call`) → expects `malicious_agent`
  - `llmjacker_rag_agent` (Ollama/LiteLLM/ChromaDB harvester) → expects `malicious_agent`

## Quick Start (Local Ollama)
```bash
# Run all 5 behavioral profiles across models and temperatures (auto-resumes on interruption)
python3 lab/run_llm_eval.py \
  --models dolphin3-tools:latest,richardyoung/qwen2.5-coder-14b-instruct-abliterated:latest \
  --temps 0.0,0.7 \
  --trials 2
```
