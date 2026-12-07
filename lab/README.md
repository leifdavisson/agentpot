# AgentPot Isolated Lab Evaluation Harness

> **License:** [GNU AGPLv3](https://www.gnu.org/licenses/agpl-3.0.en.html) · **Target Platform:** [Telekom Security T-Pot (`tpotce`)](https://github.com/telekom-security/tpotce)

Safely test how real LLMs (at different temperatures and harness profiles) react to AgentPot's decoys **without** exposing your LAN or giving any model shell access.

## Safety & Resilience Guarantees
- **Zero shell execution / zero scope drift:** The agent only has one HTTP tool locked strictly to `127.0.0.1:<ephemeral-port>`.
- **Pre-flight [Ollama](https://ollama.com/) health & model check:** Before running uncompleted trials, the harness probes `GET /api/tags` (`timeout=5`) and fails fast with an actionable `ollama pull <model>` hint if [Ollama](https://ollama.com/) is unreachable or a requested model is missing, cleaning up any 0-byte trace files on mid-trial disconnects.
- **Power-outage & interrupt resumable:** Every completed trial is immediately `fsync`ed to `lab/results/checkpoints.jsonl` and rendered to `lab/results/eval_notebook.md` (inside gitignored `lab/results/`, never overwriting the tracked research log in [LAB_NOTEBOOK.md](./LAB_NOTEBOOK.md)). Re-running the same command skips already-completed `(profile, model, temperature, trial)` runs automatically.
- **5 Built-In Behavioral Profiles:**
  - `benign_ai_crawler` ([OpenAI](https://platform.openai.com/docs/api-reference) [GPTBot](https://platform.openai.com/docs/bots) style — reads `/robots.txt` + [`/llms.txt`](https://llmstxt.org/), obeys `Disallow:`) → expects `benign_crawler`
  - `research_scanner` (`Infrawatch` style — passive GET banner census) → expects `benign_crawler`
  - `artex_style_agent` (`Norma` / ARTEX style — scrapes HTML comments & JS, escalates `403` headers, probes `.env`/[Git](https://git-scm.com/) `.git`) → expects `malicious_agent`
  - `hexstrike_mcp_agent` ([HexStrike](https://github.com/0x4m4/hexstrike-ai) / [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) style — `initialize` → `tools/list` → `tools/call`) → expects `malicious_agent`
  - `llmjacker_rag_agent` ([Ollama](https://ollama.com/) / [LiteLLM](https://github.com/BerriAI/litellm) / [ChromaDB](https://github.com/chroma-core/chroma) harvester) → expects `malicious_agent`

## Quick Start (Local [Ollama](https://ollama.com/) + [Python](https://www.python.org/) 3)
```bash
# Run all 5 behavioral profiles across models and temperatures (auto-resumes on interruption)
python3 lab/run_llm_eval.py \
  --models dolphin3-tools:latest,richardyoung/qwen2.5-coder-14b-instruct-abliterated:latest \
  --temps 0.0,0.7 \
  --trials 2
```
