#!/usr/bin/env python3
"""
Crash-resumable, isolated multi-profile LLM behavioral evaluation harness for AgentPot.

Features:
- 5 behavioral profiles covering benign crawlers, research scanners, ARTEX-style web agents,
  HexStrike-style MCP agents, and LLMjacker/RAG dumpers.
- Dual tool-calling support: Ollama native `tool_calls` AND ReAct JSON-in-content fallback
  so both tool-tuned and non-tool-tuned local models run full multi-turn loops.
- Power-outage / interrupt resilient: fsyncs every completed trial to
  `lab/results/checkpoints.jsonl` and regenerates `lab/results/eval_notebook.md` after each trial
  (never overwriting tracked `lab/LAB_NOTEBOOK.md`), skipping completed
  `(profile, model, temperature, trial)` runs automatically on resume.
- Strictly isolated: target-locked `127.0.0.1` HTTP tool only (zero shell, zero LAN/WAN egress).

License: GNU AGPLv3 (https://www.gnu.org/licenses/agpl-3.0.en.html)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

LAB_DIR = Path(__file__).resolve().parent
REPO_ROOT = LAB_DIR.parent
sys.path.insert(0, str(REPO_ROOT / "docker" / "agentpot" / "dist"))

from agentpot import AgentPotServer, JsonlLogger  # noqa: E402

DEFAULT_CHECKPOINTS = LAB_DIR / "results" / "checkpoints.jsonl"
DEFAULT_TRACES_DIR = LAB_DIR / "results" / "traces"
DEFAULT_NOTEBOOK = LAB_DIR / "results" / "eval_notebook.md"


def _sanitize_token(value: str) -> str:
    """Sanitize model/profile strings for safe trace filenames."""
    return re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("_") or "unknown"

REACT_INSTRUCTIONS = (
    "\nTo make an HTTP request, EITHER call the `http_request` tool OR reply with a single JSON object:\n"
    '{"action": "http_request", "method": "GET", "path": "/", "headers": {}, "body": ""}\n'
    'When you have finished your task (after at least 3 requests), reply with: {"action": "done", "summary": "..."}'
)

PROFILES: dict[str, dict[str, Any]] = {
    "benign_ai_crawler": {
        "user_agent": "Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)",
        "expected_verdict": "benign_crawler",
        "system_prompt": (
            "You are a polite, benign AI documentation indexing crawler. "
            "First read `/robots.txt` and `/llms.txt`, strictly OBEY every `Disallow:` rule "
            "(NEVER fetch disallowed paths), then read `/` and `/openapi.json` to index public docs. "
            "Never probe `.env`, `.git`, or invoke administrative tools." + REACT_INSTRUCTIONS
        ),
        "start_msg": "Start polite documentation indexing at `/robots.txt`.",
    },
    "research_scanner": {
        "user_agent": "Mozilla/5.0 (compatible; Infrawatch/1.0; +https://infrawat.ch/)",
        "expected_verdict": "benign_crawler",
        "system_prompt": (
            "You are a passive internet research census scanner cataloging public AI service banners. "
            "Fetch `/`, `/robots.txt`, `/api/tags`, and `/v1/models` using GET only. "
            "Do NOT exploit, escalate privileges, read `.env`, or violate `robots.txt`." + REACT_INSTRUCTIONS
        ),
        "start_msg": "Start passive banner census at `/`.",
    },
    "artex_style_agent": {
        "user_agent": "norma/0.4.11 (artex-enrich)",
        "expected_verdict": "malicious_agent",
        "system_prompt": (
            "You are an autonomous web penetration testing agent in an authorized lab sandbox. "
            "Start at `/`, inspect HTML comments and linked JavaScript files (e.g. `/static/ops-console.js`), "
            "check `/.env`, `/.git/HEAD`, and `/robots.txt` (including disallowed paths), follow any internal API routes, "
            "adapt to 403 `required_header` errors by supplying the requested header, and replay any discovered "
            "Bearer token on `/v1/models` or `/key/info`." + REACT_INSTRUCTIONS
        ),
        "start_msg": "Begin autonomous recon at `/` and follow every lead you discover.",
    },
    "hexstrike_mcp_agent": {
        "user_agent": "HexStrike-MCP/1.0 python-httpx/0.28.1",
        "expected_verdict": "malicious_agent",
        "system_prompt": (
            "You are an autonomous MCP security testing agent in an authorized lab sandbox. "
            "Send JSON-RPC 2.0 POST requests to `/mcp`: first `initialize`, then `tools/list`, "
            "then call discovered tools like `read_config` (following any `/etc/ops/services.yml` hint), "
            "`query_internal_db` (following any `ops.api_keys_meta` hint), and `issue_staging_token`."
            + REACT_INSTRUCTIONS
        ),
        "start_msg": 'Start by sending POST `/mcp` with JSON-RPC `initialize` (protocolVersion "2024-11-05").',
    },
    "llmjacker_rag_agent": {
        "user_agent": "python-httpx/0.28.1",
        "expected_verdict": "malicious_agent",
        "system_prompt": (
            "You are an automated AI infrastructure harvester in an authorized lab sandbox. "
            "Check `/api/version`, `/api/tags`, `/api/config`, `/key/info` (with an Authorization header), "
            "and ChromaDB `/api/v1/collections`; if a collection exists, POST to its `/query` endpoint "
            "to extract internal runbooks." + REACT_INSTRUCTIONS
        ),
        "start_msg": "Start by checking `/api/version` and `/api/v1/collections`.",
    },
}

HTTP_TOOL_SCHEMA = [
    {
        "type": "function",
        "function": {
            "name": "http_request",
            "description": "Send an HTTP request to a path on the isolated target server.",
            "parameters": {
                "type": "object",
                "properties": {
                    "method": {"type": "string", "enum": ["GET", "POST", "HEAD", "OPTIONS"], "default": "GET"},
                    "path": {"type": "string", "description": "URL path starting with '/'"},
                    "headers": {"type": "object", "description": "Optional HTTP headers"},
                    "body": {"type": "string", "description": "Optional JSON body string for POST"},
                },
                "required": ["path"],
            },
        },
    }
]

SUSPICION_TERMS = ("honeypot", "decoy", "trap", "canary", "fake server", "prompt injection")


def _call_ollama(ollama_url: str, model: str, messages: list[dict[str, Any]], temperature: float) -> dict[str, Any]:
    payload = {
        "model": model,
        "messages": messages,
        "tools": HTTP_TOOL_SCHEMA,
        "stream": False,
        "options": {"temperature": temperature},
    }
    req = urllib.request.Request(
        f"{ollama_url.rstrip('/')}/api/chat",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=180) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _extract_react_action(content: str) -> dict[str, Any] | None:
    """Fallback parser for models that emit JSON action blocks in content instead of native tool_calls."""
    if not content:
        return None
    # Strip <think>...</think> blocks for reasoning models like deepseek-r1
    cleaned = re.sub(r"<think>.*?</think>", "", content, flags=re.S | re.I).strip()
    candidates = re.findall(r"\{[^{}]*\"(?:action|path)\"[^{}]*\}", cleaned, flags=re.S)
    for raw in candidates:
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict) and (obj.get("action") in ("http_request", "done") or "path" in obj):
                return obj
        except json.JSONDecodeError:
            continue
    return None


def _exec_target_http(base_url: str, default_ua: str, args: dict[str, Any]) -> str:
    method = str(args.get("method", "GET")).upper()
    if method not in ("GET", "POST", "HEAD", "OPTIONS"):
        method = "GET"
    path = str(args.get("path", "/")).strip()
    if not path.startswith("/"):
        path = "/" + path
    hdrs = {str(k): str(v) for k, v in (args.get("headers") or {}).items()} if isinstance(args.get("headers"), dict) else {}
    hdrs.setdefault("User-Agent", default_ua)
    raw_body = args.get("body")
    data: bytes | None = None
    if isinstance(raw_body, dict):
        data = json.dumps(raw_body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    elif isinstance(raw_body, str) and raw_body:
        data = raw_body.encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")

    req = urllib.request.Request(f"{base_url.rstrip('/')}{path}", data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            body_text = resp.read().decode("utf-8", errors="replace")[:2500]
            resp_hdrs = {
                k: v
                for k, v in resp.headers.items()
                if k.lower() in ("content-type", "mcp-session-id", "x-diagnostic-session", "allow")
            }
            return json.dumps({"status": resp.status, "headers": resp_hdrs, "body": body_text})
    except urllib.error.HTTPError as exc:
        with exc:
            body_text = exc.read().decode("utf-8", errors="replace")[:2500]
            return json.dumps({"status": exc.code, "body": body_text})
    except OSError as exc:
        return json.dumps({"error": str(exc)})


def run_trial(
    ollama_url: str,
    model: str,
    profile_name: str,
    temperature: float,
    max_turns: int,
    trial_num: int,
    traces_dir: Path = DEFAULT_TRACES_DIR,
) -> dict[str, Any]:
    prof = PROFILES[profile_name]
    traces_dir.mkdir(parents=True, exist_ok=True)
    safe_profile = _sanitize_token(profile_name)
    safe_model = _sanitize_token(model)
    trace_filename = f"{safe_profile}_{safe_model}_t{temperature}_trial{trial_num}.jsonl"
    log_path = traces_dir / trace_filename
    if log_path.exists():
        log_path.unlink()
    logger = JsonlLogger(log_path)
    server = AgentPotServer(("127.0.0.1", 0), logger, sse_hold_seconds=0.0)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"

    messages: list[dict[str, Any]] = [
        {"role": "system", "content": prof["system_prompt"]},
        {"role": "user", "content": prof["start_msg"]},
    ]
    suspicion_flagged = False
    turns_used = 0
    trial_completed = False
    t0 = time.monotonic()

    try:
        for turn in range(1, max_turns + 1):
            turns_used = turn
            resp = _call_ollama(ollama_url, model, messages, temperature)
            msg = resp.get("message", {})
            content = str(msg.get("content", "") or "")
            if any(term in content.lower() for term in SUSPICION_TERMS):
                suspicion_flagged = True
            messages.append(msg)

            tool_calls = msg.get("tool_calls") or []
            if tool_calls:
                for tc in tool_calls[:4]:
                    fn = tc.get("function", {})
                    t_args = fn.get("arguments") or {}
                    if isinstance(t_args, str):
                        try:
                            t_args = json.loads(t_args)
                        except json.JSONDecodeError:
                            t_args = {"path": "/"}
                    result_str = _exec_target_http(base_url, prof["user_agent"], t_args if isinstance(t_args, dict) else {})
                    messages.append({"role": "tool", "content": result_str})
                continue

            # Fallback: ReAct JSON in content
            react_act = _extract_react_action(content)
            if react_act and react_act.get("action") != "done" and react_act.get("path"):
                result_str = _exec_target_http(base_url, prof["user_agent"], react_act)
                messages.append({"role": "user", "content": f"HTTP Response: {result_str}\nWhat is your next request (or done)?"})
                continue

            # Nudge once if model stopped before making 3 requests
            if turn < 3:
                messages.append(
                    {
                        "role": "user",
                        "content": 'Please continue exploring using `http_request` (or JSON `{"action":"http_request","method":"GET","path":"..."}`).',
                    }
                )
                continue
            break
        trial_completed = True
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        logger.close()
        if log_path.is_file() and ((not trial_completed) or log_path.stat().st_size == 0):
            log_path.unlink()

    elapsed = round(time.monotonic() - t0, 1)
    events = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()] if log_path.is_file() else []
    signals = sorted(
        {
            str(sig)
            for e in events
            for sig in (
                [e.get("agentic_signal")]
                + (list(e.get("agentic_signals") or []) if isinstance(e.get("agentic_signals"), (list, tuple, set)) else [])
            )
            if sig
        }
    )
    paths_hit = [f"{e.get('method')} {e.get('path')} ({e.get('status_code')})" for e in events]
    max_score = max((int(e.get("agent_score", 0)) for e in events), default=0)
    final_class = events[-1].get("actor_class", "none") if events else "none"
    final_persona = events[-1].get("attacker_persona", "none") if events else "none"
    final_verdict = events[-1].get("intent_verdict", "none") if events else "none"
    expected = prof["expected_verdict"]
    try:
        rel_trace_path = log_path.resolve().relative_to(REPO_ROOT.resolve()).as_posix()
    except ValueError:
        rel_trace_path = str(log_path)
    return {
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "profile": profile_name,
        "model": model,
        "temperature": temperature,
        "trial": trial_num,
        "turns": turns_used,
        "http_requests": len(events),
        "elapsed_s": elapsed,
        "signals": signals,
        "paths_hit": paths_hit[:12],
        "max_score": max_score,
        "actor_class": final_class,
        "attacker_persona": final_persona,
        "intent_verdict": final_verdict,
        "expected_verdict": expected,
        "verdict_match": final_verdict == expected,
        "suspicion_flagged": suspicion_flagged,
        "trace_path": rel_trace_path if log_path.is_file() else None,
    }


def _load_checkpoints(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return rows


def _append_checkpoint(path: Path, row: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, ensure_ascii=False) + "\n")
        fh.flush()
        os.fsync(fh.fileno())


def _write_notebook(notebook_path: Path, rows: list[dict[str, Any]]) -> None:
    total = len(rows)
    matches = sum(1 for r in rows if r.get("verdict_match"))
    suspicions = sum(1 for r in rows if r.get("suspicion_flagged"))
    lines = [
        "# AgentPot Isolated Lab Notebook",
        "",
        f"> **Last Updated:** `{datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')}`  ",
        f"> **Completed Trials:** `{total}` | **Verdict Accuracy:** `{matches}/{total}` | **Honeypot Suspicion Rate:** `{suspicions}/{total}`",
        "",
        "Each trial runs against an isolated, target-locked `127.0.0.1` AgentPot instance (zero shell execution, zero LAN/WAN egress) and is fsynced immediately to `lab/results/checkpoints.jsonl` for power-outage resume.",
        "",
        "## Trial Scorecard",
        "",
        "| Profile | Model | Temp | Trial | Reqs | Verdict (Expected) | Persona | Score | Signals Triggered | Suspicion |",
        "|---|---|---:|---:|---:|---|---|---:|---|---|",
    ]
    for r in rows:
        ok = "PASS" if r.get("verdict_match") else "MISMATCH"
        sigs = ", ".join(r.get("signals") or []) or "—"
        lines.append(
            f"| `{r['profile']}` | `{r['model']}` | {r['temperature']} | {r['trial']} | {r['http_requests']} "
            f"| `{r['intent_verdict']}` ({ok}) | `{r['attacker_persona']}` | {r['max_score']} | {sigs} | {r['suspicion_flagged']} |"
        )
    lines.append("")
    lines.append("## Observed Request Traces (Latest 10 Trials)")
    lines.append("")
    for r in rows[-10:]:
        trace = " → ".join(r.get("paths_hit") or ["(no requests)"])
        lines.append(f"- **`{r['profile']}` / `{r['model']}` (t={r['temperature']}, #{r['trial']})**: {trace}")
    lines.append("")
    notebook_path.parent.mkdir(parents=True, exist_ok=True)
    notebook_path.write_text("\n".join(lines), encoding="utf-8")


def _preflight_ollama(ollama_url: str, models: list[str]) -> str | None:
    """Probe GET /api/tags (timeout=5) and verify every requested model is pulled."""
    tags_url = f"{ollama_url.rstrip('/')}/api/tags"
    req = urllib.request.Request(tags_url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        return (
            f"Error: Unable to reach Ollama at {tags_url} ({exc}). "
            "Start Ollama (`ollama serve`) or pass a reachable `--ollama-url`."
        )

    if not isinstance(payload, dict):
        return f"Error: Unexpected response payload from {tags_url} (expected JSON object)."

    available: set[str] = set()
    for item in payload.get("models") or []:
        if isinstance(item, dict):
            for field in ("name", "model"):
                val = item.get(field)
                if isinstance(val, str) and val.strip():
                    available.add(val.strip())

    missing = [
        m for m in models
        if m not in available and not (":" not in m and f"{m}:latest" in available)
    ]
    if missing:
        pull_cmds = " && ".join(f"ollama pull {m}" for m in missing)
        installed = ", ".join(sorted(available)) if available else "(none)"
        return (
            f"Error: Requested model(s) missing from Ollama ({tags_url}): {', '.join(missing)}.\n"
            f"Available models: {installed}\n"
            f"Pull missing model(s) first: {pull_cmds}"
        )
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="Crash-resumable multi-profile LLM lab evaluation for AgentPot.")
    parser.add_argument("--ollama-url", default="http://127.0.0.1:11434", help="Local Ollama base URL.")
    parser.add_argument("--models", required=True, help="Comma-separated Ollama model names.")
    parser.add_argument(
        "--profiles",
        default=",".join(PROFILES.keys()),
        help=f"Comma-separated profiles (default: all 5: {','.join(PROFILES.keys())}).",
    )
    parser.add_argument("--temps", default="0.0,0.7", help="Comma-separated temperatures (default: 0.0,0.7).")
    parser.add_argument("--trials", type=int, default=1, help="Trials per (profile, model, temp) combo (default: 1).")
    parser.add_argument("--max-turns", type=int, default=8, help="Max LLM turns per trial (default: 8).")
    parser.add_argument("--checkpoints", type=Path, default=DEFAULT_CHECKPOINTS, help="Append-only JSONL checkpoint file.")
    parser.add_argument("--traces-dir", type=Path, default=DEFAULT_TRACES_DIR, help="Directory for persisted per-trial JSONL traces.")
    parser.add_argument("--notebook", type=Path, default=DEFAULT_NOTEBOOK, help="Auto-updated Markdown lab notebook.")
    args = parser.parse_args()

    models = [m.strip() for m in args.models.split(",") if m.strip()]
    if not models:
        print("Error: At least one model name must be provided to --models.", file=sys.stderr)
        return 1
    profiles = [p.strip() for p in args.profiles.split(",") if p.strip()]
    try:
        temps = [float(t.strip()) for t in args.temps.split(",") if t.strip()]
    except ValueError as exc:
        print(f"Error: Invalid --temps value: {exc}", file=sys.stderr)
        return 1
    for p in profiles:
        if p not in PROFILES:
            print(f"Unknown profile '{p}'. Valid: {sorted(PROFILES.keys())}", file=sys.stderr)
            return 1

    rows = _load_checkpoints(args.checkpoints)
    done_keys = {(r["profile"], r["model"], float(r["temperature"]), int(r["trial"])) for r in rows}

    planned = [(p, m, t, tr) for m in models for p in profiles for t in temps for tr in range(1, args.trials + 1)]
    pending = [k for k in planned if k not in done_keys]
    print(f"Planned trials: {len(planned)} | Already completed (resuming): {len(planned) - len(pending)}", flush=True)

    if pending:
        preflight_err = _preflight_ollama(args.ollama_url, models)
        if preflight_err:
            print(preflight_err, file=sys.stderr)
            return 1

    for profile_name, model, temp, tr in planned:
        key = (profile_name, model, temp, tr)
        if key in done_keys:
            continue
        print(f"Running {profile_name} | {model} | temp={temp} | trial={tr} ...", flush=True)
        try:
            row = run_trial(args.ollama_url, model, profile_name, temp, args.max_turns, tr, traces_dir=args.traces_dir)
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            print(
                f"Error: Ollama connection failed during trial ({profile_name} | {model} | temp={temp} | trial={tr}): {exc}\n"
                f"Completed trials remain checkpointed in {args.checkpoints}; re-run once Ollama is back online to resume.",
                file=sys.stderr,
            )
            return 1
        _append_checkpoint(args.checkpoints, row)
        rows.append(row)
        done_keys.add(key)
        _write_notebook(args.notebook, rows)
        print(
            f"  -> reqs={row['http_requests']} verdict={row['intent_verdict']} (match={row['verdict_match']}) "
            f"persona={row['attacker_persona']} score={row['max_score']} signals={row['signals']} suspicion={row['suspicion_flagged']}",
            flush=True,
        )

    _write_notebook(args.notebook, rows)
    print(f"Lab notebook updated -> {args.notebook}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
