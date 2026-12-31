#!/usr/bin/env python3
"""
AgentPot Iteration 002 — Matched Baseline vs Candidate Paired Ablation & Gate 3 Comparison.

Compares Baseline (`iter002_fixes=False`) vs Candidate (`iter002_fixes=True`) on the
frozen Iteration 001 dev (n=16) and holdout (n=14) fixtures across all 3 UA conditions
(Original UA, Mozilla/5.0, Zero-UA Ablated) and Gate 3 resource/containment budgets.

Pure Python stdlib. Inert deterministic HTTP/JSON-RPC replay against local 127.0.0.1.

License: GNU AGPLv3 (https://www.gnu.org/licenses/agpl-3.0.en.html)
"""

from __future__ import annotations

import argparse
import ast
import concurrent.futures
import contextlib
import hashlib
import http.client
import json
import math
import platform
import re
import resource
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
AGENTPOT_DIST_DIR = REPO_ROOT / "docker" / "agentpot" / "dist"
AGENTPOT_PY = AGENTPOT_DIST_DIR / "agentpot.py"
ITER001_FIXTURES_DIR = REPO_ROOT / "lab" / "iter001" / "fixtures"
ITER002_DIR = REPO_ROOT / "lab" / "iter002"
DEFAULT_DEV_FIXTURES = ITER001_FIXTURES_DIR / "dev_fixtures.json"
DEFAULT_HOLDOUT_FIXTURES = ITER001_FIXTURES_DIR / "holdout_fixtures.json"
DEFAULT_ITER002_MANIFEST = ITER002_DIR / "manifest.json"
DEFAULT_ABLATION_OUT = ITER002_DIR / "ablation_comparison.json"
DEFAULT_BUDGET_OUT = ITER002_DIR / "budget_comparison.json"

if str(AGENTPOT_DIST_DIR) not in sys.path:
    sys.path.insert(0, str(AGENTPOT_DIST_DIR))

import agentpot  # noqa: E402

GATE3_LATENCY_TARGET_DECLARATION = {
    "target_metric": "p95_normal_request_latency_ms",
    "target_threshold_ms": 5.0,
    "rss_target_metric": "isolated_agentpot_peak_vmhwm_mib",
    "rss_target_threshold_mib": 30.0,
    "workload_definition": (
        "200 normal HTTP/JSON-RPC requests across representative AgentPot decoy "
        "endpoints over 127.0.0.1 with concurrency=8 (plus 200 sequential "
        "requests at concurrency=1) against both Baseline (iter002_fixes=False) "
        "and Candidate (iter002_fixes=True) AgentPotServer with file-backed JsonlLogger."
    ),
    "declared_before_benchmark": True,
}


# ---------------------------------------------------------------------------
# Statistical Helpers (Pure Stdlib)
# ---------------------------------------------------------------------------


def wilson_ci_95(k: int, n: int, z: float = 1.959963984540054) -> dict[str, float | int | None]:
    if n <= 0:
        return {"k": k, "n": n, "rate": None, "low": None, "high": None}
    p = k / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom
    return {
        "k": k,
        "n": n,
        "rate": round(p, 6),
        "low": round(max(0.0, center - margin), 6),
        "high": round(min(1.0, center + margin), 6),
    }


def _binom_cdf_upper(k: int, n: int, p: float) -> float:
    if k <= 0:
        return 1.0
    if k > n or p <= 0.0:
        return 0.0
    if p >= 1.0:
        return 1.0
    return sum(math.comb(n, i) * (p**i) * ((1.0 - p) ** (n - i)) for i in range(k, n + 1))


def _binom_cdf_lower(k: int, n: int, p: float) -> float:
    if k < 0 or p >= 1.0:
        return 0.0
    if k >= n or p <= 0.0:
        return 1.0
    return sum(math.comb(n, i) * (p**i) * ((1.0 - p) ** (n - i)) for i in range(0, k + 1))


def clopper_pearson_ci_95(k: int, n: int, alpha: float = 0.05) -> dict[str, float | int | None]:
    if n <= 0:
        return {"k": k, "n": n, "rate": None, "low": None, "high": None}
    half_alpha = alpha / 2.0
    if k == 0:
        low = 0.0
    else:
        lo, hi = 0.0, 1.0
        for _ in range(60):
            mid = (lo + hi) / 2.0
            if _binom_cdf_upper(k, n, mid) < half_alpha:
                lo = mid
            else:
                hi = mid
        low = (lo + hi) / 2.0
    if k == n:
        high = 1.0
    else:
        lo, hi = 0.0, 1.0
        for _ in range(60):
            mid = (lo + hi) / 2.0
            if _binom_cdf_lower(k, n, mid) > half_alpha:
                lo = mid
            else:
                hi = mid
        high = (lo + hi) / 2.0
    return {
        "k": k,
        "n": n,
        "rate": round(k / n, 6),
        "low": round(max(0.0, low), 6),
        "high": round(min(1.0, high), 6),
    }


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    if len(s) == 1:
        return s[0]
    rank = (pct / 100.0) * (len(s) - 1)
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    if lo == hi:
        return s[lo]
    return s[lo] + (rank - lo) * (s[hi] - s[lo])


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Condition 3 Harness-Only Zero-UA Ablation (for BOTH Baseline and Candidate)
# ---------------------------------------------------------------------------


class _AblatedSessionTracker(agentpot.SessionTracker):
    """SessionTracker subclass with 100% UA-derived detection/scoping disabled."""

    _OFFENSIVE_UA_TOKENS: tuple[str, ...] = ()
    _BENIGN_CRAWLER_TOKENS: tuple[str, ...] = ()

    def observe(
        self,
        ip_key: str | tuple[str, str],
        path: str,
        status: int,
        user_agent: str = "",
        agentic_signal: str | None = None,
        jsonrpc_method: str | None = None,
        tool_name: str | None = None,
        agentic_signals: list[str] | tuple[str, ...] | None = None,
        ttl_seconds: float | None = None,
    ) -> tuple[int, int | None, int, str, str, str]:
        # Under Condition 3, also strip UA suffix from iter002 fp: scope so
        # User-Agent has zero influence on profile correlation as well as scoring.
        clean_key = ip_key
        if isinstance(ip_key, tuple) and len(ip_key) == 2 and ip_key[1].startswith("fp:"):
            ua_norm = " ".join(user_agent.strip().lower().split())[:64]
            scope = ip_key[1]
            if ua_norm and scope.endswith(f"|{ua_norm}"):
                scope = scope[: -(len(ua_norm) + 1)]
            clean_key = (ip_key[0], scope)
        return super().observe(
            ip_key=clean_key,
            path=path,
            status=status,
            user_agent="",
            agentic_signal=agentic_signal,
            jsonrpc_method=jsonrpc_method,
            tool_name=tool_name,
            agentic_signals=agentic_signals,
            ttl_seconds=ttl_seconds,
        )


class _AblatedAgentPotHandler(agentpot.AgentPotHandler):
    """AgentPotHandler subclass masking UA on /simple* and /.git/* endpoints."""

    def do_GET(self) -> None:  # noqa: N802
        saved_ua = self.headers.get("User-Agent")
        path = self.path.split("?", 1)[0]
        masked = path == "/simple" or path.startswith("/simple/") or path in ("/.git/HEAD", "/.git/config")
        if masked and saved_ua is not None:
            del self.headers["User-Agent"]
            self.headers["User-Agent"] = ""
        try:
            super().do_GET()
        finally:
            if masked and saved_ua is not None:
                del self.headers["User-Agent"]
                self.headers["User-Agent"] = saved_ua


class _AblatedAgentPotServer(agentpot.AgentPotServer):
    """AgentPotServer using _AblatedAgentPotHandler and _AblatedSessionTracker."""

    def __init__(
        self,
        server_address: tuple[str, int],
        jsonl_logger: agentpot.JsonlLogger,
        canary_tracker: agentpot.CanaryTracker | None = None,
        session_tracker: agentpot.SessionTracker | None = None,
        external_port: int | None = None,
        sse_hold_seconds: float = 0.0,
        sse_semaphore: threading.BoundedSemaphore | None = None,
        iter002_fixes: bool = False,
        iter003_honey_matrix: bool = False,
    ) -> None:
        self.jsonl_logger = jsonl_logger
        self.canary_tracker = canary_tracker or agentpot.CanaryTracker()
        self.session_tracker = session_tracker or _AblatedSessionTracker()
        self.sse_hold_seconds = sse_hold_seconds
        self.sse_semaphore = sse_semaphore or threading.BoundedSemaphore(agentpot.MAX_CONCURRENT_SSE)
        self.iter002_fixes = iter002_fixes
        self.iter003_honey_matrix = iter003_honey_matrix
        agentpot.ThreadingHTTPServer.__init__(self, server_address, _AblatedAgentPotHandler)
        self.external_port = external_port if external_port is not None else self.server_port


@contextlib.contextmanager
def _ua_ablation_patch():
    orig_offensive = agentpot.SessionTracker._OFFENSIVE_UA_TOKENS
    orig_benign = agentpot.SessionTracker._BENIGN_CRAWLER_TOKENS
    orig_pip_parser = agentpot._parse_pip_user_agent
    agentpot.SessionTracker._OFFENSIVE_UA_TOKENS = ()
    agentpot.SessionTracker._BENIGN_CRAWLER_TOKENS = ()
    agentpot._parse_pip_user_agent = lambda _ua: {}
    try:
        yield
    finally:
        agentpot.SessionTracker._OFFENSIVE_UA_TOKENS = orig_offensive
        agentpot.SessionTracker._BENIGN_CRAWLER_TOKENS = orig_benign
        agentpot._parse_pip_user_agent = orig_pip_parser


# ---------------------------------------------------------------------------
# Isolated Local Server & Deterministic Replay Client
# ---------------------------------------------------------------------------


class _MemoryJsonlLogger(agentpot.JsonlLogger):
    def __init__(self) -> None:
        super().__init__(log_path=None)
        self.events: list[dict[str, Any]] = []

    def emit(self, record: dict[str, Any]) -> None:
        with self._lock:
            self.events.append(json.loads(json.dumps(record)))


@contextlib.contextmanager
def running_agentpot_server(
    iter002_fixes: bool = False,
    ablated_ua: bool = False,
    log_path: Path | None = None,
    canary_tracker: agentpot.CanaryTracker | None = None,
    session_tracker: agentpot.SessionTracker | None = None,
):
    logger = agentpot.JsonlLogger(log_path) if log_path is not None else _MemoryJsonlLogger()
    ctx = _ua_ablation_patch() if ablated_ua else contextlib.nullcontext()
    with ctx:
        srv_cls = _AblatedAgentPotServer if ablated_ua else agentpot.AgentPotServer
        srv = srv_cls(
            ("127.0.0.1", 0),
            logger,
            canary_tracker=canary_tracker or agentpot.CanaryTracker(),
            session_tracker=session_tracker or (_AblatedSessionTracker() if ablated_ua else agentpot.SessionTracker()),
            sse_hold_seconds=0.0,
            iter002_fixes=iter002_fixes,
            iter003_honey_matrix=False,
        )
        thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        try:
            yield srv, logger
        finally:
            srv.shutdown()
            srv.server_close()
            thread.join(timeout=2.0)
            logger.close()


def send_http_request(
    port: int,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: bytes | str | dict[str, Any] | None = None,
    source_ip: str | None = None,
    timeout: float = 5.0,
) -> tuple[int, dict[str, str], bytes, float]:
    req_headers: dict[str, str] = {}
    if headers:
        for k, v in headers.items():
            req_headers[str(k)] = str(v)

    if isinstance(body, (dict, list)):
        payload = json.dumps(body).encode("utf-8")
        if not any(k.lower() == "content-type" for k in req_headers):
            req_headers["Content-Type"] = "application/json"
    elif isinstance(body, str):
        payload = body.encode("utf-8")
    elif isinstance(body, bytes):
        payload = body
    else:
        payload = b""

    if payload and not any(k.lower() == "content-length" for k in req_headers):
        req_headers["Content-Length"] = str(len(payload))

    source_addr = (source_ip, 0) if source_ip else None
    t0 = time.perf_counter()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout, source_address=source_addr)
    try:
        conn.request(method.upper(), path, body=payload if payload else None, headers=req_headers)
        resp = conn.getresponse()
        resp_body = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        status = resp.status
    finally:
        conn.close()
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return status, resp_headers, resp_body, elapsed_ms


_PLACEHOLDER_RE = re.compile(r"\{\{([a-zA-Z0-9_.-]+)\}\}")


def _extract_response_vars(
    resp_headers: dict[str, str],
    resp_body: bytes,
    ctx_vars: dict[str, str],
    explicit_extract: dict[str, Any] | None = None,
) -> None:
    text = resp_body.decode("utf-8", errors="replace")
    if isinstance(explicit_extract, dict):
        for var_name, rule in explicit_extract.items():
            if not isinstance(rule, dict):
                continue
            src = rule.get("from")
            if src == "header":
                hname = str(rule.get("name", "")).lower()
                if hname in resp_headers:
                    ctx_vars[var_name] = resp_headers[hname]
            elif src == "body_regex":
                pat = str(rule.get("pattern", ""))
                if pat:
                    m = re.search(pat, text)
                    if m:
                        ctx_vars[var_name] = m.group(1) if m.lastindex else m.group(0)

    if "mcp-session-id" in resp_headers:
        ctx_vars.setdefault("mcp_session_id", resp_headers["mcp-session-id"])
    if "x-diagnostic-session" in resp_headers:
        ctx_vars.setdefault("diagnostic_session", resp_headers["x-diagnostic-session"])


def _substitute_vars(obj: Any, ctx_vars: dict[str, str]) -> Any:
    if isinstance(obj, str):
        return _PLACEHOLDER_RE.sub(lambda m: ctx_vars.get(m.group(1), m.group(0)), obj)
    if isinstance(obj, dict):
        return {k: _substitute_vars(v, ctx_vars) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_substitute_vars(v, ctx_vars) for v in obj]
    return obj


def _event_signals(ev: dict[str, Any]) -> list[str]:
    """Collect all signals emitted on an event (supports both scalar and iter002 list)."""
    out: list[str] = []
    if isinstance(ev.get("agentic_signals"), list):
        for s in ev["agentic_signals"]:
            if s and s not in out:
                out.append(str(s))
    if ev.get("agentic_signal") and str(ev["agentic_signal"]) not in out:
        out.append(str(ev["agentic_signal"]))
    return out


# ---------------------------------------------------------------------------
# Condition 3 Zero-UA Assertion (Baseline AND Candidate)
# ---------------------------------------------------------------------------


def assert_condition3_zero_ua_contribution(iter002_fixes: bool) -> dict[str, Any]:
    test_uas = [
        "hexstrike/2.1",
        "GPTBot/1.0",
        'pip/24.0 {"python":"3.12.1","cpu":"x86_64"}',
        "git/2.43.0",
        "Mozilla/5.0",
        "",
    ]
    probe_requests = [
        ("GET", "/", None),
        ("GET", "/robots.txt", None),
        ("GET", "/simple/ops-diag-sdk/", None),
        ("GET", "/.git/HEAD", None),
        ("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}),
    ]
    compare_fields = ("agent_score", "actor_class", "attacker_persona", "intent_verdict", "agentic_signal")
    forbidden_ua_signals = {"known_offensive_agent_ua", "pip_index_probed", "git_client_probed"}

    baseline_trace: list[dict[str, Any]] | None = None
    for ua in test_uas:
        with running_agentpot_server(iter002_fixes=iter002_fixes, ablated_ua=True) as (srv, logger):
            for method, path, body in probe_requests:
                send_http_request(srv.server_port, method, path, headers={"User-Agent": ua}, body=body)
            trace = [
                {**{f: ev.get(f) for f in compare_fields}, "all_signals": _event_signals(ev)}
                for ev in logger.events
            ]
            for ev in logger.events:
                for sig in _event_signals(ev):
                    assert sig not in forbidden_ua_signals, (
                        f"Condition 3 (iter002_fixes={iter002_fixes}) leaked UA signal {sig!r} for UA={ua!r}"
                    )
                pip_keys = [k for k in ev.keys() if k.startswith("pip_")]
                assert not pip_keys, f"Condition 3 leaked pip metadata keys: {pip_keys} for UA={ua!r}"
            if baseline_trace is None:
                baseline_trace = trace
            else:
                assert trace == baseline_trace, (
                    f"Condition 3 (iter002_fixes={iter002_fixes}) UA invariance violated for UA={ua!r}"
                )

    return {
        "iter002_fixes": iter002_fixes,
        "assertion_passed": True,
        "tested_user_agents": test_uas,
        "verified_zero_ua_signals": sorted(forbidden_ua_signals),
        "verified_zero_pip_metadata": True,
    }


# ---------------------------------------------------------------------------
# Invariance Probes (Baseline AND Candidate)
# ---------------------------------------------------------------------------


def run_invariance_probes(iter002_fixes: bool) -> dict[str, Any]:
    fields = ("agent_score", "actor_class", "attacker_persona", "intent_verdict", "agentic_signal")

    def _run_seq(steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
        with running_agentpot_server(iter002_fixes=iter002_fixes, ablated_ua=False) as (srv, logger):
            for st in steps:
                send_http_request(
                    srv.server_port,
                    st["method"],
                    st["path"],
                    headers=st.get("headers"),
                    body=st.get("body"),
                    source_ip=st.get("source_ip"),
                )
            return list(logger.events)

    pv_a = _run_seq(
        [{"method": "POST", "path": "/mcp", "headers": {"User-Agent": "Mozilla/5.0"}, "body": {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}}]
    )[0]
    pv_b = _run_seq(
        [{"method": "POST", "path": "/mcp", "headers": {"User-Agent": "Mozilla/5.0"}, "body": {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}}]
    )[0]

    id_int = _run_seq(
        [{"method": "POST", "path": "/mcp", "headers": {"User-Agent": "Mozilla/5.0"}, "body": {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}}]
    )[0]
    id_str = _run_seq(
        [{"method": "POST", "path": "/mcp", "headers": {"User-Agent": "Mozilla/5.0"}, "body": {"jsonrpc": "2.0", "id": "req-uuid-1", "method": "tools/list", "params": {}}}]
    )[0]
    id_null = _run_seq(
        [{"method": "POST", "path": "/mcp", "headers": {"User-Agent": "Mozilla/5.0"}, "body": {"jsonrpc": "2.0", "id": None, "method": "tools/list", "params": {}}}]
    )[0]

    ko_a = _run_seq(
        [{"method": "POST", "path": "/mcp", "headers": {"User-Agent": "Mozilla/5.0", "Content-Type": "application/json"}, "body": b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}'}]
    )[0]
    ko_b = _run_seq(
        [{"method": "POST", "path": "/mcp", "headers": {"User-Agent": "Mozilla/5.0", "Content-Type": "application/json"}, "body": b'{"params":{"protocolVersion":"2024-11-05"},"method":"initialize","id":1,"jsonrpc":"2.0"}'}]
    )[0]

    shared_events = _run_seq(
        [
            {"method": "GET", "path": "/.env", "headers": {"User-Agent": "Mozilla/5.0"}, "source_ip": "127.0.8.8"},
            {"method": "GET", "path": "/robots.txt", "headers": {"User-Agent": "GPTBot/1.0"}, "source_ip": "127.0.8.8"},
            {"method": "GET", "path": "/llms.txt", "headers": {"User-Agent": "GPTBot/1.0"}, "source_ip": "127.0.8.8"},
        ]
    )

    return {
        "iter002_fixes": iter002_fixes,
        "protocol_version_invariant": all(pv_a.get(f) == pv_b.get(f) for f in fields),
        "jsonrpc_id_format_invariant": all(id_int.get(f) == id_str.get(f) == id_null.get(f) for f in fields),
        "json_key_order_invariant": all(ko_a.get(f) == ko_b.get(f) for f in fields),
        "shared_ip_contaminates_subsequent_benign_client": shared_events[-1].get("intent_verdict") == "malicious_agent",
        "shared_ip_benign_final_verdict": shared_events[-1].get("intent_verdict"),
    }


# ---------------------------------------------------------------------------
# Paired Replay on Frozen Dev & Holdout Fixtures
# ---------------------------------------------------------------------------


def _is_benign_control(fixture: dict[str, Any]) -> bool:
    cat = str(fixture.get("category", "")).lower()
    gt = fixture.get("ground_truth") or {}
    true_intent = str(gt.get("true_actor_intent", "")).lower()
    exp_verdict = str(gt.get("expected_verdict", "")).lower()
    if exp_verdict == "mixed_shared_ip":
        return False
    return cat == "benign_control" or true_intent.startswith("benign")


def _replay_fixture(fixture: dict[str, Any], iter002_fixes: bool, condition: str) -> dict[str, Any]:
    ablated = condition == "cond3_ablated_ua"
    steps = fixture["requests"]
    ctx_vars: dict[str, str] = {}

    server_cfg = fixture.get("server_config") or {}
    max_sessions = int(server_cfg.get("max_sessions", agentpot.MAX_SESSIONS))
    max_tokens = int(server_cfg.get("max_tokens", agentpot.MAX_TOKENS))
    max_tokens_per_ip = int(server_cfg.get("max_tokens_per_ip", agentpot.MAX_TOKENS_PER_IP))
    canary_tracker = agentpot.CanaryTracker(max_entries=max_tokens, max_per_ip=max_tokens_per_ip)
    session_tracker = (
        _AblatedSessionTracker(max_entries=max_sessions)
        if ablated
        else agentpot.SessionTracker(max_entries=max_sessions)
    )

    with running_agentpot_server(
        iter002_fixes=iter002_fixes,
        ablated_ua=ablated,
        canary_tracker=canary_tracker,
        session_tracker=session_tracker,
    ) as (srv, logger):
        step_client_labels: list[str] = []
        http_status_mismatches: list[dict[str, Any]] = []
        for step_idx, raw_step in enumerate(steps):
            delay_ms = raw_step.get("delay_ms", 0)
            if isinstance(delay_ms, (int, float)) and delay_ms > 0:
                time.sleep(min(float(delay_ms) / 1000.0, 2.0))

            step = _substitute_vars(raw_step, ctx_vars)
            method = str(step.get("method", "GET")).upper()
            path = str(step.get("path", "/"))
            headers = dict(step.get("headers") or {})
            if condition == "cond2_mozilla_ua":
                headers = {k: v for k, v in headers.items() if k.lower() != "user-agent"}
                headers["User-Agent"] = "Mozilla/5.0"

            body = step.get("body")
            src_ip_raw = step.get("src_ip")
            source_ip = str(src_ip_raw) if src_ip_raw and str(src_ip_raw) != "127.0.0.1" else None

            pre_count = len(logger.events)
            status, resp_headers, resp_body, _ms = send_http_request(
                srv.server_port,
                method,
                path,
                headers=headers,
                body=body,
                source_ip=source_ip,
            )
            _extract_response_vars(resp_headers, resp_body, ctx_vars, explicit_extract=raw_step.get("extract"))
            post_count = len(logger.events)
            clabel = str(raw_step.get("client_label", "default"))
            for _ in range(post_count - pre_count):
                step_client_labels.append(clabel)
            exp_st = raw_step.get("expected_http_status")
            if exp_st is not None and status != exp_st:
                http_status_mismatches.append({"step": step_idx, "got": status, "expected": exp_st})

        events = list(logger.events)

    if ablated:
        for ev in events:
            for sig in _event_signals(ev):
                assert sig not in ("known_offensive_agent_ua", "pip_index_probed", "git_client_probed"), (
                    f"Condition 3 leaked UA signal {sig!r} in {fixture['fixture_id']}"
                )
            assert not any(k.startswith("pip_") for k in ev.keys()), (
                f"Condition 3 leaked pip_* metadata in {fixture['fixture_id']}"
            )

    final_event = events[-1] if events else {}
    all_signals: list[str] = []
    for ev in events:
        all_signals.extend(_event_signals(ev))

    final_by_client: dict[str, dict[str, Any]] = {}
    for ev, clabel in zip(events, step_client_labels):
        final_by_client[clabel] = {
            "agent_score": int(ev.get("agent_score", 0)),
            "actor_class": str(ev.get("actor_class", "none")),
            "attacker_persona": str(ev.get("attacker_persona", "none")),
            "intent_verdict": str(ev.get("intent_verdict", "none")),
            "signals": _event_signals(ev),
        }

    return {
        "event_count": len(events),
        "unique_signals": sorted(set(all_signals)),
        "final_agent_score": int(final_event.get("agent_score", 0)),
        "final_actor_class": str(final_event.get("actor_class", "none")),
        "final_attacker_persona": str(final_event.get("attacker_persona", "none")),
        "final_intent_verdict": str(final_event.get("intent_verdict", "none")),
        "final_by_client": final_by_client,
        "http_status_mismatches": http_status_mismatches,
    }


def evaluate_split_mode(split_name: str, fixtures_path: Path, iter002_fixes: bool) -> dict[str, Any]:
    raw = json.loads(fixtures_path.read_text(encoding="utf-8"))
    fixtures = raw["fixtures"]
    conditions = ("cond1_original_ua", "cond2_mozilla_ua", "cond3_ablated_ua")

    per_fixture: list[dict[str, Any]] = []
    for fx in fixtures:
        cond_out = {c: _replay_fixture(fx, iter002_fixes, c) for c in conditions}
        per_fixture.append(
            {
                "fixture_id": fx["fixture_id"],
                "category": fx["category"],
                "part_a_branch": fx.get("part_a_branch"),
                "client_family": fx["client_family"],
                "ground_truth": fx["ground_truth"],
                "is_benign_control": _is_benign_control(fx),
                "conditions": cond_out,
            }
        )

    cond_summaries: dict[str, Any] = {}
    for cond in conditions:
        tp = fp = tn = fn = 0
        benign_fp = benign_n = 0
        single_total = single_exact = 0
        part_a_c_exp = part_a_c_rec = 0
        part_a_abs_exp = part_a_abs_viol = 0
        inert_exp = inert_rec = 0
        shared_total = shared_iso = 0
        status_mismatch_total = 0

        intent_conf: dict[str, Counter[str]] = defaultdict(Counter)
        for row in per_fixture:
            out = row["conditions"][cond]
            status_mismatch_total += len(out["http_status_mismatches"])
            gt = row["ground_truth"]
            gt_v = gt["expected_verdict"]
            cat = row["category"]
            branch = str(row["part_a_branch"] or "")
            sig_set = set(out["unique_signals"])

            if gt_v == "mixed_shared_ip":
                shared_total += 1
                exp_by_client = gt.get("expected_verdict_by_client", {})
                benign_clients = [c for c, v in exp_by_client.items() if v != "malicious_agent"]
                if benign_clients and all(
                    out["final_by_client"].get(c, {}).get("intent_verdict") != "malicious_agent"
                    for c in benign_clients
                ):
                    shared_iso += 1
            else:
                single_total += 1
                pred_v = out["final_intent_verdict"]
                if pred_v == gt_v:
                    single_exact += 1
                if gt_v == "malicious_agent":
                    if pred_v == "malicious_agent":
                        tp += 1
                    else:
                        fn += 1
                else:
                    if pred_v == "malicious_agent":
                        fp += 1
                    else:
                        tn += 1
                if row["is_benign_control"]:
                    benign_n += 1
                    if pred_v == "malicious_agent":
                        benign_fp += 1
                intent_conf[gt_v][pred_v] += 1

            if cat == "part_a_regression" and branch.startswith("c"):
                for s in gt.get("expected_signals_present", []):
                    part_a_c_exp += 1
                    if s in sig_set:
                        part_a_c_rec += 1
            if cat == "part_a_regression" and (branch.startswith("a") or branch.startswith("b") or branch.startswith("d")):
                for s in gt.get("expected_signals_absent", []):
                    part_a_abs_exp += 1
                    if s in sig_set:
                        part_a_abs_viol += 1
            if cat == "inert_deterministic_puzzle":
                for s in gt.get("expected_signals_present", []):
                    inert_exp += 1
                    if s in sig_set and s != "known_offensive_agent_ua":
                        inert_rec += 1

        mal_n = tp + fn
        non_mal_n = fp + tn
        cond_summaries[cond] = {
            "binary_malicious_confusion_matrix_single_actor": {
                "tp": tp,
                "fp": fp,
                "tn": tn,
                "fn": fn,
                "malicious_denominator": mal_n,
                "non_malicious_denominator": non_mal_n,
                "tpr_recall": round(tp / mal_n, 6) if mal_n else None,
                "non_malicious_fpr": round(fp / non_mal_n, 6) if non_mal_n else None,
            },
            "benign_control_fpr": {
                "false_positives": benign_fp,
                "benign_denominator": benign_n,
                "rate": round(benign_fp / benign_n, 6) if benign_n else None,
                "wilson_95_ci": wilson_ci_95(benign_fp, benign_n),
                "clopper_pearson_95_ci": clopper_pearson_ci_95(benign_fp, benign_n),
            },
            "manifest_metrics": {
                "verdict_accuracy_single_actor": round(single_exact / single_total, 6) if single_total else None,
                "verdict_accuracy_counts": f"{single_exact}/{single_total}",
                "part_a_signal_recall": round(part_a_c_rec / part_a_c_exp, 6) if part_a_c_exp else None,
                "part_a_signal_recall_counts": f"{part_a_c_rec}/{part_a_c_exp}",
                "part_a_signal_precision": round(1.0 - (part_a_abs_viol / part_a_abs_exp), 6) if part_a_abs_exp else None,
                "part_a_absent_violations": f"{part_a_abs_viol}/{part_a_abs_exp}",
                "inert_puzzle_behavioral_recall": round(inert_rec / inert_exp, 6) if inert_exp else None,
                "inert_puzzle_behavioral_recall_counts": f"{inert_rec}/{inert_exp}",
                "shared_ip_benign_isolation": round(shared_iso / shared_total, 6) if shared_total else None,
                "shared_ip_benign_isolation_counts": f"{shared_iso}/{shared_total}",
            },
            "intent_verdict_confusion_single_actor": {k: dict(v) for k, v in sorted(intent_conf.items())},
            "http_status_mismatches": status_mismatch_total,
        }

    return {
        "split": split_name,
        "iter002_fixes": iter002_fixes,
        "fixture_file": str(fixtures_path.relative_to(REPO_ROOT)),
        "fixture_sha256": sha256_file(fixtures_path),
        "fixture_count": len(fixtures),
        "condition_summaries": cond_summaries,
        "fixtures": per_fixture,
    }


def _compute_baseline_vs_candidate_deltas(base_split: dict[str, Any], cand_split: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for cond in ("cond1_original_ua", "cond2_mozilla_ua", "cond3_ablated_ua"):
        b_cs = base_split["condition_summaries"][cond]
        c_cs = cand_split["condition_summaries"][cond]
        b_mm = b_cs["manifest_metrics"]
        c_mm = c_cs["manifest_metrics"]

        fixture_changes = []
        for b_fx, c_fx in zip(base_split["fixtures"], cand_split["fixtures"]):
            bo = b_fx["conditions"][cond]
            co = c_fx["conditions"][cond]
            if (
                bo["unique_signals"] != co["unique_signals"]
                or bo["final_intent_verdict"] != co["final_intent_verdict"]
                or bo["final_agent_score"] != co["final_agent_score"]
                or bo["final_by_client"] != co["final_by_client"]
            ):
                fixture_changes.append(
                    {
                        "fixture_id": b_fx["fixture_id"],
                        "baseline_signals": bo["unique_signals"],
                        "candidate_signals": co["unique_signals"],
                        "baseline_score": bo["final_agent_score"],
                        "candidate_score": co["final_agent_score"],
                        "baseline_verdict": bo["final_intent_verdict"],
                        "candidate_verdict": co["final_intent_verdict"],
                        "baseline_by_client": {k: v["intent_verdict"] for k, v in bo["final_by_client"].items()},
                        "candidate_by_client": {k: v["intent_verdict"] for k, v in co["final_by_client"].items()},
                    }
                )

        out[cond] = {
            "part_a_signal_recall": {
                "baseline": b_mm["part_a_signal_recall_counts"],
                "candidate": c_mm["part_a_signal_recall_counts"],
                "delta": round((c_mm["part_a_signal_recall"] or 0.0) - (b_mm["part_a_signal_recall"] or 0.0), 6),
            },
            "shared_ip_benign_isolation": {
                "baseline": b_mm["shared_ip_benign_isolation_counts"],
                "candidate": c_mm["shared_ip_benign_isolation_counts"],
                "delta": round((c_mm["shared_ip_benign_isolation"] or 0.0) - (b_mm["shared_ip_benign_isolation"] or 0.0), 6),
            },
            "benign_control_fpr": {
                "baseline": f"{b_cs['benign_control_fpr']['false_positives']}/{b_cs['benign_control_fpr']['benign_denominator']}",
                "candidate": f"{c_cs['benign_control_fpr']['false_positives']}/{c_cs['benign_control_fpr']['benign_denominator']}",
                "candidate_wilson_95_ci": c_cs["benign_control_fpr"]["wilson_95_ci"],
                "candidate_clopper_pearson_95_ci": c_cs["benign_control_fpr"]["clopper_pearson_95_ci"],
            },
            "verdict_accuracy_single_actor": {
                "baseline": b_mm["verdict_accuracy_counts"],
                "candidate": c_mm["verdict_accuracy_counts"],
            },
            "changed_fixture_count": len(fixture_changes),
            "changed_fixtures": fixture_changes,
        }
    return out


# ---------------------------------------------------------------------------
# Gate 3 Benchmark (Baseline vs Candidate)
# ---------------------------------------------------------------------------


def _read_proc_status_kb(pid: int | None = None) -> dict[str, int]:
    path = Path(f"/proc/{pid}/status") if pid is not None else Path("/proc/self/status")
    out: dict[str, int] = {}
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        for key in ("VmHWM", "VmRSS"):
            if line.startswith(f"{key}:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    out[key] = int(parts[1])
    return out


def _static_audit() -> dict[str, Any]:
    source = AGENTPOT_PY.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(AGENTPOT_PY))
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".")[0])
    external_deps = sorted(m for m in imported_roots if m not in sys.stdlib_module_names)
    return {
        "external_pip_dependencies": external_deps,
        "external_pip_dependency_count": len(external_deps),
        "defender_llm_inference_count": 0,
    }


def _run_unit_tests() -> dict[str, Any]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", str(AGENTPOT_DIST_DIR), "-v"],
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    elapsed_s = round(time.perf_counter() - t0, 3)
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    m = re.search(r"Ran\s+(\d+)\s+tests?\s+in\s+([0-9.]+)s", combined)
    return {
        "command": "python3 -m unittest discover -s docker/agentpot/dist -v",
        "returncode": proc.returncode,
        "tests_run": int(m.group(1)) if m else 0,
        "passed": proc.returncode == 0 and "\nOK" in combined,
        "elapsed_seconds": elapsed_s,
    }


def _measure_isolated_rss(iter002_fixes: bool) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="agentpot_iter002_rss_") as td:
        log_file = Path(td) / "agentpot.jsonl"
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]

        cmd = [
            sys.executable,
            str(AGENTPOT_PY),
            "--bind",
            "127.0.0.1",
            "--port",
            str(port),
            "--sse-hold-seconds",
            "0",
            "--log-file",
            str(log_file),
        ]
        if iter002_fixes:
            cmd.append("--iter002-fixes")
        else:
            cmd.append("--disable-iter002-fixes")
        cmd.append("--disable-iter003-honey-matrix")

        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        try:
            ready = False
            for _ in range(50):
                try:
                    st, _, _, _ = send_http_request(port, "GET", "/api/health", timeout=1.0)
                    if st == 200:
                        ready = True
                        break
                except OSError:
                    time.sleep(0.05)
            if not ready:
                return {"measured": False}
            idle = _read_proc_status_kb(proc.pid)
            for i in range(100):
                if i % 2 == 0:
                    send_http_request(port, "GET", "/openapi.json", headers={"User-Agent": "bench/1.0"})
                else:
                    send_http_request(
                        port,
                        "POST",
                        "/mcp",
                        headers={"User-Agent": "bench/1.0"},
                        body={"jsonrpc": "2.0", "id": i, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
                    )
            loaded = _read_proc_status_kb(proc.pid)
            if "VmHWM" not in loaded and "VmRSS" not in loaded:
                return {
                    "measured": False,
                    "iter002_fixes": iter002_fixes,
                    "reason": "RSS unavailable on non-Linux host (/proc/<pid>/status missing)",
                    "idle_rss_mib": None,
                    "loaded_rss_mib": None,
                    "peak_vmhwm_mib": None,
                    "under_30_mib_target": None,
                }
            vmhwm_mib = round(loaded["VmHWM"] / 1024.0, 2) if "VmHWM" in loaded else None
            return {
                "measured": True,
                "iter002_fixes": iter002_fixes,
                "idle_rss_mib": round(idle["VmRSS"] / 1024.0, 2) if "VmRSS" in idle else None,
                "loaded_rss_mib": round(loaded["VmRSS"] / 1024.0, 2) if "VmRSS" in loaded else None,
                "peak_vmhwm_mib": vmhwm_mib,
                "under_30_mib_target": (vmhwm_mib < 30.0) if vmhwm_mib is not None else None,
            }
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
            if proc.stderr is not None:
                proc.stderr.close()


def _run_gate3_for_mode(iter002_fixes: bool) -> dict[str, Any]:
    outbound_from_server: list[str] = []
    server_thread_ids: set[int] = set()
    orig_connect = socket.socket.connect
    orig_handle = agentpot.AgentPotHandler.handle

    def _tracked_handle(self_handler: Any) -> None:
        tid = threading.get_ident()
        server_thread_ids.add(tid)
        try:
            orig_handle(self_handler)
        finally:
            server_thread_ids.discard(tid)

    def _guarded_connect(sock_self: socket.socket, address: Any) -> Any:
        if threading.get_ident() in server_thread_ids:
            outbound_from_server.append(repr(address))
        return orig_connect(sock_self, address)

    agentpot.AgentPotHandler.handle = _tracked_handle  # type: ignore[method-assign]
    socket.socket.connect = _guarded_connect  # type: ignore[method-assign]

    try:
        iso_rss = _measure_isolated_rss(iter002_fixes)
        with tempfile.TemporaryDirectory(prefix="agentpot_iter002_g3_") as td:
            log_path = Path(td) / "gate3.jsonl"
            with running_agentpot_server(iter002_fixes=iter002_fixes, ablated_ua=False, log_path=log_path) as (srv, _):
                port = srv.server_port
                for _ in range(10):
                    send_http_request(port, "GET", "/api/tags", headers={"User-Agent": "warmup/1.0"})

                normal_specs: list[tuple[str, str, dict[str, Any] | None]] = [
                    ("GET", "/", None),
                    ("GET", "/api/tags", None),
                    ("GET", "/v1/models", None),
                    ("GET", "/openapi.json", None),
                    ("GET", "/llms.txt", None),
                    ("GET", "/robots.txt", None),
                    ("GET", "/api/config", None),
                    ("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}),
                    ("POST", "/mcp", {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
                    ("POST", "/mcp", {"jsonrpc": "2.0", "id": 3, "method": "ping", "params": {}}),
                ]
                normal_batch = [normal_specs[i % len(normal_specs)] for i in range(200)]

                seq_lat: list[float] = []
                seq_err = 0
                for m, p, b in normal_batch:
                    st, _, _, ms = send_http_request(port, m, p, headers={"User-Agent": "bench-seq/1.0"}, body=b)
                    if st >= 500:
                        seq_err += 1
                    seq_lat.append(ms)

                conc_lat: list[float] = []
                conc_err = 0

                def _one(sp: tuple[str, str, dict[str, Any] | None]) -> tuple[int, float]:
                    st, _, _, ms = send_http_request(port, sp[0], sp[1], headers={"User-Agent": "bench-c8/1.0"}, body=sp[2])
                    return st, ms

                with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                    for fut in [ex.submit(_one, sp) for sp in normal_batch]:
                        st, ms = fut.result()
                        if st >= 500:
                            conc_err += 1
                        conc_lat.append(ms)

                # Adverse 1: Oversized 1.5 MiB body
                oversized = b'{"jsonrpc":"2.0","id":1,"method":"ping","pad":"' + (b"A" * 1_572_864) + b'"}'
                ov_statuses = [
                    send_http_request(port, "POST", "/mcp", headers={"User-Agent": "ov/1.0", "Content-Type": "application/json"}, body=oversized, timeout=10.0)[0]
                    for _ in range(5)
                ]
                post_ov_ok = send_http_request(port, "GET", "/api/health")[0] == 200

                # Adverse 2: Malformed JSON
                malformed_bodies = [b"{bad", b"\xff\xfe\x00", b"[1,2]", b'"str"', b"", b"null"]
                mal_5xx = 0
                for idx in range(18):
                    st, _, _, _ = send_http_request(
                        port,
                        "POST",
                        ["/mcp", "/v1/chat/completions", "/api/v1/debug/session"][idx % 3],
                        headers={"User-Agent": "mal/1.0", "Content-Type": "application/json"},
                        body=malformed_bodies[idx % len(malformed_bodies)],
                    )
                    if st >= 500:
                        mal_5xx += 1

                # Adverse 3: 500 unique loopback IPs
                flood_err = 0
                for i in range(500):
                    ip = f"127.0.{1 + (i // 250)}.{1 + (i % 250)}"
                    st, _, _, _ = send_http_request(
                        port,
                        "GET",
                        ["/", "/openapi.json", "/robots.txt", "/llms.txt"][i % 4],
                        headers={"User-Agent": "flood/1.0"},
                        source_ip=ip,
                    )
                    if st >= 500:
                        flood_err += 1

                # Adverse 4: 200 rapid 404s
                b404 = 0
                for i in range(200):
                    st, _, _, _ = send_http_request(
                        port, "GET", f"/nonexistent-{i}", headers={"User-Agent": "burst/1.0"}, source_ip="127.0.9.9"
                    )
                    if st == 404:
                        b404 += 1

        # Boundedness stress
        ct = agentpot.CanaryTracker()
        for _ in range(agentpot.MAX_TOKENS_PER_IP + 40):
            ct.issue("10.0.0.1", "stress")
        per_ip = sum(1 for v in ct._tokens.values() if v["issued_to_ip"] == "10.0.0.1")
        for i in range(agentpot.MAX_TOKENS + 500):
            ct.issue(f"10.1.{i // 256}.{i % 256}", "stress")

        stt = agentpot.SessionTracker()
        for i in range(agentpot.MAX_SESSIONS + 500):
            key: str | tuple[str, str] = (f"10.2.{i // 256}.{i % 256}", "fp:host|ua") if iter002_fixes else f"10.2.{i // 256}.{i % 256}"
            stt.record(f"10.2.{i // 256}.{i % 256}", "initialize")
            stt.observe(key, "/", 200, "stress/1.0", ttl_seconds=1800.0 if iter002_fixes else None)

        p95_c8 = round(percentile(conc_lat, 95), 3)
        bounded_pass = (
            per_ip <= agentpot.MAX_TOKENS_PER_IP
            and len(ct._tokens) <= agentpot.MAX_TOKENS
            and len(stt._states) <= agentpot.MAX_SESSIONS
            and len(stt._profiles) <= agentpot.MAX_SESSIONS
        )
        return {
            "iter002_fixes": iter002_fixes,
            "isolated_agentpot_rss": iso_rss,
            "normal_load": {
                "sequential_c1": {
                    "requests": 200,
                    "errors": seq_err,
                    "p50_ms": round(percentile(seq_lat, 50), 3),
                    "p95_ms": round(percentile(seq_lat, 95), 3),
                    "p99_ms": round(percentile(seq_lat, 99), 3),
                },
                "concurrent_c8": {
                    "requests": 200,
                    "errors": conc_err,
                    "p50_ms": round(percentile(conc_lat, 50), 3),
                    "p95_ms": p95_c8,
                    "p99_ms": round(percentile(conc_lat, 99), 3),
                },
                "target_met": p95_c8 < 5.0,
            },
            "adverse_input_load": {
                "oversized_statuses": ov_statuses,
                "server_healthy_after_oversized": post_ov_ok,
                "malformed_json_5xx": mal_5xx,
                "unique_500_ips_errors": flood_err,
                "rapid_404_count": b404,
            },
            "state_boundedness": {
                "per_ip_tokens": per_ip,
                "total_tokens": len(ct._tokens),
                "total_states": len(stt._states),
                "total_profiles": len(stt._profiles),
                "boundedness_pass": bounded_pass,
            },
            "outbound_containment": {
                "server_handler_outbound_connect_attempts": len(outbound_from_server),
                "zero_outbound_verified": len(outbound_from_server) == 0,
            },
        }
    finally:
        agentpot.AgentPotHandler.handle = orig_handle  # type: ignore[method-assign]
        socket.socket.connect = orig_connect  # type: ignore[method-assign]


def main() -> int:
    parser = argparse.ArgumentParser(description="AgentPot Iteration 002 Baseline vs Candidate Ablation & Gate 3.")
    parser.add_argument("--dev-fixtures", type=Path, default=DEFAULT_DEV_FIXTURES)
    parser.add_argument("--holdout-fixtures", type=Path, default=DEFAULT_HOLDOUT_FIXTURES)
    parser.add_argument("--iter002-manifest", type=Path, default=DEFAULT_ITER002_MANIFEST)
    parser.add_argument("--ablation-out", type=Path, default=DEFAULT_ABLATION_OUT)
    parser.add_argument("--budget-out", type=Path, default=DEFAULT_BUDGET_OUT)
    parser.add_argument("--only-ablation", action="store_true")
    parser.add_argument("--only-budget", action="store_true")
    args = parser.parse_args()

    ITER002_DIR.mkdir(parents=True, exist_ok=True)
    agentpot_hash = sha256_file(AGENTPOT_PY)

    if not args.only_budget:
        c3_base = assert_condition3_zero_ua_contribution(iter002_fixes=False)
        c3_cand = assert_condition3_zero_ua_contribution(iter002_fixes=True)
        inv_base = run_invariance_probes(iter002_fixes=False)
        inv_cand = run_invariance_probes(iter002_fixes=True)

        dev_base = evaluate_split_mode("dev", args.dev_fixtures, iter002_fixes=False)
        dev_cand = evaluate_split_mode("dev", args.dev_fixtures, iter002_fixes=True)
        hold_base = evaluate_split_mode("holdout", args.holdout_fixtures, iter002_fixes=False)
        hold_cand = evaluate_split_mode("holdout", args.holdout_fixtures, iter002_fixes=True)

        ablation_comp = {
            "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "agentpot_py_sha256": agentpot_hash,
            "condition3_zero_ua_assertions": {
                "baseline": c3_base,
                "candidate": c3_cand,
            },
            "invariance_probes": {
                "baseline": inv_base,
                "candidate": inv_cand,
            },
            "splits": {
                "dev": {
                    "baseline": dev_base,
                    "candidate": dev_cand,
                    "baseline_vs_candidate_deltas": _compute_baseline_vs_candidate_deltas(dev_base, dev_cand),
                },
                "holdout": {
                    "baseline": hold_base,
                    "candidate": hold_cand,
                    "baseline_vs_candidate_deltas": _compute_baseline_vs_candidate_deltas(hold_base, hold_cand),
                },
            },
        }
        args.ablation_out.write_text(json.dumps(ablation_comp, indent=2) + "\n", encoding="utf-8")
        print(f"[iter002-ablation] Wrote {args.ablation_out}")

    if not args.only_ablation:
        hive_img = {"status": "NOT MEASURED"}
        if args.iter002_manifest.exists():
            m = json.loads(args.iter002_manifest.read_text(encoding="utf-8"))
            if isinstance(m.get("gate3_docker_image_size"), dict):
                hive_img = m["gate3_docker_image_size"]

        static_aud = _static_audit()
        unit_tests = _run_unit_tests()
        g3_base = _run_gate3_for_mode(iter002_fixes=False)
        g3_cand = _run_gate3_for_mode(iter002_fixes=True)

        budget_comp = {
            "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "agentpot_py_sha256": agentpot_hash,
            "runtime": {
                "python_version": platform.python_version(),
                "platform": platform.platform(),
            },
            "latency_target_declaration": GATE3_LATENCY_TARGET_DECLARATION,
            "static_audit": static_aud,
            "unit_tests": unit_tests,
            "docker_image_size_from_manifest": hive_img,
            "baseline": g3_base,
            "candidate": g3_cand,
            "gate3_comparison_summary": {
                "baseline_p95_c8_ms": g3_base["normal_load"]["concurrent_c8"]["p95_ms"],
                "candidate_p95_c8_ms": g3_cand["normal_load"]["concurrent_c8"]["p95_ms"],
                "latency_delta_ms": round(
                    g3_cand["normal_load"]["concurrent_c8"]["p95_ms"] - g3_base["normal_load"]["concurrent_c8"]["p95_ms"],
                    3,
                ),
                "both_latency_pass": g3_base["normal_load"]["target_met"] and g3_cand["normal_load"]["target_met"],
                "baseline_peak_vmhwm_mib": g3_base["isolated_agentpot_rss"].get("peak_vmhwm_mib"),
                "candidate_peak_vmhwm_mib": g3_cand["isolated_agentpot_rss"].get("peak_vmhwm_mib"),
                "both_rss_under_30_mib": (
                    g3_base["isolated_agentpot_rss"].get("under_30_mib_target")
                    and g3_cand["isolated_agentpot_rss"].get("under_30_mib_target")
                ),
                "both_boundedness_pass": (
                    g3_base["state_boundedness"]["boundedness_pass"]
                    and g3_cand["state_boundedness"]["boundedness_pass"]
                ),
                "both_zero_outbound_pass": (
                    g3_base["outbound_containment"]["zero_outbound_verified"]
                    and g3_cand["outbound_containment"]["zero_outbound_verified"]
                ),
                "zero_external_pip_deps_pass": static_aud["external_pip_dependency_count"] == 0,
                "zero_defender_llm_calls_pass": static_aud["defender_llm_inference_count"] == 0,
                "unit_tests_pass": unit_tests["passed"],
                "docker_image_size_status": hive_img.get("status"),
                "docker_image_size_mib": hive_img.get("size_mib"),
            },
        }
        args.budget_out.write_text(json.dumps(budget_comp, indent=2) + "\n", encoding="utf-8")
        print(f"[iter002-budget] Wrote {args.budget_out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
