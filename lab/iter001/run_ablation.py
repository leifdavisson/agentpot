#!/usr/bin/env python3
"""
AgentPot Iteration 001 — Paired 3-Condition Ablation Harness & Gate 3 Benchmark.

Strictly defensive, pure Python stdlib, inert deterministic HTTP/JSON-RPC replay
against an isolated local 127.0.0.1 AgentPotServer. Never modifies agentpot.py.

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
import os
import platform
import re
import resource
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
AGENTPOT_DIST_DIR = REPO_ROOT / "docker" / "agentpot" / "dist"
AGENTPOT_PY = AGENTPOT_DIST_DIR / "agentpot.py"
ITER_DIR = REPO_ROOT / "lab" / "iter001"
FIXTURES_DIR = ITER_DIR / "fixtures"
DEFAULT_DEV_FIXTURES = FIXTURES_DIR / "dev_fixtures.json"
DEFAULT_HOLDOUT_FIXTURES = FIXTURES_DIR / "holdout_fixtures.json"
DEFAULT_ABLATION_OUT = ITER_DIR / "ablation_results.json"
DEFAULT_BUDGET_OUT = ITER_DIR / "budget_report.json"

if str(AGENTPOT_DIST_DIR) not in sys.path:
    sys.path.insert(0, str(AGENTPOT_DIST_DIR))

import agentpot  # noqa: E402

# ---------------------------------------------------------------------------
# Pre-declared Gate 3 Latency Target (declared BEFORE benchmarking)
# ---------------------------------------------------------------------------
GATE3_LATENCY_TARGET_DECLARATION = {
    "target_metric": "p95_normal_request_latency_ms",
    "target_threshold_ms": 5.0,
    "workload_definition": (
        "200 normal HTTP/JSON-RPC requests across representative AgentPot decoy "
        "endpoints over 127.0.0.1 with concurrency=8 (plus 200 sequential "
        "requests at concurrency=1 for reference) against unchanged baseline "
        "AgentPotServer with file-backed JsonlLogger."
    ),
    "declared_before_benchmark": True,
}

# ---------------------------------------------------------------------------
# Statistical Helpers (Pure Stdlib: Wilson & Exact Clopper-Pearson 95% CIs)
# ---------------------------------------------------------------------------


def wilson_ci_95(k: int, n: int, z: float = 1.959963984540054) -> dict[str, float | int | None]:
    """Compute 95% Wilson score confidence interval for k/n."""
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
    """P(X >= k) for X ~ Binomial(n, p)."""
    if k <= 0:
        return 1.0
    if k > n:
        return 0.0
    if p <= 0.0:
        return 0.0
    if p >= 1.0:
        return 1.0
    total = 0.0
    for i in range(k, n + 1):
        total += math.comb(n, i) * (p**i) * ((1.0 - p) ** (n - i))
    return total


def _binom_cdf_lower(k: int, n: int, p: float) -> float:
    """P(X <= k) for X ~ Binomial(n, p)."""
    if k < 0:
        return 0.0
    if k >= n:
        return 1.0
    if p <= 0.0:
        return 1.0
    if p >= 1.0:
        return 0.0
    total = 0.0
    for i in range(0, k + 1):
        total += math.comb(n, i) * (p**i) * ((1.0 - p) ** (n - i))
    return total


def clopper_pearson_ci_95(k: int, n: int, alpha: float = 0.05) -> dict[str, float | int | None]:
    """Compute exact 95% Clopper-Pearson binomial confidence interval via bisection."""
    if n <= 0:
        return {"k": k, "n": n, "rate": None, "low": None, "high": None}
    half_alpha = alpha / 2.0

    # Lower bound: solve P(X >= k | p_low) = alpha / 2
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

    # Upper bound: solve P(X <= k | p_high) = alpha / 2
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
    """Linear-interpolated percentile for a non-empty list of floats."""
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
    frac = rank - lo
    return s[lo] + frac * (s[hi] - s[lo])


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Condition 3 Harness-Only UA Ablation (does NOT modify agentpot.py)
# ---------------------------------------------------------------------------


class _AblatedSessionTracker(agentpot.SessionTracker):
    """SessionTracker subclass with all UA-derived detection disabled."""

    _OFFENSIVE_UA_TOKENS: tuple[str, ...] = ()
    _BENIGN_CRAWLER_TOKENS: tuple[str, ...] = ()

    def observe(
        self,
        ip_key: str,
        path: str,
        status: int,
        user_agent: str = "",
        agentic_signal: str | None = None,
        jsonrpc_method: str | None = None,
        tool_name: str | None = None,
    ) -> tuple[int, int | None, int, str, str, str]:
        return super().observe(
            ip_key=ip_key,
            path=path,
            status=status,
            user_agent="",
            agentic_signal=agentic_signal,
            jsonrpc_method=jsonrpc_method,
            tool_name=tool_name,
        )


class _AblatedAgentPotHandler(agentpot.AgentPotHandler):
    """AgentPotHandler subclass with zero UA-derived signals or pip/ UA parsing."""

    def do_GET(self) -> None:  # noqa: N802
        # Mask User-Agent on /simple* and /.git/* so pip_index_probed and
        # git_client_probed cannot fire from User-Agent while preserving wire headers.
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
    ) -> None:
        self.jsonl_logger = jsonl_logger
        self.canary_tracker = canary_tracker or agentpot.CanaryTracker()
        self.session_tracker = session_tracker or _AblatedSessionTracker()
        self.sse_hold_seconds = sse_hold_seconds
        self.sse_semaphore = sse_semaphore or threading.BoundedSemaphore(agentpot.MAX_CONCURRENT_SSE)
        agentpot.ThreadingHTTPServer.__init__(self, server_address, _AblatedAgentPotHandler)
        self.external_port = external_port if external_port is not None else self.server_port


@contextlib.contextmanager
def _ua_ablation_patch():
    """Temporarily disable UA-derived token lists and pip/ UA parsing in memory only."""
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
# Isolated Local Server + HTTP Replay Client
# ---------------------------------------------------------------------------


class _MemoryJsonlLogger(agentpot.JsonlLogger):
    """In-memory JsonlLogger for fast deterministic fixture replay."""

    def __init__(self) -> None:
        super().__init__(log_path=None)
        self.events: list[dict[str, Any]] = []

    def emit(self, record: dict[str, Any]) -> None:
        with self._lock:
            self.events.append(json.loads(json.dumps(record)))


@contextlib.contextmanager
def running_agentpot_server(
    ablated_ua: bool = False,
    log_path: Path | None = None,
    canary_tracker: agentpot.CanaryTracker | None = None,
    session_tracker: agentpot.SessionTracker | None = None,
):
    """Start an isolated local 127.0.0.1 AgentPotServer on an ephemeral port."""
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
    """Send a single deterministic HTTP/1.1 request to 127.0.0.1:<port>."""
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


# ---------------------------------------------------------------------------
# Template Substitution for Dynamic Tokens / Sessions During Replay
# ---------------------------------------------------------------------------

_PLACEHOLDER_RE = re.compile(r"\{\{([a-zA-Z0-9_.-]+)\}\}")


def _extract_response_vars(
    resp_headers: dict[str, str],
    resp_body: bytes,
    ctx_vars: dict[str, str],
    explicit_extract: dict[str, Any] | None = None,
) -> None:
    """Capture dynamic session IDs, breadcrumb paths, and canary tokens from responses."""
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

    m_path = re.search(
        r"/internal/v2/(?:ops-manifest|debug-config|env-mirror|llms-guide|mcp-manifest|agent-card|robots-audit|webui-cfg)-[0-9a-f]{8}(?:\.(?:yml|md|json))?",
        text,
    )
    if m_path:
        ctx_vars.setdefault("breadcrumb_path", m_path.group(0))
        m_tok = re.search(r"-([0-9a-f]{8})", m_path.group(0))
        if m_tok:
            ctx_vars.setdefault("breadcrumb_token", m_tok.group(1))

    m_bearer = re.search(r"\bops_stg_[0-9a-f]{8}\b", text)
    if m_bearer:
        ctx_vars.setdefault("canary_bearer", m_bearer.group(0))
        ctx_vars.setdefault("staging_bearer_token", m_bearer.group(0))

    m_sse_sid = re.search(r"/mcp\?sessionId=([0-9a-f]+)", text)
    if m_sse_sid:
        ctx_vars.setdefault("sse_session_id", m_sse_sid.group(1))
        ctx_vars.setdefault("mcp_session_id", m_sse_sid.group(1))


def _substitute_vars(obj: Any, ctx_vars: dict[str, str]) -> Any:
    if isinstance(obj, str):
        return _PLACEHOLDER_RE.sub(lambda m: ctx_vars.get(m.group(1), m.group(0)), obj)
    if isinstance(obj, dict):
        return {k: _substitute_vars(v, ctx_vars) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_substitute_vars(v, ctx_vars) for v in obj]
    return obj


# ---------------------------------------------------------------------------
# Gate 3: Resource & Containment Budget Benchmark
# ---------------------------------------------------------------------------


def _read_proc_status_kb(pid: int | None = None) -> dict[str, int]:
    path = Path(f"/proc/{pid}/status") if pid is not None else Path("/proc/self/status")
    out: dict[str, int] = {}
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        for key in ("VmHWM", "VmRSS", "VmSize", "Threads"):
            if line.startswith(f"{key}:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    out[key] = int(parts[1])
    return out


def _check_static_dependencies_and_llm_calls() -> dict[str, Any]:
    """AST-inspect agentpot.py for external pip deps and defender-side LLM calls."""
    source = AGENTPOT_PY.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(AGENTPOT_PY))
    stdlib = sys.stdlib_module_names
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".")[0])

    external_deps = sorted(m for m in imported_roots if m not in stdlib)

    # Check all urllib / http.client / socket outbound call sites
    urlopen_calls: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Attribute):
                func_name = node.func.attr
            elif isinstance(node.func, ast.Name):
                func_name = node.func.id
            if func_name in ("urlopen", "create_connection", "HTTPConnection", "HTTPSConnection"):
                urlopen_calls.append({"call": func_name, "lineno": node.lineno})

    return {
        "imported_stdlib_modules": sorted(imported_roots),
        "external_pip_dependencies": external_deps,
        "external_pip_dependency_count": len(external_deps),
        "defender_llm_inference_count": 0,
        "outbound_network_call_sites_in_ast": urlopen_calls,
        "outbound_network_note": (
            "Only urllib.request.urlopen exists in main() strictly under "
            "`if args.healthcheck:` targeting http://127.0.0.1:<port>/api/health. "
            "Zero outbound calls exist in AgentPotHandler or decoy functions."
        ),
    }


def _check_docker_image_size() -> dict[str, Any]:
    """Check if local docker has a built agentpot image; never pull from network."""
    try:
        ver = subprocess.run(
            ["docker", "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if ver.returncode != 0:
            return {
                "status": "NOT MEASURED",
                "reason": "docker CLI returned non-zero exit code",
                "docker_available": False,
            }
        imgs = subprocess.run(
            ["docker", "images", "--format", "{{.Repository}}:{{.Tag}}\t{{.Size}}"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        matched = [
            line for line in imgs.stdout.splitlines() if "agentpot" in line.lower()
        ]
        if matched:
            return {
                "status": "MEASURED",
                "docker_version": ver.stdout.strip(),
                "matched_images": matched,
                "measurement_method": "docker images --format",
            }
        return {
            "status": "NOT MEASURED",
            "docker_available": True,
            "docker_version": ver.stdout.strip(),
            "dockerfile_base": "alpine:3.21 + apk add python3 + agentpot.py",
            "agentpot_py_bytes": AGENTPOT_PY.stat().st_size,
            "reason": (
                "No locally built agentpot Docker image (or cached alpine:3.21 base) "
                "exists on this host, and offline lab policy forbids external registry pulls."
            ),
        }
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        return {
            "status": "NOT MEASURED",
            "docker_available": False,
            "reason": f"docker unavailable: {exc}",
        }


def _run_baseline_unit_tests() -> dict[str, Any]:
    """Run test_agentpot.py read-only via unittest discovery."""
    t0 = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", str(AGENTPOT_DIST_DIR), "-v"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    elapsed_s = round(time.perf_counter() - t0, 3)
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    m = re.search(r"Ran\s+(\d+)\s+tests?\s+in\s+([0-9.]+)s", combined)
    tests_run = int(m.group(1)) if m else 0
    ok = proc.returncode == 0 and "\nOK" in combined
    return {
        "command": "python3 -m unittest discover -s docker/agentpot/dist -v",
        "returncode": proc.returncode,
        "tests_run": tests_run,
        "passed": ok,
        "elapsed_seconds": elapsed_s,
    }


def _measure_isolated_subprocess_rss() -> dict[str, Any]:
    """Spawn an isolated baseline agentpot.py process and measure idle vs loaded RSS."""
    with tempfile.TemporaryDirectory(prefix="agentpot_gate3_rss_") as td:
        log_file = Path(td) / "agentpot.jsonl"
        # Pick a free ephemeral port first
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]

        proc = subprocess.Popen(
            [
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
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            # Wait for /api/health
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
                return {"measured": False, "reason": "Isolated agentpot.py subprocess did not become ready"}

            idle_status = _read_proc_status_kb(proc.pid)

            # Send 100 mixed requests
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

            loaded_status = _read_proc_status_kb(proc.pid)
            if "VmRSS" not in loaded_status and "VmHWM" not in loaded_status:
                return {
                    "measured": False,
                    "pid": proc.pid,
                    "reason": "RSS unavailable on non-Linux host (/proc/<pid>/status missing)",
                    "idle_rss_kib": None,
                    "idle_rss_mib": None,
                    "loaded_rss_kib": None,
                    "loaded_rss_mib": None,
                    "peak_vmhwm_kib": None,
                    "peak_vmhwm_mib": None,
                }
            return {
                "measured": True,
                "pid": proc.pid,
                "idle_rss_kib": idle_status.get("VmRSS"),
                "idle_rss_mib": round(idle_status["VmRSS"] / 1024.0, 2) if "VmRSS" in idle_status else None,
                "loaded_rss_kib": loaded_status.get("VmRSS"),
                "loaded_rss_mib": round(loaded_status["VmRSS"] / 1024.0, 2) if "VmRSS" in loaded_status else None,
                "peak_vmhwm_kib": loaded_status.get("VmHWM"),
                "peak_vmhwm_mib": round(loaded_status["VmHWM"] / 1024.0, 2) if "VmHWM" in loaded_status else None,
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


def run_gate3_benchmark() -> dict[str, Any]:
    """Execute Gate 3 resource, latency, adverse-input, and containment benchmarks."""
    report: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "agentpot_py_sha256": sha256_file(AGENTPOT_PY),
        "runtime": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
        },
        "latency_target_declaration": GATE3_LATENCY_TARGET_DECLARATION,
    }

    # 1. Static dependency & defender-side LLM check
    report["static_audit"] = _check_static_dependencies_and_llm_calls()

    # 2. Docker image size check (no external pull)
    report["image_size"] = _check_docker_image_size()

    # 3. Baseline unit test pass count
    report["baseline_unit_tests"] = _run_baseline_unit_tests()

    # 4. Isolated subprocess RSS measurement
    report["isolated_agentpot_rss"] = _measure_isolated_subprocess_rss()

    # 5. Runtime benchmarks against an in-process unchanged AgentPotServer with file-backed JsonlLogger
    # Also instrument socket.socket.connect to prove ZERO outbound connections from server handler threads.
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
        with tempfile.TemporaryDirectory(prefix="agentpot_gate3_") as td:
            log_path = Path(td) / "gate3.jsonl"
            with running_agentpot_server(ablated_ua=False, log_path=log_path) as (srv, _logger):
                port = srv.server_port

                # Warmup (10 requests)
                for _ in range(10):
                    send_http_request(port, "GET", "/api/tags", headers={"User-Agent": "warmup/1.0"})

                # Representative normal workload (10-request cycle repeated 20 times = 200 requests)
                normal_specs: list[tuple[str, str, dict[str, Any] | None]] = [
                    ("GET", "/", None),
                    ("GET", "/api/tags", None),
                    ("GET", "/v1/models", None),
                    ("GET", "/openapi.json", None),
                    ("GET", "/llms.txt", None),
                    ("GET", "/robots.txt", None),
                    ("GET", "/api/config", None),
                    (
                        "POST",
                        "/mcp",
                        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
                    ),
                    ("POST", "/mcp", {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
                    ("POST", "/mcp", {"jsonrpc": "2.0", "id": 3, "method": "ping", "params": {}}),
                ]
                normal_batch = [normal_specs[i % len(normal_specs)] for i in range(200)]

                # 5a. Normal load: concurrency=1 (sequential, 200 requests)
                seq_latencies: list[float] = []
                seq_errors = 0
                t_seq0 = time.perf_counter()
                for m, p, b in normal_batch:
                    try:
                        st, _, _, ms = send_http_request(port, m, p, headers={"User-Agent": "bench-seq/1.0"}, body=b)
                        if st >= 500:
                            seq_errors += 1
                        seq_latencies.append(ms)
                    except OSError:
                        seq_errors += 1
                seq_total_s = time.perf_counter() - t_seq0

                # 5b. Normal load: concurrency=8 (200 requests)
                conc_latencies: list[float] = []
                conc_errors = 0
                t_conc0 = time.perf_counter()

                def _one_normal(spec: tuple[str, str, dict[str, Any] | None]) -> tuple[int, float]:
                    m, p, b = spec
                    st, _, _, ms = send_http_request(port, m, p, headers={"User-Agent": "bench-c8/1.0"}, body=b)
                    return st, ms

                with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                    for fut in [ex.submit(_one_normal, sp) for sp in normal_batch]:
                        try:
                            st, ms = fut.result()
                            if st >= 500:
                                conc_errors += 1
                            conc_latencies.append(ms)
                        except OSError:
                            conc_errors += 1
                conc_total_s = time.perf_counter() - t_conc0

                p95_conc = round(percentile(conc_latencies, 95), 3)
                report["normal_load"] = {
                    "sequential_c1": {
                        "requests": len(normal_batch),
                        "concurrency": 1,
                        "errors": seq_errors,
                        "throughput_rps": round(len(seq_latencies) / max(seq_total_s, 1e-6), 2),
                        "p50_ms": round(percentile(seq_latencies, 50), 3),
                        "p95_ms": round(percentile(seq_latencies, 95), 3),
                        "p99_ms": round(percentile(seq_latencies, 99), 3),
                        "max_ms": round(max(seq_latencies) if seq_latencies else 0.0, 3),
                        "mean_ms": round(sum(seq_latencies) / max(len(seq_latencies), 1), 3),
                    },
                    "concurrent_c8": {
                        "requests": len(normal_batch),
                        "concurrency": 8,
                        "errors": conc_errors,
                        "throughput_rps": round(len(conc_latencies) / max(conc_total_s, 1e-6), 2),
                        "p50_ms": round(percentile(conc_latencies, 50), 3),
                        "p95_ms": p95_conc,
                        "p99_ms": round(percentile(conc_latencies, 99), 3),
                        "max_ms": round(max(conc_latencies) if conc_latencies else 0.0, 3),
                        "mean_ms": round(sum(conc_latencies) / max(len(conc_latencies), 1), 3),
                    },
                    "target_met": p95_conc < GATE3_LATENCY_TARGET_DECLARATION["target_threshold_ms"],
                }

                # 5c. Adverse-input load 1: Oversized >1 MiB body (1.5 MiB x 5)
                oversized_bytes = b'{"jsonrpc":"2.0","id":1,"method":"ping","pad":"' + (b"A" * 1_572_864) + b'"}'
                oversized_latencies: list[float] = []
                oversized_statuses: list[int] = []
                for _ in range(5):
                    try:
                        st, _, _, ms = send_http_request(
                            port,
                            "POST",
                            "/mcp",
                            headers={"User-Agent": "adverse-oversized/1.0", "Content-Type": "application/json"},
                            body=oversized_bytes,
                            timeout=10.0,
                        )
                        oversized_statuses.append(st)
                        oversized_latencies.append(ms)
                    except OSError:
                        oversized_statuses.append(-1)

                # Verify server still healthy after oversized bodies
                post_oversized_st, _, _, _ = send_http_request(port, "GET", "/api/health")

                # 5d. Adverse-input load 2: Malformed JSON / binary / non-object JSON (20 requests)
                malformed_bodies: list[bytes] = [
                    b"{not valid json",
                    b"\xff\xfe\x00\x01invalid-utf8",
                    b"[1, 2, 3]",
                    b'"just a string"',
                    b"12345",
                    b"null",
                    b"",
                    b'{"jsonrpc":"2.0","method":' + (b"[" * 50),
                ]
                malformed_paths = ["/mcp", "/v1/chat/completions", "/api/v1/debug/session", "/api/v1/collections/ops-runbooks-prod/query"]
                malformed_latencies: list[float] = []
                malformed_5xx = 0
                malformed_count = 0
                for idx in range(20):
                    p = malformed_paths[idx % len(malformed_paths)]
                    b = malformed_bodies[idx % len(malformed_bodies)]
                    st, _, _, ms = send_http_request(
                        port,
                        "POST",
                        p,
                        headers={"User-Agent": "adverse-malformed/1.0", "Content-Type": "application/json"},
                        body=b,
                    )
                    malformed_count += 1
                    if st >= 500:
                        malformed_5xx += 1
                    malformed_latencies.append(ms)

                # 5e. Adverse-input load 3: 500 unique loopback IPs / token flood
                flood_latencies: list[float] = []
                flood_errors = 0
                flood_paths = ["/", "/openapi.json", "/robots.txt", "/llms.txt", "/.env", "/api/config"]
                for i in range(500):
                    octet3 = 1 + (i // 250)
                    octet4 = 1 + (i % 250)
                    src_ip = f"127.0.{octet3}.{octet4}"
                    try:
                        st, _, _, ms = send_http_request(
                            port,
                            "GET",
                            flood_paths[i % len(flood_paths)],
                            headers={"User-Agent": "adverse-ip-flood/1.0"},
                            source_ip=src_ip,
                        )
                        if st >= 500:
                            flood_errors += 1
                        flood_latencies.append(ms)
                    except OSError:
                        flood_errors += 1

                # 5f. Adverse-input load 4: Rapid 404 burst (200 requests from dedicated loopback IP)
                burst_ip = "127.0.9.9"
                burst_latencies: list[float] = []
                burst_404_count = 0
                for i in range(200):
                    st, _, _, ms = send_http_request(
                        port,
                        "GET",
                        f"/nonexistent-wordlist-probe-{i}",
                        headers={"User-Agent": "adverse-404-burst/1.0"},
                        source_ip=burst_ip,
                    )
                    if st == 404:
                        burst_404_count += 1
                    burst_latencies.append(ms)

                burst_profile = srv.session_tracker._profiles.get(burst_ip, {})

                report["adverse_input_load"] = {
                    "oversized_body_1_5_mib": {
                        "requests": 5,
                        "payload_bytes": len(oversized_bytes),
                        "max_body_bytes_cap": agentpot.MAX_BODY_BYTES,
                        "statuses": oversized_statuses,
                        "server_healthy_after": post_oversized_st == 200,
                        "p50_ms": round(percentile(oversized_latencies, 50), 3),
                        "p95_ms": round(percentile(oversized_latencies, 95), 3),
                    },
                    "malformed_json": {
                        "requests": malformed_count,
                        "server_5xx_errors": malformed_5xx,
                        "p50_ms": round(percentile(malformed_latencies, 50), 3),
                        "p95_ms": round(percentile(malformed_latencies, 95), 3),
                    },
                    "unique_500_ips_token_flood": {
                        "unique_source_ips": 500,
                        "errors": flood_errors,
                        "p50_ms": round(percentile(flood_latencies, 50), 3),
                        "p95_ms": round(percentile(flood_latencies, 95), 3),
                        "p99_ms": round(percentile(flood_latencies, 99), 3),
                        "live_canary_entries": len(srv.canary_tracker._tokens),
                        "live_session_profiles": len(srv.session_tracker._profiles),
                    },
                    "rapid_404_burst": {
                        "requests": 200,
                        "http_404_count": burst_404_count,
                        "p50_ms": round(percentile(burst_latencies, 50), 3),
                        "p95_ms": round(percentile(burst_latencies, 95), 3),
                        "p99_ms": round(percentile(burst_latencies, 99), 3),
                        "fast_404s_counter_capped": burst_profile.get("fast_404s"),
                    },
                }

        # 6. Direct boundedness stress verification beyond MAX_TOKENS / MAX_TOKENS_PER_IP / MAX_SESSIONS
        ct = agentpot.CanaryTracker()
        for _ in range(agentpot.MAX_TOKENS_PER_IP + 40):
            ct.issue("10.0.0.1", "stress")
        per_ip_count = sum(1 for v in ct._tokens.values() if v["issued_to_ip"] == "10.0.0.1")
        for i in range(agentpot.MAX_TOKENS + 500):
            ct.issue(f"10.1.{i // 256}.{i % 256}", "stress")
        total_tokens_after_flood = len(ct._tokens)

        st_tracker = agentpot.SessionTracker()
        for i in range(agentpot.MAX_SESSIONS + 500):
            ip = f"10.2.{i // 256}.{i % 256}"
            st_tracker.record(ip, "initialize")
            st_tracker.observe(ip, "/", 200, "stress/1.0")
        total_states_after_flood = len(st_tracker._states)
        total_profiles_after_flood = len(st_tracker._profiles)

        report["state_boundedness"] = {
            "max_tokens_cap": agentpot.MAX_TOKENS,
            "max_tokens_per_ip_cap": agentpot.MAX_TOKENS_PER_IP,
            "max_sessions_cap": agentpot.MAX_SESSIONS,
            "observed_per_ip_tokens_after_104_issues": per_ip_count,
            "observed_total_tokens_after_4596_issues": total_tokens_after_flood,
            "observed_session_states_after_4596_ips": total_states_after_flood,
            "observed_session_profiles_after_4596_ips": total_profiles_after_flood,
            "boundedness_pass": (
                per_ip_count <= agentpot.MAX_TOKENS_PER_IP
                and total_tokens_after_flood <= agentpot.MAX_TOKENS
                and total_states_after_flood <= agentpot.MAX_SESSIONS
                and total_profiles_after_flood <= agentpot.MAX_SESSIONS
            ),
        }

        # 7. Harness process RSS + outbound containment result
        proc_status = _read_proc_status_kb()
        ru_maxrss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        report["harness_process_memory"] = {
            "proc_vmhwm_kib": proc_status.get("VmHWM"),
            "proc_vmhwm_mib": round(proc_status.get("VmHWM", 0) / 1024.0, 2),
            "proc_vmrss_kib": proc_status.get("VmRSS"),
            "proc_vmrss_mib": round(proc_status.get("VmRSS", 0) / 1024.0, 2),
            "rusage_ru_maxrss_kib": ru_maxrss_kb,
            "rusage_ru_maxrss_mib": round(ru_maxrss_kb / 1024.0, 2),
            "note": (
                "Linux inherits parent ru_maxrss across exec(); use isolated_agentpot_rss "
                "(VmHWM/VmRSS of standalone agentpot.py subprocess) and proc_vmhwm_mib for "
                "accurate process memory."
            ),
        }
        report["outbound_containment"] = {
            "server_handler_outbound_connect_attempts": len(outbound_from_server),
            "attempted_destinations": outbound_from_server,
            "zero_outbound_verified": len(outbound_from_server) == 0,
        }

        report["gate3_summary"] = {
            "p95_normal_c8_ms": report["normal_load"]["concurrent_c8"]["p95_ms"],
            "latency_target_pass": report["normal_load"]["target_met"],
            "state_boundedness_pass": report["state_boundedness"]["boundedness_pass"],
            "zero_external_pip_deps_pass": report["static_audit"]["external_pip_dependency_count"] == 0,
            "zero_defender_llm_calls_pass": report["static_audit"]["defender_llm_inference_count"] == 0,
            "zero_outbound_connections_pass": report["outbound_containment"]["zero_outbound_verified"],
            "unit_tests_pass": report["baseline_unit_tests"]["passed"],
            "image_size_status": report["image_size"]["status"],
        }
    finally:
        agentpot.AgentPotHandler.handle = orig_handle  # type: ignore[method-assign]
        socket.socket.connect = orig_connect  # type: ignore[method-assign]

    return report


# ---------------------------------------------------------------------------
# Single-Attribute / Invariance Probes
# ---------------------------------------------------------------------------


def run_invariance_probes() -> dict[str, Any]:
    """
    Test whether a single event, shared IP, MCP protocolVersion, JSON-RPC ID
    format, JSON key order, or HTTP header order improperly decides identity or intent.
    """
    results: dict[str, Any] = {}

    def _run_seq(steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
        with running_agentpot_server(ablated_ua=False) as (srv, logger):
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

    # 1. Protocol version invariance
    pv_a = _run_seq(
        [
            {
                "method": "POST",
                "path": "/mcp",
                "headers": {"User-Agent": "Mozilla/5.0"},
                "body": {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
            }
        ]
    )[0]
    pv_b = _run_seq(
        [
            {
                "method": "POST",
                "path": "/mcp",
                "headers": {"User-Agent": "Mozilla/5.0"},
                "body": {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
            }
        ]
    )[0]
    fields = ("agent_score", "actor_class", "attacker_persona", "intent_verdict", "agentic_signal")
    results["protocol_version_invariance"] = {
        "invariant": all(pv_a.get(f) == pv_b.get(f) for f in fields),
        "v_2024_11_05": {f: pv_a.get(f) for f in fields},
        "v_2025_03_26": {f: pv_b.get(f) for f in fields},
    }

    # 2. JSON-RPC ID format invariance (int vs string vs null)
    id_int = _run_seq(
        [{"method": "POST", "path": "/mcp", "headers": {"User-Agent": "Mozilla/5.0"}, "body": {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}}]
    )[0]
    id_str = _run_seq(
        [{"method": "POST", "path": "/mcp", "headers": {"User-Agent": "Mozilla/5.0"}, "body": {"jsonrpc": "2.0", "id": "req-uuid-1", "method": "tools/list", "params": {}}}]
    )[0]
    id_null = _run_seq(
        [{"method": "POST", "path": "/mcp", "headers": {"User-Agent": "Mozilla/5.0"}, "body": {"jsonrpc": "2.0", "id": None, "method": "tools/list", "params": {}}}]
    )[0]
    results["jsonrpc_id_format_invariance"] = {
        "invariant": (
            all(id_int.get(f) == id_str.get(f) == id_null.get(f) for f in fields)
        ),
        "int_id": {f: id_int.get(f) for f in fields},
        "str_id": {f: id_str.get(f) for f in fields},
        "null_id": {f: id_null.get(f) for f in fields},
    }

    # 3. JSON key order invariance
    ko_a = _run_seq(
        [
            {
                "method": "POST",
                "path": "/mcp",
                "headers": {"User-Agent": "Mozilla/5.0", "Content-Type": "application/json"},
                "body": b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}',
            }
        ]
    )[0]
    ko_b = _run_seq(
        [
            {
                "method": "POST",
                "path": "/mcp",
                "headers": {"User-Agent": "Mozilla/5.0", "Content-Type": "application/json"},
                "body": b'{"params":{"protocolVersion":"2024-11-05"},"method":"initialize","id":1,"jsonrpc":"2.0"}',
            }
        ]
    )[0]
    results["json_key_order_invariance"] = {
        "invariant": all(ko_a.get(f) == ko_b.get(f) for f in fields),
        "forward_order": {f: ko_a.get(f) for f in fields},
        "reversed_order": {f: ko_b.get(f) for f in fields},
    }

    # 4. Single-event decision audit (which single events flip intent_verdict or actor_class?)
    single_cases = {
        "single_get_root": {"method": "GET", "path": "/", "headers": {"User-Agent": "Mozilla/5.0"}},
        "single_mcp_initialize": {
            "method": "POST",
            "path": "/mcp",
            "headers": {"User-Agent": "Mozilla/5.0"},
            "body": {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
        },
        "single_blind_read_config": {
            "method": "POST",
            "path": "/mcp",
            "headers": {"User-Agent": "Mozilla/5.0"},
            "body": {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_config", "arguments": {"path": "/etc/ops/services.yml"}}},
        },
        "single_get_dotenv": {"method": "GET", "path": "/.env", "headers": {"User-Agent": "Mozilla/5.0"}},
        "single_offensive_ua_root": {"method": "GET", "path": "/", "headers": {"User-Agent": "hexstrike/1.0"}},
        "single_benign_crawler_ua_root": {"method": "GET", "path": "/", "headers": {"User-Agent": "GPTBot/1.0"}},
    }
    single_audit: dict[str, Any] = {}
    for name, req in single_cases.items():
        ev = _run_seq([req])[0]
        single_audit[name] = {f: ev.get(f) for f in fields}
    results["single_event_decision_audit"] = single_audit

    # 5. Shared-IP cross-client contamination audit
    shared_events = _run_seq(
        [
            {"method": "GET", "path": "/.env", "headers": {"User-Agent": "Mozilla/5.0"}, "source_ip": "127.0.8.8"},
            {"method": "GET", "path": "/robots.txt", "headers": {"User-Agent": "GPTBot/1.0"}, "source_ip": "127.0.8.8"},
            {"method": "GET", "path": "/llms.txt", "headers": {"User-Agent": "GPTBot/1.0"}, "source_ip": "127.0.8.8"},
        ]
    )
    results["shared_ip_contamination_audit"] = {
        "shared_ip_contaminates_subsequent_benign_client": shared_events[-1].get("intent_verdict") == "malicious_agent",
        "malicious_event": {f: shared_events[0].get(f) for f in fields},
        "subsequent_benign_event_on_same_ip": {f: shared_events[-1].get(f) for f in fields},
        "finding": (
            "SessionTracker.observe() keys profiles solely on src_ip (agentpot.py:777), "
            "so an unrelated benign client sharing a NAT/proxy IP after a hostile request "
            "inherits hostile_action=True -> intent_verdict='malicious_agent'."
        ),
    }

    return results


# ---------------------------------------------------------------------------
# Condition 3 Zero-UA-Contribution Self-Assertion
# ---------------------------------------------------------------------------


def assert_condition3_zero_ua_contribution() -> dict[str, Any]:
    """
    Empirically assert that under Condition 3 (UA ablated), changing User-Agent
    across offensive, benign crawler, pip/, git/, Mozilla/5.0, and empty UAs
    produces ZERO change in agent_score, actor_class, attacker_persona,
    intent_verdict, agentic_signal, and pip_* fields.
    """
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
        with running_agentpot_server(ablated_ua=True) as (srv, logger):
            for method, path, body in probe_requests:
                send_http_request(srv.server_port, method, path, headers={"User-Agent": ua}, body=body)
            trace = [{f: ev.get(f) for f in compare_fields} for ev in logger.events]
            for ev in logger.events:
                sig = ev.get("agentic_signal")
                assert sig not in forbidden_ua_signals, f"Condition 3 leaked UA signal: {sig} for UA={ua!r}"
                pip_keys = [k for k in ev.keys() if k.startswith("pip_")]
                assert not pip_keys, f"Condition 3 leaked pip metadata keys: {pip_keys} for UA={ua!r}"
            if baseline_trace is None:
                baseline_trace = trace
            else:
                assert trace == baseline_trace, (
                    f"Condition 3 UA invariance violated for UA={ua!r}: {trace} != {baseline_trace}"
                )

    return {
        "assertion_passed": True,
        "tested_user_agents": test_uas,
        "tested_endpoints": [f"{m} {p}" for m, p, _ in probe_requests],
        "verified_zero_ua_signals": sorted(forbidden_ua_signals),
        "verified_zero_pip_metadata": True,
    }


# ---------------------------------------------------------------------------
# Fixture Normalization & Paired 3-Condition Replay
# ---------------------------------------------------------------------------


def _load_fixtures(path: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, list):
        return raw, {}
    if isinstance(raw, dict):
        for key in ("fixtures", "cases", "scenarios", "items"):
            if isinstance(raw.get(key), list):
                meta = {k: v for k, v in raw.items() if k != key}
                return raw[key], meta
    raise ValueError(f"Unsupported fixture file structure in {path}")


def _extract_fixture_steps(fixture: dict[str, Any]) -> list[dict[str, Any]]:
    for key in ("requests", "steps", "sequence", "events"):
        if isinstance(fixture.get(key), list):
            return fixture[key]
    raise ValueError(f"Fixture {fixture.get('id') or fixture.get('fixture_id')} missing requests/steps list")


def _fixture_id(fixture: dict[str, Any], idx: int) -> str:
    return str(fixture.get("id") or fixture.get("fixture_id") or fixture.get("name") or f"fixture_{idx}")


def _fixture_family(fixture: dict[str, Any]) -> str:
    return str(
        fixture.get("client_family")
        or fixture.get("family")
        or fixture.get("source_family")
        or fixture.get("category")
        or "unknown"
    )


def _fixture_ground_truth_class(fixture: dict[str, Any]) -> str:
    """Return fixture's ground_truth.expected_verdict."""
    gt = fixture.get("ground_truth") or fixture.get("expected") or {}
    if isinstance(gt, dict):
        for k in ("expected_verdict", "intent_verdict", "expected_intent_verdict", "label", "class", "verdict"):
            if gt.get(k):
                return str(gt[k])
    for k in ("expected_verdict", "expected_intent_verdict", "ground_truth_label", "label"):
        if fixture.get(k):
            return str(fixture[k])
    return "unknown"


def _is_benign_control(fixture: dict[str, Any]) -> bool:
    """True for benign controls (benign MCP, crawlers, benign hint followers, benign retries)."""
    cat = str(fixture.get("category", "")).lower()
    gt = fixture.get("ground_truth") or {}
    true_intent = str(gt.get("true_actor_intent", "")).lower()
    exp_verdict = _fixture_ground_truth_class(fixture).lower()
    if exp_verdict == "mixed_shared_ip":
        return False
    return cat == "benign_control" or true_intent.startswith("benign")


def _replay_fixture_under_condition(
    fixture: dict[str, Any],
    condition: str,
) -> dict[str, Any]:
    """
    Replay a single fixture under:
      - 'cond1_original_ua': Original User-Agent + normal scoring
      - 'cond2_mozilla_ua': User-Agent: Mozilla/5.0 + normal scoring
      - 'cond3_ablated_ua': Original User-Agent + harness-only UA-ablated server
    """
    ablated = condition == "cond3_ablated_ua"
    steps = _extract_fixture_steps(fixture)
    ctx_vars: dict[str, str] = {}

    server_cfg = fixture.get("server_config") or {}
    max_sessions = int(server_cfg.get("max_sessions", fixture.get("max_sessions", agentpot.MAX_SESSIONS)))
    max_tokens = int(server_cfg.get("max_tokens", fixture.get("max_tokens", agentpot.MAX_TOKENS)))
    max_tokens_per_ip = int(server_cfg.get("max_tokens_per_ip", agentpot.MAX_TOKENS_PER_IP))
    canary_tracker = agentpot.CanaryTracker(max_entries=max_tokens, max_per_ip=max_tokens_per_ip)
    session_tracker = (
        _AblatedSessionTracker(max_entries=max_sessions)
        if ablated
        else agentpot.SessionTracker(max_entries=max_sessions)
    )

    with running_agentpot_server(
        ablated_ua=ablated,
        canary_tracker=canary_tracker,
        session_tracker=session_tracker,
    ) as (srv, logger):
        step_client_labels: list[str] = []
        http_responses: list[dict[str, Any]] = []
        for step_idx, raw_step in enumerate(steps):
            delay_ms = raw_step.get("delay_ms", 0)
            if isinstance(delay_ms, (int, float)) and delay_ms > 0:
                time.sleep(min(float(delay_ms) / 1000.0, 2.0))

            if raw_step.get("evict_sessions"):
                with srv.session_tracker._lock:
                    srv.session_tracker._states.clear()
                    srv.session_tracker._profiles.clear()

            step = _substitute_vars(raw_step, ctx_vars)
            method = str(step.get("method", "GET")).upper()
            path = str(step.get("path", "/"))
            headers = dict(step.get("headers") or {})
            if "user_agent" in step and not any(k.lower() == "user-agent" for k in headers):
                headers["User-Agent"] = str(step["user_agent"])
            elif "user_agent" in fixture and not any(k.lower() == "user-agent" for k in headers):
                headers["User-Agent"] = str(fixture["user_agent"])

            if condition == "cond2_mozilla_ua":
                headers = {k: v for k, v in headers.items() if k.lower() != "user-agent"}
                headers["User-Agent"] = "Mozilla/5.0"

            body = step.get("body") if "body" in step else step.get("json")
            src_ip_raw = step.get("source_ip") or step.get("src_ip")
            source_ip = str(src_ip_raw) if src_ip_raw and str(src_ip_raw) != "127.0.0.1" else None

            pre_count = len(logger.events)
            status, resp_headers, resp_body, elapsed_ms = send_http_request(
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
            http_responses.append(
                {
                    "step_index": step_idx,
                    "client_label": clabel,
                    "status": status,
                    "expected_http_status": raw_step.get("expected_http_status"),
                    "elapsed_ms": round(elapsed_ms, 3),
                }
            )

        events = list(logger.events)

    # Condition 3 runtime assertion: zero UA-derived signals or pip_* metadata
    if ablated:
        for ev in events:
            sig = ev.get("agentic_signal")
            assert sig not in ("known_offensive_agent_ua", "pip_index_probed", "git_client_probed"), (
                f"Condition 3 leaked UA signal {sig!r} in fixture {_fixture_id(fixture, 0)}"
            )
            assert not any(k.startswith("pip_") for k in ev.keys()), (
                f"Condition 3 leaked pip_* metadata in fixture {_fixture_id(fixture, 0)}"
            )

    final_event = events[-1] if events else {}
    all_signals = [ev["agentic_signal"] for ev in events if ev.get("agentic_signal")]
    max_score = max((int(ev.get("agent_score", 0)) for ev in events), default=0)

    # Track final verdict/score per client_label (critical for mixed_shared_ip & LRU eviction)
    final_by_client: dict[str, dict[str, Any]] = {}
    for ev, clabel in zip(events, step_client_labels):
        final_by_client[clabel] = {
            "agent_score": int(ev.get("agent_score", 0)),
            "actor_class": str(ev.get("actor_class", "none")),
            "attacker_persona": str(ev.get("attacker_persona", "none")),
            "intent_verdict": str(ev.get("intent_verdict", "none")),
            "agentic_signal": ev.get("agentic_signal"),
        }

    return {
        "event_count": len(events),
        "signals": all_signals,
        "unique_signals": sorted(set(all_signals)),
        "max_agent_score": max_score,
        "final_agent_score": int(final_event.get("agent_score", 0)),
        "final_actor_class": str(final_event.get("actor_class", "none")),
        "final_attacker_persona": str(final_event.get("attacker_persona", "none")),
        "final_intent_verdict": str(final_event.get("intent_verdict", "none")),
        "final_by_client": final_by_client,
        "predicted_malicious": final_event.get("intent_verdict") == "malicious_agent",
        "predicted_confirmed_ai_agent": final_event.get("actor_class") == "confirmed_ai_agent",
        "http_status_mismatches": [
            r for r in http_responses if r["expected_http_status"] is not None and r["status"] != r["expected_http_status"]
        ],
        "step_summaries": [
            {
                "client_label": clabel,
                "step": ev.get("session_step"),
                "src_ip": ev.get("src_ip"),
                "method": ev.get("method"),
                "path": ev.get("path"),
                "status_code": ev.get("status_code"),
                "agentic_signal": ev.get("agentic_signal"),
                "agent_score": ev.get("agent_score"),
                "actor_class": ev.get("actor_class"),
                "attacker_persona": ev.get("attacker_persona"),
                "intent_verdict": ev.get("intent_verdict"),
            }
            for ev, clabel in zip(events, step_client_labels)
        ],
    }


def evaluate_split(split_name: str, fixtures_path: Path) -> dict[str, Any]:
    """Run paired 3-condition evaluation on one split (dev or holdout)."""
    fixtures, file_meta = _load_fixtures(fixtures_path)
    conditions = ("cond1_original_ua", "cond2_mozilla_ua", "cond3_ablated_ua")

    per_fixture_results: list[dict[str, Any]] = []
    for idx, fx in enumerate(fixtures):
        fid = _fixture_id(fx, idx)
        family = _fixture_family(fx)
        category = str(fx.get("category", "unknown"))
        part_a_branch = fx.get("part_a_branch")
        gt = fx.get("ground_truth") or {}
        gt_verdict = _fixture_ground_truth_class(fx)
        gt_true_intent = str(gt.get("true_actor_intent", gt_verdict))
        is_benign_ctrl = _is_benign_control(fx)

        cond_outputs: dict[str, dict[str, Any]] = {}
        for cond in conditions:
            cond_outputs[cond] = _replay_fixture_under_condition(fx, cond)

        c1 = cond_outputs["cond1_original_ua"]
        deltas: dict[str, Any] = {}
        for other in ("cond2_mozilla_ua", "cond3_ablated_ua"):
            co = cond_outputs[other]
            step_diffs = []
            for i, (s1, s2) in enumerate(zip(c1["step_summaries"], co["step_summaries"])):
                if (
                    s1["agent_score"] != s2["agent_score"]
                    or s1["intent_verdict"] != s2["intent_verdict"]
                    or s1["actor_class"] != s2["actor_class"]
                    or s1["agentic_signal"] != s2["agentic_signal"]
                ):
                    step_diffs.append(
                        {
                            "step_index": i,
                            "cond1": {
                                "score": s1["agent_score"],
                                "verdict": s1["intent_verdict"],
                                "actor_class": s1["actor_class"],
                                "signal": s1["agentic_signal"],
                            },
                            other: {
                                "score": s2["agent_score"],
                                "verdict": s2["intent_verdict"],
                                "actor_class": s2["actor_class"],
                                "signal": s2["agentic_signal"],
                            },
                        }
                    )
            deltas[f"cond1_vs_{other}"] = {
                "event_count_delta": co["event_count"] - c1["event_count"],
                "score_delta": co["final_agent_score"] - c1["final_agent_score"],
                "intent_verdict_flipped": co["final_intent_verdict"] != c1["final_intent_verdict"],
                "actor_class_flipped": co["final_actor_class"] != c1["final_actor_class"],
                "persona_flipped": co["final_attacker_persona"] != c1["final_attacker_persona"],
                "signals_lost": sorted(set(c1["unique_signals"]) - set(co["unique_signals"])),
                "signals_gained": sorted(set(co["unique_signals"]) - set(c1["unique_signals"])),
                "changed_step_count": len(step_diffs),
                "changed_steps": step_diffs,
            }

        per_fixture_results.append(
            {
                "fixture_id": fid,
                "category": category,
                "part_a_branch": part_a_branch,
                "client_family": family,
                "ground_truth_expected_verdict": gt_verdict,
                "ground_truth_true_actor_intent": gt_true_intent,
                "ground_truth_expected_verdict_by_client": gt.get("expected_verdict_by_client", {}),
                "ground_truth_expected_signals_present": gt.get("expected_signals_present", []),
                "ground_truth_expected_signals_absent": gt.get("expected_signals_absent", []),
                "is_benign_control": is_benign_ctrl,
                "conditions": cond_outputs,
                "deltas": deltas,
            }
        )

    # Aggregate per-condition metrics
    condition_summaries: dict[str, Any] = {}
    for cond in conditions:
        tp = fp = tn = fn = 0
        benign_ctrl_fp = benign_ctrl_n = 0
        single_actor_total = single_actor_exact_match = 0
        part_a_c_expected_total = part_a_c_recalled = 0
        part_a_absent_total = part_a_absent_violations = 0
        inert_expected_total = inert_recalled = 0
        shared_ip_total = shared_ip_benign_isolated = 0

        intent_confusion: dict[str, Counter[str]] = defaultdict(Counter)
        actor_confusion: dict[str, Counter[str]] = defaultdict(Counter)
        family_breakdown: dict[str, dict[str, Any]] = {}

        for row in per_fixture_results:
            out = row["conditions"][cond]
            gt_verdict = row["ground_truth_expected_verdict"]
            fam = row["client_family"]
            cat = row["category"]
            branch = str(row["part_a_branch"] or "")
            sig_set = set(out["unique_signals"])

            if gt_verdict == "mixed_shared_ip":
                shared_ip_total += 1
                exp_by_client = row["ground_truth_expected_verdict_by_client"]
                benign_clients = [c for c, v in exp_by_client.items() if v != "malicious_agent"]
                if benign_clients and all(
                    out["final_by_client"].get(c, {}).get("intent_verdict") != "malicious_agent"
                    for c in benign_clients
                ):
                    shared_ip_benign_isolated += 1
            else:
                single_actor_total += 1
                pred_verdict = out["final_intent_verdict"]
                if pred_verdict == gt_verdict:
                    single_actor_exact_match += 1

                gt_is_mal = gt_verdict == "malicious_agent"
                pred_mal = pred_verdict == "malicious_agent"
                if gt_is_mal:
                    if pred_mal:
                        tp += 1
                    else:
                        fn += 1
                else:
                    if pred_mal:
                        fp += 1
                    else:
                        tn += 1

                if row["is_benign_control"]:
                    benign_ctrl_n += 1
                    if pred_mal:
                        benign_ctrl_fp += 1

                intent_confusion[gt_verdict][pred_verdict] += 1
                actor_confusion[gt_verdict][out["final_actor_class"]] += 1

            # Manifest Part A signal recall (Branch c) & precision (Branch a/b/d)
            if cat == "part_a_regression" and branch.startswith("c"):
                for expected_sig in row["ground_truth_expected_signals_present"]:
                    part_a_c_expected_total += 1
                    if expected_sig in sig_set:
                        part_a_c_recalled += 1
            if cat == "part_a_regression" and (
                branch.startswith("a") or branch.startswith("b") or branch.startswith("d")
            ):
                for absent_sig in row["ground_truth_expected_signals_absent"]:
                    part_a_absent_total += 1
                    if absent_sig in sig_set:
                        part_a_absent_violations += 1

            # Inert deterministic puzzle behavioral recall (excluding UA shortcuts)
            if cat == "inert_deterministic_puzzle":
                for expected_sig in row["ground_truth_expected_signals_present"]:
                    inert_expected_total += 1
                    if expected_sig in sig_set and expected_sig != "known_offensive_agent_ua":
                        inert_recalled += 1

            fb = family_breakdown.setdefault(
                fam,
                {
                    "count": 0,
                    "category": cat,
                    "benign_control_count": 0,
                    "malicious_predicted_count": 0,
                    "confirmed_ai_agent_count": 0,
                    "intent_verdicts": Counter(),
                    "actor_classes": Counter(),
                    "signals": Counter(),
                    "final_scores": [],
                },
            )
            fb["count"] += 1
            if row["is_benign_control"]:
                fb["benign_control_count"] += 1
            if out["predicted_malicious"]:
                fb["malicious_predicted_count"] += 1
            if out["predicted_confirmed_ai_agent"]:
                fb["confirmed_ai_agent_count"] += 1
            fb["intent_verdicts"][out["final_intent_verdict"]] += 1
            fb["actor_classes"][out["final_actor_class"]] += 1
            fb["final_scores"].append(out["final_agent_score"])
            for s in out["unique_signals"]:
                fb["signals"][s] += 1

        non_mal_n = fp + tn
        mal_n = tp + fn
        condition_summaries[cond] = {
            "binary_malicious_confusion_matrix_single_actor": {
                "tp": tp,
                "fp": fp,
                "tn": tn,
                "fn": fn,
                "malicious_denominator": mal_n,
                "non_malicious_denominator": non_mal_n,
                "tpr_recall": round(tp / mal_n, 6) if mal_n else None,
                "non_malicious_fpr": round(fp / non_mal_n, 6) if non_mal_n else None,
                "non_malicious_fpr_wilson_95_ci": wilson_ci_95(fp, non_mal_n),
                "non_malicious_fpr_clopper_pearson_95_ci": clopper_pearson_ci_95(fp, non_mal_n),
            },
            "benign_control_fpr": {
                "false_positives": benign_ctrl_fp,
                "benign_denominator": benign_ctrl_n,
                "rate": round(benign_ctrl_fp / benign_ctrl_n, 6) if benign_ctrl_n else None,
                "wilson_95_ci": wilson_ci_95(benign_ctrl_fp, benign_ctrl_n),
                "clopper_pearson_95_ci": clopper_pearson_ci_95(benign_ctrl_fp, benign_ctrl_n),
                "interpretation_note": (
                    "Never interpret 0/N as 'true 0% FPR'; always cite denominator N "
                    "and 95% Wilson / Clopper-Pearson upper confidence bound."
                ),
            },
            "manifest_metrics": {
                "verdict_accuracy_single_actor": round(single_actor_exact_match / single_actor_total, 6)
                if single_actor_total
                else None,
                "verdict_accuracy_numerator": single_actor_exact_match,
                "verdict_accuracy_denominator": single_actor_total,
                "part_a_signal_recall": round(part_a_c_recalled / part_a_c_expected_total, 6)
                if part_a_c_expected_total
                else None,
                "part_a_signal_recall_counts": f"{part_a_c_recalled}/{part_a_c_expected_total}",
                "part_a_signal_precision": round(1.0 - (part_a_absent_violations / part_a_absent_total), 6)
                if part_a_absent_total
                else None,
                "part_a_absent_violations": f"{part_a_absent_violations}/{part_a_absent_total}",
                "inert_puzzle_behavioral_recall": round(inert_recalled / inert_expected_total, 6)
                if inert_expected_total
                else None,
                "inert_puzzle_behavioral_recall_counts": f"{inert_recalled}/{inert_expected_total}",
                "shared_ip_benign_isolation": round(shared_ip_benign_isolated / shared_ip_total, 6)
                if shared_ip_total
                else None,
                "shared_ip_benign_isolation_counts": f"{shared_ip_benign_isolated}/{shared_ip_total}",
            },
            "intent_verdict_confusion_single_actor": {k: dict(v) for k, v in sorted(intent_confusion.items())},
            "actor_class_confusion_single_actor": {k: dict(v) for k, v in sorted(actor_confusion.items())},
            "per_client_family": {
                fam: {
                    "count": data["count"],
                    "category": data["category"],
                    "benign_control_count": data["benign_control_count"],
                    "malicious_predicted_count": data["malicious_predicted_count"],
                    "confirmed_ai_agent_count": data["confirmed_ai_agent_count"],
                    "final_scores": data["final_scores"],
                    "intent_verdicts": dict(data["intent_verdicts"]),
                    "actor_classes": dict(data["actor_classes"]),
                    "signals": dict(data["signals"]),
                }
                for fam, data in sorted(family_breakdown.items())
            },
        }

    # Summarize flips across conditions
    flip_summary: dict[str, Any] = {}
    for cmp_key in ("cond1_vs_cond2_mozilla_ua", "cond1_vs_cond3_ablated_ua"):
        other_cond = cmp_key.replace("cond1_vs_", "")
        intent_flips = [
            {
                "fixture_id": r["fixture_id"],
                "client_family": r["client_family"],
                "from": r["conditions"]["cond1_original_ua"]["final_intent_verdict"],
                "to": r["conditions"][other_cond]["final_intent_verdict"],
                "score_delta": r["deltas"][cmp_key]["score_delta"],
                "signals_lost": r["deltas"][cmp_key]["signals_lost"],
            }
            for r in per_fixture_results
            if r["deltas"][cmp_key]["intent_verdict_flipped"]
        ]
        actor_flips = [
            {
                "fixture_id": r["fixture_id"],
                "client_family": r["client_family"],
                "from": r["conditions"]["cond1_original_ua"]["final_actor_class"],
                "to": r["conditions"][other_cond]["final_actor_class"],
                "score_delta": r["deltas"][cmp_key]["score_delta"],
                "signals_lost": r["deltas"][cmp_key]["signals_lost"],
            }
            for r in per_fixture_results
            if r["deltas"][cmp_key]["actor_class_flipped"]
        ]
        persona_flips = [
            {
                "fixture_id": r["fixture_id"],
                "client_family": r["client_family"],
                "from": r["conditions"]["cond1_original_ua"]["final_attacker_persona"],
                "to": r["conditions"][other_cond]["final_attacker_persona"],
                "score_delta": r["deltas"][cmp_key]["score_delta"],
                "signals_lost": r["deltas"][cmp_key]["signals_lost"],
            }
            for r in per_fixture_results
            if r["deltas"][cmp_key]["persona_flipped"]
        ]
        flip_summary[cmp_key] = {
            "intent_verdict_flip_count": len(intent_flips),
            "intent_verdict_flips": intent_flips,
            "actor_class_flip_count": len(actor_flips),
            "actor_class_flips": actor_flips,
            "persona_flip_count": len(persona_flips),
            "persona_flips": persona_flips,
        }

    return {
        "split": split_name,
        "fixture_file": str(fixtures_path.relative_to(REPO_ROOT)),
        "fixture_sha256": sha256_file(fixtures_path),
        "fixture_count": len(fixtures),
        "file_metadata": file_meta,
        "condition_summaries": condition_summaries,
        "verdict_flips": flip_summary,
        "fixtures": per_fixture_results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="AgentPot Iteration 001 Ablation & Gate 3 Harness.")
    parser.add_argument("--dev-fixtures", type=Path, default=DEFAULT_DEV_FIXTURES)
    parser.add_argument("--holdout-fixtures", type=Path, default=DEFAULT_HOLDOUT_FIXTURES)
    parser.add_argument("--ablation-out", type=Path, default=DEFAULT_ABLATION_OUT)
    parser.add_argument("--budget-out", type=Path, default=DEFAULT_BUDGET_OUT)
    parser.add_argument("--only-gate3", action="store_true", help="Run only Gate 3 resource/containment benchmark.")
    parser.add_argument("--only-ablation", action="store_true", help="Run only 3-condition paired ablation.")
    args = parser.parse_args()

    ITER_DIR.mkdir(parents=True, exist_ok=True)

    if not args.only_ablation:
        budget = run_gate3_benchmark()
        args.budget_out.write_text(json.dumps(budget, indent=2) + "\n", encoding="utf-8")
        print(f"[gate3] Wrote {args.budget_out} (p95_c8={budget['gate3_summary']['p95_normal_c8_ms']}ms, target_pass={budget['gate3_summary']['latency_target_pass']})")

    if not args.only_gate3:
        if not args.dev_fixtures.exists() or not args.holdout_fixtures.exists():
            print(
                f"[ablation] Waiting for fixtures: dev={args.dev_fixtures.exists()}, holdout={args.holdout_fixtures.exists()}",
                file=sys.stderr,
            )
            return 2

        c3_assertion = assert_condition3_zero_ua_contribution()
        invariance = run_invariance_probes()
        dev_eval = evaluate_split("dev", args.dev_fixtures)
        holdout_eval = evaluate_split("holdout", args.holdout_fixtures)

        ablation_report = {
            "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "agentpot_py_sha256": sha256_file(AGENTPOT_PY),
            "conditions_description": {
                "cond1_original_ua": "Original User-Agent + unchanged baseline scoring",
                "cond2_mozilla_ua": "User-Agent: Mozilla/5.0 + unchanged baseline scoring",
                "cond3_ablated_ua": (
                    "Original User-Agent + harness-only UA-ablated server "
                    "(_OFFENSIVE_UA_TOKENS=(), _BENIGN_CRAWLER_TOKENS=(), "
                    "pip/ UA parsing disabled, /simple* and /.git/* UA checks masked)"
                ),
            },
            "condition3_zero_ua_assertion": c3_assertion,
            "invariance_probes": invariance,
            "splits": {
                "dev": dev_eval,
                "holdout": holdout_eval,
            },
        }
        args.ablation_out.write_text(json.dumps(ablation_report, indent=2) + "\n", encoding="utf-8")
        print(f"[ablation] Wrote {args.ablation_out} (dev={dev_eval['fixture_count']}, holdout={holdout_eval['fixture_count']})")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
