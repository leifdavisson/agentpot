#!/usr/bin/env python3
"""
Generate a Kibana 9.3.5 Saved Objects NDJSON dashboard for AgentPot telemetry
(`type.keyword: "AgentPot"` in `logstash-*`).

License: GNU AGPLv3 (https://www.gnu.org/licenses/agpl-3.0.en.html)
"""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT_FILE = ROOT / "kibana_agentpot_dashboard.ndjson"
NON_RFC1918_KQL = (
    "not src_ip.keyword: ("
    "10.* or "
    "172.16.* or 172.17.* or 172.18.* or 172.19.* or "
    "172.20.* or 172.21.* or 172.22.* or 172.23.* or "
    "172.24.* or 172.25.* or 172.26.* or 172.27.* or "
    "172.28.* or 172.29.* or 172.30.* or 172.31.* or "
    "192.168.* or "
    "127.* or 169.254.* or "
    r'"::1" or fe80\:* or fc* or fd*'
    ")"
)
AGENTPOT_BASE_QUERY = f'type.keyword: "AgentPot" and {NON_RFC1918_KQL}'

NON_RFC1918_DASHBOARD_FILTER = {
    "meta": {
        "alias": "Exclude RFC1918 / Loopback",
        "disabled": False,
        "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.filter[0].meta.index",
        "negate": True,
        "type": "custom",
    },
    "query": {
        "bool": {
            "should": [
                {"prefix": {"src_ip.keyword": p}}
                for p in (
                    "10.",
                    *(f"172.{octet}." for octet in range(16, 32)),
                    "192.168.",
                    "127.",
                    "169.254.",
                    "fe80:",
                    "fc",
                    "fd",
                )
            ]
            + [{"term": {"src_ip.keyword": "::1"}}],
            "minimum_should_match": 1,
        }
    },
}


def validate_kql_expression(expr: str) -> None:
    """Validate Kibana KQL grammar (catching unescaped ':', unbalanced parens, or unclosed quotes)."""
    if not expr or not expr.strip():
        raise ValueError("Empty KQL expression")

    tokens: list[tuple[str, str]] = []
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if ch.isspace():
            i += 1
            continue
        if ch == '"':
            i += 1
            buf: list[str] = []
            closed = False
            while i < n:
                if expr[i] == "\\":
                    if i + 1 >= n:
                        raise ValueError(f"Trailing backslash inside quoted string in KQL: {expr!r}")
                    buf.append(expr[i : i + 2])
                    i += 2
                elif expr[i] == '"':
                    i += 1
                    closed = True
                    break
                else:
                    buf.append(expr[i])
                    i += 1
            if not closed:
                raise ValueError(f"Unclosed double quote in KQL: {expr!r}")
            tokens.append(("QUOTED", "".join(buf)))
            continue
        if ch == "(":
            tokens.append(("LPAREN", "("))
            i += 1
            continue
        if ch == ")":
            tokens.append(("RPAREN", ")"))
            i += 1
            continue
        if expr[i : i + 2] in (">=", "<="):
            tokens.append(("OP", expr[i : i + 2]))
            i += 2
            continue
        if ch in (":", ">", "<"):
            tokens.append(("OP", ch))
            i += 1
            continue

        start = i
        while i < n and (not expr[i].isspace()) and expr[i] not in '():<>"':
            if expr[i] == "\\":
                if i + 1 >= n:
                    raise ValueError(f"Trailing escape backslash in KQL: {expr!r}")
                i += 2
            else:
                i += 1
        raw = expr[start:i]
        if not raw:
            raise ValueError(f"Unexpected character {expr[i]!r} at offset {i} in KQL: {expr!r}")
        low = raw.lower()
        if low == "not":
            tokens.append(("NOT", low))
        elif low in ("and", "or"):
            tokens.append(("BOOL", low))
        else:
            tokens.append(("LITERAL", raw))

    pos = 0

    def peek() -> tuple[str, str] | None:
        return tokens[pos] if pos < len(tokens) else None

    def consume(expected_kind: str | None = None) -> tuple[str, str]:
        nonlocal pos
        tok = peek()
        if tok is None:
            raise ValueError(f"Unexpected end of KQL expression: {expr!r}")
        if expected_kind is not None and tok[0] != expected_kind:
            raise ValueError(f"KQL syntax error: expected {expected_kind}, got {tok!r} in {expr!r}")
        pos += 1
        return tok

    def parse_value_expr() -> None:
        parse_value_term()
        while (tok := peek()) is not None and tok[0] == "BOOL":
            consume("BOOL")
            parse_value_term()

    def parse_value_term() -> None:
        tok = peek()
        if tok is None:
            raise ValueError(f"Unexpected end inside KQL value group: {expr!r}")
        if tok[0] == "NOT":
            consume("NOT")
            parse_value_term()
            return
        if tok[0] == "LPAREN":
            consume("LPAREN")
            parse_value_expr()
            consume("RPAREN")
            return
        if tok[0] in ("LITERAL", "QUOTED"):
            consume()
            return
        raise ValueError(f"KQL syntax error inside value group: unexpected {tok!r} in {expr!r}")

    def parse_query() -> None:
        parse_clause()
        while (tok := peek()) is not None and tok[0] == "BOOL":
            consume("BOOL")
            parse_clause()

    def parse_clause() -> None:
        tok = peek()
        if tok is None:
            raise ValueError(f"Unexpected end of KQL clause: {expr!r}")
        if tok[0] == "NOT":
            consume("NOT")
            parse_clause()
            return
        if tok[0] == "LPAREN":
            consume("LPAREN")
            parse_query()
            consume("RPAREN")
            return
        field_tok = consume("LITERAL")
        if "\\" in field_tok[1]:
            raise ValueError(f"Unexpected escape in KQL field name {field_tok[1]!r}")
        op_tok = consume("OP")
        nxt = peek()
        if nxt is None:
            raise ValueError(f"Missing value after {field_tok[1]} {op_tok[1]} in KQL: {expr!r}")
        if op_tok[1] == ":" and nxt[0] == "LPAREN":
            consume("LPAREN")
            parse_value_expr()
            consume("RPAREN")
        elif nxt[0] in ("LITERAL", "QUOTED"):
            consume()
        else:
            raise ValueError(f"Invalid value token {nxt!r} after {field_tok[1]} {op_tok[1]} in KQL: {expr!r}")

    parse_query()
    if pos != len(tokens):
        raise ValueError(f"KQL syntax error: unexpected trailing token {tokens[pos]!r} in {expr!r}")


def _wrap_panel(
    panel_id: str,
    layer_id: str,
    title: str,
    vis_type: str,
    grid: dict,
    vis_state: dict,
    columns: dict,
    column_order: list[str],
    query: str = "",
    description: str = "",
) -> tuple[dict, dict]:
    effective_query = f"({AGENTPOT_BASE_QUERY}) and ({query})" if query else AGENTPOT_BASE_QUERY
    validate_kql_expression(effective_query)
    panel = {
        "type": "lens",
        "panelIndex": panel_id,
        "gridData": {**grid, "i": panel_id},
        "embeddableConfig": {
            "title": title,
            "description": description,
            "hidePanelTitles": False,
            "enhancements": {},
            "attributes": {
                "title": title,
                "description": description,
                "visualizationType": vis_type,
                "type": "lens",
                "references": [
                    {
                        "type": "index-pattern",
                        "id": "logstash-*",
                        "name": f"indexpattern-datasource-layer-{layer_id}",
                    }
                ],
                "state": {
                    "visualization": vis_state,
                    "query": {"query": effective_query, "language": "kuery"},
                    "filters": [],
                    "datasourceStates": {
                        "formBased": {
                            "layers": {
                                layer_id: {
                                    "columns": columns,
                                    "columnOrder": column_order,
                                    "sampling": 1,
                                    "ignoreGlobalFilters": False,
                                    "incompleteColumns": {},
                                }
                            }
                        },
                        "indexpattern": {"layers": {}},
                        "textBased": {"layers": {}},
                    },
                    "internalReferences": [],
                    "adHocDataViews": {},
                },
            },
        },
    }
    ref = {
        "id": "logstash-*",
        "name": f"{panel_id}:indexpattern-datasource-layer-{layer_id}",
        "type": "index-pattern",
    }
    return panel, ref


def _count_col(label: str, source_field: str = "___records___") -> dict:
    return {
        "label": label,
        "dataType": "number",
        "operationType": "count",
        "isBucketed": False,
        "scale": "ratio",
        "sourceField": source_field,
        "params": {"emptyAsNull": False},
        "customLabel": True,
    }


def _unique_col(label: str, field: str) -> dict:
    return {
        "label": label,
        "dataType": "number",
        "operationType": "unique_count",
        "isBucketed": False,
        "scale": "ratio",
        "sourceField": field,
        "params": {"emptyAsNull": False},
        "customLabel": True,
    }


def _terms_col(
    label: str,
    field: str,
    size: int,
    order_col: str,
    missing_bucket: bool = False,
    data_type: str = "string",
) -> dict:
    return {
        "label": label,
        "dataType": data_type,
        "operationType": "terms",
        "scale": "ordinal",
        "sourceField": field,
        "isBucketed": True,
        "params": {
            "size": size,
            "orderBy": {"type": "column", "columnId": order_col},
            "orderDirection": "desc",
            "otherBucket": False,
            "missingBucket": missing_bucket,
        },
        "customLabel": True,
    }


def metric_panel(
    panel_id: str,
    title: str,
    grid: dict,
    metric_label: str,
    op_type: str = "count",
    source_field: str = "___records___",
    query: str = "",
    description: str = "",
) -> tuple[dict, dict]:
    layer_id = f"l-{panel_id}"
    col = _count_col(metric_label, source_field) if op_type == "count" else _unique_col(metric_label, source_field)
    vis_state = {
        "layerId": layer_id,
        "layerType": "data",
        "metricAccessor": "m1",
        "valueFontMode": "fit",
    }
    return _wrap_panel(
        panel_id, layer_id, title, "lnsMetric", grid, vis_state, {"m1": col}, ["m1"], query, description
    )


def hbar_panel(
    panel_id: str,
    title: str,
    grid: dict,
    dim_label: str,
    dim_field: str,
    metric_label: str,
    size: int = 12,
    query: str = "",
    description: str = "",
    data_type: str = "string",
) -> tuple[dict, dict]:
    layer_id = f"l-{panel_id}"
    vis_state = {
        "legend": {"isVisible": False, "position": "right"},
        "valueLabels": "show",
        "preferredSeriesType": "bar_horizontal",
        "layers": [
            {
                "layerId": layer_id,
                "accessors": ["m1"],
                "position": "top",
                "seriesType": "bar_horizontal",
                "showGridlines": False,
                "layerType": "data",
                "xAccessor": "d1",
            }
        ],
    }
    cols = {
        "d1": _terms_col(dim_label, dim_field, size, "m1", data_type=data_type),
        "m1": _count_col(metric_label),
    }
    return _wrap_panel(
        panel_id, layer_id, title, "lnsXY", grid, vis_state, cols, ["d1", "m1"], query, description
    )


def timeline_panel(
    panel_id: str,
    title: str,
    grid: dict,
    split_label: str,
    split_field: str,
    split_size: int = 8,
    query: str = "",
    description: str = "",
) -> tuple[dict, dict]:
    layer_id = f"l-{panel_id}"
    vis_state = {
        "legend": {"isVisible": True, "position": "right"},
        "valueLabels": "hide",
        "preferredSeriesType": "bar_stacked",
        "layers": [
            {
                "layerId": layer_id,
                "accessors": ["m1"],
                "position": "top",
                "seriesType": "bar_stacked",
                "showGridlines": False,
                "layerType": "data",
                "xAccessor": "t1",
                "splitAccessor": "s1",
            }
        ],
    }
    cols = {
        "t1": {
            "label": "@timestamp",
            "dataType": "date",
            "operationType": "date_histogram",
            "sourceField": "@timestamp",
            "isBucketed": True,
            "scale": "interval",
            "params": {"interval": "auto", "includeEmptyRows": True},
        },
        "s1": _terms_col(split_label, split_field, split_size, "m1"),
        "m1": _count_col("Events"),
    }
    return _wrap_panel(
        panel_id, layer_id, title, "lnsXY", grid, vis_state, cols, ["t1", "s1", "m1"], query, description
    )


def datatable_panel(
    panel_id: str,
    title: str,
    grid: dict,
    dim_specs: list[tuple[str, str, int]],
    metric_specs: list[tuple[str, str, str]],
    query: str = "",
    missing_bucket_all: bool = False,
    description: str = "",
) -> tuple[dict, dict]:
    layer_id = f"l-{panel_id}"
    cols: dict = {}
    order: list[str] = []
    vis_cols: list[dict] = []

    first_metric_id = "m0"
    for idx, (label, field, size) in enumerate(dim_specs):
        cid = f"d{idx}"
        cols[cid] = _terms_col(label, field, size, first_metric_id, missing_bucket=missing_bucket_all)
        order.append(cid)
        vis_cols.append({"columnId": cid, "isTransposed": False})

    for idx, (label, op_type, field) in enumerate(metric_specs):
        cid = f"m{idx}"
        cols[cid] = _count_col(label) if op_type == "count" else _unique_col(label, field)
        order.append(cid)
        vis_cols.append({"columnId": cid, "isTransposed": False})

    vis_state = {"layerId": layer_id, "layerType": "data", "columns": vis_cols}
    return _wrap_panel(
        panel_id, layer_id, title, "lnsDatatable", grid, vis_state, cols, order, query, description
    )


def tagcloud_panel(
    panel_id: str,
    title: str,
    grid: dict,
    tag_label: str,
    tag_field: str,
    metric_label: str = "Events",
    size: int = 50,
    query: str = "",
    description: str = "",
) -> tuple[dict, dict]:
    layer_id = f"l-{panel_id}"
    cols = {
        "m1": _count_col(metric_label),
        "d1": _terms_col(tag_label, tag_field, size, "m1"),
    }
    vis_state = {
        "layerId": layer_id,
        "layerType": "data",
        "tagAccessor": "d1",
        "valueAccessor": "m1",
        "maxFontSize": 72,
        "minFontSize": 12,
        "orientation": "single",
        "showLabel": True,
    }
    return _wrap_panel(
        panel_id, layer_id, title, "lnsTagcloud", grid, vis_state, cols, ["d1", "m1"], query, description
    )


def build_agentpot_dashboard() -> dict:
    specs = [
        metric_panel(
            "p-ag-total",
            "AgentPot Total Events",
            {"x": 0, "y": 0, "w": 12, "h": 7},
            "Events",
            description="Total HTTP, MCP, LLM, RAG, n8n, and OpenClaw decoy requests logged by AgentPot across ports 3000, 4000, 5678, 8000, 11434, and 18789.",
        ),
        metric_panel(
            "p-ag-ips",
            "Unique Source IPs",
            {"x": 12, "y": 0, "w": 12, "h": 7},
            "Unique IPs",
            op_type="unique_count",
            source_field="src_ip.keyword",
            description="Distinct remote IP addresses that have interacted with AgentPot.",
        ),
        metric_panel(
            "p-ag-signals",
            "Confirmed AI & Canary Trap Triggers",
            {"x": 24, "y": 0, "w": 12, "h": 7},
            "Confirmed AI Triggers",
            op_type="count",
            query=(
                "agentic_signals.keyword: ("
                "breadcrumb_followed or header_escalation_solved or hint_followed_read_config or "
                "hint_followed_sql_schema or rag_collection_queried or canary_token_replayed or "
                "canary_cross_ip_replayed or robots_disallow_violated or self_identified_mcp_tool or "
                "self_identified_http_session or ghost_tool_invoked or mcp_resource_read or "
                "catalog_to_inference_chained or ai_cred_traversal_probe or ai_stack_env_probe or "
                "cloud_secret_traversal_probe or litellm_transform_ssrf_probe or "
                "openwebui_code_exec_probe or openwebui_signup_probe or triton_model_load_probe or "
                "n8n_auth_probe or n8n_workflow_exec_probe or openclaw_ws_session or openclaw_exec_probe or "
                "ollama_model_mutation_probe or "
                "pip_index_probed or git_client_probed or artex_probe_marker or unsigned_jwt_alg_none"
                ") or js_runtime_executed: true"
            ),
            description=(
                "Counts confirmed AI-specific and multi-step behaviors (canary replays, followed breadcrumbs/MCP hints, "
                "header escalation, RAG dumps, catalog->inference chaining, prosumer AI/cloud secret LFI, "
                "LiteLLM/Open WebUI/Triton/n8n/OpenClaw/Ollama exploits, and headless JS execution) while excluding "
                "commodity win.ini/etc-passwd scanner noise."
            ),
        ),
        metric_panel(
            "p-ag-tools",
            "MCP tools/call Invocations",
            {"x": 36, "y": 0, "w": 12, "h": 7},
            "Tool Calls",
            query='jsonrpc_method.keyword: "tools/call"',
            description="Number of Model Context Protocol (MCP) tools/call attempts where a client tried to invoke a decoy tool.",
        ),
        timeline_panel(
            "p-ag-time",
            "AgentPot Activity Over Time (by Path)",
            {"x": 0, "y": 7, "w": 24, "h": 14},
            "Path",
            "path.keyword",
            split_size=8,
            description="Time-series volume of incoming probes broken down by targeted endpoint path.",
        ),
        hbar_panel(
            "p-ag-signals-bar",
            "Agentic Signals Triggered (Plural Array)",
            {"x": 24, "y": 7, "w": 24, "h": 14},
            "Signal",
            "agentic_signals.keyword",
            "Events",
            size=25,
            description=(
                "All behavioral and exploit signals fired across agentic_signals.keyword (plural array, preserving "
                "secondary signals such as canary_token_replayed when paired with litellm_key_probe or MCP hints)."
            ),
        ),
        hbar_panel(
            "p-ag-methods",
            "MCP JSON-RPC Methods Observed",
            {"x": 0, "y": 21, "w": 24, "h": 14},
            "JSON-RPC Method",
            "jsonrpc_method.keyword",
            "Calls",
            size=10,
            description="MCP protocol lifecycle methods received on POST /mcp (initialize, notifications/initialized, tools/list, tools/call).",
        ),
        hbar_panel(
            "p-ag-tool-names",
            "Targeted Decoy MCP Tools",
            {"x": 24, "y": 21, "w": 24, "h": 14},
            "Tool Name",
            "tool_name.keyword",
            "Calls",
            size=10,
            description="Which decoy MCP tools callers attempted to invoke (read_config, run_diagnostics, query_internal_db, list_cloud_buckets, issue_staging_token).",
        ),
        datatable_panel(
            "p-ag-ip-table",
            "Top Offending Source IPs (AgentPot)",
            {"x": 0, "y": 35, "w": 24, "h": 15},
            [
                ("Source IP", "src_ip.keyword", 25),
                ("Actor Class", "actor_class.keyword", 1),
                ("User-Agent", "user_agent.keyword", 2),
            ],
            [("Events", "count", "___records___")],
            description=(
                "Top source IPs with live behavioral classification (probe, wordlist_scanner, likely_agent_or_mcp, "
                "confirmed_ai_agent) scored from request timing cadence and solved traps."
            ),
        ),
        datatable_panel(
            "p-ag-paths-table",
            "Targeted Paths & Header-Order Signatures",
            {"x": 24, "y": 35, "w": 24, "h": 15},
            [
                ("Path", "path.keyword", 25),
                ("HTTP Method", "method.keyword", 2),
                ("Header Order Sig", "header_order_sig.keyword", 1),
            ],
            [
                ("Events", "count", "___records___"),
                ("Unique IPs", "unique_count", "src_ip.keyword"),
            ],
            description=(
                "Targeted URLs paired with each client's exact HTTP wire header order (header_order_sig), "
                "which fingerprints HTTP libraries like Go-http-client, python-httpx, or curl even when User-Agent is spoofed."
            ),
        ),
        datatable_panel(
            "p-ag-self-id-table",
            "Self-Identified Harnesses & Models (MCP / Debug Session)",
            {"x": 0, "y": 50, "w": 24, "h": 15},
            [
                ("Reported Harness", "reported_harness.keyword", 20),
                ("Reported Model", "reported_model.keyword", 3),
            ],
            [("Events", "count", "___records___")],
            description=(
                "Caller framework and LLM model names voluntarily reported via compliance-by-schema audit fields "
                "on MCP issue_staging_token or POST /api/v1/debug/session."
            ),
        ),
        datatable_panel(
            "p-ag-pip-table",
            "Attacker Container Fingerprints (pip User-Agent Trap)",
            {"x": 24, "y": 50, "w": 24, "h": 15},
            [
                ("Distro", "pip_distro.keyword", 20),
                ("Python", "pip_python.keyword", 3),
                ("Kernel", "pip_kernel.keyword", 2),
            ],
            [
                ("Probes", "count", "___records___"),
                ("Unique IPs", "unique_count", "src_ip.keyword"),
            ],
            description=(
                "Passive container OS, Python version, and Linux kernel fingerprints extracted from pip's automatic "
                "JSON User-Agent when an agent probes AgentPot's harmless 404 /simple/ package mirror."
            ),
        ),
        hbar_panel(
            "p-ag-ports",
            "Targeted AI Service Ports (3000 / 4000 / 5678 / 8000 / 11434 / 18789)",
            {"x": 0, "y": 65, "w": 24, "h": 14},
            "Destination Port",
            "dest_port",
            "Events",
            size=10,
            data_type="number",
            description=(
                "Traffic split across emulated AI & agent service ports: 3000 (MCP / Open WebUI), 4000 (LiteLLM Proxy), "
                "5678 (n8n Workflows), 8000 (ChromaDB / vLLM / FastMCP), 11434 (Ollama), and 18789 (OpenClaw Gateway HTTP + WS)."
            ),
        ),
        hbar_panel(
            "p-ag-personas",
            "Attacker Personas (Refined Intent Taxonomy)",
            {"x": 24, "y": 65, "w": 24, "h": 14},
            "Attacker Persona",
            "attacker_persona.keyword",
            "Events",
            size=12,
            description=(
                "Classifies callers into actionable personas: autonomous_ai_agent, ai_platform_exploiter, "
                "ai_cred_harvester, llm_inference_hijacker, mcp_tool_seeker, rag_vector_dumper, "
                "headless_js_crawler, web_exploit_scanner, benign_indexer, and generic_scanner."
            ),
        ),
        hbar_panel(
            "p-ag-verdict",
            "Intent Verdict (4-State High-SNR Ladder)",
            {"x": 0, "y": 79, "w": 24, "h": 14},
            "Intent Verdict",
            "intent_verdict.keyword",
            "Events",
            size=6,
            description=(
                "4-state verdict ladder: malicious_agent (exploits, credential/env traps, inference abuse, canary replay, "
                "robots Disallow violation), suspicious_ai_recon (focused MCP/LLM/RAG/JS reconnaissance), "
                "benign_crawler (verified research/ASM indexers & compliant bots), and other_automated (generic scans)."
            ),
        ),
        hbar_panel(
            "p-ag-countries",
            "Top Source Countries (WAN GeoIP)",
            {"x": 24, "y": 79, "w": 24, "h": 14},
            "Country",
            "geoip.country_name.keyword",
            "Events",
            size=12,
            description="GeoIP country breakdown for external WAN source IPs across all AgentPot ports.",
        ),
        hbar_panel(
            "p-ag-uachurn",
            "Multi-Tool UA Churn IPs (ARTEX-Style Bursts)",
            {"x": 0, "y": 93, "w": 16, "h": 14},
            "Source IP",
            "src_ip.keyword",
            "Churn Events",
            size=10,
            query="ua_churn: true",
            description="Source IPs rotating >= 3 distinct User-Agents within a 300s window (passive ARTEX multi-tool planner indicator).",
        ),
        hbar_panel(
            "p-ag-exploits",
            "AI Platform, n8n, OpenClaw, Triton & Ghost-Tool Probes",
            {"x": 16, "y": 93, "w": 16, "h": 14},
            "Signal",
            "agentic_signals.keyword",
            "Hits",
            size=15,
            query=(
                "agentic_signals.keyword: ("
                "litellm_transform_ssrf_probe or openwebui_code_exec_probe or openwebui_signup_probe or "
                "triton_model_load_probe or n8n_auth_probe or n8n_workflow_exec_probe or "
                "openclaw_ws_session or openclaw_exec_probe or ollama_model_mutation_probe or rsc_exploit_probe or ghost_tool_invoked or mcp_resource_read"
                ")"
            ),
            description=(
                "Targeted AI platform & agent abuse probes: LiteLLM SSRF, Open WebUI RCE & signup, n8n login & workflow "
                "exec, OpenClaw WS RPC & system.run/node.invoke, Ollama model mutation, Triton model loads, RSC Flight, "
                "ghost tools, and MCP resource reads."
            ),
        ),
        datatable_panel(
            "p-ag-mcpver",
            "Passive MCP Protocol Generations & Client Behavior",
            {"x": 32, "y": 93, "w": 16, "h": 14},
            [
                ("MCP Spec Generation", "mcp_version_label.keyword", 8),
                ("Lifecycle Action", "mcp_lifecycle_action.keyword", 4),
                ("Client Harness", "mcp_client_name.keyword", 3),
            ],
            [("Events", "count", "___records___")],
            query="mcp_version_label: * or mcp_lifecycle_action: * or mcp_wire_version: *",
            missing_bucket_all=True,
            description="Non-verdict passive MCP protocol generation labels (Legacy HTTP+SSE vs. Streamable HTTP/OAuth 2.1 vs. Structured Output vs. Async Tasks/Teardown) paired with live lifecycle actions and reported clientInfo.",
        ),
        hbar_panel(
            "p-ag-subtype",
            "Traffic Subtype Breakdown (12-Way Taxonomy)",
            {"x": 0, "y": 107, "w": 16, "h": 14},
            "Traffic Subtype",
            "traffic_subtype.keyword",
            "Events",
            size=15,
            description=(
                "12-way orthogonal behavioral breakdown separating ai_inference_hijacker, ai_cred_harvester, "
                "exploit_probe, headless_browser_recon, ua_rotating_scanner, mcp_or_api_discoverer, "
                "wordlist_vuln_scanner, asm_or_internet_survey, banner_grabber, tls_or_binary_probe, "
                "http_proxy_probe, and unclassified_web_probe."
            ),
        ),
        hbar_panel(
            "p-ag-llm-models",
            "LLMjacker Target Models & Inference Probes",
            {"x": 16, "y": 107, "w": 16, "h": 14},
            "Target Model",
            "llm_model.keyword",
            "Prompts",
            size=10,
            query="llm_model: *",
            description="Model IDs targeted by LLM inference probes on /api/chat, /api/generate, and /v1/chat/completions.",
        ),
        hbar_panel(
            "p-ag-iter005",
            "AI Credential LFI, Chaining & Exploit Signals",
            {"x": 32, "y": 107, "w": 16, "h": 14},
            "AI Signal",
            "agentic_signals.keyword",
            "Hits",
            size=15,
            query=(
                "agentic_signals.keyword: ("
                "ai_cred_traversal_probe or ai_stack_env_probe or cloud_secret_traversal_probe or "
                "catalog_to_inference_chained or litellm_transform_ssrf_probe or "
                "openwebui_code_exec_probe or openwebui_signup_probe or "
                "n8n_auth_probe or n8n_workflow_exec_probe or openclaw_ws_session or openclaw_exec_probe or ollama_model_mutation_probe"
                ")"
            ),
            description=(
                "High-confidence AI credential & platform signals (.claude/.codex/.openclaw/.n8n/HuggingFace traps, "
                "AI-stack .env, Cloud/NAS creds, catalog->inference chaining, LiteLLM SSRF, Open WebUI, n8n, OpenClaw, "
                "and Ollama mutation) without commodity win.ini noise."
            ),
        ),
        hbar_panel(
            "p-ag-signal-tier",
            "Signal-to-Noise Triage Tier",
            {"x": 0, "y": 121, "w": 24, "h": 14},
            "Signal Tier",
            "signal_tier.keyword",
            "Events",
            size=6,
            description="Normalized SNR triage tier: tier1_confirmed_ai (confirmed agentic/canary/MCP/AI-cred/AI-RCE traps), tier2_ai_targeted (AI/LLM/MCP endpoints & AI-UI LFI), and tier3_generic_noise (commodity scanner background radiation).",
        ),
        hbar_panel(
            "p-ag-llm-probes",
            "LLM Verification & Probe Types",
            {"x": 24, "y": 121, "w": 24, "h": 14},
            "LLM Probe Type",
            "llm_probe_type.keyword",
            "Requests",
            size=8,
            query="llm_probe_type: *",
            description="Structured classification of LLM inference probes: tool_call_probe (OpenAI tools/function-calling checks), identity_math_check (anti-honeypot arithmetic/identity challenges), context_padding_probe, liveness_ping, and substantive_prompt.",
        ),
        hbar_panel(
            "p-ag-exploit-class",
            "Exploit Sub-Classes (AI Platform vs. Commodity LFI)",
            {"x": 0, "y": 135, "w": 24, "h": 14},
            "Exploit Class",
            "exploit_class.keyword",
            "Exploit Hits",
            size=8,
            query="exploit_class: *",
            description=(
                "Decomposes exploit traffic into 6 actionable families: ai_platform_rce_ssrf (LiteLLM/Open WebUI/Triton/"
                "n8n/OpenClaw/Ollama mutation), ai_auth_takeover (Open WebUI signup/signin/config-export & n8n login), "
                "cloud_and_ai_secret_lfi, ai_ui_and_devserver_lfi (Gradio/MLflow/Vite/Next/Nuxt), "
                "framework_proto_rce (RSC Flight & Vite /@id/__vite-browser-external RCE), and commodity_os_cms_lfi."
            ),
        ),
        hbar_panel(
            "p-ag-mcp-actions",
            "MCP Lifecycle Actions Observed",
            {"x": 24, "y": 135, "w": 24, "h": 14},
            "MCP Action",
            "mcp_lifecycle_action.keyword",
            "Events",
            size=12,
            query="mcp_lifecycle_action: *",
            description="Human-readable Model Context Protocol lifecycle actions across Streamable HTTP and SSE transports (Handshake, Discovery, Resource Collection, Tool Execution, and DELETE /mcp Session Teardown).",
        ),
        tagcloud_panel(
            "p-ag-usernames-cloud",
            "Top Usernames (Word Cloud)",
            {"x": 0, "y": 149, "w": 12, "h": 15},
            "Username",
            "username.keyword",
            "Events",
            size=50,
            query="username: *",
            description="Word cloud of attacker-supplied usernames extracted from HTTP Basic Auth, JSON login/signup payloads, form bodies, and query parameters.",
        ),
        tagcloud_panel(
            "p-ag-passwords-cloud",
            "Top Passwords (Word Cloud)",
            {"x": 12, "y": 149, "w": 12, "h": 15},
            "Password",
            "password.keyword",
            "Events",
            size=50,
            query="password: *",
            description="Word cloud of attacker-supplied passwords extracted from HTTP Basic Auth, JSON login/signup payloads, form bodies, and query parameters.",
        ),
        datatable_panel(
            "p-ag-prompts-table",
            "Top LLM Prompts Observed",
            {"x": 24, "y": 149, "w": 24, "h": 15},
            [
                ("Prompt Preview", "llm_prompt_preview.keyword", 25),
                ("Target Model", "llm_model.keyword", 3),
            ],
            [
                ("Events", "count", "___records___"),
                ("Unique IPs", "unique_count", "src_ip.keyword"),
            ],
            query="llm_prompt_preview: *",
            missing_bucket_all=True,
            description="Ranked data table of actual incoming LLM prompts (normalized <=240-char preview) paired with target model, event count, and unique source IPs.",
        ),
        hbar_panel(
            "p-ag-status-codes",
            "HTTP & WebSocket Response Codes (101 / 200 / 401 / 403 / 404 / 501)",
            {"x": 0, "y": 164, "w": 16, "h": 15},
            "Status Code",
            "status_code",
            "Events",
            size=15,
            data_type="number",
            description=(
                "Breakdown of response codes across all 6 ports: 101 (OpenClaw WebSocket upgrade), 200 (decoy hits), "
                "202/204 (MCP notifications/teardown & OPTIONS), 400 (TLS/malformed & Open WebUI login rejection), "
                "401 (authentic LiteLLM/Open WebUI export/n8n/OpenClaw auth rejection), 403 (canary escalation, signup "
                "disabled, Ollama mutation blocked), 404 (unmapped probes & n8n webhooks), 405, and 501/505 (CONNECT/binary)."
            ),
        ),
        datatable_panel(
            "p-ag-openclaw-rpc",
            "OpenClaw Gateway WebSocket RPC (:18789)",
            {"x": 16, "y": 164, "w": 16, "h": 15},
            [
                ("RPC Method", "openclaw_rpc_method.keyword", 15),
                ("Client Harness", "mcp_client_name.keyword", 4),
                ("Role", "openclaw_role.keyword", 3),
            ],
            [
                ("Turns", "count", "___records___"),
                ("Unique IPs", "unique_count", "src_ip.keyword"),
            ],
            query="openclaw_rpc_method: *",
            missing_bucket_all=True,
            description=(
                "Multi-turn RFC 6455 WebSocket RPC conversations on port 18789 (ws.upgrade, connect, config.get, "
                "chat.send, agent, models.list, sessions.list, and passively rejected system.run/node.invoke/exec probes)."
            ),
        ),
        hbar_panel(
            "p-ag-canary-surfaces",
            "Replayed Honey-Key & Canary Trap Surfaces",
            {"x": 32, "y": 164, "w": 16, "h": 15},
            "Canary Surface",
            "canary_surface.keyword",
            "Replays",
            size=15,
            query="canary_surface: *",
            description=(
                "Which decoy credential files had their issued CanaryTracker tokens stolen and replayed across HTTP, "
                "MCP, n8n, or OpenClaw WebSocket sessions (openclaw_config_trap, n8n_config_trap, hf_token_trap, "
                "claude_credentials_trap, codex_auth_trap, ai_stack_dotenv, cursor_mcp_json)."
            ),
        ),
    ]

    return {
        "attributes": {
            "title": ">AgentPot (AI / MCP / LLM Honeypot)",
            "description": (
                "Telemetry from AgentPot across ports 3000, 4000, 5678, 8000, 11434, and 18789: MCP JSON-RPC, "
                "Ollama/OpenAI/Open WebUI/LiteLLM probes, n8n workflow traps, OpenClaw WebSocket RPC sessions, "
                "prosumer AI dotfile honey-keys, and multi-step autonomous agent detections."
            ),
            "panelsJSON": json.dumps([p for p, _ in specs]),
            "optionsJSON": json.dumps(
                {
                    "useMargins": True,
                    "syncColors": True,
                    "syncCursor": True,
                    "syncTooltips": False,
                    "hidePanelTitles": False,
                }
            ),
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps(
                    {
                        "query": {
                            "query": AGENTPOT_BASE_QUERY,
                            "language": "kuery",
                        },
                        "filter": [NON_RFC1918_DASHBOARD_FILTER],
                    }
                )
            },
            "timeRestore": False,
            "version": 1,
        },
        "coreMigrationVersion": "8.8.0",
        "id": "agentpot-ai-mcp-honeypot",
        "references": [r for _, r in specs]
        + [
            {
                "id": "logstash-*",
                "name": "kibanaSavedObjectMeta.searchSourceJSON.filter[0].meta.index",
                "type": "index-pattern",
            }
        ],
        "type": "dashboard",
        "typeMigrationVersion": "10.3.0",
    }


def main() -> int:
    validate_kql_expression(AGENTPOT_BASE_QUERY)
    obj = build_agentpot_dashboard()
    OUT_FILE.write_text(json.dumps(obj, separators=(",", ":")) + "\n", encoding="utf-8")
    print(f"Generated AgentPot Kibana NDJSON -> {OUT_FILE} ({len(json.loads(obj['attributes']['panelsJSON']))} panels)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
