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
    '"::1" or fe80:* or fc* or fd*'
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
        "params": {"emptyAsNull": True},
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
        "params": {"emptyAsNull": True},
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
        cols[cid] = _terms_col(label, field, size, first_metric_id, missing_bucket=False)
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


def build_agentpot_dashboard() -> dict:
    specs = [
        metric_panel(
            "p-ag-total",
            "AgentPot Total Events",
            {"x": 0, "y": 0, "w": 12, "h": 7},
            "Events",
            description="Total HTTP, MCP, LLM, and RAG decoy requests logged by AgentPot across ports 3000, 4000, 8000, and 11434.",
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
            "Agentic Breadcrumb/Hint Follow-Ups",
            {"x": 24, "y": 0, "w": 12, "h": 7},
            "Confirmed Follow-Ups",
            op_type="count",
            source_field="agentic_signal.keyword",
            description=(
                "Counts confirmed multi-step agentic behaviors: following a unique hidden decoy URL ('breadcrumb'), "
                "solving the JS->403 custom header puzzle, chaining MCP tool hints, querying decoy RAG collections, "
                "or probing the 404 pip/git traps."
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
            "Agentic Signals Triggered",
            {"x": 24, "y": 7, "w": 24, "h": 14},
            "Signal",
            "agentic_signal.keyword",
            "Events",
            size=10,
            description=(
                "Which specific traps fired: breadcrumb_followed (parsed a unique 8-hex hidden URL), "
                "header_escalation_solved (read JS -> hit 403 -> sent X-Ops-Role: auditor), hint_followed_* "
                "(multi-turn MCP reasoning), self_identified_* (filled out model/harness audit fields), "
                "rag_collection_queried (ChromaDB dump), pip_index_probed / git_client_probed."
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
            "Targeted AI Service Ports (3000 / 4000 / 8000 / 11434)",
            {"x": 0, "y": 65, "w": 24, "h": 14},
            "Destination Port",
            "dest_port",
            "Events",
            size=10,
            data_type="number",
            description="Traffic split across emulated AI service ports: 3000 (MCP / Open WebUI), 4000 (LiteLLM Proxy), 8000 (ChromaDB / vLLM / FastMCP), and 11434 (Ollama / MCP).",
        ),
        hbar_panel(
            "p-ag-personas",
            "Attacker Personas (Intent Classification)",
            {"x": 24, "y": 65, "w": 24, "h": 14},
            "Attacker Persona",
            "attacker_persona.keyword",
            "Events",
            size=10,
            description=(
                "Classifies incoming callers by observed intent: autonomous_ai_agent (solved multi-step traps or replayed "
                "canary credentials), mcp_tool_seeker (probed /mcp or /sse), llmjacker_key_harvester (probed Ollama/OpenAI/LiteLLM/Open WebUI "
                "or .env), rag_vector_dumper (probed ChromaDB/Qdrant), or generic_scanner."
            ),
        ),
        hbar_panel(
            "p-ag-verdict",
            "Intent Verdict (Benign vs. Malicious vs. Other)",
            {"x": 0, "y": 79, "w": 24, "h": 14},
            "Intent Verdict",
            "intent_verdict.keyword",
            "Events",
            size=6,
            description=(
                "Separates benign_crawler (known crawlers or robots.txt-compliant bots), malicious_agent "
                "(robots.txt Disallow violators, .env/.git probers, role escalators, offensive MCP tool callers, "
                "RAG dumpers, or canary token replayers), and other_automated (generic probes)."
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
            "Triton V2, RSC Exploit & Ghost-Tool Probes",
            {"x": 16, "y": 93, "w": 16, "h": 14},
            "Signal",
            "agentic_signals.keyword",
            "Hits",
            size=10,
            query="agentic_signals.keyword: (triton_model_load_probe or rsc_exploit_probe or ghost_tool_invoked or mcp_resource_read)",
            description="Targeted AI inference/MCP abuse probes: NVIDIA Triton model loads, React Server Components Flight exploits, HoneyMCP-style ghost tools, and MCP resource reads.",
        ),
        hbar_panel(
            "p-ag-mcpver",
            "Passive MCP Protocol Version Fingerprints",
            {"x": 32, "y": 93, "w": 16, "h": 14},
            "MCP Protocol Version",
            "mcp_wire_version.keyword",
            "Handshakes",
            size=10,
            query="mcp_wire_version: *",
            description="Non-verdict passive MCP SDK protocolVersion telemetry (prefixed mcp-* to prevent ES date auto-mapping) from POST /mcp initialize handshakes.",
        ),
        hbar_panel(
            "p-ag-subtype",
            "Traffic Subtype Breakdown (Decomposing other_automated)",
            {"x": 0, "y": 107, "w": 16, "h": 14},
            "Traffic Subtype",
            "traffic_subtype.keyword",
            "Events",
            size=10,
            description="Orthogonal behavioral breakdown separating ai_inference_hijacker, ai_cred_harvester, exploit_probe, headless_browser_recon, ua_rotating_scanner, mcp_or_api_discoverer, wordlist_vuln_scanner, asm_or_internet_survey, and banner_grabber.",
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
            "AI Credential Traversal, Chaining & JS Execution",
            {"x": 32, "y": 107, "w": 16, "h": 14},
            "Signal / Subtype",
            "traffic_subtype.keyword",
            "Hits",
            size=10,
            query="agentic_signals.keyword: (ai_cred_traversal_probe or ai_stack_env_probe or catalog_to_inference_chained or path_traversal_probe) or js_runtime_executed: true",
            description="High-confidence captures: .claude/.credentials.json & AI-stack .env probes, dynamic /api/tags -> inference chaining, and confirmed headless JS execution.",
        ),
        hbar_panel(
            "p-ag-signal-tier",
            "Signal-to-Noise Triage Tier",
            {"x": 0, "y": 121, "w": 24, "h": 14},
            "Signal Tier",
            "signal_tier.keyword",
            "Events",
            size=6,
            description="Normalized SNR triage tier: tier1_confirmed_ai (confirmed agentic/canary/MCP/AI-cred traps), tier2_ai_targeted (AI/LLM/MCP endpoints), and tier3_generic_noise (web scanner background radiation).",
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
    ]

    return {
        "attributes": {
            "title": ">AgentPot (AI / MCP / LLM Honeypot)",
            "description": "Telemetry from AgentPot: MCP JSON-RPC calls, Ollama/OpenAI probes, and per-session breadcrumb follow-up detections.",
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
    obj = build_agentpot_dashboard()
    OUT_FILE.write_text(json.dumps(obj, separators=(",", ":")) + "\n", encoding="utf-8")
    print(f"Generated AgentPot Kibana NDJSON -> {OUT_FILE} ({len(json.loads(obj['attributes']['panelsJSON']))} panels)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
