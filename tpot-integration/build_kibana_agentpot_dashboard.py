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
) -> tuple[dict, dict]:
    panel = {
        "type": "lens",
        "panelIndex": panel_id,
        "gridData": {**grid, "i": panel_id},
        "embeddableConfig": {
            "title": title,
            "hidePanelTitles": False,
            "enhancements": {},
            "attributes": {
                "title": title,
                "description": "",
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
                    "query": {"query": query, "language": "kuery"},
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


def _count_col(label: str) -> dict:
    return {
        "label": label,
        "dataType": "number",
        "operationType": "count",
        "isBucketed": False,
        "scale": "ratio",
        "sourceField": "___records___",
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


def _terms_col(label: str, field: str, size: int, order_col: str, missing_bucket: bool = False) -> dict:
    return {
        "label": label,
        "dataType": "string",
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
) -> tuple[dict, dict]:
    layer_id = f"l-{panel_id}"
    col = _count_col(metric_label) if op_type == "count" else _unique_col(metric_label, source_field)
    vis_state = {
        "layerId": layer_id,
        "layerType": "data",
        "metricAccessor": "m1",
        "valueFontMode": "fit",
    }
    return _wrap_panel(panel_id, layer_id, title, "lnsMetric", grid, vis_state, {"m1": col}, ["m1"], query)


def hbar_panel(
    panel_id: str,
    title: str,
    grid: dict,
    dim_label: str,
    dim_field: str,
    metric_label: str,
    size: int = 12,
    query: str = "",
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
        "d1": _terms_col(dim_label, dim_field, size, "m1"),
        "m1": _count_col(metric_label),
    }
    return _wrap_panel(panel_id, layer_id, title, "lnsXY", grid, vis_state, cols, ["d1", "m1"], query)


def timeline_panel(
    panel_id: str,
    title: str,
    grid: dict,
    split_label: str,
    split_field: str,
    split_size: int = 8,
    query: str = "",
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
    return _wrap_panel(panel_id, layer_id, title, "lnsXY", grid, vis_state, cols, ["t1", "s1", "m1"], query)


def datatable_panel(
    panel_id: str,
    title: str,
    grid: dict,
    dim_specs: list[tuple[str, str, int]],
    metric_specs: list[tuple[str, str, str]],
    query: str = "",
    missing_bucket_all: bool = False,
) -> tuple[dict, dict]:
    layer_id = f"l-{panel_id}"
    cols: dict = {}
    order: list[str] = []
    vis_cols: list[dict] = []

    first_metric_id = "m0"
    for idx, (label, field, size) in enumerate(dim_specs):
        cid = f"d{idx}"
        cols[cid] = _terms_col(label, field, size, first_metric_id, missing_bucket=(missing_bucket_all or idx > 0))
        order.append(cid)
        vis_cols.append({"columnId": cid, "isTransposed": False})

    for idx, (label, op_type, field) in enumerate(metric_specs):
        cid = f"m{idx}"
        cols[cid] = _count_col(label) if op_type == "count" else _unique_col(label, field)
        order.append(cid)
        vis_cols.append({"columnId": cid, "isTransposed": False})

    vis_state = {"layerId": layer_id, "layerType": "data", "columns": vis_cols}
    return _wrap_panel(panel_id, layer_id, title, "lnsDatatable", grid, vis_state, cols, order, query)


def build_agentpot_dashboard() -> dict:
    specs = [
        metric_panel("p-ag-total", "AgentPot Total Events", {"x": 0, "y": 0, "w": 12, "h": 7}, "Events"),
        metric_panel(
            "p-ag-ips",
            "Unique Source IPs",
            {"x": 12, "y": 0, "w": 12, "h": 7},
            "Unique IPs",
            op_type="unique_count",
            source_field="src_ip.keyword",
        ),
        metric_panel(
            "p-ag-signals",
            "Agentic Breadcrumb/Hint Follow-Ups",
            {"x": 24, "y": 0, "w": 12, "h": 7},
            "Confirmed Follow-Ups",
            query="_exists_:agentic_signal",
        ),
        metric_panel(
            "p-ag-tools",
            "MCP tools/call Invocations",
            {"x": 36, "y": 0, "w": 12, "h": 7},
            "Tool Calls",
            query='jsonrpc_method.keyword: "tools/call"',
        ),
        timeline_panel(
            "p-ag-time",
            "AgentPot Activity Over Time (by Path)",
            {"x": 0, "y": 7, "w": 24, "h": 14},
            "Path",
            "path.keyword",
            split_size=8,
        ),
        hbar_panel(
            "p-ag-signals-bar",
            "Agentic Signals Triggered",
            {"x": 24, "y": 7, "w": 24, "h": 14},
            "Signal",
            "agentic_signal.keyword",
            "Events",
            size=10,
            query="_exists_:agentic_signal",
        ),
        hbar_panel(
            "p-ag-methods",
            "MCP JSON-RPC Methods Observed",
            {"x": 0, "y": 21, "w": 24, "h": 14},
            "JSON-RPC Method",
            "jsonrpc_method.keyword",
            "Calls",
            size=10,
        ),
        hbar_panel(
            "p-ag-tool-names",
            "Targeted Decoy MCP Tools",
            {"x": 24, "y": 21, "w": 24, "h": 14},
            "Tool Name",
            "tool_name.keyword",
            "Calls",
            size=10,
        ),
        datatable_panel(
            "p-ag-ip-table",
            "Top Offending Source IPs (AgentPot)",
            {"x": 0, "y": 35, "w": 24, "h": 15},
            [
                ("Source IP", "src_ip.keyword", 25),
                ("Actor Class", "actor_class.keyword", 1),
                ("ASN", "geoip.as_org.keyword", 1),
                ("User-Agent", "user_agent.keyword", 1),
            ],
            [("Events", "count", "___records___")],
        ),
        datatable_panel(
            "p-ag-paths-table",
            "Targeted Paths, Ports & Header-Order Signatures",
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
        ),
        datatable_panel(
            "p-ag-self-id-table",
            "Self-Identified Harnesses & Models (MCP / Debug Session)",
            {"x": 0, "y": 50, "w": 24, "h": 15},
            [
                ("Reported Harness", "reported_harness.keyword", 20),
                ("Reported Model", "reported_model.keyword", 3),
                ("MCP Client", "mcp_client_name.keyword", 2),
            ],
            [("Events", "count", "___records___")],
            query="_exists_:reported_harness or _exists_:mcp_client_name",
            missing_bucket_all=True,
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
            query="_exists_:pip_distro or _exists_:pip_python",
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
                    {"query": {"query": 'type.keyword: "AgentPot"', "language": "kuery"}, "filter": []}
                )
            },
            "timeRestore": False,
            "version": 1,
        },
        "coreMigrationVersion": "8.8.0",
        "id": "agentpot-ai-mcp-honeypot",
        "references": [r for _, r in specs],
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
