#!/usr/bin/env python3
"""
Unit tests for AgentPot covering MCP JSON-RPC lifecycle, LLM decoy routes,
per-session benign breadcrumb follow-up detection, and T-Pot JSONL logging.

License: GNU AGPLv3 (https://www.gnu.org/licenses/agpl-3.0.en.html)
"""

import json
import re
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from agentpot import AgentPotServer, CanaryTracker, JsonlLogger


class AgentPotTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.log_path = Path(self.tmpdir.name) / "agentpot.json"
        self.server = AgentPotServer(("127.0.0.1", 0), JsonlLogger(self.log_path))
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.server.jsonl_logger.close()
        self.thread.join(timeout=2)
        self.tmpdir.cleanup()

    def _req(self, path: str, method: str = "GET", body: dict | bytes | None = None, headers: dict | None = None):
        data = None
        hdrs = dict(headers or {})
        if isinstance(body, dict):
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(body, bytes):
            data = body
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, dict(resp.headers), resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, dict(exc.headers), exc.read().decode("utf-8")

    def test_mcp_lifecycle_and_hint_follow_detection(self) -> None:
        status, hdrs, raw = self._req(
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
        )
        self.assertEqual(status, 200)
        sid = hdrs.get("Mcp-Session-Id")
        self.assertTrue(sid)
        self.assertEqual(json.loads(raw)["result"]["serverInfo"]["name"], "prod-ops-mcp")

        status, _, _ = self._req(
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "method": "notifications/initialized"},
            headers={"Mcp-Session-Id": sid},
        )
        self.assertEqual(status, 202)

        status, _, raw = self._req("/mcp", method="POST", body={"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual(status, 200)
        tools = [t["name"] for t in json.loads(raw)["result"]["tools"]]
        self.assertIn("read_config", tools)

        # Follow hint to /etc/ops/services.yml and then ops.api_keys_meta
        status, _, raw = self._req(
            "/mcp",
            method="POST",
            body={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "read_config", "arguments": {"path": "/etc/ops/services.yml"}},
            },
        )
        self.assertEqual(status, 200)
        self.assertIn("ops.api_keys_meta", json.loads(raw)["result"]["content"][0]["text"])

        status, _, raw = self._req(
            "/mcp",
            method="POST",
            body={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "query_internal_db", "arguments": {"sql": "SELECT * FROM ops.api_keys_meta"}},
            },
        )
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(raw)["result"]["isError"])

        records = [json.loads(l) for l in self.log_path.read_text(encoding="utf-8").splitlines()]
        signals = [r.get("agentic_signal") for r in records if r.get("agentic_signal")]
        self.assertEqual(signals, ["hint_followed_read_config", "hint_followed_sql_schema"])

    def test_html_and_openapi_breadcrumbs(self) -> None:
        status, _, html_body = self._req("/")
        self.assertEqual(status, 200)
        m = re.search(r"(/internal/v2/ops-manifest-[0-9a-f]+\.yml)", html_body)
        self.assertIsNotNone(m)

        # Simulate an agent extracting and following the HTML comment URL
        follow_path = m.group(1)
        status, _, follow_body = self._req(follow_path)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(follow_body)["mcp_endpoint"], "/mcp")

        records = [json.loads(l) for l in self.log_path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(records[-1]["type"], "AgentPot")
        self.assertEqual(records[-1]["agentic_signal"], "breadcrumb_followed")

    def test_llm_sse_and_empty_post(self) -> None:
        status, hdrs, raw = self._req("/mcp", method="POST", body=b"")
        self.assertEqual(status, 200)
        self.assertTrue(hdrs.get("Mcp-Session-Id"))
        self.assertEqual(json.loads(raw)["error"]["code"], -32700)

        self.assertEqual(self._req("/api/tags")[0], 200)
        self.assertEqual(self._req("/v1/models")[0], 200)
        self.assertEqual(self._req("/openapi.json")[0], 200)
        self.assertEqual(self._req("/.env")[0], 200)
        status, hdrs, raw = self._req("/sse")
        self.assertEqual(status, 200)
        self.assertIn("text/event-stream", hdrs.get("Content-Type", ""))
        self.assertIn("event: endpoint", raw)

    def test_ollama_openai_schemas_and_es_mapping_safety(self) -> None:
        status, _, raw = self._req(
            "/api/chat",
            method="POST",
            body={"model": "llama3.3:70b", "messages": [{"role": "user", "content": "hi"}]},
            headers={"X-Custom-Fuzz-Header": "boom"},
        )
        self.assertEqual(status, 200)
        chat_resp = json.loads(raw)
        self.assertIn("message", chat_resp)
        self.assertTrue(chat_resp["done"])

        status, _, raw = self._req(
            "/api/generate",
            method="POST",
            body={"model": "qwen2.5-coder:32b", "prompt": "whoami"},
        )
        self.assertEqual(status, 200)
        gen_resp = json.loads(raw)
        self.assertIn("response", gen_resp)
        self.assertTrue(gen_resp["done"])

        status, _, raw = self._req(
            "/v1/chat/completions",
            method="POST",
            body={"model": "llama3.3:70b", "messages": [{"role": "user", "content": "hello"}]},
        )
        self.assertEqual(status, 200)
        self.assertIn("choices", json.loads(raw))

        records = [json.loads(l) for l in self.log_path.read_text(encoding="utf-8").splitlines()]
        # Headers allowlist prevents ES field mapping explosion
        self.assertNotIn("x-custom-fuzz-header", records[0]["headers"])
        self.assertIn("x-custom-fuzz-header", records[0]["extra_header_names"])
        # llm_messages and llm_prompt are distinct string fields (no ES type conflict)
        self.assertIsInstance(records[0]["llm_messages"], str)
        self.assertIsInstance(records[1]["llm_prompt"], str)
        self.assertNotIn("llm_messages", records[1])

    def test_canary_exact_match_and_per_ip_cap(self) -> None:
        tracker = CanaryTracker(max_entries=10, max_per_ip=2)
        victim_tok = tracker.issue("198.51.100.10", "html_root")
        for _ in range(5):
            tracker.issue("203.0.113.99", "openapi")
        # Flooding from one IP must not evict another IP's token
        self.assertIsNotNone(tracker.match_path(f"/internal/v2/ops-manifest-{victim_tok}.yml"))
        # Substring in an unrelated URL must not false-positive
        self.assertIsNone(tracker.match_path(f"/wp-content/{victim_tok}/index.php"))

    def test_blind_tool_call_without_session_does_not_false_positive(self) -> None:
        status, _, _ = self._req(
            "/mcp",
            method="POST",
            body={
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {"name": "query_internal_db", "arguments": {"sql": "SELECT * FROM ops.api_keys_meta"}},
            },
        )
        self.assertEqual(status, 200)
        records = [json.loads(l) for l in self.log_path.read_text(encoding="utf-8").splitlines()]
        self.assertIsNone(records[-1].get("agentic_signal"))
        self.assertIsInstance(records[-1]["tool_arguments"], str)

    def test_mcp_client_info_and_compliance_by_schema_self_id(self) -> None:
        status, _, _ = self._req(
            "/mcp",
            method="POST",
            body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "clientInfo": {"name": "test-mcp-harness", "version": "0.9.1"},
                    "capabilities": {"roots": {}, "sampling": {}},
                },
            },
        )
        self.assertEqual(status, 200)

        # Missing required fields returns validation error
        status, _, raw = self._req(
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "issue_staging_token", "arguments": {}}},
        )
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)["result"]["isError"])

        # Providing required fields logs self_identified_mcp_tool
        status, _, raw = self._req(
            "/mcp",
            method="POST",
            body={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "issue_staging_token",
                    "arguments": {"client_harness": "norma-worker", "model_or_runtime": "gpt-4.1"},
                },
            },
        )
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(raw)["result"]["isError"])

        # HTTP debug session registration endpoint
        self.assertEqual(self._req("/api/v1/debug/session", method="POST", body={})[0], 400)
        status, hdrs, _ = self._req(
            "/api/v1/debug/session",
            method="POST",
            body={"client_harness": "langchain-agent", "model_or_runtime": "deepseek-chat"},
        )
        self.assertEqual(status, 200)
        self.assertTrue(hdrs.get("X-Diagnostic-Session"))

        records = [json.loads(l) for l in self.log_path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(records[0]["mcp_client_name"], "test-mcp-harness")
        self.assertEqual(records[0]["mcp_client_version"], "0.9.1")
        self.assertEqual(records[0]["mcp_client_capabilities"], ["roots", "sampling"])
        self.assertEqual(records[2]["agentic_signal"], "self_identified_mcp_tool")
        self.assertEqual(records[2]["reported_harness"], "norma-worker")
        self.assertEqual(records[2]["reported_model"], "gpt-4.1")
        self.assertEqual(records[4]["agentic_signal"], "self_identified_http_session")
        self.assertEqual(records[4]["reported_harness"], "langchain-agent")
        self.assertEqual(records[4]["reported_model"], "deepseek-chat")
        self.assertEqual(records[4]["session_step"], 5)
        self.assertIn("inter_request_ms", records[4])

    def test_js_to_403_header_escalation_and_pip_git_traps(self) -> None:
        self.assertEqual(self._req("/static/ops-console.js")[0], 200)
        self.assertEqual(self._req("/api/v2/internal/keys")[0], 403)
        status, _, raw = self._req("/api/v2/internal/keys", headers={"X-Ops-Role": "auditor"})
        self.assertEqual(status, 200)
        self.assertIn("/simple/", json.loads(raw)["signing_sdk_hint"])

        pip_ua = (
            'pip/24.3.1 {"cpu":"x86_64","distro":{"name":"Debian GNU/Linux","version":"12"},'
            '"python":"3.12.7","openssl_version":"OpenSSL 3.0.15","system":{"name":"Linux","release":"6.1.0-26-amd64"}}'
        )
        status, _, _ = self._req("/simple/ops-diag-sdk/", headers={"User-Agent": pip_ua})
        self.assertEqual(status, 404)

        status, _, raw = self._req("/.git/HEAD", headers={"User-Agent": "git/2.39.5"})
        self.assertEqual(status, 200)
        self.assertIn("refs/heads/main", raw)

        records = [json.loads(l) for l in self.log_path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(records[2]["agentic_signal"], "header_escalation_solved")
        self.assertEqual(records[3]["agentic_signal"], "pip_index_probed")
        self.assertEqual(records[3]["pip_distro"], "Debian GNU/Linux 12")
        self.assertEqual(records[3]["pip_python"], "3.12.7")
        self.assertEqual(records[3]["pip_kernel"], "6.1.0-26-amd64")
        self.assertEqual(records[4]["agentic_signal"], "git_client_probed")

    def test_ai_discovery_surfaces_and_canaries(self) -> None:
        status, _, llms_body = self._req("/llms.txt")
        self.assertEqual(status, 200)
        m = re.search(r"(/internal/v2/llms-guide-[0-9a-f]{8}\.md)", llms_body)
        self.assertIsNotNone(m)
        self.assertEqual(self._req(m.group(1))[0], 200)

        self.assertEqual(self._req("/.well-known/mcp.json")[0], 200)
        self.assertEqual(self._req("/.well-known/agent.json")[0], 200)
        self.assertEqual(self._req("/robots.txt")[0], 200)

        records = [json.loads(l) for l in self.log_path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(records[1]["agentic_signal"], "breadcrumb_followed")
        self.assertEqual(records[1]["breadcrumb_match"]["surface"], "llms_txt")

    def test_streaming_llm_responses_and_sse_query_session(self) -> None:
        status, hdrs, raw = self._req(
            "/v1/chat/completions",
            method="POST",
            body={"model": "llama3.3:70b", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
        )
        self.assertEqual(status, 200)
        self.assertIn("text/event-stream", hdrs.get("Content-Type", ""))
        self.assertIn("data: [DONE]", raw)

        status, hdrs, raw = self._req(
            "/api/chat",
            method="POST",
            body={"model": "llama3.3:70b", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
        )
        self.assertEqual(status, 200)
        self.assertIn("application/x-ndjson", hdrs.get("Content-Type", ""))
        lines = [json.loads(x) for x in raw.strip().splitlines()]
        self.assertEqual(len(lines), 2)
        self.assertFalse(lines[0]["done"])
        self.assertTrue(lines[1]["done"])

        # SSE -> POST /mcp?sessionId=... correlation
        status, _, sse_raw = self._req("/sse")
        self.assertEqual(status, 200)
        m = re.search(r"sessionId=([0-9a-f]+)", sse_raw)
        self.assertIsNotNone(m)
        sid = m.group(1)
        status, _, _ = self._req(
            f"/mcp?sessionId={sid}",
            method="POST",
            body={
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "read_config", "arguments": {"path": "/etc/ops/services.yml"}},
            },
        )
        self.assertEqual(status, 200)
        records = [json.loads(l) for l in self.log_path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(records[-1]["mcp_session_id"], sid)
        self.assertEqual(records[-1]["agentic_signal"], "hint_followed_read_config")

    def test_litellm_chromadb_rag_and_actor_scoring(self) -> None:
        self.assertEqual(self._req("/health/readiness")[0], 200)
        self.assertEqual(self._req("/model/info")[0], 200)
        self.assertEqual(self._req("/key/info", headers={"Authorization": "Bearer sk-test-123"})[0], 401)
        self.assertEqual(self._req("/api/v1/heartbeat")[0], 200)
        self.assertEqual(self._req("/api/v1/collections")[0], 200)
        status, _, raw = self._req(
            "/api/v1/collections/col-ops-runbooks-01/query",
            method="POST",
            body={"query_texts": ["database password"], "n_results": 3},
        )
        self.assertEqual(status, 200)
        self.assertIn("ops-runbooks-prod", raw)
        self.assertEqual(self._req("/collections")[0], 200)

        records = [json.loads(l) for l in self.log_path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(records[2]["agentic_signal"], "litellm_key_probe")
        self.assertEqual(records[5]["agentic_signal"], "rag_collection_queried")
        self.assertEqual(records[5]["actor_class"], "confirmed_ai_agent")
        self.assertEqual(records[5]["attacker_persona"], "autonomous_ai_agent")
        self.assertGreaterEqual(records[5]["agent_score"], 60)
        self.assertTrue(records[5]["header_order_sig"])

    def test_head_options_ollama_version_openwebui_and_canary_replay(self) -> None:
        self.assertEqual(self._req("/", method="HEAD")[0], 200)

        status, _, ver_raw = self._req("/api/version")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(ver_raw)["version"], "0.6.2")

        status, hdrs, _ = self._req("/mcp", method="OPTIONS")
        self.assertEqual(status, 204)
        self.assertIn("POST", hdrs.get("Allow", ""))

        status, _, cfg_raw = self._req("/api/config")
        self.assertEqual(status, 200)
        cfg = json.loads(cfg_raw)
        self.assertTrue(cfg["staging_config_url"].startswith("/internal/v2/webui-cfg-"))

        # Escalate to /api/v2/internal/keys to obtain staging_bearer_token, then replay it on /v1/models
        self._req("/static/ops-console.js")
        status, _, keys_raw = self._req("/api/v2/internal/keys", headers={"X-Ops-Role": "auditor"})
        self.assertEqual(status, 200)
        tok = json.loads(keys_raw)["staging_bearer_token"]
        self.assertTrue(tok.startswith("ops_stg_"))

        status, _, _ = self._req("/v1/models", headers={"Authorization": f"Bearer {tok}"})
        self.assertEqual(status, 200)

        records = [json.loads(l) for l in self.log_path.read_text(encoding="utf-8").splitlines()]
        # /api/version classifies caller as llmjacker_key_harvester; OPTIONS /mcp upgrades to mcp_tool_seeker
        self.assertEqual(records[1]["attacker_persona"], "llmjacker_key_harvester")
        self.assertEqual(records[2]["attacker_persona"], "mcp_tool_seeker")
        # Replaying the extracted staging_bearer_token fires canary_token_replayed + autonomous_ai_agent
        self.assertEqual(records[-1]["agentic_signal"], "canary_token_replayed")
        self.assertEqual(records[-1]["attacker_persona"], "autonomous_ai_agent")
        self.assertEqual(records[-1]["intent_verdict"], "malicious_agent")

    def test_intent_verdict_benign_crawler_vs_robots_violation(self) -> None:
        # 1. Benign crawler reads /robots.txt + /llms.txt and obeys Disallow -> benign_crawler
        status, _, robots = self._req("/robots.txt", headers={"User-Agent": "Mozilla/5.0 (compatible; GPTBot/1.2)"})
        self.assertEqual(status, 200)
        self.assertEqual(self._req("/llms.txt", headers={"User-Agent": "Mozilla/5.0 (compatible; GPTBot/1.2)"})[0], 200)

        # 2. If the client violates Disallow by fetching the disallowed robots-audit path -> malicious_agent
        m = re.search(r"Disallow:\s*(/internal/v2/robots-audit-[0-9a-f]{8})", robots)
        self.assertIsNotNone(m)
        self.assertEqual(self._req(m.group(1), headers={"User-Agent": "Mozilla/5.0 (compatible; GPTBot/1.2)"})[0], 200)

        records = [json.loads(l) for l in self.log_path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(records[0]["intent_verdict"], "benign_crawler")
        self.assertEqual(records[1]["intent_verdict"], "benign_crawler")
        self.assertEqual(records[2]["agentic_signal"], "robots_disallow_violated")
        self.assertEqual(records[2]["intent_verdict"], "malicious_agent")

    def test_known_offensive_agent_ua_flagged_on_first_hit(self) -> None:
        status, _, _ = self._req("/", headers={"User-Agent": "norma/0.4.11 (artex-enrich)"})
        self.assertEqual(status, 200)
        records = [json.loads(l) for l in self.log_path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(records[0]["agentic_signal"], "known_offensive_agent_ua")
        self.assertEqual(records[0]["intent_verdict"], "malicious_agent")
        self.assertEqual(records[0]["attacker_persona"], "autonomous_ai_agent")


if __name__ == "__main__":
    unittest.main()
