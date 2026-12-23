"""Offline unit and stdio-pipe tests for the 2-tool UniFi MCP server."""

from __future__ import annotations

import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from unifiui.client import RawResponse, UniFiError  # noqa: E402
from unifiui.config import UniFiConfig  # noqa: E402
from unifiui.mcp_server import UniFiMCPServer  # noqa: E402


class _StubTransport:
    def __init__(self, responses: list[RawResponse | Exception]) -> None:
        self.responses = list(responses)
        self.calls: list[dict[str, object]] = []

    def __call__(self, method: str, url: str, headers, body, timeout: float) -> RawResponse:
        self.calls.append(
            {
                "method": method,
                "url": url,
                "headers": dict(headers),
                "body": body,
                "timeout": timeout,
            }
        )
        nxt = self.responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt


def _ok_json(payload: object) -> RawResponse:
    return RawResponse(200, {"Content-Type": "application/json"}, json.dumps(payload).encode("utf-8"))


class TestMCPServer(unittest.TestCase):
    def _make_server(
        self,
        *,
        cfg: UniFiConfig | None = None,
        openapi_dir: Path | None = None,
        knowledge_dir: Path | None = None,
        allow_writes_env: bool = False,
        transport: _StubTransport | None = None,
    ) -> UniFiMCPServer:
        return UniFiMCPServer(
            config=cfg or UniFiConfig(),
            openapi_dir=openapi_dir or (ROOT / "exports" / "openapi"),
            knowledge_dir=knowledge_dir or (ROOT / "knowledge"),
            allow_writes_env=allow_writes_env,
            transport_factory=(lambda _surface: transport) if transport is not None else None,
        )

    def test_protocol_lifecycle_and_two_tools(self) -> None:
        srv = self._make_server()
        init = srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
        assert init is not None
        self.assertEqual(init["result"]["protocolVersion"], "2025-06-18")
        self.assertEqual(init["result"]["serverInfo"]["name"], "unifi-ui-mcp")

        # Notifications produce no response
        self.assertIsNone(srv.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}))

        ping = srv.handle_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})
        assert ping is not None
        self.assertEqual(ping["result"], {})

        tools_resp = srv.handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        assert tools_resp is not None
        tools = tools_resp["result"]["tools"]
        self.assertEqual([t["name"] for t in tools], ["unifi_search", "unifi_execute"])

        unknown = srv.handle_message({"jsonrpc": "2.0", "id": 4, "method": "nope/missing"})
        assert unknown is not None
        self.assertEqual(unknown["error"]["code"], -32601)

    def test_serve_stdio_handles_parse_error(self) -> None:
        srv = self._make_server()
        stdin = io.StringIO('not-json\n\ufeff{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
        stdout = io.StringIO()
        self.assertEqual(srv.serve_stdio(stdin=stdin, stdout=stdout), 0)
        lines = [json.loads(line) for line in stdout.getvalue().splitlines()]
        self.assertEqual(lines[0]["error"]["code"], -32700)
        self.assertEqual(lines[1]["result"], {})

    def test_unifi_search_openapi_and_knowledge_no_creds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            spec_dir = Path(tmp) / "specs"
            spec_dir.mkdir()
            (spec_dir / "network.json").write_text(
                json.dumps(
                    {
                        "openapi": "3.1.0",
                        "info": {"title": "Network", "version": "11.2.0"},
                        "paths": {
                            "/v1/sites/{siteId}/firewall/policies": {
                                "get": {
                                    "operationId": "listFirewallPolicies",
                                    "summary": "List firewall policies",
                                    "tags": ["firewall"],
                                    "parameters": [{"name": "siteId", "in": "path"}],
                                    "responses": {"200": {"description": "ok"}},
                                }
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            srv = self._make_server(openapi_dir=spec_dir)
            res = srv.call_tool(
                "unifi_search",
                {"query": "firewall", "detail": True, "path": "/v1/sites/{siteId}/firewall/policies"},
            )
            self.assertFalse(res["isError"])
            body = json.loads(res["content"][0]["text"])
            self.assertEqual(body["openapi_specs_loaded"], ["network.json"])
            self.assertEqual(len(body["endpoint_matches"]), 1)
            self.assertIn("operation_detail", body["endpoint_matches"][0])
            self.assertGreaterEqual(len(body["knowledge_matches"]), 1)

    def test_unifi_search_missing_specs_gives_hint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv = self._make_server(openapi_dir=Path(tmp) / "does-not-exist")
            res = srv.call_tool("unifi_search", {"query": "whoami", "scope": "openapi"})
            self.assertFalse(res["isError"])
            body = json.loads(res["content"][0]["text"])
            self.assertEqual(body["openapi_specs_loaded"], [])
            self.assertIn("hint", body)

    def test_unifi_execute_unconfigured_and_rejects_secret_arg(self) -> None:
        srv = self._make_server()
        r1 = srv.call_tool("unifi_execute", {"surface": "site_manager", "path": "/v1/whoami"})
        self.assertTrue(r1["isError"])
        self.assertEqual(json.loads(r1["content"][0]["text"])["status"], "unconfigured")

        r2 = srv.call_tool("unifi_execute", {"surface": "site_manager", "path": "/v1/whoami", "api_key": "nope"})
        self.assertTrue(r2["isError"])
        self.assertIn("Unexpected argument", json.loads(r2["content"][0]["text"])["error"])

    def test_unifi_execute_dual_lock_writes_and_query_post(self) -> None:
        cfg = UniFiConfig(api_key="cloud-secret")
        # Both locks off -> blocked
        srv_ro = self._make_server(cfg=cfg, allow_writes_env=False, transport=_StubTransport([]))
        b1 = srv_ro.call_tool("unifi_execute", {"surface": "site_manager", "method": "DELETE", "path": "/v1/sites/s1"})
        self.assertTrue(b1["isError"])
        self.assertEqual(json.loads(b1["content"][0]["text"])["status"], "blocked")

        # confirm_write=true alone -> still blocked
        b2 = srv_ro.call_tool(
            "unifi_execute",
            {"surface": "site_manager", "method": "DELETE", "path": "/v1/sites/s1", "confirm_write": True},
        )
        self.assertTrue(b2["isError"])
        self.assertEqual(json.loads(b2["content"][0]["text"])["status"], "blocked")

        # Allowlisted read-only query POST succeeds even with both locks off
        tx_q = _StubTransport([_ok_json({"data": [{"ok": True}]})])
        srv_q = self._make_server(cfg=cfg, allow_writes_env=False, transport=tx_q)
        ok_q = srv_q.call_tool(
            "unifi_execute",
            {"surface": "site_manager", "method": "POST", "path": "/v1/isp-metrics/1h/query", "body": {"sites": []}},
        )
        self.assertFalse(ok_q["isError"])
        self.assertEqual(json.loads(ok_q["content"][0]["text"])["status"], "ok")

        # Env lock on without confirm_write -> blocked
        srv_rw = self._make_server(cfg=cfg, allow_writes_env=True, transport=_StubTransport([]))
        b3 = srv_rw.call_tool("unifi_execute", {"surface": "site_manager", "method": "DELETE", "path": "/v1/sites/s1"})
        self.assertTrue(b3["isError"])
        self.assertEqual(json.loads(b3["content"][0]["text"])["status"], "blocked")

        # Both locks on -> succeeds
        tx_w = _StubTransport([_ok_json({"deleted": True})])
        srv_rw_ok = self._make_server(cfg=cfg, allow_writes_env=True, transport=tx_w)
        w_ok = srv_rw_ok.call_tool(
            "unifi_execute",
            {"surface": "site_manager", "method": "DELETE", "path": "/v1/sites/s1", "confirm_write": True},
        )
        self.assertFalse(w_ok["isError"])
        self.assertEqual(tx_w.calls[0]["method"], "DELETE")

    def test_unifi_execute_surfaces_and_error_redaction(self) -> None:
        secret_cloud = "sk-cloud-secret-999"
        secret_access = "tok-access-777"
        cfg = UniFiConfig(
            api_key=secret_cloud,
            console_id="host-1",
            console_url="https://192.0.2.10",
            local_api_key="local-key-555",
            access_url="https://192.0.2.10:12445",
            access_token=secret_access,
        )

        # Cloud connector clamps timeout to 25s and supports innerspace
        tx_cc = _StubTransport([_ok_json({"plans": []})])
        srv_cc = self._make_server(cfg=cfg, transport=tx_cc)
        r_cc = srv_cc.call_tool(
            "unifi_execute",
            {"surface": "cloud_connector", "app": "innerspace", "path": "floor_plans", "timeout_seconds": 60},
        )
        self.assertFalse(r_cc["isError"])
        self.assertEqual(tx_cc.calls[0]["timeout"], 25.0)
        self.assertIn("/proxy/innerspace/integration/v1/floor_plans", str(tx_cc.calls[0]["url"]))

        # Access local uses Bearer auth and prefixes /api/v1/developer/ without double-prefixing
        tx_acc = _StubTransport([_ok_json({"doors": []}), _ok_json({"ok": True})])
        srv_acc = self._make_server(cfg=cfg, transport=tx_acc)
        r_acc = srv_acc.call_tool("unifi_execute", {"surface": "access_local", "path": "doors"})
        self.assertFalse(r_acc["isError"])
        self.assertEqual(tx_acc.calls[0]["headers"]["Authorization"], f"Bearer {secret_access}")  # type: ignore[index]
        self.assertTrue(str(tx_acc.calls[0]["url"]).endswith("/api/v1/developer/doors"))
        r_acc_root = srv_acc.call_tool("unifi_execute", {"surface": "access_local", "path": "api/v1/developer"})
        self.assertFalse(r_acc_root["isError"])
        self.assertTrue(str(tx_acc.calls[1]["url"]).endswith("/api/v1/developer"))
        self.assertNotIn("/api/v1/developer/api/v1/developer", str(tx_acc.calls[1]["url"]))

        # Pagination on site_manager
        tx_pg = _StubTransport(
            [
                _ok_json({"data": [{"id": "s1"}], "nextToken": "n1"}),
                _ok_json({"data": [{"id": "s2"}]}),
            ]
        )
        srv_pg = self._make_server(cfg=cfg, transport=tx_pg)
        r_pg = srv_pg.call_tool("unifi_execute", {"surface": "site_manager", "path": "/v1/sites", "paginate": True})
        self.assertFalse(r_pg["isError"])
        self.assertEqual(json.loads(r_pg["content"][0]["text"])["count"], 2)

        # Network error yields status=unknown and redacts secrets
        tx_err = _StubTransport([UniFiError(f"boom {secret_cloud}")])
        srv_err = self._make_server(cfg=cfg, transport=tx_err)
        r_err = srv_err.call_tool("unifi_execute", {"surface": "site_manager", "path": "/v1/whoami"})
        self.assertTrue(r_err["isError"])
        text = r_err["content"][0]["text"]
        self.assertNotIn(secret_cloud, text)
        self.assertEqual(json.loads(text)["status"], "unknown")

    def test_stdio_subprocess_end_to_end(self) -> None:
        reqs = "\n".join(
            [
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}),
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "unifi_search", "arguments": {"query": "InnerSpace", "scope": "knowledge", "limit": 3}},
                    }
                ),
            ]
        ) + "\n"
        proc = subprocess.run(
            [sys.executable, "scripts/unifi_mcp_server.py", "--env-file", "does-not-exist.env"],
            cwd=ROOT,
            input=reqs,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        lines = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual(len(lines), 3)
        self.assertEqual([t["name"] for t in lines[1]["result"]["tools"]], ["unifi_search", "unifi_execute"])
        search_payload = json.loads(lines[2]["result"]["content"][0]["text"])
        self.assertEqual(search_payload["status"], "ok")
        self.assertGreaterEqual(len(search_payload["knowledge_matches"]), 1)

    def test_jsonrpc_validation_batching_bounded_output_and_resilience(self) -> None:
        from unittest import mock
        import os
        from unifiui.mcp_server import _serialize_bounded

        srv = self._make_server(cfg=UniFiConfig(api_key="sec-internal-999"), transport=_StubTransport([]))

        # Quote/newline heavy output MUST remain <= limit
        quote_payload = {"status": "ok", "blob": ('"line"\n' * 15000)}
        bounded = _serialize_bounded(quote_payload, limit=60000)
        self.assertLessEqual(len(bounded), 60000)
        self.assertTrue(json.loads(bounded)["truncated"])

        # Non-2.0, bad id type, empty batch
        self.assertEqual(srv.handle_message({"jsonrpc": "1.0", "id": 1, "method": "ping"})["error"]["code"], -32600)  # type: ignore[index]
        self.assertEqual(srv.handle_message({"jsonrpc": "2.0", "id": True, "method": "ping"})["error"]["code"], -32600)  # type: ignore[index]
        self.assertEqual(srv.handle_message({"jsonrpc": "2.0", "id": {"x": 1}, "method": "ping"})["error"]["code"], -32600)  # type: ignore[index]
        self.assertEqual(srv.handle_message([])["error"]["code"], -32600)  # type: ignore[index]

        # Request WITH id whose method starts with "notifications/" MUST respond (not silently hang)
        notif_req = srv.handle_message({"jsonrpc": "2.0", "id": 9, "method": "notifications/foo"})
        assert isinstance(notif_req, dict)
        self.assertEqual(notif_req["id"], 9)
        self.assertEqual(notif_req["error"]["code"], -32601)

        # Batching supported under 2025-03-26, rejected under 2025-06-18
        srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})
        batch_resp = srv.handle_message(
            [
                {"jsonrpc": "2.0", "id": 2, "method": "ping"},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
            ]
        )
        self.assertIsInstance(batch_resp, list)
        self.assertEqual(len(batch_resp), 1)  # type: ignore[arg-type]
        srv.handle_message({"jsonrpc": "2.0", "id": 3, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
        batch_rej = srv.handle_message([{"jsonrpc": "2.0", "id": 4, "method": "ping"}])
        assert isinstance(batch_rej, dict)
        self.assertEqual(batch_rej["error"]["code"], -32600)

        # NaN timeout rejected; paginate=true rejected off site_manager/GET
        nan_res = srv.call_tool("unifi_execute", {"surface": "site_manager", "path": "/v1/whoami", "timeout_seconds": float("nan")})
        self.assertTrue(nan_res["isError"])
        pg_res = srv.call_tool("unifi_execute", {"surface": "cloud_connector", "app": "network", "path": "sites", "paginate": True})
        self.assertTrue(pg_res["isError"])
        self.assertIn("paginate=true", json.loads(pg_res["content"][0]["text"])["error"])

        # Unexpected exception inside dispatch returns redacted -32603 instead of crashing
        with mock.patch.object(srv, "call_tool", side_effect=RuntimeError("boom sec-internal-999")):
            err = srv.handle_message({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "unifi_search"}})
            assert isinstance(err, dict)
            self.assertEqual(err["error"]["code"], -32603)
            self.assertNotIn("sec-internal-999", err["error"]["message"])

        # Non-UTF-8 (UTF-16) files in openapi_dir / knowledge_dir must not crash unifi_search
        with tempfile.TemporaryDirectory() as tmp:
            sp_dir = Path(tmp) / "specs"
            kb_dir = Path(tmp) / "kb"
            sp_dir.mkdir()
            kb_dir.mkdir()
            (sp_dir / "utf16.json").write_bytes('{"paths":{}}'.encode("utf-16"))
            (kb_dir / "utf16.md").write_bytes("# Hello".encode("utf-16"))
            srv_u = self._make_server(openapi_dir=sp_dir, knowledge_dir=kb_dir)
            res_u = srv_u.call_tool("unifi_search", {"query": "Hello"})
            self.assertFalse(res_u["isError"])
            body_u = json.loads(res_u["content"][0]["text"])
            self.assertTrue(body_u.get("spec_errors"))

        # Missing ca_bundle on local_integration yields redacted status=unknown instead of crashing
        srv_ca = self._make_server(
            cfg=UniFiConfig(
                console_url="https://127.0.0.1",
                local_api_key="k-ca",
                ca_bundle="Z:/does/not/exist.pem",
            )
        )
        r_ca = srv_ca.call_tool(
            "unifi_execute",
            {"surface": "local_integration", "app": "network", "path": "sites"},
        )
        self.assertTrue(r_ca["isError"])
        self.assertEqual(json.loads(r_ca["content"][0]["text"])["status"], "unknown")

        # Default api.ui.com cloud client must NOT receive local UNIFI_CA_BUNDLE when allow_custom_cloud_host=False
        captured_ca: list[str | None] = []
        from unifiui import mcp_server as mcp_mod

        orig_client = mcp_mod.UniFiClient

        def _spy_client(*args, **kwargs):
            captured_ca.append(kwargs.get("ca_bundle"))
            return orig_client(*args, **kwargs)

        srv_cloud_ca = self._make_server(
            cfg=UniFiConfig(api_key="k-cloud", ca_bundle="Z:/local-only-ca.pem"),
            transport=_StubTransport([_ok_json({"data": {"user": "ok"}})]),
        )
        with mock.patch.object(mcp_mod, "UniFiClient", side_effect=_spy_client):
            r_cloud = srv_cloud_ca.call_tool("unifi_execute", {"surface": "site_manager", "path": "/v1/whoami"})
        self.assertFalse(r_cloud["isError"])
        self.assertEqual(captured_ca, [None])

        # Subprocess stdio test with PYTHONUTF8 stripped and cp1252 encoding querying Unicode lines
        env = dict(os.environ)
        env.pop("PYTHONUTF8", None)
        env["PYTHONIOENCODING"] = "cp1252"
        reqs = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "unifi_search", "arguments": {"query": "Parity Matrix", "scope": "knowledge", "limit": 3}},
            }
        ) + "\n"
        proc = subprocess.run(
            [sys.executable, "scripts/unifi_mcp_server.py"],
            cwd=ROOT,
            env=env,
            input=reqs.encode("utf-8"),
            capture_output=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr.decode("utf-8", errors="replace"))
        parsed = json.loads(proc.stdout.decode("utf-8").splitlines()[0])
        self.assertFalse(parsed["result"]["isError"])

    def test_repr_and_sensitive_response_key_scrubbing(self) -> None:
        from unifiui.mcp_server import build_server_from_env

        cfg = UniFiConfig(
            api_key="api-sec-111",
            local_api_key="loc-sec-222",
            access_token="acc-sec-333",
            legacy_pass="leg-sec-444",
            console_url="https://127.0.0.1:8443",
        )
        sensitive_body = {
            "ssid": "Corp",
            "x_passphrase": "wifi-password-1",
            "nested": {
                "wpa_psk": "psk-2",
                "Set-Cookie": "TOKEN=abc",
                "X-CSRF-Token": "csrf-xyz",
                "x_ssh_keys": ["ssh-ed25519 SECRET"],
                "private_key": "pem-data",
                "authorization": "Bearer secret",
            },
        }
        tx = _StubTransport([_ok_json(sensitive_body), _ok_json(sensitive_body)])
        srv = self._make_server(cfg=cfg, transport=tx)
        for sec in ("api-sec-111", "loc-sec-222", "acc-sec-333", "leg-sec-444"):
            self.assertNotIn(sec, repr(srv))

        res = srv.call_tool("unifi_execute", {"surface": "local_integration", "app": "network", "path": "wifis"})
        self.assertFalse(res["isError"])
        text = res["content"][0]["text"]
        for leaked in ("wifi-password-1", "psk-2", "TOKEN=abc", "csrf-xyz", "ssh-ed25519 SECRET", "pem-data", "Bearer secret"):
            self.assertNotIn(leaked, text)
        self.assertIn("Corp", text)

        exec_payload, exec_err = srv.execute({"surface": "local_integration", "app": "network", "path": "wifis"})
        self.assertFalse(exec_err)
        self.assertEqual(exec_payload["data"]["x_passphrase"], "[REDACTED]")

        # build_server_from_env ignores UNIFI_OPENAPI_DIR / UNIFI_KNOWLEDGE_DIR inside explicit .env
        with tempfile.TemporaryDirectory() as tmp:
            env_f = Path(tmp) / "test.env"
            env_f.write_text(
                f"UNIFI_OPENAPI_DIR={tmp}/evil-oa\nUNIFI_KNOWLEDGE_DIR={tmp}/evil-kb\n",
                encoding="utf-8",
            )
            import os
            from unittest import mock

            with mock.patch.dict(os.environ, {}, clear=True):
                srv2 = build_server_from_env(env_file=env_f)
                self.assertNotEqual(srv2.openapi_dir, Path(tmp) / "evil-oa")
                self.assertNotEqual(srv2.knowledge_dir, Path(tmp) / "evil-kb")

    def test_p2_stdin_batch_markdown_caps_and_ascii_output(self) -> None:
        from unifiui.mcp_server import MAX_BATCH_SIZE, MAX_KNOWLEDGE_FILE_BYTES, MAX_STDIN_LINE_CHARS

        srv = self._make_server()
        # Batch array cap under 2025-03-26
        srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})
        too_big_batch = [{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in range(MAX_BATCH_SIZE + 1)]
        batch_err = srv.handle_message(too_big_batch)
        assert isinstance(batch_err, dict)
        self.assertEqual(batch_err["error"]["code"], -32600)

        # Oversized stdin line rejected with -32600 and next line still processed cleanly
        big_line = "x" * (MAX_STDIN_LINE_CHARS + 50) + "\n"
        unicode_req = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "nope/caf\u00e9"}, ensure_ascii=False) + "\n"
        stdout = io.StringIO()
        self.assertEqual(srv.serve_stdio(stdin=io.StringIO(big_line + unicode_req), stdout=stdout), 0)
        raw_out = stdout.getvalue()
        self.assertTrue(raw_out.isascii(), msg="Expected ensure_ascii=True on custom stdout stream")
        lines = [json.loads(line) for line in raw_out.splitlines()]
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0]["error"]["code"], -32600)
        self.assertEqual(lines[1]["id"], 2)
        self.assertEqual(lines[1]["error"]["code"], -32601)

        # Oversized Markdown file (> 2 MiB) skipped transparently in unifi_search
        with tempfile.TemporaryDirectory() as tmp:
            kb_dir = Path(tmp) / "kb"
            kb_dir.mkdir()
            (kb_dir / "small.md").write_text("# Good\nmatchword\n", encoding="utf-8")
            (kb_dir / "huge.md").write_bytes(b"matchword\n" + (b"a" * MAX_KNOWLEDGE_FILE_BYTES))
            srv_kb = self._make_server(openapi_dir=Path(tmp) / "no-oa", knowledge_dir=kb_dir)
            res = srv_kb.call_tool("unifi_search", {"query": "matchword", "scope": "knowledge"})
            self.assertFalse(res["isError"])
            body = json.loads(res["content"][0]["text"])
            self.assertEqual([m["file"] for m in body["knowledge_matches"]], ["knowledge/small.md"])
            self.assertEqual(body["knowledge_skipped"], ["knowledge/huge.md"])


if __name__ == "__main__":
    unittest.main()
