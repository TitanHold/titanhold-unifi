"""Offline tests for CLI formatting and standalone script entrypoints."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from unifiui.cli import summarize_inventory, summarize_isp_metrics  # noqa: E402


class TestCliAndScripts(unittest.TestCase):
    def test_summarize_inventory(self) -> None:
        fixture = {
            "hosts": [{"id": "h1", "type": "console", "reportedState": {"name": "Lab-UDM", "state": "connected"}}],
            "sites": [{"siteId": "s1", "hostId": "h1", "meta": {"desc": "Main"}}],
            "devices": [{"hostId": "h1", "devices": [{"id": "d1"}, {"id": "d2"}]}],
        }
        out = summarize_inventory(fixture)
        self.assertIn("Hosts (1):", out)
        self.assertIn("Lab-UDM", out)
        self.assertIn("Sites (1):", out)
        self.assertIn("Devices: 2", out)

    def test_summarize_isp_metrics(self) -> None:
        fixture = {
            "data": [
                {
                    "siteId": "s1",
                    "metricType": "1h",
                    "periods": [
                        {"data": {"wan": {"avgLatency": 10, "packetLoss": 0.0, "uptime": 100}}},
                        {"data": {"wan": {"avgLatency": 20, "packetLoss": 1.0, "uptime": 99}}},
                    ],
                }
            ]
        }
        out = summarize_isp_metrics(fixture)
        self.assertIn("avgLatency=15.0ms", out)
        self.assertIn("avgPacketLoss=0.50%", out)
        self.assertIn("avgUptime=99.50%", out)
        # Non-finite and boolean metrics are ignored cleanly
        bad_fixture = {
            "data": [
                {
                    "siteId": "s2",
                    "periods": [{"data": {"wan": {"avgLatency": float("nan"), "packetLoss": False, "uptime": True}}}],
                }
            ]
        }
        bad_out = summarize_isp_metrics(bad_fixture)
        self.assertIn("avgLatency=n/a, avgPacketLoss=n/a, avgUptime=n/a", bad_out)

    def test_scripts_run_offline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inv_path = Path(tmp) / "inv.json"
            inv_path.write_text(json.dumps({"hosts": [], "sites": [], "devices": []}), encoding="utf-8")
            isp_path = Path(tmp) / "isp.json"
            isp_path.write_text(json.dumps({"data": []}), encoding="utf-8")
            proxy_path = Path(tmp) / "proxy.json"
            proxy_path.write_text(json.dumps({"ok": True}), encoding="utf-8")

            cases = [
                ["scripts/unifi_health_check.py", "--env-file", str(Path(tmp) / "missing.env")],
                ["scripts/unifi_inventory.py", "--offline-fixture", str(inv_path), "--format", "table"],
                ["scripts/unifi_isp_report.py", "--offline-fixture", str(isp_path), "--format", "table"],
                [
                    "scripts/unifi_connector_proxy.py",
                    "--app",
                    "network",
                    "--path",
                    "info",
                    "--offline-fixture",
                    str(proxy_path),
                ],
            ]
            for args in cases:
                proc = subprocess.run(
                    [sys.executable, *args],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, msg=f"{args} failed: {proc.stderr}")

    def test_cli_parity_redaction_null_hardware_and_error_handling(self) -> None:
        import hashlib
        import hmac
        import io
        from contextlib import redirect_stdout
        from unittest import mock
        from unifiui.cli import run_audit, run_request, run_search, run_webhook_verify
        from unifiui.client import RawResponse, UniFiError
        from unifiui.config import UniFiConfig
        from unifiui.mcp_server import UniFiMCPServer

        # M-08: hardware: null does not crash summarize_inventory
        out = summarize_inventory(
            {
                "hosts": [{"id": "h1", "reportedState": {"name": "N1", "hardware": None, "state": "connected"}}],
                "sites": [None],
                "devices": [],
            }
        )
        self.assertIn("N1", out)

        with tempfile.TemporaryDirectory() as tmp:
            # V-02: run_audit --offline-fixture rejects non-dict JSON cleanly with UniFiError
            arr_p = Path(tmp) / "arr.json"
            arr_p.write_text("[1, 2, 3]", encoding="utf-8")
            with self.assertRaises(UniFiError):
                run_audit(["--offline-fixture", str(arr_p)])

            # M-08: run_search --detail prints operation_detail_preview and spec_errors in table mode
            sp_dir = Path(tmp) / "specs"
            sp_dir.mkdir()
            (sp_dir / "bad.json").write_text("{not json", encoding="utf-8")
            big_desc = "D" * 18000
            (sp_dir / "big.json").write_text(
                json.dumps(
                    {
                        "openapi": "3.1.0",
                        "paths": {
                            "/v1/big": {"get": {"summary": "Big op", "description": big_desc}}
                        },
                    }
                ),
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = run_search(["--query", "big", "--detail", "--openapi-dir", str(sp_dir), "--scope", "openapi"])
            self.assertEqual(rc, 0)
            self.assertIn("Spec errors:", buf.getvalue())
            self.assertIn("[truncated preview]", buf.getvalue())

            # M-08: run_request redacts echoed secrets inside 2xx response data
            secret = "super-echoed-secret-xyz"
            srv = UniFiMCPServer(
                config=UniFiConfig(api_key=secret),
                openapi_dir=sp_dir,
                knowledge_dir=Path(tmp),
                transport_factory=lambda _s: lambda _m, _u, _h, _b, _t: RawResponse(
                    200,
                    {"Content-Type": "application/json"},
                    json.dumps({"echo": f"leaked {secret}"}).encode("utf-8"),
                ),
            )
            req_buf = io.StringIO()
            with mock.patch("unifiui.cli.build_server_from_env", return_value=srv):
                with redirect_stdout(req_buf):
                    rc_req = run_request(["--surface", "site_manager", "--path", "/v1/whoami"])
            self.assertEqual(rc_req, 0)
            self.assertNotIn(secret, req_buf.getvalue())
            self.assertIn("[REDACTED]", req_buf.getvalue())

            # M-08: run_webhook_verify supports --env-file
            fixture_val = "wh-env-fixture"
            env_p = Path(tmp) / "hook.env"
            env_p.write_text(f"UNIFI_ACCESS_WEBHOOK_SECRET={fixture_val}\n", encoding="utf-8")
            body_p = Path(tmp) / "body.bin"
            raw_b = b'{"ev":"unlock"}'
            body_p.write_bytes(raw_b)
            sig = "sha256=" + hmac.new(fixture_val.encode(), raw_b, hashlib.sha256).hexdigest()
            wh_buf = io.StringIO()
            with mock.patch.dict("os.environ", {}, clear=True):
                with redirect_stdout(wh_buf):
                    rc_wh = run_webhook_verify(
                        ["--env-file", str(env_p), "--body-file", str(body_p), "--signature", sig]
                    )
            self.assertEqual(rc_wh, 0)
            self.assertTrue(json.loads(wh_buf.getvalue())["valid"])

            # P1-5: negative --tolerance raises UniFiError cleanly instead of raw ValueError
            with self.assertRaises(UniFiError):
                run_webhook_verify(
                    ["--env-file", str(env_p), "--body-file", str(body_p), "--signature", sig, "--tolerance", "-1"]
                )

            # P1-4: CLI JSON outputs scrub sensitive response keys
            sens_p = Path(tmp) / "sens.json"
            sens_p.write_text(
                json.dumps({"name": "HQ", "x_passphrase": "wifi-leak-val", "Set-Cookie": "sid=cookie-leak"}),
                encoding="utf-8",
            )
            from unifiui.cli import run_connector_proxy

            proxy_buf = io.StringIO()
            with redirect_stdout(proxy_buf):
                self.assertEqual(
                    run_connector_proxy(["--app", "network", "--path", "info", "--offline-fixture", str(sens_p)]),
                    0,
                )
            self.assertNotIn("wifi-leak-val", proxy_buf.getvalue())
            self.assertNotIn("cookie-leak", proxy_buf.getvalue())
            self.assertIn("[REDACTED]", proxy_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
