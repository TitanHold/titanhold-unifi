"""Real-TLS/WSS end-to-end integration tests against the local MockUniFiLab.

Uses genuine HTTPS and WSS sockets with an ephemeral local CA generated via
openssl — zero mocked HTTP transports and zero mocked SSLContexts.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from unifiui.client import InvalidTargetError, UniFiAPIError, UniFiClient, UniFiError  # noqa: E402
from unifiui.mock_server import MockUniFiLab, find_openssl  # noqa: E402
from unifiui.openapi import fetch_openapi_spec  # noqa: E402
from unifiui.protect_ws import stream_protect_events  # noqa: E402
from unifiui.webhook import verify_access_webhook_signature  # noqa: E402


class TestMockLabEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not find_openssl():
            raise unittest.SkipTest("openssl CLI not available for ephemeral loopback TLS cert generation.")
        cls.lab = MockUniFiLab(use_tls=True)
        cls.lab.start()

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "lab"):
            cls.lab.stop()

    def test_tls_verification_rejects_untrusted_ca_and_accepts_ca_bundle(self) -> None:
        assert self.lab.ca_cert is not None
        untrusted = UniFiClient(api_key=self.lab.api_key, base_url=self.lab.base_url, max_retries=0)
        with self.assertRaises(UniFiError):
            untrusted.whoami()

        with self.assertRaises(UniFiError):
            list(stream_protect_events(self.lab.ws_base_url, self.lab.local_api_key, duration_seconds=2.0))

    def test_real_https_site_manager_proxy_429_and_redirect_block(self) -> None:
        assert self.lab.ca_cert is not None
        sleeps: list[float] = []
        client = UniFiClient(
            api_key=self.lab.api_key,
            base_url=self.lab.base_url,
            ca_bundle=str(self.lab.ca_cert),
            sleep_fn=sleeps.append,
        )
        self.assertEqual(client.whoami()["data"]["role"], "viewer")
        hosts = client.list_hosts()
        self.assertEqual([h["id"] for h in hosts], ["host-udm-1", "host-ck-2"])
        sites = client.list_sites()
        self.assertEqual([s["siteId"] for s in sites], ["s-hq", "s-branch"])
        filtered = client.list_devices(host_ids=["host-udm-1"])
        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0]["hostId"], "host-udm-1")
        self.assertIn("data", client.get_isp_metrics("1h", duration="7d"))
        self.assertIn("data", client.query_isp_metrics("1h", {"sites": ["s-hq"]}))
        self.assertEqual(client.list_sd_wan_configs()["data"][0]["status"], "healthy")
        self.assertEqual(client.get_sd_wan_config_status("sdwan-1")["data"]["status"], "healthy")

        # Cloud Connector proxy across Network, Protect, and InnerSpace
        self.assertEqual(client.connector_proxy("host-udm-1", "network", "info")["source"], "cloud_connector")
        self.assertEqual(client.connector_proxy("host-udm-1", "protect", "meta/info")["source"], "cloud_connector")
        self.assertEqual(client.connector_proxy("host-udm-1", "innerspace", "floor_plans")["data"][0]["id"], "fp-1")

        # Real HTTP 429 -> bounded retry -> 200 recovery
        recovered = client.request("GET", "/v1/rate-limit-once")
        self.assertEqual(recovered, {"recovered": True})
        self.assertEqual(len(sleeps), 1)
        self.assertGreaterEqual(sleeps[0], 0.25)

        # Real HTTP 302 redirect MUST NOT be followed (sink hits stay 0)
        before_hits = self.lab.redirect_sink_hits
        with self.assertRaises(UniFiAPIError) as ctx:
            client.request("GET", "/v1/redirect-trap")
        self.assertEqual(ctx.exception.status_code, 302)
        self.assertEqual(self.lab.redirect_sink_hits, before_hits)

    def test_real_https_fetch_openapi_and_redirect_validation(self) -> None:
        assert self.lab.ca_cert is not None
        spec = fetch_openapi_spec(
            f"{self.lab.base_url}/openapi/network.json",
            allowed_hosts=("127.0.0.1",),
            ca_bundle=str(self.lab.ca_cert),
        )
        self.assertIn("/v1/sites", spec["paths"])
        with self.assertRaises(InvalidTargetError):
            fetch_openapi_spec(
                f"{self.lab.base_url}/openapi/redirect-evil",
                allowed_hosts=("127.0.0.1",),
                ca_bundle=str(self.lab.ca_cert),
            )

    def test_real_wss_protect_event_stream(self) -> None:
        assert self.lab.ca_cert is not None
        events = list(
            stream_protect_events(
                self.lab.ws_base_url,
                self.lab.local_api_key,
                ca_bundle=str(self.lab.ca_cert),
                duration_seconds=3.0,
                timeout_seconds=2.0,
            )
        )
        self.assertEqual(len(events), 2)
        parsed = [json.loads(ev) for ev in events]
        self.assertEqual([p["type"] for p in parsed], ["motion", "smartDetectZone"])

    def test_signed_webhook_sample_verifies(self) -> None:
        raw, sigs, now = self.lab.make_signed_webhook_sample()
        for key in ("t_v1", "sha256", "raw_hex"):
            res = verify_access_webhook_signature(raw, sigs[key], self.lab.webhook_secret, now=now + 5)
            self.assertTrue(res.valid, msg=f"Webhook mode {key} failed: {res.reason}")

    def test_mcp_stdio_and_cli_over_real_https(self) -> None:
        env = dict(os.environ)
        env.update(self.lab.connection_info()["env"])
        env["UNIFI_MCP_ALLOW_WRITES"] = "0"

        reqs = "\n".join(
            [
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "unifi_execute", "arguments": {"surface": "site_manager", "path": "/v1/sites", "paginate": True}},
                    }
                ),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "unifi_execute", "arguments": {"surface": "site_manager", "path": "/v1/mobility/devices"}},
                    }
                ),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {"name": "unifi_execute", "arguments": {"surface": "cloud_connector", "app": "network", "path": "info"}},
                    }
                ),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "tools/call",
                        "params": {"name": "unifi_execute", "arguments": {"surface": "local_integration", "app": "protect", "path": "cameras"}},
                    }
                ),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 6,
                        "method": "tools/call",
                        "params": {"name": "unifi_execute", "arguments": {"surface": "access_local", "path": "doors"}},
                    }
                ),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 7,
                        "method": "tools/call",
                        "params": {"name": "unifi_execute", "arguments": {"surface": "site_manager", "method": "DELETE", "path": "/v1/sites/s-hq", "confirm_write": True}},
                    }
                ),
            ]
        ) + "\n"
        proc = subprocess.run(
            [sys.executable, "scripts/unifi_mcp_server.py"],
            cwd=ROOT,
            env=env,
            input=reqs,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        resps = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual(len(resps), 7)
        for idx in (1, 2, 3, 4, 5):
            self.assertFalse(resps[idx]["result"]["isError"], msg=resps[idx]["result"]["content"][0]["text"])
        self.assertEqual(json.loads(resps[1]["result"]["content"][0]["text"])["count"], 2)
        # Dual-lock write blocked when UNIFI_MCP_ALLOW_WRITES=0 even with confirm_write=true
        self.assertTrue(resps[6]["result"]["isError"])
        self.assertEqual(json.loads(resps[6]["result"]["content"][0]["text"])["status"], "blocked")

        # Now enable UNIFI_MCP_ALLOW_WRITES=1 + confirm_write=true -> DELETE succeeds
        env_rw = dict(env)
        env_rw["UNIFI_MCP_ALLOW_WRITES"] = "1"
        rw_req = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {"name": "unifi_execute", "arguments": {"surface": "site_manager", "method": "DELETE", "path": "/v1/sites/s-hq", "confirm_write": True}},
            }
        ) + "\n"
        rw_proc = subprocess.run(
            [sys.executable, "scripts/unifi_mcp_server.py"],
            cwd=ROOT,
            env=env_rw,
            input=rw_req,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(rw_proc.returncode, 0, msg=rw_proc.stderr)
        rw_body = json.loads(json.loads(rw_proc.stdout.splitlines()[0])["result"]["content"][0]["text"])
        self.assertEqual(rw_body["status"], "ok")
        self.assertTrue(rw_body["data"]["deleted"])

        # Human CLI scripts over real HTTPS/WSS
        with tempfile.TemporaryDirectory() as tmp:
            html_out = Path(tmp) / "audit.html"
            for cmd in (
                ["scripts/unifi_health_check.py", "--env-file", str(Path(tmp) / "none.env"), "--online"],
                ["scripts/unifi_audit.py", "--env-file", str(Path(tmp) / "none.env"), "--include-isp", "--include-sdwan", "--html-out", str(html_out)],
                ["scripts/unifi_protect_ws.py", "--env-file", str(Path(tmp) / "none.env"), "--console-url", self.lab.ws_base_url, "--max-events", "2", "--duration", "3"],
            ):
                p = subprocess.run([sys.executable, *cmd], cwd=ROOT, env=env, capture_output=True, text=True, check=False)
                self.assertEqual(p.returncode, 0, msg=f"{cmd} failed: {p.stderr}")
            self.assertTrue(html_out.is_file())

    def test_curl_sh_real_https_and_legacy_csrf(self) -> None:
        if os.name == "nt":
            self.skipTest("Skipping MSYS curl.sh HTTPS check on Windows; verified in ubuntu-latest CI")
        sh_bin = shutil.which("sh")
        curl_bin = shutil.which("curl")
        if not sh_bin or not curl_bin:
            self.skipTest("sh or curl not available")

        env = dict(os.environ)
        env.update(self.lab.connection_info()["env"])
        env["UNIFI_CONSOLE_URL"] = self.lab.base_url
        py_dir = str(Path(sys.executable).resolve().parent)
        env["PATH"] = py_dir + os.pathsep + env.get("PATH", "")

        with tempfile.TemporaryDirectory() as tmp:
            env["TMPDIR"] = tmp
            script = (
                ". ./scripts/snippets/curl.sh; "
                "unifi_local_network_sites; "
                "unifi_legacy_get stat/device"
            )
            proc = subprocess.run([sh_bin, "-c", script], cwd=ROOT, env=env, capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertIn("site-1", proc.stdout)
            self.assertIn("U6-Pro", proc.stdout)
            # Ensure unifi_legacy_get cleaned up all temp cookie/header files
            leftovers = list(Path(tmp).iterdir())
            self.assertEqual(leftovers, [], msg=f"Leaked temp files: {leftovers}")


if __name__ == "__main__":
    unittest.main()
