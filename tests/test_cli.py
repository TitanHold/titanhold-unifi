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


if __name__ == "__main__":
    unittest.main()
