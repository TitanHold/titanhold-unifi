"""Offline tests for audit, HTML report, webhook verifier, Protect WS, and new CLI scripts."""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from unifiui.audit import audit_inventory, render_audit_html  # noqa: E402
from unifiui.client import InvalidTargetError  # noqa: E402
from unifiui.protect_ws import (  # noqa: E402
    build_protect_ws_url,
    compute_ws_accept,
    decode_frame_from_stream,
    encode_client_frame,
    iter_events_from_fixture,
)
from unifiui.webhook import verify_access_webhook_signature  # noqa: E402


class TestAuditAndHtml(unittest.TestCase):
    def test_unknown_is_never_healthy(self) -> None:
        report = audit_inventory({"hosts": [{"id": "h1"}], "sites": [], "devices": []})
        self.assertEqual(report["overall_status"], "unknown")
        self.assertEqual(report["counts"]["healthy"], 0)
        self.assertGreaterEqual(report["counts"]["unknown"], 4)
        self.assertEqual(report["verified_healthy_pct"], 0.0)

    def test_mixed_severities_and_escaped_html(self) -> None:
        inv = {
            "hosts": [
                {"id": "h1", "reportedState": {"name": '<script>alert("x")</script>', "state": "connected", "version": "5.0.3"}},
                {"id": "h2", "reportedState": {"name": "OldOS", "state": "disconnected", "version": "4.1.0"}},
            ],
            "sites": [{"siteId": "s1"}],
            "devices": [{"devices": [{"status": "online"}]}],
        }
        isp = {"data": [{"siteId": "s1", "periods": [{"data": {"wan": {"avgLatency": 15.0, "packetLoss": 2.5, "uptime": 99.0}}}]}]}
        sdwan = {"data": [{"id": "sw1", "status": "ok"}]}
        report = audit_inventory(inv, isp_metrics=isp, sdwan_configs=sdwan)
        self.assertEqual(report["overall_status"], "critical")
        self.assertGreaterEqual(report["counts"]["healthy"], 3)
        self.assertGreaterEqual(report["counts"]["warning"], 1)
        self.assertGreaterEqual(report["counts"]["critical"], 2)

        html_doc = render_audit_html(report)
        self.assertIn("Content-Security-Policy", html_doc)
        self.assertIn("base-uri 'none'", html_doc)
        self.assertIn("form-action 'none'", html_doc)
        self.assertNotIn('<script>alert("x")</script>', html_doc)
        self.assertIn("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;", html_doc)

    def test_audit_unknown_never_healthy_edge_cases(self) -> None:
        from unifiui.audit import _parse_version_tuple

        # L-04: anchored semver handles 2-part and ignores secondary kernel version
        self.assertEqual(_parse_version_tuple("UniFi OS 4.0 (kernel 6.6.20)"), (4, 0, 0))
        self.assertEqual(_parse_version_tuple("5.1"), (5, 1, 0))

        # H-04 + V-01: status=0 offline, NaN/bool WAN metrics, [None], {"data": None}, {"data": {"nested": []}}
        inv_ok_base = {
            "hosts": [{"id": "h1", "reportedState": {"state": "connected", "version": "5.1"}}],
            "sites": [{"siteId": "s1"}],
            "devices": [{"status": 0}],
        }
        r_zero = audit_inventory(
            inv_ok_base,
            isp_metrics={"data": {"nested": []}},
            sdwan_configs={"data": None},
        )
        self.assertEqual(r_zero["overall_status"], "critical")
        dev_finding = [f for f in r_zero["findings"] if f["check"] == "device_inventory"][0]
        self.assertEqual(dev_finding["status"], "critical")
        self.assertIn("1 of 1 device(s) offline", dev_finding["detail"])
        wan_finding = [f for f in r_zero["findings"] if f["check"] == "wan_telemetry"][0]
        self.assertEqual(wan_finding["status"], "unknown")
        sdwan_finding = [f for f in r_zero["findings"] if f["check"] == "sdwan_status"][0]
        self.assertEqual(sdwan_finding["status"], "unknown")

        # NaN and bool WAN metrics must never yield healthy
        inv_online = {
            "hosts": [{"id": "h1", "reportedState": {"state": "connected", "version": "5.0.3"}}],
            "sites": [{"siteId": "s1"}],
            "devices": [{"status": "online"}],
        }
        r_nan = audit_inventory(
            inv_online,
            isp_metrics={"data": [{"siteId": "s1", "periods": [{"data": {"wan": {"avgLatency": float("nan"), "packetLoss": False, "uptime": True}}}]}]},
            sdwan_configs={"data": [None]},
        )
        self.assertNotEqual(r_nan["overall_status"], "healthy")
        r_none = audit_inventory(inv_online, isp_metrics={"data": None}, sdwan_configs={"data": {"nested": []}})
        self.assertEqual(r_none["overall_status"], "unknown")
        self.assertLess(r_none["verified_healthy_pct"], 100.0)
        # Critical packet loss alongside NaN in another period must remain critical
        r_mixed = audit_inventory(
            inv_online,
            isp_metrics={
                "data": [
                    {
                        "siteId": "s1",
                        "periods": [
                            {"data": {"wan": {"packetLoss": 100.0}}},
                            {"data": {"wan": {"packetLoss": float("nan")}}},
                        ],
                    }
                ]
            },
            sdwan_configs={"data": [{"id": "sw1", "status": "ok"}]},
        )
        self.assertEqual(r_mixed["overall_status"], "critical")


class TestWebhookVerifier(unittest.TestCase):
    def test_timestamped_prefixed_and_raw_hex(self) -> None:
        secret = "whsec-test-only"
        raw = b'{"event":"access.door.unlock","door":"front"}'
        ts = 1_700_000_000

        v1_sig = hmac.new(secret.encode(), f"{ts}.".encode() + raw, hashlib.sha256).hexdigest()
        res_ok = verify_access_webhook_signature(raw, f"t={ts},v1={v1_sig}", secret, now=ts + 10)
        self.assertTrue(res_ok.valid)
        self.assertEqual(res_ok.mode, "timestamped_v1")

        res_expired = verify_access_webhook_signature(raw, f"t={ts},v1={v1_sig}", secret, tolerance_seconds=60, now=ts + 120)
        self.assertFalse(res_expired.valid)

        plain_sig = hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
        self.assertTrue(verify_access_webhook_signature(raw, f"sha256={plain_sig}", secret).valid)
        self.assertTrue(verify_access_webhook_signature(raw, plain_sig, secret).valid)
        self.assertFalse(verify_access_webhook_signature(raw, "sha256=" + ("0" * 64), secret).valid)
        self.assertFalse(verify_access_webhook_signature(raw, "", secret).valid)
        self.assertFalse(verify_access_webhook_signature(raw, plain_sig, "").valid)

    def test_webhook_hardening_and_rotation(self) -> None:
        secret = "whsec-hardening"
        raw = b'{"event":"door.unlock"}'
        ts = 1_700_000_000
        good_v1 = hmac.new(secret.encode(), f"{ts}.".encode() + raw, hashlib.sha256).hexdigest()
        old_v1 = "0" * 64

        # Non-ASCII hex, superscript/Arabic digits must return False, never crash
        self.assertFalse(verify_access_webhook_signature(raw, "sha256=é", secret).valid)
        self.assertFalse(verify_access_webhook_signature(raw, f"t=²,v1={'a'*64}", secret, now=ts).valid)
        self.assertFalse(verify_access_webhook_signature(raw, f"t=١٧٠٠٠٠٠٠٠٠,v1={'a'*64}", secret, now=ts).valid)
        self.assertFalse(verify_access_webhook_signature(raw, f"t={ts},v1=é" + "a" * 63, secret, now=ts).valid)
        # Substring false-match rejected
        self.assertFalse(verify_access_webhook_signature(raw, f"digest={ts},prv1={good_v1}", secret, now=ts).valid)
        # Duplicate t= rejected
        self.assertFalse(verify_access_webhook_signature(raw, f"t={ts},t={ts},v1={good_v1}", secret, now=ts).valid)
        # Multiple v1= supports secret rotation
        self.assertTrue(verify_access_webhook_signature(raw, f"t={ts},v1={old_v1},v1={good_v1}", secret, now=ts).valid)
        # tolerance_seconds=0 enforces strict 0s window; negative raises ValueError; NaN now raises ValueError
        self.assertFalse(verify_access_webhook_signature(raw, f"t={ts},v1={good_v1}", secret, tolerance_seconds=0, now=ts + 1).valid)
        self.assertTrue(verify_access_webhook_signature(raw, f"t={ts},v1={good_v1}", secret, tolerance_seconds=0, now=ts).valid)
        self.assertTrue(verify_access_webhook_signature(raw, f"t={ts},v1={good_v1}", secret, tolerance_seconds=None, now=ts + 99999).valid)
        with self.assertRaises(ValueError):
            verify_access_webhook_signature(raw, f"t={ts},v1={good_v1}", secret, tolerance_seconds=-1, now=ts)
        with self.assertRaises(ValueError):
            verify_access_webhook_signature(raw, f"t={ts},v1={good_v1}", secret, now=float("nan"))


class TestProtectWs(unittest.TestCase):
    def test_url_and_rfc6455_vectors(self) -> None:
        self.assertEqual(
            build_protect_ws_url("https://192.0.2.10"),
            "wss://192.0.2.10/proxy/protect/integration/v1/subscribe/events",
        )
        with self.assertRaises(InvalidTargetError):
            build_protect_ws_url("http://192.0.2.10")
        # Standard RFC 6455 Section 1.3 test vector
        self.assertEqual(compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
        # H-02: refuse insecure=True for trailing dot and apex ui.com
        from unifiui.protect_ws import stream_protect_events

        for cloud_url in ("https://api.ui.com.", "https://unifi.ui.com.", "https://ui.com", "https://ui.com."):
            with self.assertRaises(InvalidTargetError):
                list(stream_protect_events(cloud_url, "k", insecure=True))

    def test_frame_roundtrip_short_and_extended(self) -> None:
        for payload in (b"hello", b"x" * 200):
            frame = encode_client_frame(payload, opcode=0x1, mask_key=b"\x01\x02\x03\x04")
            buf = io.BytesIO(frame)
            fin, opcode, decoded = decode_frame_from_stream(buf.read)
            self.assertTrue(fin)
            self.assertEqual(opcode, 0x1)
            self.assertEqual(decoded, payload)

    def test_fixture_playback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p_nd = Path(tmp) / "events.ndjson"
            p_nd.write_text('{"type":"motion"}\n{"type":"ring"}\n', encoding="utf-8")
            self.assertEqual(len(list(iter_events_from_fixture(p_nd, max_events=1))), 1)
            p_arr = Path(tmp) / "events.json"
            p_arr.write_text(json.dumps([{"type": "smart"}, {"type": "alarm"}]), encoding="utf-8")
            self.assertEqual(len(list(iter_events_from_fixture(p_arr))), 2)


class TestNewParityScripts(unittest.TestCase):
    def test_all_new_scripts_run_offline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inv_p = Path(tmp) / "inv.json"
            inv_p.write_text(json.dumps({"hosts": [], "sites": [], "devices": []}), encoding="utf-8")
            html_p = Path(tmp) / "audit.html"
            sdwan_p = Path(tmp) / "sdwan.json"
            sdwan_p.write_text(json.dumps({"data": [{"id": "sw1", "name": "HQ", "status": "ok"}]}), encoding="utf-8")
            ev_p = Path(tmp) / "ev.ndjson"
            ev_p.write_text('{"event":"motion"}\n', encoding="utf-8")
            raw_p = Path(tmp) / "body.json"
            raw_bytes = b'{"event":"access.door.unlock"}'
            raw_p.write_bytes(raw_bytes)
            secret = "test-hook-secret"
            sig = "sha256=" + hmac.new(secret.encode(), raw_bytes, hashlib.sha256).hexdigest()

            env = dict(os.environ)
            env["UNIFI_ACCESS_WEBHOOK_SECRET"] = secret

            cases = [
                ["scripts/unifiui.py", "--help"],
                ["scripts/unifi_search.py", "--query", "InnerSpace", "--scope", "knowledge", "--limit", "2"],
                ["scripts/unifi_request.py", "--surface", "site_manager", "--path", "/v1/whoami", "--offline-fixture", str(inv_p)],
                ["scripts/unifi_sdwan.py", "--offline-fixture", str(sdwan_p)],
                ["scripts/unifi_audit.py", "--offline-fixture", str(inv_p), "--html-out", str(html_p)],
                ["scripts/unifi_protect_ws.py", "--offline-fixture", str(ev_p)],
                ["scripts/unifi_access_webhook_verify.py", "--body-file", str(raw_p), "--signature", sig],
            ]
            for args in cases:
                proc = subprocess.run(
                    [sys.executable, *args],
                    cwd=ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, msg=f"{args} failed: {proc.stderr}")
            self.assertTrue(html_p.is_file())


if __name__ == "__main__":
    unittest.main()
