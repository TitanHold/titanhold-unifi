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
        # HELI-T5-26: non-dict device entry alongside online device must NOT report healthy
        inv_corrupt_dev = {
            "hosts": [{"id": "h1", "reportedState": {"state": "connected", "version": "5.0.3"}}],
            "sites": [{"siteId": "s1"}],
            "devices": [{"hostId": "h1", "devices": [{"status": "online"}, "corrupt"]}],
        }
        r_corrupt = audit_inventory(inv_corrupt_dev)
        dev_corrupt = [f for f in r_corrupt["findings"] if f["check"] == "device_inventory"][0]
        self.assertEqual(dev_corrupt["status"], "unknown")
        self.assertIn("malformed", dev_corrupt["detail"])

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
        # HELI-T5-25: empty credentials rejected on WS URL
        for empty_cred in ("https://@192.0.2.10", "https://:@192.0.2.10"):
            with self.assertRaises(InvalidTargetError):
                build_protect_ws_url(empty_cred)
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
            # L-02 + V-03: max_events <= 0 yields nothing
            self.assertEqual(list(iter_events_from_fixture(p_arr, max_events=0)), [])
            self.assertEqual(list(iter_events_from_fixture(p_arr, max_events=-1)), [])

    def test_ws_crlf_bounds_and_loopback_protocol_suite(self) -> None:
        import socket
        import ssl
        import threading
        import time
        from unittest import mock
        from unifiui.client import UniFiError
        from unifiui.protect_ws import stream_protect_events

        def _server_frame(payload: bytes, opcode: int = 0x1, *, fin: bool = True) -> bytes:
            b0 = (0x80 if fin else 0x00) | (opcode & 0x0F)
            n = len(payload)
            if n < 126:
                return bytes([b0, n]) + payload
            import struct

            return struct.pack("!BBH", b0, 126, n) + payload

        # CRLF injection blocked in api_key and console_url and subpath
        with self.assertRaises(InvalidTargetError):
            list(stream_protect_events("https://127.0.0.1:9", "good\r\nX-Evil: 1", insecure=True))
        with self.assertRaises(InvalidTargetError):
            build_protect_ws_url("https://127.0.0.1:9", subpath="/a\r\nb")
        # duration_seconds <= 0 and max_events <= 0 return before opening a socket
        with mock.patch("socket.create_connection", side_effect=AssertionError("must not connect")):
            self.assertEqual(list(stream_protect_events("https://127.0.0.1:9", "k", duration_seconds=0)), [])
            self.assertEqual(list(stream_protect_events("https://127.0.0.1:9", "k", duration_seconds=-5)), [])
            self.assertEqual(list(stream_protect_events("https://127.0.0.1:9", "k", max_events=0)), [])
            self.assertEqual(list(stream_protect_events("https://127.0.0.1:9", "k", max_events=-1)), [])

        # Loopback fake-TLS wrapper so we exercise the full stream_protect_events handshake & frame parser offline
        def _run_case(server_fn, **kwargs):
            srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv_sock.bind(("127.0.0.1", 0))
            srv_sock.listen(1)
            port = srv_sock.getsockname()[1]
            err_holder: list[Exception] = []

            def _worker() -> None:
                try:
                    conn, _ = srv_sock.accept()
                    with conn:
                        conn.settimeout(3.0)
                        req_data = b""
                        while b"\r\n\r\n" not in req_data:
                            chunk = conn.recv(4096)
                            if not chunk:
                                return
                            req_data += chunk
                        hdrs = {}
                        for line in req_data.decode("iso-8859-1").split("\r\n")[1:]:
                            if ":" in line:
                                k, v = line.split(":", 1)
                                hdrs[k.strip().lower()] = v.strip()
                        accept = compute_ws_accept(hdrs["sec-websocket-key"])
                        server_fn(conn, accept)
                except Exception as exc:  # noqa: BLE001
                    err_holder.append(exc)
                finally:
                    srv_sock.close()

            th = threading.Thread(target=_worker, daemon=True)
            th.start()

            class _PassthroughCtx:
                def wrap_socket(self, sock, server_hostname=None):  # noqa: ANN001, ARG002
                    return sock

            try:
                with mock.patch.object(ssl, "create_default_context", return_value=_PassthroughCtx()):
                    return list(
                        stream_protect_events(
                            f"https://127.0.0.1:{port}",
                            "ws-secret-key",
                            **kwargs,
                        )
                    )
            finally:
                th.join(timeout=3.0)

        # 1. Reject fake 400 containing " 101 "
        with self.assertRaises(UniFiError):
            _run_case(
                lambda c, a: c.sendall(
                    f"HTTP/1.1 400 Error 101 bad\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {a}\r\n\r\n".encode()
                )
            )
        # 2. Reject missing Upgrade header
        with self.assertRaises(UniFiError):
            _run_case(
                lambda c, a: c.sendall(
                    f"HTTP/1.1 101 Switching\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {a}\r\n\r\n".encode()
                )
            )
        # 3. Reject duplicate Sec-WebSocket-Accept header (V-03)
        with self.assertRaises(UniFiError):
            _run_case(
                lambda c, a: c.sendall(
                    f"HTTP/1.1 101 Switching\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {a}\r\nSec-WebSocket-Accept: {a}\r\n\r\n".encode()
                )
            )

        # 4. Fragmented binary (0x2+0x0) + Ping + split-chunk text frame across timeout
        def _frag_and_split(conn: socket.socket, accept: str) -> None:
            resp = (
                f"HTTP/1.1 101\r\n"
                f"Upgrade: websocket\r\n"
                f"Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
            ).encode()
            conn.sendall(resp)
            # Binary fragment 1 + Ping + Binary continuation (MUST NOT yield text)
            conn.sendall(_server_frame(b"\xff\xfe", opcode=0x2, fin=False))
            conn.sendall(_server_frame(b"hi", opcode=0x9, fin=True))
            conn.sendall(_server_frame(b"\xfd", opcode=0x0, fin=True))
            # Split text frame across pause longer than short timeout
            txt = _server_frame(b'{"ev":"ok"}', opcode=0x1, fin=True)
            conn.sendall(txt[:4])
            time.sleep(0.15)
            conn.sendall(txt[4:])
            conn.sendall(_server_frame(b"\x03\xe8", opcode=0x8, fin=True))
            # Drain client's Pong/echoed Close cleanly so Windows loopback doesn't emit RST (10054)
            try:
                conn.shutdown(socket.SHUT_WR)
                conn.settimeout(1.0)
                while conn.recv(1024):
                    pass
            except OSError:
                pass

        events = _run_case(_frag_and_split, duration_seconds=2.0, timeout_seconds=0.06)
        self.assertEqual(events, ['{"ev":"ok"}'])

        # 5. Quiet stream respects duration_seconds instead of blocking for timeout_seconds
        def _quiet(conn: socket.socket, accept: str) -> None:
            conn.sendall(
                f"HTTP/1.1 101\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n".encode()
            )
            time.sleep(0.6)

        t0 = time.monotonic()
        quiet_events = _run_case(_quiet, duration_seconds=0.2, timeout_seconds=30.0)
        elapsed = time.monotonic() - t0
        self.assertEqual(quiet_events, [])
        self.assertLess(elapsed, 1.0)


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

    def test_p1_audit_wan_completeness_bounds_offline_host_and_fail_on(self) -> None:
        from contextlib import redirect_stdout
        from unifiui.cli import run_audit

        inv_online = {
            "hosts": [{"id": "h1", "reportedState": {"state": "connected", "version": "5.0.3"}}],
            "sites": [{"siteId": "s1"}],
            "devices": [{"hostId": "h1", "devices": [{"status": "online"}]}],
        }
        # Partial WAN metrics (avgLatency only) must NOT score healthy
        r_partial = audit_inventory(
            inv_online,
            isp_metrics={"data": [{"siteId": "s1", "periods": [{"data": {"wan": {"avgLatency": 5.0}}}]}]},
            sdwan_configs={"data": [{"id": "sw1", "status": "ok"}]},
        )
        wan_p = [f for f in r_partial["findings"] if f["check"] == "wan_telemetry"][0]
        self.assertEqual(wan_p["status"], "unknown")
        self.assertNotEqual(r_partial["overall_status"], "healthy")

        # Out-of-range WAN metrics must NOT score healthy
        r_oor = audit_inventory(
            inv_online,
            isp_metrics={
                "data": [
                    {
                        "siteId": "s1",
                        "periods": [{"data": {"wan": {"avgLatency": -10.0, "packetLoss": -5.0, "uptime": 250.0}}}],
                    }
                ]
            },
            sdwan_configs={"data": [{"id": "sw1", "status": "ok"}]},
        )
        wan_o = [f for f in r_oor["findings"] if f["check"] == "wan_telemetry"][0]
        self.assertEqual(wan_o["status"], "unknown")
        self.assertNotEqual(r_oor["overall_status"], "healthy")

        # Complete valid in-range WAN metrics score healthy
        r_ok = audit_inventory(
            inv_online,
            isp_metrics={
                "data": [
                    {
                        "siteId": "s1",
                        "periods": [{"data": {"wan": {"avgLatency": 12.0, "packetLoss": 0.0, "uptime": 100.0}}}],
                    }
                ]
            },
            sdwan_configs={"data": [{"id": "sw1", "status": "ok"}]},
        )
        self.assertEqual(r_ok["overall_status"], "healthy")

        # Offline host with empty device group (or missing group) must NOT report device_inventory as healthy
        inv_offline_empty = {
            "hosts": [
                {"id": "h1", "reportedState": {"state": "connected", "version": "5.0.3"}},
                {"id": "h2", "reportedState": {"state": "disconnected", "version": "5.0.3"}},
            ],
            "sites": [{"siteId": "s1"}],
            "devices": [
                {"hostId": "h1", "devices": [{"status": "online"}]},
                {"hostId": "h2", "devices": []},
            ],
        }
        r_off = audit_inventory(inv_offline_empty)
        dev_off = [f for f in r_off["findings"] if f["check"] == "device_inventory"][0]
        self.assertEqual(dev_off["status"], "unknown")
        self.assertIn("h2", dev_off["detail"])

        # --fail-on exit code behavior
        with tempfile.TemporaryDirectory() as tmp:
            crit_p = Path(tmp) / "crit.json"
            crit_p.write_text(json.dumps(inv_offline_empty), encoding="utf-8")
            for flag, expected_rc in (("never", 0), ("critical", 1), ("warning", 1), ("unknown", 1)):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = run_audit(["--offline-fixture", str(crit_p), "--fail-on", flag])
                self.assertEqual(rc, expected_rc, msg=f"--fail-on {flag} returned {rc}")

            ok_p = Path(tmp) / "ok.json"
            ok_fixture = dict(inv_online)
            ok_fixture["isp_metrics"] = {
                "data": [{"siteId": "s1", "periods": [{"data": {"wan": {"avgLatency": 12.0, "packetLoss": 0.0, "uptime": 100.0}}}]}]
            }
            ok_fixture["sdwan_configs"] = {"data": [{"id": "sw1", "status": "ok"}]}
            ok_p.write_text(json.dumps(ok_fixture), encoding="utf-8")
            buf_ok = io.StringIO()
            with redirect_stdout(buf_ok):
                self.assertEqual(run_audit(["--offline-fixture", str(ok_p), "--fail-on", "unknown"]), 0)

    def test_p1_webhook_bounds_replay_protected_and_modes(self) -> None:
        secret = "whsec-p1"
        raw = b'{"event":"door.unlock"}'
        ts = 1_700_000_000
        v1 = hmac.new(secret.encode(), f"{ts}.".encode() + raw, hashlib.sha256).hexdigest()
        plain = hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()

        # >12 digit timestamps must return valid=False without ValueError/OverflowError
        for digits in (13, 400, 4301):
            res = verify_access_webhook_signature(raw, f"t={'9' * digits},v1={v1}", secret, now=ts)
            self.assertFalse(res.valid)
            self.assertFalse(res.replay_protected)

        # replay_protected flag semantics and to_dict()
        ok_ts = verify_access_webhook_signature(raw, f"t={ts},v1={v1}", secret, tolerance_seconds=60, now=ts)
        self.assertTrue(ok_ts.valid)
        self.assertTrue(ok_ts.replay_protected)
        self.assertTrue(ok_ts.to_dict()["replay_protected"])

        ok_no_tol = verify_access_webhook_signature(raw, f"t={ts},v1={v1}", secret, tolerance_seconds=None, now=ts)
        self.assertTrue(ok_no_tol.valid)
        self.assertFalse(ok_no_tol.replay_protected)

        ok_sha = verify_access_webhook_signature(raw, f"sha256={plain}", secret)
        self.assertTrue(ok_sha.valid)
        self.assertFalse(ok_sha.replay_protected)

        ok_hex = verify_access_webhook_signature(raw, plain, secret)
        self.assertTrue(ok_hex.valid)
        self.assertFalse(ok_hex.replay_protected)

        # require_timestamp and allowed_modes
        self.assertFalse(verify_access_webhook_signature(raw, f"sha256={plain}", secret, require_timestamp=True).valid)
        self.assertFalse(verify_access_webhook_signature(raw, plain, secret, require_timestamp=True).valid)
        self.assertTrue(verify_access_webhook_signature(raw, f"t={ts},v1={v1}", secret, now=ts, require_timestamp=True).valid)
        self.assertFalse(verify_access_webhook_signature(raw, f"sha256={plain}", secret, allowed_modes={"timestamped_v1"}).valid)
        self.assertFalse(verify_access_webhook_signature(raw, f"t={ts},v1={v1}", secret, now=ts, allowed_modes={"sha256_prefix"}).valid)

        # >10 v1= candidates rejected
        too_many = ",".join([f"v1={'0' * 64}"] * 10 + [f"v1={v1}"])
        self.assertFalse(verify_access_webhook_signature(raw, f"t={ts},{too_many}", secret, now=ts).valid)

        # Integer-safe comparison handles huge tolerance / float now without OverflowError
        huge_ok = verify_access_webhook_signature(raw, f"t={ts},v1={v1}", secret, tolerance_seconds=10**400, now=1e308)
        self.assertTrue(huge_ok.valid)

    def test_p1_protect_ws_rfc6455_close_and_idle_keepalive(self) -> None:
        import socket
        import ssl
        import threading
        from unittest import mock
        from unifiui.protect_ws import WebSocketError, _try_parse_frame, stream_protect_events

        # Non-zero RSV bits rejected in both parsers
        for first_byte in (0xC1, 0xA1, 0x91):
            with self.assertRaises(WebSocketError):
                _try_parse_frame(bytearray([first_byte, 0x05]) + b"hello")
            with self.assertRaises(WebSocketError):
                decode_frame_from_stream(io.BytesIO(bytes([first_byte, 0x05]) + b"hello").read)

        # Masked server-to-client frame rejected
        masked_frame = encode_client_frame(b"hi", opcode=0x1, mask_key=b"\x01\x02\x03\x04")
        with self.assertRaises(WebSocketError):
            _try_parse_frame(bytearray(masked_frame), allow_masked=False)
        with self.assertRaises(WebSocketError):
            decode_frame_from_stream(io.BytesIO(masked_frame).read, allow_masked=False)

        # Short / EOF reads raise WebSocketError (never raw ValueError)
        for truncated in (b"", b"\x81", b"\x81\x05hel", b"\x81\x7e\x00"):
            with self.assertRaises(WebSocketError):
                decode_frame_from_stream(io.BytesIO(truncated).read)

        # Non-empty console_url path and non-local insecure=True rejected
        with self.assertRaises(InvalidTargetError):
            build_protect_ws_url("https://192.0.2.10/proxy/protect")
        with self.assertRaises(InvalidTargetError):
            list(stream_protect_events("https://example.com", "k", insecure=True))

        def _server_frame(payload: bytes, opcode: int = 0x1, *, fin: bool = True) -> bytes:
            return bytes([((0x80 if fin else 0x00) | (opcode & 0x0F)), len(payload)]) + payload

        def _run_ws(server_fn, **kwargs):
            srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv_sock.bind(("127.0.0.1", 0))
            srv_sock.listen(1)
            port = srv_sock.getsockname()[1]

            def _worker() -> None:
                try:
                    conn, _ = srv_sock.accept()
                    with conn:
                        conn.settimeout(3.0)
                        req = b""
                        while b"\r\n\r\n" not in req:
                            chunk = conn.recv(4096)
                            if not chunk:
                                return
                            req += chunk
                        hdrs = {}
                        for line in req.decode("iso-8859-1").split("\r\n")[1:]:
                            if ":" in line:
                                k, v = line.split(":", 1)
                                hdrs[k.strip().lower()] = v.strip()
                        accept = compute_ws_accept(hdrs["sec-websocket-key"])
                        conn.sendall(
                            f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n".encode()
                        )
                        server_fn(conn)
                finally:
                    srv_sock.close()

            th = threading.Thread(target=_worker, daemon=True)
            th.start()

            class _PassthroughCtx:
                def wrap_socket(self, sock, server_hostname=None):  # noqa: ANN001, ARG002
                    return sock

            try:
                with mock.patch.object(ssl, "create_default_context", return_value=_PassthroughCtx()):
                    return list(stream_protect_events(f"https://127.0.0.1:{port}", "ws-key", **kwargs))
            finally:
                th.join(timeout=3.0)

        # CARB-T5-19: 1-byte Close payload is a protocol violation (RFC 6455 Section 5.5.1)
        def _one_byte_close(conn: socket.socket) -> None:
            conn.sendall(_server_frame(b"\x03", opcode=0x8))

        with self.assertRaises(WebSocketError):
            _run_ws(_one_byte_close, duration_seconds=2.0, timeout_seconds=1.0)

        # Forbidden Close status code (1005) echoes empty Close payload (b"")
        echoed_close: list[bytes] = []

        def _forbidden_close_code(conn: socket.socket) -> None:
            import struct

            conn.sendall(_server_frame(struct.pack("!H", 1005), opcode=0x8))
            data = conn.recv(1024)
            if data:
                _, op, payload = decode_frame_from_stream(io.BytesIO(data).read, allow_masked=True)
                self.assertEqual(op, 0x8)
                echoed_close.append(payload)

        self.assertEqual(_run_ws(_forbidden_close_code, duration_seconds=2.0, timeout_seconds=1.0), [])
        self.assertEqual(echoed_close, [b""])

        # Fragmented binary stream exceeding MAX_NON_EVENT_FRAMES aborts with WebSocketError
        def _frag_binary_flood(conn: socket.socket) -> None:
            from unifiui.protect_ws import MAX_NON_EVENT_FRAMES

            conn.sendall(_server_frame(b"\x01", opcode=0x2, fin=False))
            for _ in range(MAX_NON_EVENT_FRAMES + 5):
                try:
                    conn.sendall(_server_frame(b"\x02", opcode=0x0, fin=False))
                except OSError:
                    break

        with self.assertRaises(WebSocketError):
            _run_ws(_frag_binary_flood, duration_seconds=None, timeout_seconds=1.0)

        # Idle stream with duration_seconds=None sends Ping keepalive then raises WebSocketError
        saw_ping: list[int] = []

        def _silent_peer(conn: socket.socket) -> None:
            import time

            conn.settimeout(1.0)
            try:
                data = conn.recv(1024)
                if data:
                    _, op, _ = decode_frame_from_stream(io.BytesIO(data).read, allow_masked=True)
                    saw_ping.append(op)
                time.sleep(0.25)
            except OSError:
                pass

        with self.assertRaises(WebSocketError):
            _run_ws(_silent_peer, duration_seconds=None, timeout_seconds=0.06)
        self.assertEqual(saw_ping, [0x9])

        # Close sendall OSError on max_events exit is suppressed cleanly
        def _send_one_and_close(conn: socket.socket) -> None:
            conn.sendall(_server_frame(b'{"ev":1}', opcode=0x1))

        class _FailCloseSocket:
            def __init__(self, inner: socket.socket) -> None:
                self._inner = inner

            def sendall(self, data: bytes, *a, **kw):
                if data and (data[0] & 0x0F) == 0x8:
                    raise BrokenPipeError("peer closed")
                return self._inner.sendall(data, *a, **kw)

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                self._inner.close()
                return False

            def __getattr__(self, name: str):
                return getattr(self._inner, name)

        orig_create = socket.create_connection

        def _wrap_conn(*args, **kwargs):
            return _FailCloseSocket(orig_create(*args, **kwargs))

        with mock.patch("socket.create_connection", side_effect=_wrap_conn):
            evs = _run_ws(_send_one_and_close, max_events=1, duration_seconds=2.0, timeout_seconds=1.0)
        self.assertEqual(evs, ['{"ev":1}'])


if __name__ == "__main__":
    unittest.main()
