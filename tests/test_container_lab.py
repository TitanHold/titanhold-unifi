"""Offline tests for containerized UniFi stacks and unifiui.container_lab."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from unifiui.client import InvalidTargetError  # noqa: E402
from unifiui.container_lab import verify_container_stack  # noqa: E402
from unifiui.mock_server import MockUniFiLab, find_openssl  # noqa: E402


class TestContainerStacksAndLab(unittest.TestCase):
    def test_compose_files_pinned_loopback_and_secret_free(self) -> None:
        compose_files = (
            ROOT / "containers" / "unifi-os-server" / "docker-compose.yml",
            ROOT / "containers" / "unifi-network" / "docker-compose.yml",
        )
        image_re = re.compile(r"^\s*image:\s*(\S+)\s*$", re.MULTILINE)
        digest_re = re.compile(r"@sha256:[0-9a-f]{64}\Z")
        for compose in compose_files:
            self.assertTrue(compose.is_file(), msg=f"Missing {compose}")
            text = compose.read_text(encoding="utf-8")
            images = image_re.findall(text)
            self.assertGreaterEqual(len(images), 1, msg=f"No image entries in {compose}")
            for img in images:
                self.assertRegex(img, digest_re, msg=f"Image not pinned by @sha256 digest in {compose}: {img}")
            # Published ports default to loopback 127.0.0.1
            self.assertIn("UNIFI_BIND_ADDR:-127.0.0.1", text)
            self.assertNotIn("0.0.0.0:", text)

        init_sh = ROOT / "containers" / "unifi-network" / "init-mongo.sh"
        self.assertTrue(init_sh.is_file())
        raw_bytes = init_sh.read_bytes()
        self.assertNotIn(b"\r\n", raw_bytes, msg="init-mongo.sh must use LF line endings")
        self.assertNotEqual(raw_bytes[:3], b"\xef\xbb\xbf", msg="init-mongo.sh must not have UTF-8 BOM")
        sh_text = raw_bytes.decode("utf-8")
        self.assertIn("process.env.MONGO_PASS", sh_text)
        self.assertNotIn("${MONGO_PASS}", sh_text)
        self.assertNotIn("${MONGO_INITDB_ROOT_PASSWORD}", sh_text)

    def test_verify_container_stack_rejects_cloud_host_insecure(self) -> None:
        with self.assertRaises(InvalidTargetError):
            verify_container_stack("https://api.ui.com.", insecure_local=True)
        with self.assertRaises(InvalidTargetError):
            verify_container_stack("https://ui.com", insecure_local=True)

    def test_verify_container_stack_against_real_tls_mock_lab(self) -> None:
        if not find_openssl():
            raise unittest.SkipTest("openssl CLI not available for ephemeral loopback TLS cert generation.")

        with MockUniFiLab(use_tls=True) as lab:
            assert lab.ca_cert is not None
            with tempfile.TemporaryDirectory() as tmp:
                exported = Path(tmp) / "container-leaf.pem"

                # Mode 1: unifi-network (/status + cert export + strict default TLS rejection + unauth probe)
                net_report = verify_container_stack(
                    lab.base_url,
                    mode="unifi-network",
                    wait_seconds=10.0,
                    poll_interval=0.2,
                    ca_bundle=str(lab.ca_cert),
                    export_cert=exported,
                )
                self.assertEqual(net_report["status"], "ok")
                self.assertEqual(net_report["server_version"], "10.6.109-mock")
                self.assertTrue(net_report["default_tls_rejected_self_signed"])
                self.assertEqual(net_report["unauthenticated_probe"]["http_status"], 401)
                self.assertTrue(exported.is_file())
                self.assertIn("BEGIN CERTIFICATE", exported.read_text(encoding="utf-8"))

                # Mode 2: unifi-os-server (/api/ping + authenticated /proxy/network/integration/v1/*)
                uos_report = verify_container_stack(
                    lab.base_url,
                    mode="unifi-os-server",
                    wait_seconds=10.0,
                    poll_interval=0.2,
                    ca_bundle=str(lab.ca_cert),
                    local_api_key=lab.local_api_key,
                )
                self.assertEqual(uos_report["status"], "ok")
                self.assertTrue(uos_report["default_tls_rejected_self_signed"])
                self.assertEqual(uos_report["unauthenticated_probe"]["http_status"], 401)
                auth_v1 = uos_report["authenticated_integration_v1"]
                self.assertTrue(auth_v1["info_ok"])
                self.assertEqual(auth_v1["application_version"], "11.1.0-mock")
                self.assertEqual(auth_v1["sites_count"], 1)

                # CLI wrapper smoke test: ambient UNIFI_LOCAL_API_KEY MUST NOT be sent without --probe-auth
                env = dict(os.environ)
                env["UNIFI_LOCAL_API_KEY"] = lab.local_api_key
                proc_no_probe = subprocess.run(
                    [
                        sys.executable,
                        "scripts/unifi_container_verify.py",
                        "--env-file",
                        str(Path(tmp) / "missing.env"),
                        "--url",
                        lab.base_url,
                        "--mode",
                        "unifi-os-server",
                        "--ca-bundle",
                        str(lab.ca_cert),
                        "--wait-seconds",
                        "10",
                    ],
                    cwd=ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc_no_probe.returncode, 0, msg=proc_no_probe.stderr)
                parsed_no_probe = json.loads(proc_no_probe.stdout)
                self.assertEqual(parsed_no_probe["status"], "ok")
                self.assertNotIn("authenticated_integration_v1", parsed_no_probe)

                # With explicit --probe-auth, ambient key IS used and redacted
                proc = subprocess.run(
                    [
                        sys.executable,
                        "scripts/unifi_container_verify.py",
                        "--env-file",
                        str(Path(tmp) / "missing.env"),
                        "--url",
                        lab.base_url,
                        "--mode",
                        "unifi-os-server",
                        "--ca-bundle",
                        str(lab.ca_cert),
                        "--wait-seconds",
                        "10",
                        "--probe-auth",
                        "--strict",
                    ],
                    cwd=ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, msg=proc.stderr)
                self.assertNotIn(lab.local_api_key, proc.stdout)
                parsed = json.loads(proc.stdout)
                self.assertEqual(parsed["status"], "ok")
                self.assertTrue(parsed["authenticated_integration_v1"]["info_ok"])

    def test_verify_container_stack_security_checks_and_strict(self) -> None:
        from contextlib import redirect_stdout
        import io
        from unittest import mock
        from unifiui.cli import run_container_verify
        from unifiui.client import UniFiAPIError, UniFiError

        # Non-local host rejected for insecure_local
        with self.assertRaises(InvalidTargetError):
            verify_container_stack("https://example.com", insecure_local=True)

        fake_ready = {"probe_path": "/api/ping", "http_status": 200, "payload": {}}
        fake_cert = {"host": "127.0.0.1", "port": 8443, "tls_version": "TLSv1.3", "sha256_fingerprint": "aa", "exported_pem": None}

        # Non-SSL error during strict check must NOT set default_tls_rejected_self_signed=True
        def _side_effect_non_ssl(self_client, method, path, **kwargs):  # noqa: ARG001
            if self_client._api_key == "" and path == "/api/ping":  # noqa: SLF001
                raise UniFiError("connection refused") from ConnectionRefusedError("refused")
            if self_client._api_key == "" and path == "/proxy/network/integration/v1/info":  # noqa: SLF001
                raise UniFiAPIError(401, "unauthorized")
            raise UniFiAPIError(401, "bad api key secret-tok")

        with mock.patch("unifiui.container_lab.wait_for_container_ready", return_value=fake_ready):
            with mock.patch("unifiui.container_lab.inspect_server_certificate", return_value=fake_cert):
                with mock.patch("unifiui.container_lab.UniFiClient.request", _side_effect_non_ssl):
                    rep = verify_container_stack(
                        "https://127.0.0.1:8443",
                        mode="unifi-os-server",
                        local_api_key="secret-tok",
                    )
        self.assertFalse(rep["default_tls_rejected_self_signed"])
        self.assertEqual(rep["status"], "fail")
        self.assertFalse(rep["authenticated_integration_v1"]["info_ok"])
        self.assertEqual(rep["authenticated_integration_v1"]["http_status"], 401)
        self.assertNotIn("secret-tok", json.dumps(rep))

        # Unauthenticated HTTP 200 must produce status="fail" and --strict must exit 1
        def _side_effect_unauth_200(self_client, method, path, **kwargs):  # noqa: ARG001
            if path == "/api/ping":
                import ssl

                raise UniFiError("tls fail") from ssl.SSLCertVerificationError("self signed")
            return {"leaked": True}

        with mock.patch("unifiui.container_lab.wait_for_container_ready", return_value=fake_ready):
            with mock.patch("unifiui.container_lab.inspect_server_certificate", return_value=fake_cert):
                with mock.patch("unifiui.container_lab.UniFiClient.request", _side_effect_unauth_200):
                    rep2 = verify_container_stack("https://127.0.0.1:8443", mode="unifi-os-server")
                    self.assertTrue(rep2["default_tls_rejected_self_signed"])
                    self.assertEqual(rep2["unauthenticated_probe"]["http_status"], 200)
                    self.assertEqual(rep2["status"], "fail")
                    buf = io.StringIO()
                    with redirect_stdout(buf):
                        rc = run_container_verify(
                            ["--env-file", "missing.env", "--url", "https://127.0.0.1:8443", "--mode", "unifi-os-server", "--strict"]
                        )
                    self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
