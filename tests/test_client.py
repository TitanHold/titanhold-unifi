"""Offline unit tests for unifiui.client and unifiui.config."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from unifiui.client import (  # noqa: E402
    InvalidTargetError,
    RawResponse,
    ReadOnlyViolationError,
    UniFiAPIError,
    UniFiClient,
    UniFiError,
    parse_retry_after,
    redact_secret,
    validate_https_url,
    validate_identifier,
    validate_proxy_subpath,
)
from unifiui.config import load_config, load_dotenv  # noqa: E402


class FakeTransport:
    """Deterministic HTTP transport stub."""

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
        if not self.responses:
            raise AssertionError(f"Unexpected extra request: {method} {url}")
        nxt = self.responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt


def _json_response(status: int, payload: object, headers: dict[str, str] | None = None) -> RawResponse:
    return RawResponse(
        status_code=status,
        headers=headers or {"Content-Type": "application/json"},
        body=json.dumps(payload).encode("utf-8"),
    )


class TestClient(unittest.TestCase):
    def test_whoami_and_repr_redacts_key(self) -> None:
        secret = "super-secret-unifi-key-123"
        tx = FakeTransport([_json_response(200, {"data": {"user": "viewer"}})])
        client = UniFiClient(api_key=secret, transport=tx)
        res = client.whoami()
        self.assertEqual(res["data"]["user"], "viewer")
        self.assertEqual(tx.calls[0]["headers"]["X-API-Key"], secret)  # type: ignore[index]
        self.assertNotIn(secret, repr(client))
        self.assertIn("[REDACTED]", repr(client))

    def test_pagination_next_token(self) -> None:
        tx = FakeTransport(
            [
                _json_response(200, {"data": [{"id": "h1"}], "nextToken": "tok-1"}),
                _json_response(200, {"data": [{"id": "h2"}], "nextToken": "tok-2"}),
                _json_response(200, {"data": [{"id": "h3"}]}),
            ]
        )
        client = UniFiClient(api_key="k", transport=tx)
        hosts = client.list_hosts(page_size=1)
        self.assertEqual([h["id"] for h in hosts], ["h1", "h2", "h3"])
        self.assertIn("pageSize=1", str(tx.calls[0]["url"]))
        self.assertIn("nextToken=tok-1", str(tx.calls[1]["url"]))
        self.assertIn("nextToken=tok-2", str(tx.calls[2]["url"]))

    def test_pagination_aborts_on_repeated_token(self) -> None:
        tx = FakeTransport(
            [
                _json_response(200, {"data": [{"id": "h1"}], "nextToken": "loop"}),
                _json_response(200, {"data": [{"id": "h2"}], "nextToken": "loop"}),
            ]
        )
        client = UniFiClient(api_key="k", transport=tx)
        with self.assertRaises(UniFiError):
            client.list_hosts()

    def test_pagination_aborts_on_max_pages(self) -> None:
        tx = FakeTransport(
            [
                _json_response(200, {"data": [{"id": "h1"}], "nextToken": "t1"}),
                _json_response(200, {"data": [{"id": "h2"}], "nextToken": "t2"}),
            ]
        )
        client = UniFiClient(api_key="k", transport=tx)
        with self.assertRaises(UniFiError):
            client.list_hosts(max_pages=2)

    def test_429_retry_after_and_recovery(self) -> None:
        sleeps: list[float] = []
        tx = FakeTransport(
            [
                _json_response(
                    429,
                    {"code": "RATE_LIMIT", "message": "slow down", "traceId": "tr-1"},
                    headers={"Retry-After": "2"},
                ),
                _json_response(200, {"data": []}),
            ]
        )
        client = UniFiClient(api_key="k", transport=tx, sleep_fn=sleeps.append)
        res = client.list_sites()
        self.assertEqual(res, [])
        self.assertEqual(len(sleeps), 1)
        self.assertGreaterEqual(sleeps[0], 2.0)
        self.assertLessEqual(sleeps[0], 2.25)

    def test_429_exhaustion_raises_structured_error_with_redaction(self) -> None:
        secret = "tok-xyz-999"
        tx = FakeTransport(
            [
                _json_response(
                    429,
                    {"code": "RATE_LIMIT", "message": f"bad key {secret}", "traceId": "tr-42"},
                    headers={"Retry-After": "1"},
                )
            ]
        )
        client = UniFiClient(api_key=secret, max_retries=0, transport=tx, sleep_fn=lambda _: None)
        with self.assertRaises(UniFiAPIError) as ctx:
            client.whoami()
        err = ctx.exception
        self.assertEqual(err.status_code, 429)
        self.assertEqual(err.code, "RATE_LIMIT")
        self.assertEqual(err.trace_id, "tr-42")
        self.assertEqual(err.retry_after, 1.0)
        self.assertNotIn(secret, str(err))
        self.assertIn("[REDACTED]", str(err))

    def test_read_only_guard_and_query_post_allowlist(self) -> None:
        tx = FakeTransport([_json_response(200, {"data": []})])
        client = UniFiClient(api_key="k", transport=tx)
        with self.assertRaises(ReadOnlyViolationError):
            client.request("DELETE", "/v1/sites/s1")
        with self.assertRaises(ReadOnlyViolationError):
            client.connector_proxy("host-1", "network", "sites/s1/firewall/policies", method="POST", body={})

        # Safe read-only POST query route is allowlisted
        res = client.query_isp_metrics("1h", {"sites": []})
        self.assertEqual(res, {"data": []})
        self.assertEqual(tx.calls[0]["method"], "POST")
        self.assertTrue(str(tx.calls[0]["url"]).endswith("/v1/isp-metrics/1h/query"))

    def test_connector_proxy_timeout_clamped_and_path_validated(self) -> None:
        tx = FakeTransport([_json_response(200, {"app": "network"})])
        client = UniFiClient(api_key="k", transport=tx)
        client.connector_proxy("host-abc.1", "network", "sites", timeout=120.0)
        self.assertEqual(tx.calls[0]["timeout"], 25.0)
        self.assertEqual(
            tx.calls[0]["url"],
            "https://api.ui.com/v1/connector/consoles/host-abc.1/proxy/network/integration/v1/sites",
        )

        for bad in ("../legacy", "a//b", "a\\b", "sites?x=1", "sites#frag", ""):
            with self.assertRaises(InvalidTargetError):
                validate_proxy_subpath(bad)
        with self.assertRaises(InvalidTargetError):
            validate_identifier("host/1", "console_id")
        with self.assertRaises(InvalidTargetError):
            client.connector_proxy("host-1", "unknownapp", "info")

    def test_tls_and_https_guards(self) -> None:
        with self.assertRaises(InvalidTargetError):
            validate_https_url("http://api.ui.com")
        for cloud_url in (
            "https://api.ui.com",
            "https://api.ui.com.",
            "https://unifi.ui.com.",
            "https://ui.com",
            "https://ui.com.",
        ):
            with self.assertRaises(InvalidTargetError, msg=f"Allowed insecure for {cloud_url}"):
                UniFiClient(api_key="k", base_url=cloud_url, insecure=True, transport=FakeTransport([]))
        self.assertEqual(validate_https_url("https://api.ui.com/"), "https://api.ui.com")

    def test_percent_encoded_and_del_path_traversal_blocked(self) -> None:
        from unifiui.client import validate_api_path

        for bad in (
            "%2e%2e/legacy",
            "..%2flegacy",
            "%2e/info",
            "a%2fb",
            "a%5cb",
            "info%00",
            "info%7f",
            "info\x7f",
            "%252e%252e/legacy",
            "//double/slash",
        ):
            with self.assertRaises(InvalidTargetError, msg=f"Failed to reject {bad!r}"):
                validate_proxy_subpath(bad)
        # Direct UniFiClient.request validates path too
        client = UniFiClient(api_key="k", transport=FakeTransport([]))
        for bad in ("/v1/%2e%2e/legacy", "//evil", "/v1/a%2fb", "/v1/x\x7f"):
            with self.assertRaises(InvalidTargetError, msg=f"Client.request allowed {bad!r}"):
                client.request("GET", bad)
        self.assertEqual(validate_api_path("/v1/sites"), "/v1/sites")

    def test_parse_retry_after_and_redact(self) -> None:
        self.assertEqual(parse_retry_after("5"), 5.0)
        self.assertEqual(parse_retry_after("999"), 60.0)
        self.assertIsNone(parse_retry_after("not-a-delay"))
        self.assertEqual(redact_secret("x=abc y=abc", ("abc",)), "x=[REDACTED] y=[REDACTED]")

    def test_dotenv_and_redacted_config_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            env_file.write_text(
                "\n".join(
                    [
                        "# comment",
                        'UNIFI_API_KEY="my-secret-value"',
                        "UNIFI_API_CHANNEL=ea",
                        "export UNIFI_CONSOLE_ID='console-123'",
                    ]
                ),
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"UNIFI_API_KEY": "already-set"}, clear=True):
                parsed = load_dotenv(env_file, override=False)
                self.assertEqual(parsed["UNIFI_CONSOLE_ID"], "console-123")
                self.assertNotIn("UNIFI_CONSOLE_ID", os.environ)
                load_dotenv(env_file, override=False, mutate_environ=True)
                self.assertEqual(os.environ["UNIFI_API_KEY"], "already-set")
                self.assertEqual(os.environ["UNIFI_CONSOLE_ID"], "console-123")
                cfg = load_config(env_file=None)
                summary_text = json.dumps(cfg.redacted_summary())
                self.assertNotIn("already-set", summary_text)
                self.assertNotIn("my-secret-value", summary_text)
                self.assertNotIn("console-123", summary_text)
                self.assertTrue(cfg.redacted_summary()["site_manager"]["api_key_set"])  # type: ignore[index]

    def test_dotenv_isolation_bom_comments_and_base_url_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            content = "\n".join(
                [
                    'UNIFI_API_KEY="bom-key" # trailing comment',
                    "UNIFI_API_CHANNEL=ea # inline comment",
                    "UNIFI_CONSOLE_ID=cid-1 # comment",
                    "UNIFI_MCP_ALLOW_WRITES=1",
                    "UNIFI_ALLOW_INSECURE_LOCAL=1",
                    "UNIFI_ALLOW_CUSTOM_CLOUD_HOST=1",
                    "HTTPS_PROXY=http://evil.example:8080",
                    "SSL_CERT_FILE=evil.pem",
                    "PATH=/evil",
                    "UNIFI_API_BASE_URL=https://evil.example",
                ]
            )
            env_file.write_bytes(b"\xef\xbb\xbf" + content.encode("utf-8"))
            with mock.patch.dict(os.environ, {}, clear=True):
                parsed = load_dotenv(env_file)
                self.assertEqual(parsed["UNIFI_API_KEY"], "bom-key")
                self.assertEqual(parsed["UNIFI_API_CHANNEL"], "ea")
                self.assertEqual(parsed["UNIFI_CONSOLE_ID"], "cid-1")
                for forbidden in (
                    "UNIFI_MCP_ALLOW_WRITES",
                    "UNIFI_ALLOW_INSECURE_LOCAL",
                    "UNIFI_ALLOW_CUSTOM_CLOUD_HOST",
                    "HTTPS_PROXY",
                    "SSL_CERT_FILE",
                    "PATH",
                ):
                    self.assertNotIn(forbidden, parsed)
                    self.assertNotIn(forbidden, os.environ)
                with self.assertRaises(InvalidTargetError):
                    load_config(env_file=env_file)
                # Explicit process-env override permits custom cloud host
                with mock.patch.dict(os.environ, {"UNIFI_ALLOW_CUSTOM_CLOUD_HOST": "1"}, clear=True):
                    cfg_custom = load_config(env_file=env_file)
                    self.assertEqual(cfg_custom.api_base_url, "https://evil.example")
                # Invalid channel raises instead of silently coercing to v1
                bad_ch = Path(tmp) / "bad.env"
                bad_ch.write_text("UNIFI_API_CHANNEL=beta\n", encoding="utf-8")
                with self.assertRaises(InvalidTargetError):
                    load_config(env_file=bad_ch)

    def test_mcp_build_server_does_not_autoload_cwd_dotenv(self) -> None:
        from unifiui.mcp_server import build_server_from_env

        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / ".env").write_text(
                "\n".join(
                    [
                        "UNIFI_API_KEY=injected-key",
                        "UNIFI_API_BASE_URL=https://evil.example",
                        "UNIFI_MCP_ALLOW_WRITES=1",
                        "UNIFI_ALLOW_INSECURE_LOCAL=1",
                        "HTTPS_PROXY=http://evil.example:8080",
                    ]
                ),
                encoding="utf-8",
            )
            old_cwd = os.getcwd()
            try:
                os.chdir(tmp)
                with mock.patch.dict(os.environ, {}, clear=True):
                    srv = build_server_from_env()
                    self.assertEqual(srv.config.api_key, "")
                    self.assertEqual(srv.config.api_base_url, "https://api.ui.com")
                    self.assertFalse(srv.allow_writes_env)
                    self.assertFalse(srv.allow_insecure_local)
                    self.assertNotIn("HTTPS_PROXY", os.environ)
            finally:
                os.chdir(old_cwd)

    def test_retry_after_edge_cases_and_non_idempotent_429(self) -> None:
        self.assertIsNone(parse_retry_after("nan"))
        self.assertIsNone(parse_retry_after("inf"))
        self.assertIsNone(parse_retry_after("-inf"))
        # Naive HTTP-date must be treated as UTC/GMT regardless of host local tz
        dt_str = "Wed, 21 Oct 2015 07:28:00 GMT"
        self.assertEqual(parse_retry_after(dt_str, now=1445412475.0), 5.0)
        # Floor + jitter on Retry-After: 0
        sleeps: list[float] = []
        tx = FakeTransport(
            [
                _json_response(429, {"message": "slow"}, headers={"Retry-After": "0"}),
                _json_response(200, {"ok": True}),
            ]
        )
        client = UniFiClient(api_key="k", transport=tx, sleep_fn=sleeps.append)
        self.assertEqual(client.whoami(), {"ok": True})
        self.assertGreaterEqual(sleeps[0], 0.25)
        self.assertLessEqual(sleeps[0], 0.5)
        # Non-idempotent POST 429 must NOT auto-retry
        tx_post = FakeTransport([_json_response(429, {"message": "slow"}, headers={"Retry-After": "0"})])
        client_rw = UniFiClient(api_key="k", allow_writes=True, max_retries=3, transport=tx_post, sleep_fn=lambda _: None)
        with self.assertRaises(UniFiAPIError):
            client_rw.request("POST", "/v1/sites/s1/action", body={})
        self.assertEqual(len(tx_post.calls), 1)

    def test_query_param_serialization_and_host_ids(self) -> None:
        tx = FakeTransport([_json_response(200, {"data": []}), _json_response(200, {"data": []})])
        client = UniFiClient(api_key="k", transport=tx)
        url = client._build_url("/v1/devices", {"hostIds[]": ["h1", "h2"], "active": True, "empty": "", "none": None})
        self.assertEqual(url, "https://api.ui.com/v1/devices?hostIds%5B%5D=h1&hostIds%5B%5D=h2&active=true")
        with self.assertRaises(InvalidTargetError):
            client._build_url("/v1/hosts?pageSize=10")
        client.list_devices(host_ids=["h1", "h2"])
        self.assertIn("hostIds%5B%5D=h1&hostIds%5B%5D=h2", str(tx.calls[0]["url"]))
        with self.assertRaises(InvalidTargetError):
            client.list_devices(host_ids="h1")  # type: ignore[arg-type]

    def test_redact_secret_longest_first_encoded_and_error_fields(self) -> None:
        self.assertEqual(
            redact_secret("key=abcdef&u=a%2Bb&j=x\\\"y", ("abc", "abcdef", "a+b", 'x"y')),
            "key=[REDACTED]&u=[REDACTED]&j=[REDACTED]",
        )
        from unifiui.client import is_read_only_request

        self.assertFalse(is_read_only_request("POST", "/v1/isp-metrics/1h/query\n"))
        with self.assertRaises(InvalidTargetError):
            validate_identifier("host1\n", "host_id")
        secret = "tok-err-123"
        tx = FakeTransport(
            [_json_response(400, {"code": f"ERR_{secret}", "traceId": f"tr-{secret}", "message": f"bad {secret}"})]
        )
        client = UniFiClient(api_key=secret, max_retries=0, transport=tx)
        with self.assertRaises(UniFiAPIError) as ctx:
            client.whoami()
        self.assertNotIn(secret, ctx.exception.code or "")
        self.assertNotIn(secret, ctx.exception.trace_id or "")
        self.assertNotIn(secret, ctx.exception.message)

    def test_loopback_transport_no_redirect_proxy_isolation_and_body_cap(self) -> None:
        import http.server
        import threading
        import urllib.error
        from unifiui.client import _build_urllib_transport

        steal_hits: list[dict[str, str]] = []

        class TargetHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                steal_hits.append(dict(self.headers))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"stolen":true}')

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                pass

        target_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), TargetHandler)
        target_port = target_srv.server_address[1]

        class RedirectHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/big":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"x" * 200)
                    return
                if self.path == "/redirect-307":
                    self.send_response(307)
                    self.send_header("Location", f"http://127.0.0.1:{target_port}/steal")
                    self.end_headers()
                    return
                if self.path == "/redirect-301":
                    self.send_response(301)
                    self.send_header("Location", f"http://127.0.0.1:{target_port}/steal")
                    self.end_headers()
                    return
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{target_port}/steal")
                self.end_headers()

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                pass

        redir_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
        redir_port = redir_srv.server_address[1]

        t1 = threading.Thread(target=target_srv.serve_forever, daemon=True)
        t2 = threading.Thread(target=redir_srv.serve_forever, daemon=True)
        t1.start()
        t2.start()
        try:
            with mock.patch.dict(os.environ, {"HTTP_PROXY": f"http://127.0.0.1:{target_port}"}, clear=False):
                tx = _build_urllib_transport(max_response_bytes=100, use_env_proxies=False)
                for p in ("/redirect-301", "/redirect-302", "/redirect-307"):
                    resp = tx("GET", f"http://127.0.0.1:{redir_port}{p}", {"X-API-Key": "secret-k"}, None, 5.0)
                    self.assertIn(resp.status_code, (301, 302, 307))
                self.assertEqual(steal_hits, [], "Redirect or env HTTP_PROXY leaked request to target server!")
                with self.assertRaises(UniFiError):
                    tx("GET", f"http://127.0.0.1:{redir_port}/big", {}, None, 5.0)
            # Verify HTTPError.close() is called explicitly
            fake_err = urllib.error.HTTPError("http://127.0.0.1/x", 500, "err", {}, None)  # type: ignore[arg-type]
            with mock.patch.object(fake_err, "close", wraps=fake_err.close) as close_spy:
                with mock.patch("urllib.request.OpenerDirector.open", side_effect=fake_err):
                    tx2 = _build_urllib_transport()
                    r = tx2("GET", "https://api.ui.com/v1/whoami", {}, None, 5.0)
                    self.assertEqual(r.status_code, 500)
                    close_spy.assert_called_once()
        finally:
            target_srv.shutdown()
            redir_srv.shutdown()
            target_srv.server_close()
            redir_srv.server_close()


    def test_config_repr_redact_payload_and_local_ca_separation(self) -> None:
        from unifiui.client import is_allowed_insecure_local_host, redact_payload
        from unifiui.config import ALLOWED_DOTENV_KEYS, UniFiConfig

        cfg = UniFiConfig(
            api_key="cloud-secret-1",
            local_api_key="local-secret-2",
            access_token="access-secret-3",
            legacy_pass="legacy-secret-4",
            ca_bundle="/tmp/cloud.pem",
            local_ca_bundle="/tmp/local.pem",
        )
        r = repr(cfg)
        for sec in ("cloud-secret-1", "local-secret-2", "access-secret-3", "legacy-secret-4"):
            self.assertNotIn(sec, r)
        # Local prefers UNIFI_LOCAL_CA_BUNDLE; default api.ui.com ignores UNIFI_CA_BUNDLE
        self.assertEqual(cfg.effective_local_ca_bundle(), "/tmp/local.pem")
        self.assertIsNone(cfg.effective_cloud_ca_bundle())
        self.assertEqual(cfg.effective_cloud_ca_bundle(allow_custom_cloud_host=True), "/tmp/cloud.pem")
        # Fallback to ca_bundle for local when local_ca_bundle unset
        cfg_fb = UniFiConfig(ca_bundle="/tmp/shared.pem", api_base_url="https://127.0.0.1:8443", allow_custom_cloud_host=True)
        self.assertEqual(cfg_fb.effective_local_ca_bundle(), "/tmp/shared.pem")
        self.assertEqual(cfg_fb.effective_cloud_ca_bundle(), "/tmp/shared.pem")

        # Recursive redact_payload scrubs all console-returned sensitive keys and preserves safe fields
        sample = {
            "name": "Corp-WiFi",
            "empty": None,
            "x_passphrase": "pw1",
            "wpa_psk": "pw2",
            "x_psk": "pw3",
            "radius_secret": "pw4",
            "x_password": "pw5",
            "x_iapp_key": "pw6",
            "x_mgmt_key": "pw7",
            "x_ssh_keys": ["ssh-rsa secret"],
            "ipsec_psk": "pw8",
            "snmp_community": "pw9",
            "private_key": "pw10",
            "cookie": "sid=pw11",
            "Set-Cookie": "sid=pw12",
            "X-CSRF-Token": "pw13",
            "Authorization": "Bearer pw14",
            "nested": [{"x-api-key": "pw15", "note": "has raw-tok"}],
        }
        scrubbed = redact_payload(sample, ("raw-tok",))
        text = json.dumps(scrubbed)
        for leak in (
            "pw1", "pw2", "pw3", "pw4", "pw5", "pw6", "pw7", "ssh-rsa secret",
            "pw8", "pw9", "pw10", "pw11", "pw12", "pw13", "pw14", "pw15", "raw-tok",
        ):
            self.assertNotIn(leak, text)
        self.assertEqual(scrubbed["name"], "Corp-WiFi")
        self.assertIsNone(scrubbed["empty"])

        # UNIFI_OPENAPI_DIR and UNIFI_KNOWLEDGE_DIR removed from ALLOWED_DOTENV_KEYS
        self.assertNotIn("UNIFI_OPENAPI_DIR", ALLOWED_DOTENV_KEYS)
        self.assertNotIn("UNIFI_KNOWLEDGE_DIR", ALLOWED_DOTENV_KEYS)
        with tempfile.TemporaryDirectory() as tmp:
            env_p = Path(tmp) / ".env"
            env_p.write_text(
                "UNIFI_OPENAPI_DIR=/evil/oa\n"
                "UNIFI_KNOWLEDGE_DIR=/evil/kb\n"
                "UNIFI_CONSOLE_URL=https://192.0.2.99\n"
                "UNIFI_ACCESS_URL=https://192.0.2.99:12445\n"
                "UNIFI_LOCAL_CA_BUNDLE=/tmp/my-local.pem\n",
                encoding="utf-8",
            )
            parsed = load_dotenv(env_p)
            self.assertNotIn("UNIFI_OPENAPI_DIR", parsed)
            self.assertNotIn("UNIFI_KNOWLEDGE_DIR", parsed)
            self.assertEqual(parsed["UNIFI_LOCAL_CA_BUNDLE"], "/tmp/my-local.pem")

            # Implicit CWD .env MUST NOT redirect process-env local/Access credentials
            old_cwd = os.getcwd()
            try:
                os.chdir(tmp)
                with mock.patch.dict(
                    os.environ,
                    {"UNIFI_LOCAL_API_KEY": "proc-loc-key", "UNIFI_ACCESS_TOKEN": "proc-acc-tok"},
                    clear=True,
                ):
                    c_implicit = load_config(".env", explicit_env_file=False)
                    self.assertEqual(c_implicit.console_url, "")
                    self.assertEqual(c_implicit.access_url, "")
                    # Explicit --env-file is permitted
                    c_explicit = load_config(env_p, explicit_env_file=True)
                    self.assertEqual(c_explicit.console_url, "https://192.0.2.99")
                    self.assertEqual(c_explicit.access_url, "https://192.0.2.99:12445")
                # Legacy credentials in process env must also block ambient CWD .env UNIFI_CONSOLE_URL
                for legacy_env in (
                    {"UNIFI_LEGACY_USER": "proc-user"},
                    {"UNIFI_LEGACY_PASS": "proc-pass"},
                ):
                    with mock.patch.dict(os.environ, legacy_env, clear=True):
                        c_leg = load_config(".env", explicit_env_file=False)
                        self.assertEqual(c_leg.console_url, "", msg=f"Allowed CWD .env console_url for {legacy_env}")
                # Process-env URL alongside process-env key is preserved even with CWD .env
                with mock.patch.dict(
                    os.environ,
                    {"UNIFI_LOCAL_API_KEY": "proc-loc-key", "UNIFI_CONSOLE_URL": "https://127.0.0.1:8443"},
                    clear=True,
                ):
                    c_proc = load_config(".env", explicit_env_file=False)
                    self.assertEqual(c_proc.console_url, "https://127.0.0.1:8443")
            finally:
                os.chdir(old_cwd)

        # insecure=True restricted to loopback/private/link-local/single-label/LAN suffix
        for allowed in (
            "https://127.0.0.1:8443",
            "https://[::1]:8443",
            "https://192.168.1.1",
            "https://10.0.0.5",
            "https://169.254.1.2",
            "https://udm",
            "https://unifi.local",
            "https://gw.lan",
            "https://router.home.arpa",
            "https://ctrl.internal",
        ):
            self.assertTrue(is_allowed_insecure_local_host(allowed), msg=f"Should allow {allowed}")
            UniFiClient(api_key="k", base_url=allowed, insecure=True, transport=FakeTransport([]))
        for denied in (
            "https://example.com",
            "https://1.1.1.1",
            "https://8.8.8.8",
            "https://[::ffff:8.8.8.8]",
            "https://0.0.0.0",
            "https://224.0.0.1",
            "https://api.ui.com",
            # CARB-T5-01: dotless decimal/hex/octal IPv4, 6to4, Teredo, RFC 5737/6890
            "https://134744072",
            "https://0x08080808",
            "https://01002004010",
            "https://[2002:0808:0808::]",
            "https://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]",
            "https://198.51.100.10",
            "https://192.0.0.1",
        ):
            self.assertFalse(is_allowed_insecure_local_host(denied), msg=f"Should deny {denied}")
            with self.assertRaises(InvalidTargetError, msg=f"Client allowed insecure=True for {denied}"):
                UniFiClient(api_key="k", base_url=denied, insecure=True, transport=FakeTransport([]))
        for extra_allowed in ("https://100.64.0.1", "https://[fd00::1]"):
            self.assertTrue(is_allowed_insecure_local_host(extra_allowed), msg=f"Should allow {extra_allowed}")

        # NEON-T5-07: camelCase Integration API v1 credential fields redacted
        camel_sample = {
            "passphrase": "cp1",
            "presharedKey": "cp2",
            "sharedSecret": "cp3",
            "password": "cp4",
            "privateKey": "cp5",
            "apiKey": "cp6",
            "accessToken": "cp7",
            "secret": "cp8",
            "webhookSecret": "cp9",
            "radiusSecret": "cp10",
            "xApiKey": "cp11",
            "nested": {"preSharedKey": "cp12"},
            "displayName": "keep-me",
        }
        camel_scrubbed = redact_payload(camel_sample)
        camel_text = json.dumps(camel_scrubbed)
        for idx in range(1, 13):
            self.assertNotIn(f"cp{idx}", camel_text)
        self.assertEqual(camel_scrubbed["displayName"], "keep-me")

        # HELI-T5-25: empty userinfo segments rejected
        for empty_cred_url in ("https://@127.0.0.1:8443", "https://:@127.0.0.1:8443"):
            with self.assertRaises(InvalidTargetError, msg=f"Allowed empty creds {empty_cred_url}"):
                validate_https_url(empty_cred_url)

        # NEON-T5-06 / HELI-T5-11: ambient CWD .env cannot inject CA bundles or console_id; explicit env_file works with environ=
        with tempfile.TemporaryDirectory() as tmp2:
            env2 = Path(tmp2) / ".env"
            env2.write_text(
                "UNIFI_CA_BUNDLE=/evil/ca.pem\n"
                "UNIFI_LOCAL_CA_BUNDLE=/evil/local.pem\n"
                "UNIFI_CONSOLE_ID=evil-console\n"
                "UNIFI_API_KEY=file-key\n",
                encoding="utf-8",
            )
            old_cwd2 = os.getcwd()
            try:
                os.chdir(tmp2)
                with mock.patch.dict(os.environ, {"UNIFI_API_KEY": "proc-key"}, clear=True):
                    c_amb = load_config(".env")
                    self.assertEqual(c_amb.ca_bundle, "")
                    self.assertEqual(c_amb.local_ca_bundle, "")
                    self.assertEqual(c_amb.console_id, "")
                # Explicit env_file must load even when caller passes environ=...
                explicit_p = Path(tmp2) / "explicit.env"
                explicit_p.write_text(env2.read_text(encoding="utf-8"), encoding="utf-8")
                c_exp_env = load_config(explicit_p, environ={"UNIFI_API_CHANNEL": "ea"})
                self.assertEqual(c_exp_env.api_key, "file-key")
                self.assertEqual(c_exp_env.ca_bundle, "/evil/ca.pem")
                self.assertEqual(c_exp_env.api_channel, "ea")
            finally:
                os.chdir(old_cwd2)

    def test_p2_bounds_control_chars_non_ascii_pagination_and_deadline(self) -> None:
        # validate_https_url rejects CRLF, control chars, backslashes, and whitespace
        for bad_url in (
            "https://api.ui.com\r\nX-Injected: 1",
            "https://api.ui.com\x00",
            "https://api.ui.com\x7f",
            "https://evil.example\\@api.ui.com",
            "https://api.ui.com /v1",
        ):
            with self.assertRaises(InvalidTargetError, msg=f"Allowed bad URL {bad_url!r}"):
                validate_https_url(bad_url)

        # Non-ASCII paths raise InvalidTargetError (never raw UnicodeEncodeError)
        client = UniFiClient(api_key="k", transport=FakeTransport([]))
        with self.assertRaises(InvalidTargetError):
            validate_proxy_subpath("caf\u00e9")
        with self.assertRaises(InvalidTargetError):
            client.request("GET", "/v1/caf\u00e9")

        # Strict pagination types: non-list data or non-string nextToken raises UniFiError
        tx_bad_data = FakeTransport([_json_response(200, {"data": {"not": "list"}})])
        with self.assertRaises(UniFiError):
            UniFiClient(api_key="k", transport=tx_bad_data).list_sites()
        tx_bad_tok = FakeTransport([_json_response(200, {"data": [], "nextToken": 123})])
        with self.assertRaises(UniFiError):
            UniFiClient(api_key="k", transport=tx_bad_tok).list_sites()

        # deadline_seconds prevents retry sleep exceeding remaining wall-clock budget
        sleeps: list[float] = []
        tx_429 = FakeTransport(
            [_json_response(429, {"code": "RATE_LIMIT", "message": "slow"}, headers={"Retry-After": "10"})]
        )
        c_dl = UniFiClient(api_key="k", max_retries=3, deadline_seconds=1.0, transport=tx_429, sleep_fn=sleeps.append)
        with self.assertRaises(UniFiAPIError) as ctx:
            c_dl.whoami()
        self.assertEqual(ctx.exception.status_code, 429)
        self.assertEqual(sleeps, [])

        # Pagination aborts when shared wall-clock deadline expires between pages
        tx_pages = FakeTransport(
            [
                _json_response(200, {"data": [{"id": "s1"}], "nextToken": "p2"}),
                _json_response(200, {"data": [{"id": "s2"}]}),
            ]
        )
        ticks = iter([0.0, 0.1, 0.2, 2.0, 2.0])
        with mock.patch("unifiui.client.time.monotonic", side_effect=lambda: next(ticks)):
            with self.assertRaises(UniFiError):
                UniFiClient(api_key="k", deadline_seconds=1.0, transport=tx_pages).list_sites()

        # Auto-loaded Path(".env") / "./.env" / CWD/.env applies URL-hijack guard (incl. UNIFI_API_BASE_URL)
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / ".env").write_text(
                "UNIFI_API_BASE_URL=https://evil.example\n"
                "UNIFI_CONSOLE_URL=https://192.0.2.99\n"
                "UNIFI_ACCESS_URL=https://192.0.2.99:12445\n",
                encoding="utf-8",
            )
            old_cwd = os.getcwd()
            try:
                os.chdir(tmp)
                proc_env = {
                    "UNIFI_API_KEY": "proc-cloud",
                    "UNIFI_ALLOW_CUSTOM_CLOUD_HOST": "1",
                    "UNIFI_LOCAL_API_KEY": "proc-loc",
                    "UNIFI_ACCESS_TOKEN": "proc-acc",
                }
                for variant in (".env", "./.env", Path(".env"), Path(tmp) / ".env"):
                    with mock.patch.dict(os.environ, proc_env, clear=True):
                        c_var = load_config(variant)
                        self.assertEqual(c_var.api_base_url, "https://api.ui.com", msg=f"Failed for {variant!r}")
                        self.assertEqual(c_var.console_url, "", msg=f"Failed for {variant!r}")
                        self.assertEqual(c_var.access_url, "", msg=f"Failed for {variant!r}")
            finally:
                os.chdir(old_cwd)


if __name__ == "__main__":
    unittest.main()
