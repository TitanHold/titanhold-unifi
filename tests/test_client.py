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
        self.assertEqual(sleeps, [2.0])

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
        with self.assertRaises(InvalidTargetError):
            UniFiClient(api_key="k", base_url="https://api.ui.com", insecure=True, transport=FakeTransport([]))
        self.assertEqual(validate_https_url("https://api.ui.com/"), "https://api.ui.com")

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
                load_dotenv(env_file, override=False)
                self.assertEqual(os.environ["UNIFI_API_KEY"], "already-set")
                self.assertEqual(os.environ["UNIFI_CONSOLE_ID"], "console-123")
                cfg = load_config(env_file=None)
                summary_text = json.dumps(cfg.redacted_summary())
                self.assertNotIn("already-set", summary_text)
                self.assertNotIn("my-secret-value", summary_text)
                self.assertNotIn("console-123", summary_text)
                self.assertTrue(cfg.redacted_summary()["site_manager"]["api_key_set"])  # type: ignore[index]


if __name__ == "__main__":
    unittest.main()
