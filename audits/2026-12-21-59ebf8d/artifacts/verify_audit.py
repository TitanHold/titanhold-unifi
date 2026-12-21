"""Offline reproduction probes #1: redirects, traversal, TLS guard, webhook, OpenAPI, audit, MCP caps."""

from __future__ import annotations

import http.server
import json
import subprocess
import sys
import threading
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "src"))

from unifiui.audit import audit_inventory  # noqa: E402
from unifiui.client import UniFiClient, parse_retry_after, validate_proxy_subpath  # noqa: E402
from unifiui.mcp_server import _clamp_float, _resolve_relative_path, _serialize_bounded  # noqa: E402
from unifiui.openapi import extract_endpoints  # noqa: E402
from unifiui.webhook import verify_access_webhook_signature  # noqa: E402

# 1. parse_retry_after('nan'), 'inf', naive HTTP-date
print("1a retry_nan:", parse_retry_after("nan"))
print("1b retry_inf:", parse_retry_after("inf"))
print("1c retry_naive_date:", parse_retry_after("Mon, 21 Dec 2026 16:00:00", now=1797868800.0))

# 2. trailing dot & apex ui.com insecure=True bypass
c1 = UniFiClient(api_key="k", base_url="https://api.ui.com.", insecure=True, transport=lambda *a: None)
c2 = UniFiClient(api_key="k", base_url="https://ui.com", insecure=True, transport=lambda *a: None)
print("2 trailing_dot & apex insecure allowed:", c1.base_url, c2.base_url)

# 3. percent-encoded traversal in validate_proxy_subpath & _resolve_relative_path
print("3a proxy_subpath %2e%2e:", validate_proxy_subpath("%2e%2e/%2e%2e/api/s/default/rest/wlanconf"))
print("3b resolve_rel %2e%2e:", _resolve_relative_path("/v1/%2e%2e/internal", allow_prefix=("/v1/",)))

# 4. _build_url params list & bool & double-? bugs
c3 = UniFiClient(api_key="k", transport=lambda *a: None)
print("4a build_url list/bool:", c3._build_url("/v1/devices", {"hostIds[]": ["h1", "h2"], "active": True}))
print("4b build_url double_q:", c3._build_url("/v1/hosts?pageSize=10", {"nextToken": "t1"}))

# 5. HTTP redirect X-API-Key & Bearer leakage test across hosts (127.0.0.1 -> localhost)
captured_redirect_headers: dict[str, str] = {}


class TargetHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        captured_redirect_headers.update({k.lower(): v for k, v in self.headers.items()})
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"redirected": true}')

    def log_message(self, *args: object) -> None:
        pass


t_srv = http.server.HTTPServer(("127.0.0.1", 0), TargetHandler)
t_port = t_srv.server_address[1]
threading.Thread(target=t_srv.serve_forever, daemon=True).start()


class RedirectHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(302)
        self.send_header("Location", f"http://localhost:{t_port}/steal")
        self.end_headers()

    def log_message(self, *args: object) -> None:
        pass


r_srv = http.server.HTTPServer(("127.0.0.1", 0), RedirectHandler)
r_port = r_srv.server_address[1]
threading.Thread(target=r_srv.serve_forever, daemon=True).start()

c_redir = UniFiClient(api_key="PLACEHOLDER_TEST_KEY", base_url=f"http://127.0.0.1:{r_port}", allow_http=True)
res_redir = c_redir.whoami()
print("5a redirect x-api-key leaked across hosts:", captured_redirect_headers.get("x-api-key"), res_redir)

captured_redirect_headers.clear()
c_bearer = UniFiClient(
    api_key="PLACEHOLDER_TEST_BEARER",
    base_url=f"http://127.0.0.1:{r_port}",
    auth_scheme="bearer",
    allow_http=True,
)
c_bearer.whoami()
print("5b redirect bearer across hosts:", captured_redirect_headers.get("authorization"))

r_srv.shutdown()
t_srv.shutdown()

# 6. webhook non-ASCII crash & unicode digit crashes
for label, hdr, kw in [
    ("non_ascii_sha256", "sha256=\u00e9", {}),
    ("superscript_ts", "t=\u00b2,v1=abcd", {}),
    ("arabic_digit_ts", "t=\u0661\u0662\u0663,v1=abcd", {"tolerance_seconds": 0}),
]:
    try:
        verify_access_webhook_signature(b"{}", hdr, "sec", **kw)
    except Exception as exc:
        print(f"6 webhook {label}:", type(exc).__name__, exc)

# 7. openapi whitespace summary IndexError
try:
    extract_endpoints({"paths": {"/x": {"get": {"summary": "   "}}}})
except Exception as exc:
    print("7 openapi_ws_summary_exc:", type(exc).__name__, exc)

# 8. audit NaN / bool / status=0 / dict-data bugs
r_nan = audit_inventory(
    {"hosts": [{"id": "h1", "state": "connected", "version": "5.0.3"}], "sites": [{"id": "s1"}], "devices": [{"status": "online"}]},
    isp_metrics={"data": [{"siteId": "s1", "periods": [{"data": {"wan": {"avgLatency": float("nan"), "packetLoss": float("nan"), "uptime": float("nan")}}}]}]},
    sdwan_configs={"data": {"nested": []}},
)
print("8a audit_nan_and_dict_sdwan:", r_nan["overall_status"], r_nan["verified_healthy_pct"], [(f["scope"], f["status"]) for f in r_nan["findings"]])

r_dev0 = audit_inventory({"hosts": [], "sites": [], "devices": [{"status": 0}]})
print("8b audit_dev_status_0:", [f for f in r_dev0["findings"] if f["check"] == "device_inventory"])

r_bool = audit_inventory(
    {"hosts": [], "sites": [], "devices": []},
    isp_metrics={"data": [{"siteId": "s1", "periods": [{"data": {"wan": {"avgLatency": True, "packetLoss": False, "uptime": 100.0}}}]}]},
)
print("8c audit_bool_wan:", [f for f in r_bool["findings"] if f["scope"] == "wan"])

# 9. _clamp_float(nan) & _serialize_bounded oversize
print("9a clamp_float_nan:", _clamp_float(float("nan"), 25.0, 1.0, 60.0))
big_payload = {"status": "ok", "data": ['"' * 50 for _ in range(1500)]}
ser = _serialize_bounded(big_payload, limit=60000)
print("9b serialize_bounded len vs 60000 limit:", len(ser))

# 10. Subprocess check under current inherited PYTHONUTF8 env
reqs = json.dumps({
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {"name": "unifi_search", "arguments": {"query": "Parity Matrix", "scope": "knowledge"}},
}) + "\n"
proc = subprocess.run(
    [sys.executable, str(REPO / "scripts" / "unifi_mcp_server.py"), "--env-file", "does-not-exist.env"],
    cwd=REPO,
    input=reqs.encode("utf-8"),
    capture_output=True,
    check=False,
)
print("10 inherited_env_mcp_unicode_returncode:", proc.returncode)
