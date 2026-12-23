"""Local loopback real-TLS/WSS Mock UniFi Lab (zero third-party runtime deps).

Lets developers and CI exercise every unifiui surface — Site Manager (/v1/*),
Cloud Connector proxy, Local Integration (/proxy/{app}/integration/v1/*),
Access Developer API (/api/v1/developer/*), Legacy cookie+CSRF API, OpenAPI
fetch/redirects, Protect WSS (/subscribe/events), and Access HMAC webhooks —
over genuine HTTPS/WSS with an ephemeral self-signed CA before hardware arrives.

Binds strictly to 127.0.0.1 and uses synthetic mock credentials only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac
import http.cookies
import http.server
import json
from pathlib import Path
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from typing import Any
import urllib.parse

from .client import UniFiError
from .protect_ws import compute_ws_accept

_MOCK_OPENSSL_CA_CNF = """[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no

[dn]
CN = titanhold-unifi-mock-local-ca

[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
nameConstraints = critical,permitted;IP:127.0.0.1/255.255.255.255,permitted;DNS:localhost
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
"""

_MOCK_OPENSSL_LEAF_CNF = """[req]
distinguished_name = dn
prompt = no

[dn]
CN = 127.0.0.1

[v3_req]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
subjectAltName = IP:127.0.0.1,DNS:localhost
"""


def find_openssl() -> str | None:
    """Locate an OpenSSL CLI binary on PATH or standard Git-for-Windows path."""
    found = shutil.which("openssl")
    if found:
        return found
    for candidate in (
        Path(r"C:\Program Files\Git\usr\bin\openssl.exe"),
        Path(r"C:\Program Files\Git\mingw64\bin\openssl.exe"),
    ):
        if candidate.is_file():
            return str(candidate)
    return None


def _run_openssl(openssl_bin: str, args: list[str], *, cwd: Path) -> None:
    proc = subprocess.run(
        [openssl_bin, *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    if proc.returncode != 0:
        raise UniFiError(f"openssl {' '.join(args[:3])} failed: {proc.stderr.strip() or proc.stdout.strip()}")


def generate_loopback_tls_bundle(out_dir: str | Path) -> dict[str, Path]:
    """Generate an ephemeral local CA and 127.0.0.1/localhost TLS cert using openssl."""
    openssl_bin = find_openssl()
    if not openssl_bin:
        raise UniFiError("OpenSSL binary not found; pass --no-tls for HTTP-only mock mode.")

    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    ca_key = target / "ca.key"
    ca_cert = target / "ca.pem"
    ca_srl = target / "ca.srl"
    srv_key = target / "server.key"
    srv_csr = target / "server.csr"
    srv_cert = target / "server.pem"
    ca_cnf = target / "ca.cnf"
    leaf_cnf = target / "leaf.cnf"

    ca_cnf.write_text(_MOCK_OPENSSL_CA_CNF, encoding="utf-8")
    leaf_cnf.write_text(_MOCK_OPENSSL_LEAF_CNF, encoding="utf-8")

    _run_openssl(
        openssl_bin,
        [
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_cert),
            "-days",
            "7",
            "-config",
            str(ca_cnf),
        ],
        cwd=target,
    )
    _run_openssl(
        openssl_bin,
        [
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(srv_key),
            "-out",
            str(srv_csr),
            "-config",
            str(leaf_cnf),
        ],
        cwd=target,
    )
    _run_openssl(
        openssl_bin,
        [
            "x509",
            "-req",
            "-in",
            str(srv_csr),
            "-CA",
            str(ca_cert),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-CAserial",
            str(ca_srl),
            "-out",
            str(srv_cert),
            "-days",
            "7",
            "-extfile",
            str(leaf_cnf),
            "-extensions",
            "v3_req",
        ],
        cwd=target,
    )
    return {"ca_cert": ca_cert, "server_cert": srv_cert, "server_key": srv_key}


def _ws_server_frame(payload: bytes, opcode: int = 0x1, *, fin: bool = True) -> bytes:
    b0 = (0x80 if fin else 0x00) | (opcode & 0x0F)
    n = len(payload)
    if n < 126:
        return struct.pack("!BB", b0, n) + payload
    if n < 65536:
        return struct.pack("!BBH", b0, 126, n) + payload
    return struct.pack("!BBQ", b0, 127, n) + payload


def _build_mock_openapi_spec() -> dict[str, Any]:
    return {
        "openapi": "3.1.0",
        "info": {"title": "Mock UniFi Network Integration API", "version": "11.1.0-mock"},
        "paths": {
            "/v1/info": {
                "get": {
                    "operationId": "getAppInfo",
                    "summary": "Get Network application info",
                    "tags": ["info"],
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/v1/sites": {
                "get": {
                    "operationId": "listSites",
                    "summary": "List local sites",
                    "tags": ["sites"],
                    "parameters": [{"name": "offset", "in": "query"}, {"name": "limit", "in": "query"}],
                    "responses": {"200": {"description": "OK"}},
                }
            },
        },
    }


@dataclass
class MockUniFiLab:
    """In-process loopback HTTPS/WSS mock covering every unifiui API surface."""

    use_tls: bool = True
    http_port: int = 0
    ws_port: int = 0
    tls_dir: str | Path | None = None
    api_key: str = "mock-cloud-key"
    local_api_key: str = "mock-local-key"
    access_token: str = "mock-access-token"
    legacy_user: str = "mock-admin"
    legacy_pass: str = "mock-pass"
    webhook_secret: str = "mock-webhook-secret"
    legacy_session_token: str = "mock-session"
    legacy_csrf_token: str = "mock-csrf-tok"

    base_url: str = field(init=False, default="")
    ws_base_url: str = field(init=False, default="")
    ca_cert: Path | None = field(init=False, default=None)
    redirect_sink_hits: int = field(init=False, default=0)
    request_log: list[tuple[str, str]] = field(init=False, default_factory=list)

    _tmp_dir: tempfile.TemporaryDirectory[str] | None = field(init=False, default=None, repr=False)
    _ssl_ctx: ssl.SSLContext | None = field(init=False, default=None, repr=False)
    _http_srv: http.server.ThreadingHTTPServer | None = field(init=False, default=None, repr=False)
    _http_thread: threading.Thread | None = field(init=False, default=None, repr=False)
    _ws_sock: socket.socket | None = field(init=False, default=None, repr=False)
    _ws_thread: threading.Thread | None = field(init=False, default=None, repr=False)
    _ws_stop: threading.Event = field(init=False, default_factory=threading.Event, repr=False)
    _lock: threading.Lock = field(init=False, default_factory=threading.Lock, repr=False)
    _rate_limited_once: bool = field(init=False, default=False, repr=False)

    def __enter__(self) -> "MockUniFiLab":
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()

    def start(self) -> None:
        if self.use_tls:
            if self.tls_dir is None:
                self._tmp_dir = tempfile.TemporaryDirectory(prefix="unifi-mock-tls-")
                cert_dir = Path(self._tmp_dir.name)
            else:
                cert_dir = Path(self.tls_dir)
            bundle = generate_loopback_tls_bundle(cert_dir)
            self.ca_cert = bundle["ca_cert"]
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(certfile=str(bundle["server_cert"]), keyfile=str(bundle["server_key"]))
            self._ssl_ctx = ctx

        lab = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(
                self,
                status: int,
                payload: Any,
                extra_headers: dict[str, str] | None = None,
            ) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def _read_body(self) -> bytes:
                raw_len = self.headers.get("Content-Length")
                if not raw_len or not raw_len.isdigit():
                    return b""
                return self.rfile.read(min(int(raw_len), 1024 * 1024))

            def _check_api_key(self, expected: str) -> bool:
                return self.headers.get("X-API-Key", "") == expected

            def _check_bearer(self, expected: str) -> bool:
                return self.headers.get("Authorization", "") == f"Bearer {expected}"

            def _dispatch(self, method: str) -> None:
                parsed = urllib.parse.urlparse(self.path)
                path = parsed.path
                query = urllib.parse.parse_qs(parsed.query)
                with lab._lock:
                    lab.request_log.append((method, self.path))

                # Redirect sink (must remain 0 when redirect blocking works)
                if path == "/v1/redirect-sink":
                    with lab._lock:
                        lab.redirect_sink_hits += 1
                    self._send_json(200, {"leaked": True})
                    return

                # Public OpenAPI endpoints (no auth required)
                if method == "GET" and path == "/status":
                    self._send_json(
                        200,
                        {"meta": {"rc": "ok", "up": True, "server_version": "10.6.109-mock"}},
                    )
                    return
                if method == "GET" and path == "/api/ping":
                    self._send_json(200, {"status": "ok"})
                    return
                if method == "GET" and path == "/openapi/network.json":
                    self._send_json(200, _build_mock_openapi_spec())
                    return
                if method == "GET" and path == "/openapi/redirect-evil":
                    self.send_response(302)
                    self.send_header("Location", "https://evil.example/openapi.json")
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return

                # Legacy login endpoint
                if method == "POST" and path == "/api/auth/login":
                    raw = self._read_body()
                    try:
                        creds = json.loads(raw.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        self._send_json(400, {"message": "Invalid JSON"})
                        return
                    if (
                        isinstance(creds, dict)
                        and creds.get("username") == lab.legacy_user
                        and creds.get("password") == lab.legacy_pass
                    ):
                        self._send_json(
                            200,
                            {"unique_id": "mock-admin-id", "username": lab.legacy_user},
                            extra_headers={
                                "Set-Cookie": f"TOKEN={lab.legacy_session_token}; HttpOnly; Path=/",
                                "X-CSRF-Token": lab.legacy_csrf_token,
                            },
                        )
                    else:
                        self._send_json(401, {"message": "Unauthorized"})
                    return

                # Legacy controller site API (cookie + X-CSRF-Token) — UniFi OS (/proxy/network/api/s/) or standalone (/api/s/)
                if (path.startswith("/proxy/network/api/s/") or path.startswith("/api/s/")) and method == "GET":
                    cookies = http.cookies.SimpleCookie()
                    cookies.load(self.headers.get("Cookie", ""))
                    tok = cookies.get("TOKEN")
                    csrf = self.headers.get("X-CSRF-Token", "")
                    if not tok or tok.value != lab.legacy_session_token or csrf != lab.legacy_csrf_token:
                        self._send_json(401, {"meta": {"rc": "error", "msg": "api.err.LoginRequired"}})
                        return
                    self._send_json(
                        200,
                        {
                            "meta": {"rc": "ok"},
                            "data": [{"mac": "00:11:22:33:44:55", "model": "U6-Pro", "state": 1}],
                        },
                    )
                    return

                # Access Developer API (Bearer token)
                if path == "/api/v1/developer" or path.startswith("/api/v1/developer/"):
                    if not self._check_bearer(lab.access_token):
                        self._send_json(401, {"code": "UNAUTHORIZED", "message": "Invalid Bearer token."})
                        return
                    if path == "/api/v1/developer":
                        self._send_json(200, {"data": {"app": "access", "version": "mock-3.0"}})
                        return
                    if path == "/api/v1/developer/doors":
                        self._send_json(
                            200,
                            {"data": [{"id": "door-front", "name": "Front Door", "lock_state": "locked"}]},
                        )
                        return
                    self._send_json(404, {"code": "NOT_FOUND", "message": f"Unknown Access route: {path}"})
                    return

                # Local Integration API (/proxy/{app}/integration/v1/*)
                if path.startswith("/proxy/") and "/integration/v1/" in path:
                    if not self._check_api_key(lab.local_api_key):
                        self._send_json(401, {"code": "UNAUTHORIZED", "message": "Invalid local API key."})
                        return
                    app = path.split("/")[2]
                    sub = path.split("/integration/v1/", 1)[1]
                    self._send_integration_response(app, sub, source="local_integration")
                    return

                # Site Manager & Cloud Connector (/v1/* or /ea/*)
                if path.startswith("/v1/") or path.startswith("/ea/"):
                    if not self._check_api_key(lab.api_key):
                        self._send_json(401, {"code": "UNAUTHORIZED", "message": "Invalid cloud API key."})
                        return
                    sub_v1 = path.split("/", 2)[2] if path.count("/") >= 2 else ""

                    # Cloud Connector proxy
                    if sub_v1.startswith("connector/consoles/") and "/integration/v1/" in sub_v1:
                        rest = sub_v1[len("connector/consoles/") :]
                        console_id, tail = rest.split("/proxy/", 1)
                        app, sub = tail.split("/integration/v1/", 1)
                        self._send_integration_response(
                            app, sub, source="cloud_connector", console_id=console_id
                        )
                        return

                    if method == "GET" and sub_v1 == "whoami":
                        self._send_json(
                            200,
                            {
                                "data": {
                                    "userId": "mock-viewer-1",
                                    "role": "viewer",
                                    "org": "MockLab",
                                }
                            },
                        )
                        return

                    if method == "GET" and sub_v1 == "hosts":
                        if query.get("nextToken") == ["page-2"]:
                            self._send_json(
                                200,
                                {
                                    "data": [
                                        {
                                            "id": "host-ck-2",
                                            "type": "console",
                                            "reportedState": {
                                                "name": "Lab-CK",
                                                "state": "connected",
                                                "version": "4.1.0",
                                                "hardware": {"shortname": "UCK-G2"},
                                            },
                                        }
                                    ]
                                },
                            )
                        else:
                            self._send_json(
                                200,
                                {
                                    "data": [
                                        {
                                            "id": "host-udm-1",
                                            "type": "console",
                                            "reportedState": {
                                                "name": "HQ-UDM",
                                                "state": "connected",
                                                "version": "5.0.3",
                                                "hardware": {"shortname": "UDM-Pro-Max"},
                                            },
                                        }
                                    ],
                                    "nextToken": "page-2",
                                },
                            )
                        return

                    if method == "GET" and sub_v1.startswith("hosts/"):
                        hid = sub_v1.split("/", 1)[1]
                        self._send_json(
                            200,
                            {
                                "data": {
                                    "id": hid,
                                    "type": "console",
                                    "reportedState": {"name": "HQ-UDM", "state": "connected", "version": "5.0.3"},
                                }
                            },
                        )
                        return

                    if method == "GET" and sub_v1 == "sites":
                        if query.get("nextToken") == ["page-2"]:
                            self._send_json(
                                200,
                                {
                                    "data": [
                                        {"siteId": "s-branch", "hostId": "host-ck-2", "meta": {"desc": "Branch"}}
                                    ]
                                },
                            )
                        else:
                            self._send_json(
                                200,
                                {
                                    "data": [
                                        {"siteId": "s-hq", "hostId": "host-udm-1", "meta": {"desc": "HQ"}}
                                    ],
                                    "nextToken": "page-2",
                                },
                            )
                        return

                    if method == "DELETE" and sub_v1.startswith("sites/"):
                        sid = sub_v1.split("/", 1)[1]
                        self._send_json(200, {"deleted": True, "siteId": sid})
                        return

                    if method == "GET" and sub_v1 == "devices":
                        want_hosts = set(query.get("hostIds[]", []))
                        all_groups = [
                            {
                                "hostId": "host-udm-1",
                                "devices": [
                                    {"id": "d-ap-1", "name": "AP-HQ", "status": "online"},
                                    {"id": "d-sw-1", "name": "SW-HQ", "status": "online"},
                                ],
                            },
                            {
                                "hostId": "host-ck-2",
                                "devices": [{"id": "d-ap-2", "name": "AP-Branch", "status": "online"}],
                            },
                        ]
                        filtered = (
                            [g for g in all_groups if g["hostId"] in want_hosts]
                            if want_hosts
                            else all_groups
                        )
                        self._send_json(200, {"data": filtered})
                        return

                    if (
                        (method == "GET" and sub_v1 in ("isp-metrics/5m", "isp-metrics/1h"))
                        or (method == "POST" and sub_v1 in ("isp-metrics/5m/query", "isp-metrics/1h/query"))
                    ):
                        if method == "POST":
                            self._read_body()
                        self._send_json(
                            200,
                            {
                                "data": [
                                    {
                                        "siteId": "s-hq",
                                        "metricType": "1h" if "1h" in sub_v1 else "5m",
                                        "periods": [
                                            {
                                                "data": {
                                                    "wan": {
                                                        "avgLatency": 12.5,
                                                        "packetLoss": 0.0,
                                                        "uptime": 100.0,
                                                    }
                                                }
                                            }
                                        ],
                                    }
                                ]
                            },
                        )
                        return

                    if method == "GET" and sub_v1 == "sd-wan-configs":
                        self._send_json(
                            200,
                            {"data": [{"id": "sdwan-1", "name": "HQ-Branch-Mesh", "status": "healthy"}]},
                        )
                        return

                    if method == "GET" and sub_v1.startswith("sd-wan-configs/") and sub_v1.endswith("/status"):
                        cid = sub_v1.split("/")[1]
                        self._send_json(200, {"data": {"id": cid, "status": "healthy"}})
                        return

                    if method == "GET" and sub_v1 == "mobility/devices":
                        self._send_json(
                            200,
                            {"data": [{"id": "mob-1", "name": "UMR-Van-1", "status": "online"}]},
                        )
                        return

                    if method == "GET" and sub_v1 == "rate-limit-once":
                        with lab._lock:
                            first = not lab._rate_limited_once
                            lab._rate_limited_once = True
                        if first:
                            self._send_json(
                                429,
                                {"code": "RATE_LIMIT", "message": "Slow down", "traceId": "mock-tr-1"},
                                extra_headers={"Retry-After": "0"},
                            )
                        else:
                            self._send_json(200, {"recovered": True})
                        return

                    if method == "GET" and sub_v1 == "redirect-trap":
                        self.send_response(302)
                        self.send_header("Location", f"{lab.base_url}/v1/redirect-sink")
                        self.send_header("Content-Length", "0")
                        self.send_header("Connection", "close")
                        self.end_headers()
                        return

                self._send_json(404, {"code": "NOT_FOUND", "message": f"Mock route not found: {method} {path}"})

            def _send_integration_response(
                self,
                app: str,
                sub: str,
                *,
                source: str,
                console_id: str | None = None,
            ) -> None:
                if app == "network" and sub == "info":
                    self._send_json(200, {"applicationVersion": "11.1.0-mock", "source": source, "consoleId": console_id})
                    return
                if app == "network" and sub == "sites":
                    self._send_json(200, {"data": [{"id": "site-1", "name": "Default", "source": source}]})
                    return
                if app == "protect" and sub == "meta/info":
                    self._send_json(200, {"applicationVersion": "6.0.0-mock", "source": source})
                    return
                if app == "protect" and sub == "cameras":
                    self._send_json(200, {"data": [{"id": "cam-1", "name": "Lobby", "state": "CONNECTED"}]})
                    return
                if app == "innerspace" and sub == "floor_plans":
                    self._send_json(200, {"data": [{"id": "fp-1", "name": "Ground Floor", "source": source}]})
                    return
                self._send_json(404, {"code": "NOT_FOUND", "message": f"Unknown {app} integration subpath: {sub}"})

            def do_GET(self) -> None:  # noqa: N802
                self._dispatch("GET")

            def do_POST(self) -> None:  # noqa: N802
                self._dispatch("POST")

            def do_DELETE(self) -> None:  # noqa: N802
                self._dispatch("DELETE")

        ssl_ctx = self._ssl_ctx

        class _PerConnTLSHTTPServer(http.server.ThreadingHTTPServer):
            def process_request_thread(self, request: Any, client_address: Any) -> None:
                if ssl_ctx is not None:
                    try:
                        orig_timeout = request.gettimeout()
                        request.settimeout(5.0)
                        request = ssl_ctx.wrap_socket(request, server_side=True)
                        request.settimeout(orig_timeout)
                    except (OSError, ssl.SSLError):
                        self.shutdown_request(request)
                        return
                super().process_request_thread(request, client_address)

        srv = _PerConnTLSHTTPServer(("127.0.0.1", self.http_port), Handler)
        self._http_srv = srv
        actual_http_port = srv.server_address[1]
        scheme = "https" if self.use_tls else "http"
        self.base_url = f"{scheme}://127.0.0.1:{actual_http_port}"

        self._http_thread = threading.Thread(target=srv.serve_forever, daemon=True)
        self._http_thread.start()

        # Separate real-TLS WebSocket server for Protect /subscribe/events
        ws_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ws_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ws_sock.bind(("127.0.0.1", self.ws_port))
        ws_sock.listen(8)
        ws_sock.settimeout(0.25)
        self._ws_sock = ws_sock
        actual_ws_port = ws_sock.getsockname()[1]
        self.ws_base_url = f"{scheme}://127.0.0.1:{actual_ws_port}"

        self._ws_stop.clear()
        self._ws_thread = threading.Thread(target=self._serve_ws_loop, daemon=True)
        self._ws_thread.start()

    def _serve_ws_loop(self) -> None:
        assert self._ws_sock is not None
        while not self._ws_stop.is_set():
            try:
                raw_conn, _ = self._ws_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            t = threading.Thread(target=self._handle_ws_client, args=(raw_conn,), daemon=True)
            t.start()

    def _handle_ws_client(self, raw_conn: socket.socket) -> None:
        try:
            raw_conn.settimeout(3.0)
            if self._ssl_ctx is not None:
                conn: socket.socket | ssl.SSLSocket = self._ssl_ctx.wrap_socket(raw_conn, server_side=True)
            else:
                conn = raw_conn
            with conn:
                buf = b""
                while b"\r\n\r\n" not in buf:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    buf += chunk
                    if len(buf) > 16384:
                        return
                lines = buf.split(b"\r\n\r\n", 1)[0].decode("iso-8859-1").split("\r\n")
                req_parts = lines[0].split()
                if len(req_parts) < 2 or req_parts[1] != "/proxy/protect/integration/v1/subscribe/events":
                    conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                    return
                hdrs: dict[str, str] = {}
                for line in lines[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()
                if hdrs.get("x-api-key") != self.local_api_key:
                    conn.sendall(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                    return
                sec_key = hdrs.get("sec-websocket-key", "")
                if not sec_key:
                    conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                    return
                accept = compute_ws_accept(sec_key)
                resp = (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii")
                conn.sendall(resp)
                # Send Ping, fragmented binary (must be ignored), 2 JSON events, and Close
                conn.sendall(_ws_server_frame(b"ping", opcode=0x9, fin=True))
                conn.sendall(_ws_server_frame(b"\xff\xfe", opcode=0x2, fin=False))
                conn.sendall(_ws_server_frame(b"\xfd", opcode=0x0, fin=True))
                ev1 = json.dumps({"type": "motion", "cameraId": "cam-1", "timestamp": 1700000001})
                ev2 = json.dumps({"type": "smartDetectZone", "cameraId": "cam-1", "timestamp": 1700000002})
                conn.sendall(_ws_server_frame(ev1.encode("utf-8"), opcode=0x1, fin=True))
                conn.sendall(_ws_server_frame(ev2.encode("utf-8"), opcode=0x1, fin=True))
                conn.sendall(_ws_server_frame(b"\x03\xe8", opcode=0x8, fin=True))
                # Drain client Pong/echoed Close cleanly to avoid Windows loopback RST (10054)
                try:
                    if isinstance(conn, ssl.SSLSocket):
                        conn.settimeout(0.5)
                    else:
                        conn.shutdown(socket.SHUT_WR)
                        conn.settimeout(0.5)
                    while conn.recv(1024):
                        pass
                except OSError:
                    pass
        except OSError:
            pass

    def make_signed_webhook_sample(self, *, now: int = 1_700_000_000) -> tuple[bytes, dict[str, str], int]:
        """Return (raw_body, signatures_dict, timestamp) using the mock webhook secret."""
        raw = json.dumps({"event": "access.door.unlock", "door": "door-front"}, separators=(",", ":")).encode("utf-8")
        v1 = hmac.new(self.webhook_secret.encode("utf-8"), f"{now}.".encode("ascii") + raw, hashlib.sha256).hexdigest()
        plain = hmac.new(self.webhook_secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
        return raw, {"t_v1": f"t={now},v1={v1}", "sha256": f"sha256={plain}", "raw_hex": plain}, now

    def public_connection_info(self) -> dict[str, Any]:
        """Return non-sensitive connection metadata safe for CLI stdout logging."""
        ca = str(self.ca_cert) if self.ca_cert else ""
        return {
            "base_url": self.base_url,
            "ws_base_url": self.ws_base_url,
            "ca_bundle": ca,
            "tls": self.use_tls,
            "env": {
                "UNIFI_API_BASE_URL": self.base_url,
                "UNIFI_ALLOW_CUSTOM_CLOUD_HOST": "1",
                "UNIFI_CONSOLE_ID": "host-udm-1",
                "UNIFI_CONSOLE_URL": self.base_url,
                "UNIFI_CA_BUNDLE": ca,
                "UNIFI_ACCESS_URL": self.base_url,
                "UNIFI_LEGACY_USER": self.legacy_user,
            },
        }

    def connection_info(self) -> dict[str, Any]:
        """Return connection metadata and synthetic env var exports for local testing."""
        ca = str(self.ca_cert) if self.ca_cert else ""
        return {
            "base_url": self.base_url,
            "ws_base_url": self.ws_base_url,
            "ca_bundle": ca,
            "tls": self.use_tls,
            "env": {
                "UNIFI_API_BASE_URL": self.base_url,
                "UNIFI_ALLOW_CUSTOM_CLOUD_HOST": "1",
                "UNIFI_API_KEY": self.api_key,
                "UNIFI_CONSOLE_ID": "host-udm-1",
                "UNIFI_CONSOLE_URL": self.base_url,
                "UNIFI_LOCAL_API_KEY": self.local_api_key,
                "UNIFI_CA_BUNDLE": ca,
                "UNIFI_ACCESS_URL": self.base_url,
                "UNIFI_ACCESS_TOKEN": self.access_token,
                "UNIFI_LEGACY_USER": self.legacy_user,
                "UNIFI_LEGACY_PASS": self.legacy_pass,
                "UNIFI_ACCESS_WEBHOOK_SECRET": self.webhook_secret,
            },
        }

    def stop(self) -> None:
        self._ws_stop.set()
        if self._ws_sock is not None:
            try:
                self._ws_sock.close()
            except OSError:
                pass
            self._ws_sock = None
        if self._ws_thread is not None:
            self._ws_thread.join(timeout=2.0)
            self._ws_thread = None
        if self._http_srv is not None:
            self._http_srv.shutdown()
            self._http_srv.server_close()
            self._http_srv = None
        if self._http_thread is not None:
            self._http_thread.join(timeout=2.0)
            self._http_thread = None
        if self._tmp_dir is not None:
            self._tmp_dir.cleanup()
            self._tmp_dir = None
