"""Minimal zero-dependency RFC 6455 WebSocket listener for UniFi Protect events.

Connects locally over TLS (wss://) to:
  /proxy/protect/integration/v1/subscribe/events

Cloud Connector is HTTP request/response only; WebSocket streaming requires
direct LAN or VPN connectivity to the UniFi Protect console.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import time
from typing import Iterator
import urllib.parse

from .client import InvalidTargetError, UniFiError, redact_secret

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_FRAME_BYTES = 16 * 1024 * 1024


def build_protect_ws_url(console_url: str, *, subpath: str = "/proxy/protect/integration/v1/subscribe/events") -> str:
    """Convert an https:// console URL to a validated wss:// Protect event URL."""
    cleaned = console_url.strip().rstrip("/")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("https", "wss"):
        raise InvalidTargetError("Refusing non-TLS scheme; console URL must use https:// or wss://.")
    if not parsed.hostname:
        raise InvalidTargetError("Console URL is missing a hostname.")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise InvalidTargetError("Console URL must not contain credentials, query strings, or fragments.")
    norm_sub = subpath if subpath.startswith("/") else f"/{subpath}"
    netloc = parsed.netloc
    return f"wss://{netloc}{norm_sub}"


def compute_ws_accept(sec_key: str) -> str:
    """Compute RFC 6455 Sec-WebSocket-Accept header value."""
    digest = hashlib.sha1((sec_key + _WS_GUID).encode("ascii")).digest()  # noqa: S324 - mandated by RFC 6455
    return base64.b64encode(digest).decode("ascii")


def encode_client_frame(payload: bytes, opcode: int = 0x1, *, mask_key: bytes | None = None) -> bytes:
    """Encode a masked RFC 6455 client frame."""
    key = mask_key if mask_key is not None else os.urandom(4)
    if len(key) != 4:
        raise ValueError("WebSocket mask key must be 4 bytes.")
    first = 0x80 | (opcode & 0x0F)
    length = len(payload)
    if length < 126:
        header = struct.pack("!BB", first, 0x80 | length)
    elif length < 65536:
        header = struct.pack("!BBH", first, 0x80 | 126, length)
    else:
        header = struct.pack("!BBQ", first, 0x80 | 127, length)
    masked = bytes(b ^ key[i % 4] for i, b in enumerate(payload))
    return header + key + masked


def _read_exact(sock: socket.socket | ssl.SSLSocket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("WebSocket connection closed unexpectedly.")
        buf.extend(chunk)
    return bytes(buf)


def decode_frame_from_stream(read_fn) -> tuple[bool, int, bytes]:
    """Read one RFC 6455 frame using read_fn(n) -> bytes."""
    b0, b1 = read_fn(2)
    fin = bool(b0 & 0x80)
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    length = b1 & 0x7F
    if length == 126:
        (length,) = struct.unpack("!H", read_fn(2))
    elif length == 127:
        (length,) = struct.unpack("!Q", read_fn(8))
    if length > MAX_FRAME_BYTES:
        raise UniFiError(f"WebSocket frame exceeded safety cap ({MAX_FRAME_BYTES} bytes).")
    mask_key = read_fn(4) if masked else b""
    data = read_fn(length) if length else b""
    if masked:
        data = bytes(b ^ mask_key[i % 4] for i, b in enumerate(data))
    return fin, opcode, data


def iter_events_from_fixture(path: str | Path, *, max_events: int | None = None) -> Iterator[dict[str, object]]:
    """Yield events from a JSON array or NDJSON fixture file for offline testing."""
    raw = Path(path).read_text(encoding="utf-8").strip()
    if not raw:
        return
    count = 0
    if raw.startswith("["):
        items = json.loads(raw)
        if not isinstance(items, list):
            raise UniFiError("Fixture JSON array expected.")
        for item in items:
            yield item if isinstance(item, dict) else {"raw": item}
            count += 1
            if max_events is not None and count >= max_events:
                return
    else:
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            item = json.loads(line)
            yield item if isinstance(item, dict) else {"raw": item}
            count += 1
            if max_events is not None and count >= max_events:
                return


def stream_protect_events(
    console_url: str,
    api_key: str,
    *,
    ca_bundle: str | None = None,
    insecure: bool = False,
    max_events: int | None = None,
    duration_seconds: float | None = None,
    timeout_seconds: float = 30.0,
) -> Iterator[str]:
    """Stream text event frames from UniFi Protect WS /subscribe/events."""
    if not api_key.strip():
        raise UniFiError("UNIFI_LOCAL_API_KEY is required for Protect WebSocket streaming.")
    ws_url = build_protect_ws_url(console_url)
    parsed = urllib.parse.urlparse(ws_url)
    host = (parsed.hostname or "").lower()
    if insecure and (host == "api.ui.com" or host.endswith(".ui.com")):
        raise InvalidTargetError("Refusing insecure=True for Ubiquiti cloud hosts.")
    port = parsed.port or 443
    path = parsed.path or "/"

    if insecure:
        ctx = ssl._create_unverified_context()  # noqa: SLF001 - explicit LAN opt-in only
    elif ca_bundle:
        ctx = ssl.create_default_context(cafile=ca_bundle)
    else:
        ctx = ssl.create_default_context()

    sec_key = base64.b64encode(os.urandom(16)).decode("ascii")
    expected_accept = compute_ws_accept(sec_key)
    handshake = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {parsed.netloc}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {sec_key}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        f"X-API-Key: {api_key.strip()}\r\n"
        "\r\n"
    ).encode("utf-8")

    secrets = (api_key.strip(),)
    deadline = (time.monotonic() + duration_seconds) if duration_seconds else None
    count = 0

    raw_sock = socket.create_connection((parsed.hostname, port), timeout=timeout_seconds)
    try:
        with ctx.wrap_socket(raw_sock, server_hostname=parsed.hostname) as sock:
            sock.settimeout(timeout_seconds)
            sock.sendall(handshake)

            # Read HTTP 101 response headers
            resp_buf = bytearray()
            while b"\r\n\r\n" not in resp_buf:
                chunk = sock.recv(4096)
                if not chunk:
                    raise UniFiError("WebSocket handshake closed before response headers.")
                resp_buf.extend(chunk)
                if len(resp_buf) > 65536:
                    raise UniFiError("WebSocket handshake headers exceeded 64 KB.")

            header_bytes = bytes(resp_buf).split(b"\r\n\r\n", 1)[0]
            header_lines = header_bytes.decode("iso-8859-1").split("\r\n")
            status_line = header_lines[0] if header_lines else ""
            if " 101 " not in status_line:
                raise UniFiError(redact_secret(f"WebSocket upgrade rejected: {status_line}", secrets))

            headers: dict[str, str] = {}
            for line in header_lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            if headers.get("sec-websocket-accept") != expected_accept:
                raise UniFiError("Invalid Sec-WebSocket-Accept header during handshake.")

            leftover = bytes(resp_buf).split(b"\r\n\r\n", 1)[1]
            leftover_pos = [0]

            def _read(n: int) -> bytes:
                out = bytearray()
                if leftover_pos[0] < len(leftover):
                    take = min(n, len(leftover) - leftover_pos[0])
                    out.extend(leftover[leftover_pos[0] : leftover_pos[0] + take])
                    leftover_pos[0] += take
                if len(out) < n:
                    out.extend(_read_exact(sock, n - len(out)))
                return bytes(out)

            frag_buf = bytearray()
            while True:
                if deadline is not None and time.monotonic() >= deadline:
                    sock.sendall(encode_client_frame(b"", opcode=0x8))
                    return
                try:
                    fin, opcode, payload = decode_frame_from_stream(_read)
                except EOFError:
                    return
                except socket.timeout:
                    if deadline is not None and time.monotonic() >= deadline:
                        return
                    continue

                if opcode == 0x8:  # Close
                    return
                if opcode == 0x9:  # Ping -> Pong
                    sock.sendall(encode_client_frame(payload[:125], opcode=0xA))
                    continue
                if opcode == 0xA:  # Pong
                    continue
                if opcode in (0x1, 0x0):  # Text or continuation
                    frag_buf.extend(payload)
                    if len(frag_buf) > MAX_FRAME_BYTES:
                        raise UniFiError("Fragmented WebSocket message exceeded safety cap.")
                    if fin:
                        text = bytes(frag_buf).decode("utf-8", errors="replace")
                        frag_buf.clear()
                        yield redact_secret(text, secrets)
                        count += 1
                        if max_events is not None and count >= max_events:
                            sock.sendall(encode_client_frame(b"", opcode=0x8))
                            return
    except OSError as exc:
        raise UniFiError(redact_secret(f"Protect WebSocket error: {exc}", secrets)) from exc
    finally:
        try:
            raw_sock.close()
        except OSError:
            pass
