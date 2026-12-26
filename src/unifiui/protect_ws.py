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
import math
import os
from pathlib import Path
import socket
import ssl
import struct
import time
from typing import Iterator
import urllib.parse

from .client import (
    InvalidTargetError,
    UniFiError,
    is_allowed_insecure_local_host,
    is_ubiquiti_cloud_host,
    redact_secret,
    validate_api_path,
)

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_FRAME_BYTES = 16 * 1024 * 1024
MAX_NON_EVENT_FRAMES = 1024
_FORBIDDEN_CLOSE_CODES = frozenset({1004, 1005, 1006, 1015})


class WebSocketError(UniFiError):
    """Raised on WebSocket framing, EOF, protocol violation, or idle timeout."""


def _reject_control_chars(value: str, label: str) -> None:
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise InvalidTargetError(f"{label} contains disallowed control characters.")


def build_protect_ws_url(
    console_url: str,
    *,
    subpath: str = "/proxy/protect/integration/v1/subscribe/events",
) -> str:
    """Convert an https:// console URL to a validated wss:// Protect event URL."""
    if not isinstance(console_url, str):
        raise InvalidTargetError("Console URL must be a string.")
    _reject_control_chars(console_url, "Console URL")
    cleaned = console_url.strip().rstrip("/")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("https", "wss"):
        raise InvalidTargetError("Refusing non-TLS scheme; console URL must use https:// or wss://.")
    if not parsed.hostname:
        raise InvalidTargetError("Console URL is missing a hostname.")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise InvalidTargetError(f"Invalid port in console URL: {exc}") from exc
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise InvalidTargetError("Console URL must not contain credentials, query strings, or fragments.")
    if parsed.path not in ("", "/"):
        raise InvalidTargetError(
            f"Console URL must not include a path component ('{parsed.path}'); pass the base console URL."
        )
    if not isinstance(subpath, str):
        raise InvalidTargetError("WebSocket subpath must be a string.")
    _reject_control_chars(subpath, "WebSocket subpath")
    if any(ch.isspace() for ch in subpath):
        raise InvalidTargetError("WebSocket subpath must not contain whitespace.")
    norm_sub = validate_api_path(subpath)
    return f"wss://{parsed.netloc}{norm_sub}"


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


def _read_exact(read_fn, n: int) -> bytes:
    """Read exactly n bytes via read_fn, raising WebSocketError on short read / EOF."""
    if n == 0:
        return b""
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = read_fn(remaining)
        if not chunk:
            raise WebSocketError(
                f"Unexpected EOF while reading WebSocket frame (expected {n} bytes, got {n - remaining})."
            )
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def decode_frame_from_stream(read_fn, *, allow_masked: bool = True) -> tuple[bool, int, bytes]:
    """Read one RFC 6455 frame using read_fn(n) -> bytes."""
    hdr = _read_exact(read_fn, 2)
    b0, b1 = hdr[0], hdr[1]
    if b0 & 0x70:
        raise WebSocketError("Invalid RFC 6455 frame: non-zero RSV bits without negotiated extension.")
    fin = bool(b0 & 0x80)
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    if masked and not allow_masked:
        raise WebSocketError("Invalid RFC 6455 server frame: must not be masked.")
    length = b1 & 0x7F
    if length == 126:
        (length,) = struct.unpack("!H", _read_exact(read_fn, 2))
    elif length == 127:
        (length,) = struct.unpack("!Q", _read_exact(read_fn, 8))
    if opcode >= 0x8 and (not fin or length > 125):
        raise WebSocketError("Invalid RFC 6455 control frame (must be unfragmented and <= 125 bytes).")
    if length > MAX_FRAME_BYTES:
        raise WebSocketError(f"WebSocket frame exceeded safety cap ({MAX_FRAME_BYTES} bytes).")
    mask_key = _read_exact(read_fn, 4) if masked else b""
    data = _read_exact(read_fn, length) if length else b""
    if masked:
        data = bytes(b ^ mask_key[i % 4] for i, b in enumerate(data))
    return fin, opcode, data


def _try_parse_frame(buf: bytearray, *, allow_masked: bool = False) -> tuple[bool, int, bytes] | None:
    """Attempt to parse one complete RFC 6455 frame from buf without consuming partial bytes."""
    available = len(buf)
    if available < 2:
        return None
    b0, b1 = buf[0], buf[1]
    if b0 & 0x70:
        raise WebSocketError("Invalid RFC 6455 frame: non-zero RSV bits without negotiated extension.")
    fin = bool(b0 & 0x80)
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    if masked and not allow_masked:
        raise WebSocketError("Invalid RFC 6455 server frame: must not be masked.")
    length = b1 & 0x7F
    offset = 2
    if length == 126:
        if available < 4:
            return None
        (length,) = struct.unpack_from("!H", buf, 2)
        offset = 4
    elif length == 127:
        if available < 10:
            return None
        (length,) = struct.unpack_from("!Q", buf, 2)
        offset = 10
    if opcode >= 0x8 and (not fin or length > 125):
        raise WebSocketError("Invalid RFC 6455 control frame (must be unfragmented and <= 125 bytes).")
    if length > MAX_FRAME_BYTES:
        raise WebSocketError(f"WebSocket frame exceeded safety cap ({MAX_FRAME_BYTES} bytes).")
    mask_len = 4 if masked else 0
    total = offset + mask_len + length
    if available < total:
        return None
    mask_key = bytes(buf[offset : offset + mask_len]) if masked else b""
    data_start = offset + mask_len
    data = bytes(buf[data_start : data_start + length])
    del buf[:total]
    if masked:
        data = bytes(b ^ mask_key[i % 4] for i, b in enumerate(data))
    return fin, opcode, data


def iter_events_from_fixture(path: str | Path, *, max_events: int | None = None) -> Iterator[dict[str, object]]:
    """Yield events from a JSON array or NDJSON fixture file for offline testing."""
    if max_events is not None and max_events <= 0:
        return
    try:
        raw = Path(path).read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise UniFiError(f"Failed reading fixture '{path}': {exc}") from exc
    if not raw:
        return
    count = 0
    try:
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
    except json.JSONDecodeError as exc:
        raise UniFiError(f"Invalid JSON in fixture '{path}': {exc.msg}") from exc


def _remaining_timeout(timeout_seconds: float, deadline: float | None) -> float:
    if deadline is None:
        return max(0.05, timeout_seconds)
    return min(max(0.05, timeout_seconds), max(0.05, deadline - time.monotonic()))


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
    if not isinstance(api_key, str):
        raise InvalidTargetError("UNIFI_LOCAL_API_KEY must be a string.")
    _reject_control_chars(api_key, "API key")
    cleaned_key = api_key.strip()
    if not cleaned_key:
        raise UniFiError("UNIFI_LOCAL_API_KEY is required for Protect WebSocket streaming.")

    ws_url = build_protect_ws_url(console_url)
    parsed = urllib.parse.urlparse(ws_url)
    if insecure:
        if is_ubiquiti_cloud_host(ws_url):
            raise InvalidTargetError("Refusing insecure=True for Ubiquiti cloud hosts (*.ui.com / ui.com).")
        if not is_allowed_insecure_local_host(ws_url):
            raise InvalidTargetError(
                f"Refusing insecure=True for non-local host in '{ws_url}'. "
                "Only loopback, private/link-local IPs, single-label, or .local/.lan/.home.arpa/.internal hosts are allowed."
            )
    port = parsed.port or 443
    path = parsed.path or "/"

    if duration_seconds is not None:
        if isinstance(duration_seconds, bool) or not isinstance(duration_seconds, (int, float)) or not math.isfinite(duration_seconds):
            raise ValueError("duration_seconds must be a finite number or None.")
        if duration_seconds <= 0:
            return
    if max_events is not None:
        if isinstance(max_events, bool) or not isinstance(max_events, int):
            raise ValueError("max_events must be an int or None.")
        if max_events <= 0:
            return

    if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be a positive finite number.")

    try:
        if insecure:
            ctx = ssl._create_unverified_context()  # noqa: SLF001 - explicit LAN opt-in only
        elif ca_bundle:
            ctx = ssl.create_default_context(cafile=ca_bundle)
        else:
            ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    except (OSError, ssl.SSLError, ValueError) as exc:
        raise UniFiError(f"Failed to load TLS configuration: {exc}") from exc

    sec_key = base64.b64encode(os.urandom(16)).decode("ascii")
    expected_accept = compute_ws_accept(sec_key)
    handshake = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {parsed.netloc}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {sec_key}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        f"X-API-Key: {cleaned_key}\r\n"
        "\r\n"
    ).encode("utf-8")

    secrets = (cleaned_key,)
    deadline = (time.monotonic() + float(duration_seconds)) if duration_seconds is not None else None
    count = 0

    try:
        connect_timeout = _remaining_timeout(float(timeout_seconds), deadline)
        raw_sock = socket.create_connection((parsed.hostname, port), timeout=connect_timeout)
    except OSError as exc:
        raise UniFiError(redact_secret(f"Protect WebSocket error: {exc}", secrets)) from exc

    try:
        with ctx.wrap_socket(raw_sock, server_hostname=parsed.hostname) as sock:
            sock.settimeout(_remaining_timeout(float(timeout_seconds), deadline))
            sock.sendall(handshake)

            # Read HTTP 101 response headers
            resp_buf = bytearray()
            while b"\r\n\r\n" not in resp_buf:
                if deadline is not None and time.monotonic() >= deadline:
                    return
                sock.settimeout(_remaining_timeout(float(timeout_seconds), deadline))
                try:
                    chunk = sock.recv(4096)
                except socket.timeout:
                    if deadline is not None and time.monotonic() >= deadline:
                        return
                    raise
                if not chunk:
                    raise WebSocketError("WebSocket handshake closed before response headers.")
                resp_buf.extend(chunk)
                if len(resp_buf) > 65536:
                    raise WebSocketError("WebSocket handshake headers exceeded 64 KB.")

            header_bytes, leftover = bytes(resp_buf).split(b"\r\n\r\n", 1)
            header_lines = header_bytes.decode("iso-8859-1").split("\r\n")
            status_line = header_lines[0] if header_lines else ""
            status_parts = status_line.split(None, 2)
            if (
                len(status_parts) < 2
                or not status_parts[0].upper().startswith("HTTP/1.1")
                or status_parts[1] != "101"
            ):
                raise WebSocketError(redact_secret(f"WebSocket upgrade rejected: {status_line}", secrets))

            headers_multi: dict[str, list[str]] = {}
            for line in header_lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers_multi.setdefault(k.strip().lower(), []).append(v.strip())

            upgrades = [v.lower() for v in headers_multi.get("upgrade", [])]
            if upgrades != ["websocket"]:
                raise WebSocketError("WebSocket handshake missing required 'Upgrade: websocket' header.")
            conn_tokens = {
                tok.strip().lower()
                for val in headers_multi.get("connection", [])
                for tok in val.split(",")
            }
            if "upgrade" not in conn_tokens:
                raise WebSocketError("WebSocket handshake missing required 'Connection: Upgrade' header.")
            accepts = headers_multi.get("sec-websocket-accept", [])
            if len(accepts) != 1 or accepts[0] != expected_accept:
                raise WebSocketError("Invalid or duplicate Sec-WebSocket-Accept header during handshake.")
            extensions = [v for v in headers_multi.get("sec-websocket-extensions", []) if v]
            if extensions:
                raise WebSocketError("Unexpected Sec-WebSocket-Extensions negotiated during handshake.")

            recv_buf = bytearray(leftover)
            frag_buf = bytearray()
            frag_opcode: int | None = None
            frag_binary_bytes = 0
            non_event_frames = 0
            awaiting_pong = False

            while True:
                if deadline is not None and time.monotonic() >= deadline:
                    try:
                        sock.sendall(encode_client_frame(b"", opcode=0x8))
                    except OSError:
                        pass
                    return

                frame = _try_parse_frame(recv_buf, allow_masked=False)
                if frame is None:
                    sock.settimeout(_remaining_timeout(float(timeout_seconds), deadline))
                    try:
                        chunk = sock.recv(4096)
                    except socket.timeout:
                        if deadline is not None:
                            if time.monotonic() >= deadline:
                                try:
                                    sock.sendall(encode_client_frame(b"", opcode=0x8))
                                except OSError:
                                    pass
                                return
                            continue
                        if awaiting_pong:
                            raise WebSocketError(
                                f"Protect WebSocket idle timeout: no data or Pong received after keepalive ping ({timeout_seconds}s)."
                            )
                        try:
                            sock.sendall(encode_client_frame(b"keepalive", opcode=0x9))
                        except OSError as exc:
                            raise WebSocketError(
                                redact_secret(f"Protect WebSocket keepalive ping failed: {exc}", secrets)
                            ) from exc
                        awaiting_pong = True
                        continue
                    if not chunk:
                        return
                    recv_buf.extend(chunk)
                    continue

                fin, opcode, payload = frame

                if opcode == 0x8:  # Close -> reject invalid 1-byte body, echo valid status code only
                    if len(payload) == 1:
                        raise WebSocketError("Invalid RFC 6455 Close frame: 1-byte payload is forbidden.")
                    close_payload = b""
                    if len(payload) >= 2:
                        (close_code,) = struct.unpack("!H", payload[:2])
                        if 1000 <= close_code <= 4999 and close_code not in _FORBIDDEN_CLOSE_CODES:
                            close_payload = payload[:2]
                    try:
                        sock.sendall(encode_client_frame(close_payload, opcode=0x8))
                    except OSError:
                        pass
                    return
                if opcode == 0x9:  # Ping -> Pong
                    non_event_frames += 1
                    if non_event_frames > MAX_NON_EVENT_FRAMES:
                        raise WebSocketError("Exceeded maximum non-event WebSocket frames without yielding an event.")
                    sock.sendall(encode_client_frame(payload[:125], opcode=0xA))
                    continue
                if opcode == 0xA:  # Pong
                    awaiting_pong = False
                    non_event_frames += 1
                    if non_event_frames > MAX_NON_EVENT_FRAMES:
                        raise WebSocketError("Exceeded maximum non-event WebSocket frames without yielding an event.")
                    continue
                if opcode >= 0x8:  # Reserved control opcode
                    raise WebSocketError(f"Unsupported WebSocket control opcode: {opcode:#x}.")

                if opcode == 0x0:  # Continuation
                    if frag_opcode is None:
                        raise WebSocketError("Received unexpected WebSocket continuation frame.")
                    if frag_opcode == 0x1:
                        frag_buf.extend(payload)
                        if len(frag_buf) > MAX_FRAME_BYTES:
                            raise WebSocketError("Fragmented WebSocket message exceeded safety cap.")
                        if fin:
                            text = bytes(frag_buf).decode("utf-8", errors="replace")
                            frag_buf.clear()
                            frag_opcode = None
                            awaiting_pong = False
                            non_event_frames = 0
                            yield redact_secret(text, secrets)
                            count += 1
                            if max_events is not None and count >= max_events:
                                try:
                                    sock.sendall(encode_client_frame(b"", opcode=0x8))
                                except OSError:
                                    pass
                                return
                    elif frag_opcode == 0x2:
                        non_event_frames += 1
                        if non_event_frames > MAX_NON_EVENT_FRAMES:
                            raise WebSocketError("Exceeded maximum non-event WebSocket frames without yielding an event.")
                        frag_binary_bytes += len(payload)
                        if frag_binary_bytes > MAX_FRAME_BYTES:
                            raise WebSocketError("Fragmented binary WebSocket message exceeded safety cap.")
                        if fin:
                            frag_opcode = None
                            frag_binary_bytes = 0
                    continue

                if opcode in (0x1, 0x2):
                    if frag_opcode is not None:
                        raise WebSocketError("Received interleaved WebSocket data frame before fragmentation ended.")
                    if opcode == 0x1:
                        if fin:
                            text = payload.decode("utf-8", errors="replace")
                            awaiting_pong = False
                            non_event_frames = 0
                            yield redact_secret(text, secrets)
                            count += 1
                            if max_events is not None and count >= max_events:
                                try:
                                    sock.sendall(encode_client_frame(b"", opcode=0x8))
                                except OSError:
                                    pass
                                return
                        else:
                            frag_opcode = 0x1
                            frag_buf.clear()
                            frag_buf.extend(payload)
                    else:  # Binary frame (ignored for JSON text stream)
                        non_event_frames += 1
                        if non_event_frames > MAX_NON_EVENT_FRAMES:
                            raise WebSocketError("Exceeded maximum non-event WebSocket frames without yielding an event.")
                        if not fin:
                            frag_opcode = 0x2
                            frag_binary_bytes = len(payload)
                            if frag_binary_bytes > MAX_FRAME_BYTES:
                                raise WebSocketError("Fragmented binary WebSocket message exceeded safety cap.")
                    continue

                raise WebSocketError(f"Unsupported WebSocket data opcode: {opcode:#x}.")
    except OSError as exc:
        raise UniFiError(redact_secret(f"Protect WebSocket error: {exc}", secrets)) from exc
    finally:
        try:
            raw_sock.close()
        except OSError:
            pass
