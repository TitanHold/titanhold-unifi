"""Stdlib-only HTTPS client for UniFi Site Manager, Cloud Connector, and Integration APIs."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timezone
from email.utils import parsedate_to_datetime
import http.client
import ipaddress
import json
import math
import random
import re
import ssl
import time
from typing import Any, Callable, Iterator, Mapping, Sequence
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_CLOUD_BASE_URL = "https://api.ui.com"
DEFAULT_CLOUD_HOSTS = frozenset({"api.ui.com"})
CLOUD_CONNECTOR_MAX_TIMEOUT_S = 25.0
CLOUD_CONNECTOR_MAX_BODY_BYTES = 10 * 1024 * 1024
MAX_RETRY_AFTER_S = 60.0
DEFAULT_REQUEST_DEADLINE_S = 60.0

_READ_ONLY_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_READ_ONLY_POST_PATTERN = re.compile(r"^/(?:v1|ea)/isp-metrics/(?:5m|1h)/query\Z")
_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z0-9._:@-]+\Z")
_ALLOWED_APPS = frozenset({"network", "protect", "access", "talk", "connect", "innerspace"})
_FORBIDDEN_ENCODED_RE = re.compile(r"%(?:2e|2f|5c|7f|[01][0-9a-f])", re.IGNORECASE)
_INSECURE_LOCAL_SUFFIXES = (".local", ".lan", ".home.arpa", ".internal")
_NUMERIC_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]+|[0-9]+)\Z", re.IGNORECASE)
_SINGLE_LABEL_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_PRIVATE_V4_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
)
_PRIVATE_V6_NETWORKS = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_SENSITIVE_RESPONSE_KEYS = frozenset(
    {
        "x_passphrase",
        "passphrase",
        "wpa_passphrase",
        "wpa_psk",
        "x_psk",
        "psk",
        "preshared_key",
        "pre_shared_key",
        "radius_secret",
        "shared_secret",
        "webhook_secret",
        "signing_secret",
        "client_secret",
        "secret",
        "secret_key",
        "x_password",
        "password",
        "wifi_password",
        "admin_password",
        "device_password",
        "ssh_password",
        "db_password",
        "x_iapp_key",
        "iapp_key",
        "x_mgmt_key",
        "mgmt_key",
        "x_ssh_keys",
        "ssh_keys",
        "ipsec_psk",
        "snmp_community",
        "private_key",
        "encryption_key",
        "master_key",
        "cookie",
        "set_cookie",
        "x_csrf_token",
        "csrf_token",
        "authorization",
        "x_api_key",
        "api_key",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "bearer_token",
        "session_token",
        "rtsp_token",
    }
)


class UniFiError(Exception):
    """Base error for unifiui operations."""


class ReadOnlyViolationError(UniFiError):
    """Raised when a mutating HTTP request is attempted without allow_writes=True."""


class InvalidTargetError(UniFiError):
    """Raised when a URL, console ID, app name, or proxy subpath is unsafe."""


@dataclass
class UniFiAPIError(UniFiError):
    """Structured HTTP error returned by a UniFi API endpoint."""

    status_code: int
    message: str
    code: str | None = None
    trace_id: str | None = None
    retry_after: float | None = None

    def __str__(self) -> str:
        parts = [f"HTTP {self.status_code}"]
        if self.code:
            parts.append(self.code)
        parts.append(self.message)
        if self.trace_id:
            parts.append(f"(traceId={self.trace_id})")
        return ": ".join(parts[:2]) + (" - " + " ".join(parts[2:]) if len(parts) > 2 else "")


@dataclass(frozen=True)
class RawResponse:
    """Minimal HTTP response returned by a transport callable."""

    status_code: int
    headers: Mapping[str, str]
    body: bytes


Transport = Callable[[str, str, Mapping[str, str], bytes | None, float], RawResponse]


def redact_secret(text: str, secrets: Sequence[str] = ()) -> str:
    """Replace secret strings (raw, URL-encoded, JSON-escaped) longest-first with [REDACTED]."""
    candidates: set[str] = set()
    for secret in secrets:
        if not secret:
            continue
        candidates.add(secret)
        candidates.add(urllib.parse.quote(secret, safe=""))
        candidates.add(urllib.parse.quote_plus(secret))
        candidates.add(json.dumps(secret)[1:-1])
    ordered = sorted((c for c in candidates if c), key=len, reverse=True)
    if not ordered:
        return text
    pattern = re.compile("|".join(re.escape(c) for c in ordered))
    return pattern.sub("[REDACTED]", text)


def _is_sensitive_key(key: str) -> bool:
    normalized = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", key.strip()).lower().replace("-", "_")
    return normalized in _SENSITIVE_RESPONSE_KEYS


def _scrub_sensitive_value(val: Any, secrets: Sequence[str]) -> Any:
    if val is None:
        return None
    if isinstance(val, list):
        return ["[REDACTED]" for _ in val]
    if isinstance(val, dict):
        return {
            (redact_secret(k, secrets) if isinstance(k, str) and secrets else k): "[REDACTED]"
            for k in val
        }
    return "[REDACTED]"


def redact_payload(obj: Any, secrets: Sequence[str] = ()) -> Any:
    """Recursively scrub sensitive console-returned keys and explicit secret values."""
    if isinstance(obj, str):
        return redact_secret(obj, secrets) if secrets else obj
    if isinstance(obj, list):
        return [redact_payload(item, secrets) for item in obj]
    if isinstance(obj, dict):
        out: dict[Any, Any] = {}
        for k, v in obj.items():
            safe_k = redact_secret(k, secrets) if isinstance(k, str) and secrets else k
            if isinstance(k, str) and _is_sensitive_key(k):
                out[safe_k] = _scrub_sensitive_value(v, secrets)
            else:
                out[safe_k] = redact_payload(v, secrets)
        return out
    return obj


def validate_https_url(url: str, *, allow_http: bool = False) -> str:
    """Validate and normalize a base URL, enforcing HTTPS by default."""
    if not isinstance(url, str):
        raise InvalidTargetError("URL must be a string.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise InvalidTargetError("URL must not contain control characters.")
    cleaned = url.strip().rstrip("/")
    if "\\" in cleaned or any(ch.isspace() for ch in cleaned):
        raise InvalidTargetError(f"URL must not contain backslashes or whitespace: '{cleaned}'.")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in (("https", "http") if allow_http else ("https",)):
        raise InvalidTargetError(
            f"Refusing non-HTTPS URL scheme '{parsed.scheme or 'missing'}' for '{cleaned}'."
        )
    if not parsed.netloc or not parsed.hostname:
        raise InvalidTargetError(f"URL is missing a hostname: '{cleaned}'.")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise InvalidTargetError(f"Invalid port in URL '{cleaned}': {exc}") from exc
    if parsed.query or parsed.fragment or "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise InvalidTargetError("Base URL must not contain credentials, query strings, or fragments.")
    return cleaned


def validate_identifier(value: str, label: str) -> str:
    """Validate an ID path segment to prevent traversal or URL injection."""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise InvalidTargetError(f"Invalid {label}: control characters are not allowed.")
    cleaned = value.strip()
    if not cleaned or cleaned in (".", "..") or not _IDENTIFIER_PATTERN.match(cleaned):
        raise InvalidTargetError(f"Invalid {label}: expected [A-Za-z0-9._:@-]+ without path separators.")
    return cleaned


def is_ubiquiti_cloud_host(url_or_host: str) -> bool:
    """Return True for ui.com or any *.ui.com host (trailing FQDN dot normalized)."""
    raw = (url_or_host or "").strip()
    if "://" in raw:
        host = urllib.parse.urlparse(raw).hostname or ""
    else:
        host = raw
    norm = host.strip().rstrip(".").lower()
    return norm == "ui.com" or norm.endswith(".ui.com")


def is_allowed_insecure_local_host(url_or_host: str) -> bool:
    """Return True only for loopback, RFC1918/link-local/CGNAT/ULA IPs, single-label, or LAN-suffix hosts.

    Rejects obfuscated dotless numeric/hex IPv4 forms (e.g. 134744072, 0x08080808),
    6to4 (2002::/16), Teredo (2001::/32), RFC 5737/6890 special blocks, and public hosts.
    """
    raw = (url_or_host or "").strip()
    if "://" in raw:
        host = urllib.parse.urlparse(raw).hostname or ""
    else:
        host = raw
    norm = host.strip().strip("[]").rstrip(".").lower()
    if not norm or is_ubiquiti_cloud_host(norm):
        return False
    if norm == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(norm)
    except ValueError:
        if "." not in norm:
            if _NUMERIC_LABEL_RE.match(norm):
                return False
            return bool(_SINGLE_LABEL_HOST_RE.match(norm))
        return norm.endswith(_INSECURE_LOCAL_SUFFIXES)
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return any(ip.ipv4_mapped in net for net in _PRIVATE_V4_NETWORKS)
        return any(ip in net for net in _PRIVATE_V6_NETWORKS)
    return any(ip in net for net in _PRIVATE_V4_NETWORKS)


def _iteratively_unquote_checked(value: str, label: str, *, max_rounds: int = 8) -> str:
    """Reject forbidden characters/encodings across iterative URL-decoding rounds."""
    cur = value
    for _ in range(max_rounds):
        if _FORBIDDEN_ENCODED_RE.search(cur):
            raise InvalidTargetError(f"{label} contains forbidden percent-encoded sequence.")
        if "\\" in cur or "?" in cur or "#" in cur or any(ord(ch) < 32 or ord(ch) == 127 for ch in cur):
            raise InvalidTargetError(f"{label} contains disallowed characters.")
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            return cur
        cur = nxt
    raise InvalidTargetError(f"{label} exceeded maximum URL-decoding depth.")


def validate_proxy_subpath(subpath: str) -> str:
    """Validate a relative Integration API subpath under integration/v1/."""
    if not isinstance(subpath, str):
        raise InvalidTargetError("Proxy subpath must be a string.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in subpath):
        raise InvalidTargetError("Proxy subpath contains disallowed characters.")
    if not subpath.isascii():
        raise InvalidTargetError("Proxy subpath must contain only ASCII characters.")
    cleaned = subpath.strip()
    if cleaned.startswith("/"):
        cleaned = cleaned[1:]
    if not cleaned:
        raise InvalidTargetError("Proxy subpath must not be empty.")
    _iteratively_unquote_checked(cleaned, "Proxy subpath")
    segments = cleaned.split("/")
    for seg in segments:
        if not seg or seg in (".", ".."):
            raise InvalidTargetError("Proxy subpath must not contain empty, '.', or '..' segments.")
        decoded_seg = _iteratively_unquote_checked(seg, "Proxy subpath segment")
        if not decoded_seg or decoded_seg in (".", "..") or "/" in decoded_seg:
            raise InvalidTargetError("Proxy subpath must not contain traversal or separator segments.")
    return "/".join(segments)


def validate_api_path(path: str) -> str:
    """Validate an absolute API path (rejecting traversal, double slashes, and smuggling)."""
    if not isinstance(path, str):
        raise InvalidTargetError("API path must be a string.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in path):
        raise InvalidTargetError("API path contains disallowed characters.")
    cleaned = path.strip()
    if not cleaned:
        raise InvalidTargetError("API path must not be empty.")
    if cleaned.startswith("//"):
        raise InvalidTargetError("API path must not start with '//'.")
    return f"/{validate_proxy_subpath(cleaned)}"


def is_read_only_request(method: str, path: str) -> bool:
    """Return True if the request is safe in read-only mode."""
    verb = method.upper()
    if verb in _READ_ONLY_METHODS:
        return True
    if verb == "POST" and _READ_ONLY_POST_PATTERN.match(path):
        return True
    return False


def parse_retry_after(header_value: str | None, *, now: float | None = None) -> float | None:
    """Parse HTTP Retry-After (seconds or HTTP-date), clamped to [0, MAX_RETRY_AFTER_S]."""
    if not header_value:
        return None
    raw = header_value.strip()
    if not raw:
        return None
    try:
        delay = float(raw)
        if not math.isfinite(delay):
            return None
        return max(0.0, min(MAX_RETRY_AFTER_S, delay))
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        ref = time.time() if now is None else now
        if not math.isfinite(ref):
            return None
        delay = dt.timestamp() - ref
        if not math.isfinite(delay):
            return None
        return max(0.0, min(MAX_RETRY_AFTER_S, delay))
    except (TypeError, ValueError, OverflowError):
        return None


def _lookup_header(headers: Mapping[str, str], name: str) -> str | None:
    target = name.lower()
    for key, val in headers.items():
        if key.lower() == target:
            return val
    return None


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Never follow HTTP redirects so auth headers cannot leak cross-origin or downgrade."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)


def _serialize_param_value(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    return str(val)


def _build_urllib_transport(
    *,
    ca_bundle: str | None = None,
    insecure: bool = False,
    max_response_bytes: int = CLOUD_CONNECTOR_MAX_BODY_BYTES,
    use_env_proxies: bool = False,
) -> Transport:
    """Create a stdlib urllib transport enforcing TLS, no redirects, proxy isolation, and size caps."""
    try:
        if insecure:
            ssl_ctx = ssl._create_unverified_context()  # noqa: SLF001 - explicit local opt-in only
        elif ca_bundle:
            ssl_ctx = ssl.create_default_context(cafile=ca_bundle)
        else:
            ssl_ctx = ssl.create_default_context()
    except (OSError, ssl.SSLError, ValueError) as exc:
        raise UniFiError(f"Failed to load TLS configuration: {exc}") from exc

    handlers: list[urllib.request.BaseHandler] = []
    if not use_env_proxies:
        handlers.append(urllib.request.ProxyHandler({}))
    handlers.append(urllib.request.HTTPSHandler(context=ssl_ctx))
    handlers.append(_NoRedirectHandler())
    opener = urllib.request.build_opener(*handlers)

    def _send(
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout: float,
    ) -> RawResponse:
        req = urllib.request.Request(url=url, data=body, method=method, headers=dict(headers))
        try:
            try:
                with opener.open(req, timeout=timeout) as resp:
                    data = resp.read(max_response_bytes + 1)
                    if len(data) > max_response_bytes:
                        raise UniFiError(
                            f"Response body exceeded configured limit of {max_response_bytes} bytes."
                        )
                    return RawResponse(
                        status_code=int(resp.status),
                        headers={k: v for k, v in resp.headers.items()},
                        body=data,
                    )
            except urllib.error.HTTPError as exc:
                try:
                    err_body = exc.read(max_response_bytes) if exc.fp is not None else b""
                    hdrs = {k: v for k, v in exc.headers.items()} if exc.headers is not None else {}
                    return RawResponse(status_code=int(exc.code), headers=hdrs, body=err_body)
                finally:
                    exc.close()
        except (urllib.error.URLError, http.client.HTTPException, ssl.SSLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise UniFiError(f"Network error contacting UniFi endpoint: {reason}") from exc

    return _send


class UniFiClient:
    """Read-only-by-default client for UniFi Site Manager, Cloud Connector, and Integration APIs."""

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str = DEFAULT_CLOUD_BASE_URL,
        channel: str = "v1",
        auth_scheme: str = "x-api-key",
        timeout_seconds: float = CLOUD_CONNECTOR_MAX_TIMEOUT_S,
        max_retries: int = 3,
        allow_writes: bool = False,
        ca_bundle: str | None = None,
        insecure: bool = False,
        allow_http: bool = False,
        max_response_bytes: int = CLOUD_CONNECTOR_MAX_BODY_BYTES,
        use_env_proxies: bool = False,
        transport: Transport | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        deadline_seconds: float | None = None,
    ) -> None:
        self._api_key = api_key.strip()
        self.base_url = validate_https_url(base_url, allow_http=allow_http)
        if insecure:
            if is_ubiquiti_cloud_host(self.base_url):
                raise InvalidTargetError("Refusing insecure=True for Ubiquiti cloud hosts (*.ui.com / ui.com).")
            if not is_allowed_insecure_local_host(self.base_url):
                raise InvalidTargetError(
                    f"Refusing insecure=True for non-local host in '{self.base_url}'. "
                    "Only loopback, private/link-local IPs, single-label, or .local/.lan/.home.arpa/.internal hosts are allowed."
                )
        if channel not in ("v1", "ea"):
            raise InvalidTargetError(f"Unsupported API channel '{channel}'; expected 'v1' or 'ea'.")
        if auth_scheme not in ("x-api-key", "bearer"):
            raise InvalidTargetError(f"Unsupported auth_scheme '{auth_scheme}'.")

        self.channel = channel
        self.auth_scheme = auth_scheme
        self.timeout_seconds = max(1.0, float(timeout_seconds))
        if deadline_seconds is None:
            self.deadline_seconds = max(self.timeout_seconds, DEFAULT_REQUEST_DEADLINE_S)
        else:
            dval = float(deadline_seconds)
            if not math.isfinite(dval):
                raise InvalidTargetError("deadline_seconds must be finite.")
            self.deadline_seconds = max(0.1, dval)
        self.max_retries = max(0, int(max_retries))
        self.allow_writes = bool(allow_writes)
        self.max_response_bytes = max_response_bytes
        self._sleep = sleep_fn
        self._transport = transport or _build_urllib_transport(
            ca_bundle=ca_bundle,
            insecure=insecure,
            max_response_bytes=max_response_bytes,
            use_env_proxies=use_env_proxies,
        )

    def __repr__(self) -> str:
        return (
            f"UniFiClient(base_url={self.base_url!r}, channel={self.channel!r}, "
            f"allow_writes={self.allow_writes!r}, api_key='[REDACTED]')"
        )

    def _auth_headers(self, *, has_body: bool) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "User-Agent": "titanhold-unifi/0.1.0",
        }
        if has_body:
            headers["Content-Type"] = "application/json"
        if self._api_key:
            if self.auth_scheme == "bearer":
                headers["Authorization"] = f"Bearer {self._api_key}"
            else:
                headers["X-API-Key"] = self._api_key
        return headers

    def _secrets(self) -> tuple[str, ...]:
        return (self._api_key,) if self._api_key else ()

    def _build_url(self, path: str, params: Mapping[str, Any] | None = None) -> str:
        norm_path = validate_api_path(path)
        url = f"{self.base_url}{norm_path}"
        if params:
            filtered: list[tuple[str, str]] = []
            for k, v in params.items():
                if v is None:
                    continue
                if isinstance(v, (list, tuple)):
                    for item in v:
                        if item is None:
                            continue
                        s_item = _serialize_param_value(item)
                        if s_item != "":
                            filtered.append((k, s_item))
                else:
                    s_val = _serialize_param_value(v)
                    if s_val != "":
                        filtered.append((k, s_val))
            if filtered:
                url = f"{url}?{urllib.parse.urlencode(filtered, doseq=True)}"
        return url

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        body: Any | None = None,
        timeout: float | None = None,
        deadline_seconds: float | None = None,
        _deadline_at: float | None = None,
    ) -> Any:
        """Execute an API request with read-only enforcement, retries, deadline, and redaction."""
        verb = method.upper()
        norm_path = validate_api_path(path)
        if not self.allow_writes and not is_read_only_request(verb, norm_path):
            raise ReadOnlyViolationError(
                f"Blocked {verb} {norm_path}: client is in read-only mode (pass --allow-writes to override)."
            )

        url = self._build_url(norm_path, params)
        payload = json.dumps(body).encode("utf-8") if body is not None else None
        headers = self._auth_headers(has_body=payload is not None)
        req_timeout = self.timeout_seconds if timeout is None else max(1.0, float(timeout))
        if _deadline_at is not None:
            deadline_at = _deadline_at
        elif deadline_seconds is not None:
            dval = float(deadline_seconds)
            if not math.isfinite(dval):
                raise InvalidTargetError("deadline_seconds must be finite.")
            deadline_at = time.monotonic() + max(0.1, dval)
        else:
            deadline_at = time.monotonic() + self.deadline_seconds

        attempt = 0
        while True:
            remaining = deadline_at - time.monotonic()
            if remaining <= 0:
                raise UniFiError(f"Request deadline exceeded for {verb} {norm_path}.")
            attempt_timeout = min(req_timeout, remaining)
            try:
                resp = self._transport(verb, url, headers, payload, attempt_timeout)
            except UniFiError as exc:
                raise UniFiError(redact_secret(str(exc), self._secrets())) from exc

            if 200 <= resp.status_code < 300:
                if not resp.body:
                    return {}
                try:
                    return json.loads(resp.body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise UniFiAPIError(
                        status_code=resp.status_code,
                        message="Received non-JSON success response.",
                    ) from exc

            retry_after = parse_retry_after(_lookup_header(resp.headers, "Retry-After"))
            is_ro = is_read_only_request(verb, norm_path)
            should_retry = attempt < self.max_retries and (
                (resp.status_code == 429 and is_ro)
                or (verb in _READ_ONLY_METHODS and resp.status_code in (502, 503, 504))
            )
            if should_retry:
                if retry_after is not None:
                    delay = max(0.25, retry_after) + random.uniform(0.0, 0.25)
                else:
                    delay = min(16.0, (0.5 * (2**attempt))) + random.uniform(0.0, 0.25)
                remaining_after = deadline_at - time.monotonic()
                if remaining_after <= 0 or delay >= remaining_after:
                    raise self._parse_error(resp, retry_after)
                attempt += 1
                self._sleep(delay)
                continue

            raise self._parse_error(resp, retry_after)

    def _parse_error(self, resp: RawResponse, retry_after: float | None) -> UniFiAPIError:
        code: str | None = None
        trace_id: str | None = None
        message = f"Request failed with HTTP {resp.status_code}."
        if resp.body:
            try:
                data = json.loads(resp.body.decode("utf-8"))
                if isinstance(data, dict):
                    code = str(data.get("code")) if data.get("code") is not None else None
                    trace_id = (
                        str(data.get("traceId")) if data.get("traceId") is not None else None
                    )
                    if data.get("message"):
                        message = str(data["message"])
            except (UnicodeDecodeError, json.JSONDecodeError):
                snippet = resp.body[:240].decode("utf-8", errors="replace").strip()
                if snippet:
                    message = snippet
        secrets = self._secrets()
        return UniFiAPIError(
            status_code=resp.status_code,
            code=redact_secret(code, secrets) if code is not None else None,
            trace_id=redact_secret(trace_id, secrets) if trace_id is not None else None,
            message=redact_secret(message, secrets),
            retry_after=retry_after,
        )

    def paginate_next_token(
        self,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        page_size: int | None = None,
        max_pages: int = 100,
        deadline_seconds: float | None = None,
    ) -> Iterator[dict[str, Any]]:
        """Yield items across nextToken-paginated Site Manager API responses."""
        query: dict[str, Any] = dict(params or {})
        if page_size is not None:
            query["pageSize"] = int(page_size)
        if deadline_seconds is not None:
            dval = float(deadline_seconds)
            if not math.isfinite(dval):
                raise InvalidTargetError("deadline_seconds must be finite.")
            deadline_at = time.monotonic() + max(0.1, dval)
        else:
            deadline_at = time.monotonic() + self.deadline_seconds

        seen_tokens: set[str] = set()
        next_token: str | None = None
        for _ in range(max(1, max_pages)):
            if time.monotonic() >= deadline_at:
                raise UniFiError(f"Pagination aborted: deadline exceeded on {path}.")
            if next_token:
                query["nextToken"] = next_token
            envelope = self.request("GET", path, params=query, _deadline_at=deadline_at)
            if not isinstance(envelope, dict):
                raise UniFiError(f"Expected JSON object envelope from {path}.")
            data = envelope.get("data", [])
            if not isinstance(data, list):
                raise UniFiError(f"Expected list 'data' in paginated response from {path}.")
            for item in data:
                if isinstance(item, dict):
                    yield item
            token = envelope.get("nextToken")
            if token is None or token == "":
                return
            if not isinstance(token, str):
                raise UniFiError(f"Expected string 'nextToken' in paginated response from {path}.")
            if token in seen_tokens:
                raise UniFiError(f"Pagination aborted: repeated nextToken on {path}.")
            seen_tokens.add(token)
            next_token = token

        raise UniFiError(f"Pagination aborted: exceeded max_pages={max_pages} on {path}.")

    # --- Site Manager Cloud API convenience helpers ---

    def whoami(self) -> Any:
        return self.request("GET", f"/{self.channel}/whoami")

    def list_hosts(self, *, page_size: int | None = None, max_pages: int = 100) -> list[dict[str, Any]]:
        return list(
            self.paginate_next_token(f"/{self.channel}/hosts", page_size=page_size, max_pages=max_pages)
        )

    def get_host(self, host_id: str) -> Any:
        safe_id = validate_identifier(host_id, "host_id")
        return self.request("GET", f"/{self.channel}/hosts/{safe_id}")

    def list_sites(self, *, page_size: int | None = None, max_pages: int = 100) -> list[dict[str, Any]]:
        return list(
            self.paginate_next_token(f"/{self.channel}/sites", page_size=page_size, max_pages=max_pages)
        )

    def list_devices(
        self,
        *,
        host_ids: Sequence[str] | None = None,
        page_size: int | None = None,
        max_pages: int = 100,
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {}
        if host_ids:
            if isinstance(host_ids, (str, bytes)):
                raise InvalidTargetError("host_ids must be a sequence of host ID strings, not a bare string.")
            params["hostIds[]"] = [validate_identifier(h, "host_id") for h in host_ids]
        return list(
            self.paginate_next_token(
                f"/{self.channel}/devices",
                params=params,
                page_size=page_size,
                max_pages=max_pages,
            )
        )

    def get_isp_metrics(
        self,
        metric_type: str = "1h",
        *,
        duration: str | None = None,
        begin_timestamp: str | None = None,
        end_timestamp: str | None = None,
    ) -> Any:
        if metric_type not in ("5m", "1h"):
            raise InvalidTargetError("metric_type must be '5m' or '1h'.")
        params: dict[str, Any] = {}
        if duration:
            params["duration"] = duration
        if begin_timestamp:
            params["beginTimestamp"] = begin_timestamp
        if end_timestamp:
            params["endTimestamp"] = end_timestamp
        return self.request("GET", f"/{self.channel}/isp-metrics/{metric_type}", params=params)

    def query_isp_metrics(self, metric_type: str, payload: Mapping[str, Any]) -> Any:
        if metric_type not in ("5m", "1h"):
            raise InvalidTargetError("metric_type must be '5m' or '1h'.")
        return self.request("POST", f"/{self.channel}/isp-metrics/{metric_type}/query", body=payload)

    def list_sd_wan_configs(self) -> Any:
        return self.request("GET", f"/{self.channel}/sd-wan-configs")

    def get_sd_wan_config_status(self, config_id: str) -> Any:
        safe_id = validate_identifier(config_id, "config_id")
        return self.request("GET", f"/{self.channel}/sd-wan-configs/{safe_id}/status")

    # --- Cloud Connector proxy helper ---

    def connector_proxy(
        self,
        console_id: str,
        app: str,
        subpath: str,
        *,
        method: str = "GET",
        params: Mapping[str, Any] | None = None,
        body: Any | None = None,
        timeout: float = CLOUD_CONNECTOR_MAX_TIMEOUT_S,
    ) -> Any:
        safe_console = validate_identifier(console_id, "console_id")
        safe_app = app.strip().lower()
        if safe_app not in _ALLOWED_APPS:
            raise InvalidTargetError(
                f"Unsupported app '{app}'; expected one of {sorted(_ALLOWED_APPS)}."
            )
        safe_subpath = validate_proxy_subpath(subpath)
        clamped_timeout = max(1.0, min(CLOUD_CONNECTOR_MAX_TIMEOUT_S, float(timeout)))
        path = f"/{self.channel}/connector/consoles/{safe_console}/proxy/{safe_app}/integration/v1/{safe_subpath}"
        return self.request(method, path, params=params, body=body, timeout=clamped_timeout)
