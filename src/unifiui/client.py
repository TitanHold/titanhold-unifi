"""Stdlib-only HTTPS client for UniFi Site Manager, Cloud Connector, and Integration APIs."""

from __future__ import annotations

from dataclasses import dataclass
from email.utils import parsedate_to_datetime
import json
import random
import re
import ssl
import time
from typing import Any, Callable, Iterator, Mapping, Sequence
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_CLOUD_BASE_URL = "https://api.ui.com"
CLOUD_CONNECTOR_MAX_TIMEOUT_S = 25.0
CLOUD_CONNECTOR_MAX_BODY_BYTES = 10 * 1024 * 1024
MAX_RETRY_AFTER_S = 60.0

_READ_ONLY_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_READ_ONLY_POST_PATTERN = re.compile(r"^/(?:v1|ea)/isp-metrics/(?:5m|1h)/query$")
_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z0-9._:@-]+$")
_ALLOWED_APPS = frozenset({"network", "protect", "access", "talk", "connect", "innerspace"})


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
    """Replace any non-empty secret strings inside text with [REDACTED]."""
    out = text
    for secret in secrets:
        if secret:
            out = out.replace(secret, "[REDACTED]")
    return out


def validate_https_url(url: str, *, allow_http: bool = False) -> str:
    """Validate and normalize a base URL, enforcing HTTPS by default."""
    cleaned = url.strip().rstrip("/")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in (("https", "http") if allow_http else ("https",)):
        raise InvalidTargetError(
            f"Refusing non-HTTPS URL scheme '{parsed.scheme or 'missing'}' for '{cleaned}'."
        )
    if not parsed.netloc or not parsed.hostname:
        raise InvalidTargetError(f"URL is missing a hostname: '{cleaned}'.")
    if parsed.query or parsed.fragment or parsed.username or parsed.password:
        raise InvalidTargetError("Base URL must not contain credentials, query strings, or fragments.")
    return cleaned


def validate_identifier(value: str, label: str) -> str:
    """Validate an ID path segment to prevent traversal or URL injection."""
    cleaned = value.strip()
    if not cleaned or cleaned in (".", "..") or not _IDENTIFIER_PATTERN.match(cleaned):
        raise InvalidTargetError(f"Invalid {label}: expected [A-Za-z0-9._:@-]+ without path separators.")
    return cleaned


def validate_proxy_subpath(subpath: str) -> str:
    """Validate a relative Integration API subpath under integration/v1/."""
    cleaned = subpath.strip().lstrip("/")
    if not cleaned:
        raise InvalidTargetError("Proxy subpath must not be empty.")
    if "\\" in cleaned or "?" in cleaned or "#" in cleaned or any(ord(ch) < 32 for ch in cleaned):
        raise InvalidTargetError("Proxy subpath contains disallowed characters.")
    segments = cleaned.split("/")
    for seg in segments:
        if not seg or seg in (".", ".."):
            raise InvalidTargetError("Proxy subpath must not contain empty, '.', or '..' segments.")
    return "/".join(segments)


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
        return max(0.0, min(MAX_RETRY_AFTER_S, delay))
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(raw)
        ref = time.time() if now is None else now
        delay = dt.timestamp() - ref
        return max(0.0, min(MAX_RETRY_AFTER_S, delay))
    except (TypeError, ValueError, OverflowError):
        return None


def _lookup_header(headers: Mapping[str, str], name: str) -> str | None:
    target = name.lower()
    for key, val in headers.items():
        if key.lower() == target:
            return val
    return None


def _build_urllib_transport(
    *,
    ca_bundle: str | None = None,
    insecure: bool = False,
    max_response_bytes: int = CLOUD_CONNECTOR_MAX_BODY_BYTES,
) -> Transport:
    """Create a stdlib urllib transport enforcing TLS settings and size caps."""
    if insecure:
        ssl_ctx = ssl._create_unverified_context()  # noqa: SLF001 - explicit local opt-in only
    elif ca_bundle:
        ssl_ctx = ssl.create_default_context(cafile=ca_bundle)
    else:
        ssl_ctx = ssl.create_default_context()

    def _send(
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout: float,
    ) -> RawResponse:
        req = urllib.request.Request(url=url, data=body, method=method, headers=dict(headers))
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx) as resp:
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
            err_body = exc.read(max_response_bytes) if exc.fp is not None else b""
            hdrs = {k: v for k, v in exc.headers.items()} if exc.headers is not None else {}
            return RawResponse(status_code=int(exc.code), headers=hdrs, body=err_body)
        except urllib.error.URLError as exc:
            raise UniFiError(f"Network error contacting UniFi endpoint: {exc.reason}") from exc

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
        transport: Transport | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self._api_key = api_key.strip()
        self.base_url = validate_https_url(base_url, allow_http=allow_http)
        hostname = (urllib.parse.urlparse(self.base_url).hostname or "").lower()
        if insecure and (hostname == "api.ui.com" or hostname.endswith(".ui.com")):
            raise InvalidTargetError("Refusing insecure=True for Ubiquiti cloud host api.ui.com.")
        if channel not in ("v1", "ea"):
            raise InvalidTargetError(f"Unsupported API channel '{channel}'; expected 'v1' or 'ea'.")
        if auth_scheme not in ("x-api-key", "bearer"):
            raise InvalidTargetError(f"Unsupported auth_scheme '{auth_scheme}'.")

        self.channel = channel
        self.auth_scheme = auth_scheme
        self.timeout_seconds = max(1.0, float(timeout_seconds))
        self.max_retries = max(0, int(max_retries))
        self.allow_writes = bool(allow_writes)
        self.max_response_bytes = max_response_bytes
        self._sleep = sleep_fn
        self._transport = transport or _build_urllib_transport(
            ca_bundle=ca_bundle,
            insecure=insecure,
            max_response_bytes=max_response_bytes,
        )

    def __repr__(self) -> str:
        return (
            f"UniFiClient(base_url={self.base_url!r}, channel={self.channel!r}, "
            f"allow_writes={self.allow_writes!r}, api_key='[REDACTED]')"
        )

    def _auth_headers(self, *, has_body: bool) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "User-Agent": "unifiuiapiai/0.1.0",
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
        norm_path = path if path.startswith("/") else f"/{path}"
        url = f"{self.base_url}{norm_path}"
        if params:
            filtered = [
                (k, str(v))
                for k, v in params.items()
                if v is not None and str(v) != ""
            ]
            if filtered:
                url = f"{url}?{urllib.parse.urlencode(filtered)}"
        return url

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        body: Any | None = None,
        timeout: float | None = None,
    ) -> Any:
        """Execute an API request with read-only enforcement, retries, and redaction."""
        verb = method.upper()
        norm_path = path if path.startswith("/") else f"/{path}"
        if not self.allow_writes and not is_read_only_request(verb, norm_path):
            raise ReadOnlyViolationError(
                f"Blocked {verb} {norm_path}: client is in read-only mode (pass --allow-writes to override)."
            )

        url = self._build_url(norm_path, params)
        payload = json.dumps(body).encode("utf-8") if body is not None else None
        headers = self._auth_headers(has_body=payload is not None)
        req_timeout = self.timeout_seconds if timeout is None else max(1.0, float(timeout))

        attempt = 0
        while True:
            try:
                resp = self._transport(verb, url, headers, payload, req_timeout)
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
            should_retry = attempt < self.max_retries and (
                resp.status_code == 429
                or (verb in _READ_ONLY_METHODS and resp.status_code in (502, 503, 504))
            )
            if should_retry:
                if retry_after is not None:
                    delay = retry_after
                else:
                    delay = min(16.0, (0.5 * (2**attempt))) + random.uniform(0.0, 0.25)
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
        return UniFiAPIError(
            status_code=resp.status_code,
            code=code,
            trace_id=trace_id,
            message=redact_secret(message, self._secrets()),
            retry_after=retry_after,
        )

    def paginate_next_token(
        self,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        page_size: int | None = None,
        max_pages: int = 100,
    ) -> Iterator[dict[str, Any]]:
        """Yield items across nextToken-paginated Site Manager API responses."""
        query: dict[str, Any] = dict(params or {})
        if page_size is not None:
            query["pageSize"] = int(page_size)

        seen_tokens: set[str] = set()
        next_token: str | None = None
        for _ in range(max(1, max_pages)):
            if next_token:
                query["nextToken"] = next_token
            envelope = self.request("GET", path, params=query)
            if not isinstance(envelope, dict):
                raise UniFiError(f"Expected JSON object envelope from {path}.")
            data = envelope.get("data", [])
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, dict):
                        yield item
            token = envelope.get("nextToken")
            if not token or not isinstance(token, str):
                return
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
            params["hostIds[]"] = ",".join(validate_identifier(h, "host_id") for h in host_ids)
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
