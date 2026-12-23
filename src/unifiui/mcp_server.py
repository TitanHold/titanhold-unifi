"""Compact 2-tool (unifi_search + unifi_execute) MCP server over stdio.

Zero third-party dependencies: implements MCP JSON-RPC 2.0 newline-delimited
framing using the Python 3.11+ standard library and reuses unifiui.client +
unifiui.openapi directly.

Security invariants:
- Never reads or accepts API keys/tokens from tool arguments.
- Stdout emits strictly JSON-RPC 2.0 messages; diagnostics go to stderr.
- Dual-lock write gating: writes require BOTH server env
  UNIFI_MCP_ALLOW_WRITES=1 AND tool argument confirm_write=true (except
  allowlisted read-only query POST routes such as /v1/isp-metrics/{type}/query).
- Never coerces errors/unconfigured/unreachable states into healthy results.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
import re
import sys
from typing import Any, Callable, Mapping, TextIO
import urllib.parse

from .client import (
    CLOUD_CONNECTOR_MAX_TIMEOUT_S,
    DEFAULT_CLOUD_HOSTS,
    InvalidTargetError,
    ReadOnlyViolationError,
    Transport,
    UniFiAPIError,
    UniFiClient,
    UniFiError,
    is_read_only_request,
    redact_payload,
    redact_secret,
    validate_api_path,
    validate_identifier,
    validate_proxy_subpath,
)
from .config import UniFiConfig, load_config
from .openapi import _resolve_local_ref, extract_endpoints, load_openapi_spec, search_openapi_spec

SERVER_NAME = "unifi-ui-mcp"
SERVER_VERSION = "0.1.0"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION = "2025-03-26"

MAX_DETAIL_CHARS = 16_000
MAX_OUTPUT_CHARS = 60_000
MAX_STDIN_LINE_CHARS = 1024 * 1024
MAX_BATCH_SIZE = 20
MAX_KNOWLEDGE_FILE_BYTES = 2 * 1024 * 1024
_ALLOWED_APPS = ("network", "protect", "access", "talk", "connect", "innerspace")
_ALLOWED_SURFACES = ("site_manager", "cloud_connector", "local_integration", "access_local")
_ALLOWED_METHODS = ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE")
_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
_TRUTHY = frozenset({"1", "true", "yes", "on"})


def _env_truthy(name: str, environ: Mapping[str, str] | None = None) -> bool:
    env = os.environ if environ is None else environ
    return (env.get(name) or "").strip().lower() in _TRUTHY


def _clamp_int(value: Any, default: int, minimum: int, maximum: int) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"Expected integer, got {type(value).__name__}.")
    return max(minimum, min(maximum, value))


def _clamp_float(value: Any, default: float, minimum: float, maximum: float) -> float:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"Expected number, got {type(value).__name__}.")
    num = float(value)
    if not math.isfinite(num):
        raise ValueError("Expected finite number.")
    return max(minimum, min(maximum, num))


def _default_repo_root() -> Path:
    return Path(__file__).resolve().parent.parent.parent


def _resolve_relative_path(raw: str, *, allow_prefix: tuple[str, ...] = ()) -> str:
    """Validate an API path for site_manager or access_local without traversal or smuggling."""
    norm = validate_api_path(raw)
    if allow_prefix and not any(norm.startswith(p) for p in allow_prefix):
        raise InvalidTargetError(f"path must start with one of {list(allow_prefix)}.")
    return norm


def _safe_within(base: Path, candidate: Path) -> bool:
    try:
        candidate.resolve().relative_to(base.resolve())
        return True
    except ValueError:
        return False


def _serialize_bounded(payload: dict[str, Any], *, secrets: tuple[str, ...] = (), limit: int = MAX_OUTPUT_CHARS) -> str:
    text = redact_secret(json.dumps(payload, indent=2, ensure_ascii=False), secrets)
    if len(text) <= limit:
        return text
    base_envelope: dict[str, Any] = {
        "status": payload.get("status", "ok"),
        "truncated": True,
        "original_chars": len(text),
        "max_chars": limit,
        "preview": "",
    }
    empty_encoded = redact_secret(json.dumps(base_envelope, indent=2, ensure_ascii=False), secrets)
    if len(empty_encoded) >= limit:
        return empty_encoded[:limit]
    lo, hi = 0, len(text)
    best = empty_encoded
    while lo <= hi:
        mid = (lo + hi) // 2
        base_envelope["preview"] = text[:mid]
        candidate = redact_secret(json.dumps(base_envelope, indent=2, ensure_ascii=False), secrets)
        if len(candidate) <= limit:
            best = candidate
            lo = mid + 1
        else:
            hi = mid - 1
    return best


def _is_valid_jsonrpc_id(value: Any) -> bool:
    if value is None or isinstance(value, str):
        return True
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    if isinstance(value, float):
        return math.isfinite(value)
    return False


def _redact_value(obj: Any, secrets: tuple[str, ...]) -> Any:
    if not secrets:
        return obj
    if isinstance(obj, str):
        return redact_secret(obj, secrets)
    if isinstance(obj, list):
        return [_redact_value(item, secrets) for item in obj]
    if isinstance(obj, dict):
        return {
            (redact_secret(k, secrets) if isinstance(k, str) else k): _redact_value(v, secrets)
            for k, v in obj.items()
        }
    return obj


def _configure_utf8_stream(stream: TextIO) -> None:
    if hasattr(stream, "reconfigure"):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except (OSError, ValueError, AttributeError):
            pass


@dataclass
class UniFiMCPServer:
    """Stateless-friendly 2-tool MCP server wrapping unifiui."""

    config: UniFiConfig
    openapi_dir: Path
    knowledge_dir: Path
    allow_writes_env: bool = False
    allow_insecure_local: bool = False
    allow_custom_cloud_host: bool = False
    use_env_proxies: bool = False
    transport_factory: Callable[[str], Transport | None] | None = None
    negotiated_protocol_version: str = DEFAULT_PROTOCOL_VERSION

    def __repr__(self) -> str:
        return (
            f"UniFiMCPServer(openapi_dir={self.openapi_dir!r}, "
            f"knowledge_dir={self.knowledge_dir!r}, "
            f"allow_writes_env={self.allow_writes_env!r}, "
            f"allow_insecure_local={self.allow_insecure_local!r})"
        )

    def _all_secrets(self) -> tuple[str, ...]:
        vals = (
            self.config.api_key,
            self.config.local_api_key,
            self.config.access_token,
            self.config.legacy_pass,
        )
        return tuple(v for v in vals if v)

    def tool_definitions(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "unifi_search",
                "description": (
                    "Search cached UniFi OpenAPI JSON specifications and local knowledge/ runbooks "
                    "without requiring API credentials. Use detail=true with a matching path to inspect "
                    "one endpoint's full OpenAPI operation schema."
                ),
                "annotations": {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "query": {
                            "type": "string",
                            "default": "",
                            "description": "Substring query across paths, summaries, tags, operationIds, or Markdown text.",
                        },
                        "scope": {
                            "type": "string",
                            "enum": ["all", "openapi", "knowledge"],
                            "default": "all",
                            "description": "Search OpenAPI specs, knowledge Markdown docs, or both.",
                        },
                        "app": {
                            "type": "string",
                            "description": "Optional filename filter (e.g., network, protect, innerspace, site-manager, access, mobility).",
                        },
                        "method": {
                            "type": "string",
                            "enum": list(_ALLOWED_METHODS),
                            "description": "Optional HTTP verb filter for OpenAPI searches.",
                        },
                        "path": {
                            "type": "string",
                            "description": "Optional exact OpenAPI path filter (useful with detail=true).",
                        },
                        "detail": {
                            "type": "boolean",
                            "default": False,
                            "description": "Include full OpenAPI operation schema when returning narrow matches.",
                        },
                        "limit": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 50,
                            "default": 15,
                            "description": "Maximum matches per category.",
                        },
                    },
                },
            },
            {
                "name": "unifi_execute",
                "description": (
                    "Execute one validated HTTP request against a configured UniFi API surface "
                    "(site_manager, cloud_connector, local_integration, or access_local). "
                    "Read-only by default: writes require BOTH server env UNIFI_MCP_ALLOW_WRITES=1 "
                    "and confirm_write=true (except allowlisted query POST /v1/isp-metrics/{5m|1h}/query). "
                    "Credentials come strictly from server configuration, never tool arguments."
                ),
                "annotations": {
                    "readOnlyHint": not self.allow_writes_env,
                    "destructiveHint": self.allow_writes_env,
                    "openWorldHint": True,
                },
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["surface", "path"],
                    "properties": {
                        "surface": {
                            "type": "string",
                            "enum": list(_ALLOWED_SURFACES),
                            "description": "Target UniFi API surface.",
                        },
                        "path": {
                            "type": "string",
                            "description": (
                                "API path: /v1/... or /ea/... for site_manager; relative integration/v1/ subpath "
                                "for cloud_connector/local_integration; relative /api/v1/developer/ subpath for access_local."
                            ),
                        },
                        "method": {
                            "type": "string",
                            "enum": list(_ALLOWED_METHODS),
                            "default": "GET",
                            "description": "HTTP method (default GET).",
                        },
                        "console_id": {
                            "type": "string",
                            "description": "Target host/console ID for cloud_connector (defaults to UNIFI_CONSOLE_ID).",
                        },
                        "app": {
                            "type": "string",
                            "enum": list(_ALLOWED_APPS),
                            "description": "Target app for cloud_connector or local_integration.",
                        },
                        "params": {
                            "type": "object",
                            "description": "Optional query string key/value pairs.",
                        },
                        "body": {
                            "description": "Optional JSON request body (for query POST or authorized writes).",
                        },
                        "paginate": {
                            "type": "boolean",
                            "default": False,
                            "description": "Follow nextToken pages for GET requests on site_manager.",
                        },
                        "max_pages": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 20,
                            "default": 10,
                            "description": "Maximum pages when paginate=true.",
                        },
                        "timeout_seconds": {
                            "type": "number",
                            "minimum": 1,
                            "maximum": 60,
                            "description": "Request timeout (clamped <= 25s for cloud_connector).",
                        },
                        "confirm_write": {
                            "type": "boolean",
                            "default": False,
                            "description": "Explicit per-call opt-in for non-read-only methods (also requires UNIFI_MCP_ALLOW_WRITES=1).",
                        },
                    },
                },
            },
        ]

    # --- Tool 1: unifi_search ---

    def _reject_unknown_args(self, args: Mapping[str, Any], allowed: frozenset[str]) -> str | None:
        unknown = sorted(set(args.keys()) - allowed)
        if unknown:
            return f"Unexpected argument(s): {', '.join(unknown)}. Credentials must never be passed as tool arguments."
        return None

    def search(self, args: Mapping[str, Any]) -> tuple[dict[str, Any], bool]:
        """Public redacted search entrypoint shared by MCP unifi_search and CLI unifi_search.py."""
        payload, is_err = self._run_search(args)
        return _redact_value(payload, self._all_secrets()), is_err

    def execute(self, args: Mapping[str, Any]) -> tuple[dict[str, Any], bool]:
        """Public redacted execute entrypoint shared by MCP unifi_execute and CLI unifi_request.py."""
        payload, is_err = self._run_execute(args)
        return redact_payload(payload, self._all_secrets()), is_err

    def _run_search(self, args: Mapping[str, Any]) -> tuple[dict[str, Any], bool]:
        bad = self._reject_unknown_args(
            args, frozenset({"query", "scope", "app", "method", "path", "detail", "limit"})
        )
        if bad:
            return {"status": "error", "error": bad}, True
        query = args.get("query", "")
        if not isinstance(query, str):
            return {"status": "error", "error": "query must be a string."}, True

        scope = args.get("scope", "all")
        if scope not in ("all", "openapi", "knowledge"):
            return {"status": "error", "error": "scope must be 'all', 'openapi', or 'knowledge'."}, True

        app_filter = args.get("app")
        if app_filter is not None and not isinstance(app_filter, str):
            return {"status": "error", "error": "app must be a string."}, True
        app_needle = (app_filter or "").strip().lower()

        method_filter = args.get("method")
        if method_filter is not None:
            if not isinstance(method_filter, str) or method_filter.upper() not in _ALLOWED_METHODS:
                return {"status": "error", "error": f"method must be one of {list(_ALLOWED_METHODS)}."}, True
            method_filter = method_filter.upper()

        exact_path = args.get("path")
        if exact_path is not None and not isinstance(exact_path, str):
            return {"status": "error", "error": "path must be a string."}, True

        detail = args.get("detail", False)
        if not isinstance(detail, bool):
            return {"status": "error", "error": "detail must be a boolean."}, True

        try:
            limit = _clamp_int(args.get("limit"), 15, 1, 50)
        except ValueError as exc:
            return {"status": "error", "error": str(exc)}, True

        specs_loaded: list[str] = []
        endpoint_matches: list[dict[str, Any]] = []
        spec_errors: list[str] = []

        if scope in ("all", "openapi") and self.openapi_dir.is_dir():
            for spec_file in sorted(self.openapi_dir.glob("*.json")):
                if not spec_file.is_file() or not _safe_within(self.openapi_dir, spec_file):
                    continue
                if app_needle and app_needle not in spec_file.stem.lower():
                    continue
                try:
                    spec = load_openapi_spec(spec_file)
                except (OSError, UnicodeDecodeError, json.JSONDecodeError, UniFiError) as exc:
                    spec_errors.append(f"{spec_file.name}: {exc}")
                    continue
                specs_loaded.append(spec_file.name)
                if exact_path:
                    ops = extract_endpoints(spec)
                    candidates = [
                        rec
                        for (m, p), rec in sorted(ops.items(), key=lambda kv: (kv[0][1], kv[0][0]))
                        if p == exact_path and (method_filter is None or m == method_filter)
                    ]
                else:
                    candidates = search_openapi_spec(spec, query, method=method_filter, limit=limit)
                for rec in candidates:
                    if len(endpoint_matches) >= limit:
                        break
                    item = rec.to_dict()
                    item["spec"] = spec_file.name
                    if detail:
                        raw_pi = _resolve_local_ref(spec, spec.get("paths", {}).get(rec.path)) or {}
                        raw_op = raw_pi.get(rec.method.lower())
                        raw_json = json.dumps(raw_op, indent=2, ensure_ascii=False)
                        if len(raw_json) > MAX_DETAIL_CHARS:
                            item["operation_detail_truncated"] = True
                            item["operation_detail_preview"] = raw_json[:MAX_DETAIL_CHARS]
                        else:
                            item["operation_detail"] = raw_op
                    endpoint_matches.append(item)
                if len(endpoint_matches) >= limit:
                    break

        knowledge_matches: list[dict[str, Any]] = []
        knowledge_skipped: list[str] = []
        needle = query.strip().lower()
        if scope in ("all", "knowledge") and self.knowledge_dir.is_dir() and (needle or app_needle):
            for md_file in sorted(self.knowledge_dir.rglob("*.md")):
                if not md_file.is_file() or not _safe_within(self.knowledge_dir, md_file):
                    continue
                rel = md_file.relative_to(self.knowledge_dir).as_posix()
                if app_needle and app_needle not in rel.lower():
                    continue
                try:
                    if md_file.stat().st_size > MAX_KNOWLEDGE_FILE_BYTES:
                        knowledge_skipped.append(f"knowledge/{rel}")
                        continue
                    lines = md_file.read_text(encoding="utf-8").splitlines()
                except (OSError, UnicodeDecodeError):
                    continue
                heading = rel
                for lineno, line in enumerate(lines, start=1):
                    h_match = _HEADING_RE.match(line)
                    if h_match:
                        heading = h_match.group(2)
                    if needle and needle not in line.lower():
                        continue
                    if not needle and not h_match:
                        continue
                    knowledge_matches.append(
                        {
                            "file": f"knowledge/{rel}",
                            "heading": heading,
                            "line": lineno,
                            "snippet": line.strip()[:240],
                        }
                    )
                    if len(knowledge_matches) >= limit:
                        break
                if len(knowledge_matches) >= limit:
                    break

        payload: dict[str, Any] = {
            "status": "ok",
            "scope": scope,
            "query": query,
            "openapi_specs_loaded": specs_loaded,
            "endpoint_matches": endpoint_matches,
            "knowledge_matches": knowledge_matches,
        }
        if spec_errors:
            payload["spec_errors"] = spec_errors
        if knowledge_skipped:
            payload["knowledge_skipped"] = knowledge_skipped
        if scope in ("all", "openapi") and not specs_loaded:
            payload["hint"] = (
                "No cached OpenAPI JSON specs found in openapi_dir. "
                "Fetch specs with scripts/unifi_openapi_tool.py fetch into exports/openapi/."
            )
        return payload, False

    # --- Tool 2: unifi_execute ---

    def _get_transport(self, surface: str) -> Transport | None:
        if self.transport_factory is None:
            return None
        return self.transport_factory(surface)

    def _run_execute(self, args: Mapping[str, Any]) -> tuple[dict[str, Any], bool]:
        bad = self._reject_unknown_args(
            args,
            frozenset(
                {
                    "surface",
                    "path",
                    "method",
                    "console_id",
                    "app",
                    "params",
                    "body",
                    "paginate",
                    "max_pages",
                    "timeout_seconds",
                    "confirm_write",
                }
            ),
        )
        if bad:
            return {"status": "error", "error": bad}, True
        surface = args.get("surface")
        if surface not in _ALLOWED_SURFACES:
            return {"status": "error", "error": f"surface must be one of {list(_ALLOWED_SURFACES)}."}, True

        raw_path = args.get("path")
        if not isinstance(raw_path, str):
            return {"status": "error", "error": "path must be a string."}, True

        method = args.get("method", "GET")
        if not isinstance(method, str) or method.upper() not in _ALLOWED_METHODS:
            return {"status": "error", "error": f"method must be one of {list(_ALLOWED_METHODS)}."}, True
        method = method.upper()

        confirm_write = args.get("confirm_write", False)
        if not isinstance(confirm_write, bool):
            return {"status": "error", "error": "confirm_write must be a boolean."}, True

        paginate = args.get("paginate", False)
        if not isinstance(paginate, bool):
            return {"status": "error", "error": "paginate must be a boolean."}, True
        if paginate and (surface != "site_manager" or method != "GET"):
            return {
                "status": "error",
                "surface": surface,
                "error": "paginate=true is only supported for GET requests on surface='site_manager'.",
            }, True

        params = args.get("params")
        if params is not None and not isinstance(params, Mapping):
            return {"status": "error", "error": "params must be an object."}, True

        body = args.get("body")

        try:
            max_pages = _clamp_int(args.get("max_pages"), 10, 1, 20)
            timeout_s = _clamp_float(args.get("timeout_seconds"), CLOUD_CONNECTOR_MAX_TIMEOUT_S, 1.0, 60.0)
        except ValueError as exc:
            return {"status": "error", "error": str(exc)}, True

        effective_allow_writes = self.allow_writes_env and confirm_write

        # Build surface-specific client + normalized path before issuing request.
        try:
            if surface == "site_manager":
                if not self.config.api_key:
                    return {
                        "status": "unconfigured",
                        "surface": surface,
                        "error": "UNIFI_API_KEY is not configured on the MCP server.",
                    }, True
                norm_path = _resolve_relative_path(raw_path, allow_prefix=("/v1/", "/ea/"))
                if not effective_allow_writes and not is_read_only_request(method, norm_path):
                    return self._blocked_write_response(surface, method, norm_path, confirm_write), True
                if not self.allow_custom_cloud_host:
                    host = (urllib.parse.urlparse(self.config.api_base_url).hostname or "").rstrip(".").lower()
                    if host not in DEFAULT_CLOUD_HOSTS:
                        raise InvalidTargetError(
                            f"Refusing non-default cloud host '{host}'; expected one of {sorted(DEFAULT_CLOUD_HOSTS)}."
                        )
                client = UniFiClient(
                    api_key=self.config.api_key,
                    base_url=self.config.api_base_url,
                    channel=self.config.api_channel,
                    allow_writes=effective_allow_writes,
                    ca_bundle=self.config.effective_cloud_ca_bundle(
                        allow_custom_cloud_host=self.allow_custom_cloud_host
                    ),
                    timeout_seconds=timeout_s,
                    use_env_proxies=self.use_env_proxies,
                    transport=self._get_transport(surface),
                )
                if paginate and method == "GET":
                    items = list(client.paginate_next_token(norm_path, params=params, max_pages=max_pages))
                    return {"status": "ok", "surface": surface, "method": method, "path": norm_path, "count": len(items), "data": items}, False
                data = client.request(method, norm_path, params=params, body=body, timeout=timeout_s)
                return {"status": "ok", "surface": surface, "method": method, "path": norm_path, "data": data}, False

            if surface == "cloud_connector":
                if not self.config.api_key:
                    return {
                        "status": "unconfigured",
                        "surface": surface,
                        "error": "UNIFI_API_KEY is not configured on the MCP server.",
                    }, True
                console_id = args.get("console_id") or self.config.console_id
                if not isinstance(console_id, str) or not console_id.strip():
                    return {"status": "error", "surface": surface, "error": "console_id (or UNIFI_CONSOLE_ID) is required."}, True
                app = args.get("app")
                if not isinstance(app, str) or app.lower() not in _ALLOWED_APPS:
                    return {"status": "error", "surface": surface, "error": f"app must be one of {list(_ALLOWED_APPS)}."}, True
                safe_console = validate_identifier(console_id, "console_id")
                safe_sub = validate_proxy_subpath(raw_path)
                full_path = f"/{self.config.api_channel}/connector/consoles/{safe_console}/proxy/{app.lower()}/integration/v1/{safe_sub}"
                if not effective_allow_writes and not is_read_only_request(method, full_path):
                    return self._blocked_write_response(surface, method, full_path, confirm_write), True
                if not self.allow_custom_cloud_host:
                    host = (urllib.parse.urlparse(self.config.api_base_url).hostname or "").rstrip(".").lower()
                    if host not in DEFAULT_CLOUD_HOSTS:
                        raise InvalidTargetError(
                            f"Refusing non-default cloud host '{host}'; expected one of {sorted(DEFAULT_CLOUD_HOSTS)}."
                        )
                clamped_timeout = min(CLOUD_CONNECTOR_MAX_TIMEOUT_S, timeout_s)
                client = UniFiClient(
                    api_key=self.config.api_key,
                    base_url=self.config.api_base_url,
                    channel=self.config.api_channel,
                    allow_writes=effective_allow_writes,
                    ca_bundle=self.config.effective_cloud_ca_bundle(
                        allow_custom_cloud_host=self.allow_custom_cloud_host
                    ),
                    timeout_seconds=clamped_timeout,
                    use_env_proxies=self.use_env_proxies,
                    transport=self._get_transport(surface),
                )
                data = client.connector_proxy(
                    safe_console,
                    app.lower(),
                    safe_sub,
                    method=method,
                    params=params,
                    body=body,
                    timeout=clamped_timeout,
                )
                return {
                    "status": "ok",
                    "surface": surface,
                    "method": method,
                    "path": full_path,
                    "timeout_seconds": clamped_timeout,
                    "data": data,
                }, False

            if surface == "local_integration":
                if not self.config.console_url or not self.config.local_api_key:
                    return {
                        "status": "unconfigured",
                        "surface": surface,
                        "error": "UNIFI_CONSOLE_URL and UNIFI_LOCAL_API_KEY must be configured on the MCP server.",
                    }, True
                app = args.get("app")
                if not isinstance(app, str) or app.lower() not in _ALLOWED_APPS:
                    return {"status": "error", "surface": surface, "error": f"app must be one of {list(_ALLOWED_APPS)}."}, True
                safe_sub = validate_proxy_subpath(raw_path)
                full_path = f"/proxy/{app.lower()}/integration/v1/{safe_sub}"
                if not effective_allow_writes and not is_read_only_request(method, full_path):
                    return self._blocked_write_response(surface, method, full_path, confirm_write), True
                client = UniFiClient(
                    api_key=self.config.local_api_key,
                    base_url=self.config.console_url,
                    allow_writes=effective_allow_writes,
                    ca_bundle=self.config.effective_local_ca_bundle(),
                    insecure=self.allow_insecure_local,
                    timeout_seconds=timeout_s,
                    use_env_proxies=self.use_env_proxies,
                    transport=self._get_transport(surface),
                )
                data = client.request(method, full_path, params=params, body=body, timeout=timeout_s)
                return {"status": "ok", "surface": surface, "method": method, "path": full_path, "data": data}, False

            # surface == "access_local"
            if not self.config.access_url or not self.config.access_token:
                return {
                    "status": "unconfigured",
                    "surface": surface,
                    "error": "UNIFI_ACCESS_URL and UNIFI_ACCESS_TOKEN must be configured on the MCP server.",
                }, True
            rel_sub = validate_proxy_subpath(raw_path)
            if rel_sub == "api/v1/developer":
                full_path = "/api/v1/developer"
            elif rel_sub.startswith("api/v1/developer/"):
                full_path = f"/{rel_sub}"
            else:
                full_path = f"/api/v1/developer/{rel_sub}"
            if not effective_allow_writes and not is_read_only_request(method, full_path):
                return self._blocked_write_response(surface, method, full_path, confirm_write), True
            client = UniFiClient(
                api_key=self.config.access_token,
                base_url=self.config.access_url,
                auth_scheme="bearer",
                allow_writes=effective_allow_writes,
                ca_bundle=self.config.effective_local_ca_bundle(),
                insecure=self.allow_insecure_local,
                timeout_seconds=timeout_s,
                use_env_proxies=self.use_env_proxies,
                transport=self._get_transport(surface),
            )
            data = client.request(method, full_path, params=params, body=body, timeout=timeout_s)
            return {"status": "ok", "surface": surface, "method": method, "path": full_path, "data": data}, False

        except ReadOnlyViolationError as exc:
            return {"status": "blocked", "surface": surface, "error": str(exc)}, True
        except InvalidTargetError as exc:
            return {"status": "error", "surface": surface, "error": str(exc)}, True
        except UniFiAPIError as exc:
            return {
                "status": "error",
                "surface": surface,
                "http_status": exc.status_code,
                "code": exc.code,
                "trace_id": exc.trace_id,
                "retry_after": exc.retry_after,
                "error": redact_secret(str(exc), self._all_secrets()),
            }, True
        except UniFiError as exc:
            return {
                "status": "unknown",
                "surface": surface,
                "error": redact_secret(str(exc), self._all_secrets()),
            }, True

    def _blocked_write_response(
        self,
        surface: str,
        method: str,
        path: str,
        confirm_write: bool,
    ) -> dict[str, Any]:
        reasons: list[str] = []
        if not self.allow_writes_env:
            reasons.append("server UNIFI_MCP_ALLOW_WRITES is not enabled (set to 1 to permit writes)")
        if not confirm_write:
            reasons.append("tool argument confirm_write=true was not provided")
        return {
            "status": "blocked",
            "surface": surface,
            "method": method,
            "path": path,
            "error": f"Blocked mutating request {method} {path}: " + "; ".join(reasons) + ".",
        }

    def call_tool(self, name: str, arguments: Any) -> dict[str, Any]:
        if arguments is None:
            args: Mapping[str, Any] = {}
        elif isinstance(arguments, Mapping):
            args = arguments
        else:
            return {
                "content": [{"type": "text", "text": json.dumps({"status": "error", "error": "arguments must be an object."})}],
                "isError": True,
            }

        if name == "unifi_search":
            payload, is_error = self._run_search(args)
        elif name == "unifi_execute":
            payload, is_error = self._run_execute(args)
            payload = redact_payload(payload, self._all_secrets())
        else:
            return {
                "content": [{"type": "text", "text": json.dumps({"status": "error", "error": f"Unknown tool: {name}"})}],
                "isError": True,
            }

        return {
            "content": [{"type": "text", "text": _serialize_bounded(payload, secrets=self._all_secrets())}],
            "isError": is_error,
        }

    # --- JSON-RPC 2.0 protocol dispatcher ---

    def _handle_single_message(self, message: Any) -> dict[str, Any] | None:
        if not isinstance(message, Mapping):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request: expected JSON object."},
            }

        is_notification = "id" not in message
        msg_id = message.get("id")
        if not is_notification and not _is_valid_jsonrpc_id(msg_id):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request: invalid 'id' type."},
            }

        if message.get("jsonrpc") != "2.0":
            return {
                "jsonrpc": "2.0",
                "id": None if is_notification else msg_id,
                "error": {"code": -32600, "message": "Invalid Request: 'jsonrpc' must be '2.0'."},
            }

        method = message.get("method")
        params = message.get("params")

        if not isinstance(method, str) or not method:
            if is_notification:
                return None
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32600, "message": "Invalid Request: missing string 'method'."},
            }

        # Only suppress responses when 'id' is omitted (never drop requests carrying an 'id').
        if is_notification:
            return None

        try:
            if method == "initialize":
                req_version = params.get("protocolVersion") if isinstance(params, Mapping) else None
                negotiated = (
                    req_version if req_version in SUPPORTED_PROTOCOL_VERSIONS else DEFAULT_PROTOCOL_VERSION
                )
                self.negotiated_protocol_version = negotiated
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "protocolVersion": negotiated,
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                    },
                }

            if method == "ping":
                return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

            if method == "tools/list":
                return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": self.tool_definitions()}}

            if method == "tools/call":
                if not isinstance(params, Mapping) or not isinstance(params.get("name"), str):
                    return {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "error": {"code": -32602, "message": "Invalid params: expected {name, arguments?}."},
                    }
                result = self.call_tool(params["name"], params.get("arguments"))
                return {"jsonrpc": "2.0", "id": msg_id, "result": result}

            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        except Exception as exc:  # noqa: BLE001 - keep MCP stdio server alive with redacted error
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {
                    "code": -32603,
                    "message": redact_secret(f"Internal error: {exc}", self._all_secrets()),
                },
            }

    def handle_message(self, message: Any) -> dict[str, Any] | list[dict[str, Any]] | None:
        if isinstance(message, list):
            if not message:
                return {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Invalid Request: empty batch array."},
                }
            if self.negotiated_protocol_version != "2025-03-26":
                return {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": -32600,
                        "message": f"Invalid Request: JSON-RPC batching not supported under {self.negotiated_protocol_version}.",
                    },
                }
            if len(message) > MAX_BATCH_SIZE:
                return {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": -32600,
                        "message": f"Invalid Request: batch array exceeded maximum size of {MAX_BATCH_SIZE}.",
                    },
                }
            responses = [resp for item in message if (resp := self._handle_single_message(item)) is not None]
            return responses or None
        return self._handle_single_message(message)

    def serve_stdio(self, stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
        if stdin is None:
            _configure_utf8_stream(sys.stdin)
        if stdout is None:
            _configure_utf8_stream(sys.stdout)
        in_stream = sys.stdin if stdin is None else stdin
        out_stream = sys.stdout if stdout is None else stdout
        enc = (getattr(out_stream, "encoding", None) or "").lower().replace("_", "-")
        use_ensure_ascii = stdout is not None or enc not in ("utf-8", "utf8")

        while True:
            raw_line = in_stream.readline(MAX_STDIN_LINE_CHARS + 1)
            if not raw_line:
                break
            if len(raw_line) > MAX_STDIN_LINE_CHARS:
                if not raw_line.endswith("\n"):
                    while True:
                        chunk = in_stream.readline(MAX_STDIN_LINE_CHARS)
                        if not chunk or chunk.endswith("\n"):
                            break
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": -32600,
                        "message": f"Invalid Request: line exceeded maximum length of {MAX_STDIN_LINE_CHARS} characters.",
                    },
                }
                out_stream.write(json.dumps(err_resp, ensure_ascii=use_ensure_ascii) + "\n")
                out_stream.flush()
                continue
            line = raw_line.lstrip("\ufeff").strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except (json.JSONDecodeError, RecursionError) as exc:
                detail = exc.msg if isinstance(exc, json.JSONDecodeError) else "nesting depth exceeded"
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {detail}"},
                }
                out_stream.write(json.dumps(err_resp, ensure_ascii=use_ensure_ascii) + "\n")
                out_stream.flush()
                continue

            response = self.handle_message(msg)
            if response is not None:
                out_stream.write(json.dumps(response, ensure_ascii=use_ensure_ascii) + "\n")
                out_stream.flush()
        return 0


def build_server_from_env(
    *,
    env_file: str | Path | None = None,
    openapi_dir: str | Path | None = None,
    knowledge_dir: str | Path | None = None,
    environ: Mapping[str, str] | None = None,
    explicit_env_file: bool | None = None,
) -> UniFiMCPServer:
    root = _default_repo_root()
    base_env = os.environ if environ is None else environ
    cfg = load_config(
        env_file=env_file,
        environ=environ,
        explicit_env_file=explicit_env_file,
    )
    # Directory overrides and security policy flags come strictly from explicit args or process env, never .env files.
    spec_dir = Path(openapi_dir or base_env.get("UNIFI_OPENAPI_DIR") or (root / "exports" / "openapi"))
    kb_dir = Path(knowledge_dir or base_env.get("UNIFI_KNOWLEDGE_DIR") or (root / "knowledge"))
    return UniFiMCPServer(
        config=cfg,
        openapi_dir=spec_dir,
        knowledge_dir=kb_dir,
        allow_writes_env=_env_truthy("UNIFI_MCP_ALLOW_WRITES", base_env),
        allow_insecure_local=_env_truthy("UNIFI_ALLOW_INSECURE_LOCAL", base_env),
        allow_custom_cloud_host=_env_truthy("UNIFI_ALLOW_CUSTOM_CLOUD_HOST", base_env),
        use_env_proxies=_env_truthy("UNIFI_USE_ENV_PROXY", base_env),
    )
