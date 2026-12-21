"""Zero-dependency OpenAPI JSON fetch, search, and version-diff helpers."""

from __future__ import annotations

from dataclasses import dataclass
import http.client
import json
from pathlib import Path
import ssl
from typing import Any, Sequence
import urllib.error
import urllib.parse
import urllib.request

from .client import InvalidTargetError, UniFiError

DEFAULT_ALLOWED_SPEC_HOSTS = frozenset({"developer.ui.com", "api.ui.com", "unifi.ui.com"})
MAX_SPEC_BYTES = 20 * 1024 * 1024
_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})


@dataclass(frozen=True)
class EndpointRecord:
    """Normalized summary of one OpenAPI path + method operation."""

    method: str
    path: str
    operation_id: str
    summary: str
    tags: tuple[str, ...]
    parameters: tuple[str, ...]
    deprecated: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "path": self.path,
            "operationId": self.operation_id,
            "summary": self.summary,
            "tags": list(self.tags),
            "parameters": list(self.parameters),
            "deprecated": self.deprecated,
        }


def load_openapi_spec(path: str | Path, *, max_bytes: int = MAX_SPEC_BYTES) -> dict[str, Any]:
    """Load an OpenAPI JSON document from disk with size cap and UTF-8 validation."""
    spec_path = Path(path)
    try:
        size = spec_path.stat().st_size
        if size > max_bytes:
            raise UniFiError(
                f"OpenAPI spec '{path}' exceeded maximum size limit ({max_bytes} bytes)."
            )
        raw_text = spec_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise UniFiError(f"Failed reading OpenAPI JSON document at '{path}': {exc}") from exc
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise UniFiError(f"Invalid JSON in OpenAPI document at '{path}': {exc.msg}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("paths"), dict):
        raise UniFiError(f"Invalid OpenAPI JSON document at '{path}': missing object 'paths'.")
    return data


def _extract_param_names(path_item: dict[str, Any], op: dict[str, Any]) -> tuple[str, ...]:
    names: list[str] = []
    seen: set[str] = set()
    for source in (path_item.get("parameters"), op.get("parameters")):
        if not isinstance(source, list):
            continue
        for param in source:
            if not isinstance(param, dict):
                continue
            name = param.get("name")
            if isinstance(name, str) and name and name not in seen:
                seen.add(name)
                names.append(name)
    return tuple(names)


def extract_endpoints(spec: dict[str, Any]) -> dict[tuple[str, str], EndpointRecord]:
    """Extract all HTTP operations keyed by (METHOD, path)."""
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        raise UniFiError("OpenAPI document is missing a valid 'paths' object.")

    records: dict[tuple[str, str], EndpointRecord] = {}
    for route, path_item in paths.items():
        if not isinstance(route, str) or not isinstance(path_item, dict):
            continue
        for raw_method, op in path_item.items():
            method_l = raw_method.lower()
            if method_l not in _HTTP_METHODS or not isinstance(op, dict):
                continue
            method = method_l.upper()
            tags_raw = op.get("tags")
            tags = tuple(str(t) for t in tags_raw) if isinstance(tags_raw, list) else ()
            records[(method, route)] = EndpointRecord(
                method=method,
                path=route,
                operation_id=str(op.get("operationId") or ""),
                summary=str(op.get("summary") or op.get("description") or "").strip().splitlines()[0]
                if (op.get("summary") or op.get("description"))
                else "",
                tags=tags,
                parameters=_extract_param_names(path_item, op),
                deprecated=bool(op.get("deprecated", False)),
            )
    return records


def search_openapi_spec(
    spec: dict[str, Any],
    query: str = "",
    *,
    method: str | None = None,
    limit: int = 25,
) -> list[EndpointRecord]:
    """Search OpenAPI operations by substring match across path, summary, tags, and operationId."""
    needle = query.strip().lower()
    want_method = method.strip().upper() if method else None
    matches: list[EndpointRecord] = []

    for rec in sorted(extract_endpoints(spec).values(), key=lambda r: (r.path, r.method)):
        if want_method and rec.method != want_method:
            continue
        if needle:
            haystack = " ".join((rec.method, rec.path, rec.operation_id, rec.summary, " ".join(rec.tags))).lower()
            if needle not in haystack:
                continue
        matches.append(rec)
        if len(matches) >= max(1, limit):
            break
    return matches


def diff_openapi_specs(old_spec: dict[str, Any], new_spec: dict[str, Any]) -> dict[str, Any]:
    """Compare two OpenAPI JSON specs and summarize added, removed, and changed endpoints."""
    old_map = extract_endpoints(old_spec)
    new_map = extract_endpoints(new_spec)

    old_keys = set(old_map.keys())
    new_keys = set(new_map.keys())

    added = [new_map[k].to_dict() for k in sorted(new_keys - old_keys, key=lambda x: (x[1], x[0]))]
    removed = [old_map[k].to_dict() for k in sorted(old_keys - new_keys, key=lambda x: (x[1], x[0]))]
    changed: list[dict[str, Any]] = []

    for key in sorted(old_keys & new_keys, key=lambda x: (x[1], x[0])):
        prev = old_map[key]
        curr = new_map[key]
        diffs: dict[str, Any] = {}
        if prev.parameters != curr.parameters:
            diffs["parameters_added"] = sorted(set(curr.parameters) - set(prev.parameters))
            diffs["parameters_removed"] = sorted(set(prev.parameters) - set(curr.parameters))
        if prev.deprecated != curr.deprecated:
            diffs["deprecated"] = {"from": prev.deprecated, "to": curr.deprecated}
        if prev.summary != curr.summary:
            diffs["summary"] = {"from": prev.summary, "to": curr.summary}
        if diffs:
            changed.append({"method": curr.method, "path": curr.path, "changes": diffs})

    old_info = old_spec.get("info") if isinstance(old_spec.get("info"), dict) else {}
    new_info = new_spec.get("info") if isinstance(new_spec.get("info"), dict) else {}
    return {
        "old_version": old_info.get("version"),
        "new_version": new_info.get("version"),
        "summary": {
            "old_total": len(old_map),
            "new_total": len(new_map),
            "added": len(added),
            "removed": len(removed),
            "changed": len(changed),
        },
        "added": added,
        "removed": removed,
        "changed": changed,
    }


def validate_spec_url(url: str, *, allowed_hosts: Sequence[str] | None = None) -> str:
    """Validate an OpenAPI download URL (HTTPS only + host allowlist)."""
    cleaned = url.strip()
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme != "https":
        raise InvalidTargetError(f"Refusing non-HTTPS spec URL scheme '{parsed.scheme or 'missing'}'.")
    host = (parsed.hostname or "").rstrip(".").lower()
    if not host:
        raise InvalidTargetError("Spec URL is missing a hostname.")
    if parsed.username or parsed.password:
        raise InvalidTargetError("Spec URL must not embed credentials.")
    allow = {h.strip().rstrip(".").lower() for h in (allowed_hosts or DEFAULT_ALLOWED_SPEC_HOSTS) if h.strip()}
    if host not in allow:
        raise InvalidTargetError(
            f"Refusing spec host '{host}': allowed hosts are {sorted(allow)} (pass --allow-host to override)."
        )
    return cleaned


class _ValidatedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Re-validate every redirect hop against HTTPS and the host allowlist."""

    def __init__(self, allowed_hosts: Sequence[str] | None) -> None:
        super().__init__()
        self._allowed_hosts = allowed_hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        try:
            validate_spec_url(resolved, allowed_hosts=self._allowed_hosts)
        except InvalidTargetError:
            if fp is not None:
                fp.close()
            raise
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def fetch_openapi_spec(
    url: str,
    *,
    allowed_hosts: Sequence[str] | None = None,
    timeout_seconds: float = 25.0,
    max_bytes: int = MAX_SPEC_BYTES,
    use_env_proxies: bool = False,
) -> dict[str, Any]:
    """Download and validate an OpenAPI JSON spec over HTTPS (never sends API keys)."""
    safe_url = validate_spec_url(url, allowed_hosts=allowed_hosts)
    req = urllib.request.Request(
        safe_url,
        method="GET",
        headers={"Accept": "application/json", "User-Agent": "unifiuiapiai/0.1.0"},
    )
    ctx = ssl.create_default_context()
    handlers: list[urllib.request.BaseHandler] = []
    if not use_env_proxies:
        handlers.append(urllib.request.ProxyHandler({}))
    handlers.append(urllib.request.HTTPSHandler(context=ctx))
    handlers.append(_ValidatedRedirectHandler(allowed_hosts))
    opener = urllib.request.build_opener(*handlers)

    try:
        try:
            with opener.open(req, timeout=max(1.0, float(timeout_seconds))) as resp:
                raw = resp.read(max_bytes + 1)
                if len(raw) > max_bytes:
                    raise UniFiError(f"OpenAPI spec exceeded maximum size limit ({max_bytes} bytes).")
        except urllib.error.HTTPError as exc:
            try:
                raise UniFiError(f"Failed fetching OpenAPI spec: HTTP {exc.code}.") from exc
            finally:
                exc.close()
    except InvalidTargetError:
        raise
    except (urllib.error.URLError, http.client.HTTPException, ssl.SSLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise UniFiError(f"Network error fetching OpenAPI spec: {reason}") from exc

    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise UniFiError("Downloaded OpenAPI spec is not valid UTF-8 JSON.") from exc
    if not isinstance(parsed, dict) or not isinstance(parsed.get("paths"), dict):
        raise UniFiError("Downloaded JSON does not look like an OpenAPI spec (missing 'paths').")
    return parsed
