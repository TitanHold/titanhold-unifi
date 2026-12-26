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
MAX_REF_DEPTH = 32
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
    except RecursionError as exc:
        raise UniFiError(f"OpenAPI JSON document at '{path}' exceeded maximum nesting depth.") from exc
    if not isinstance(data, dict) or not isinstance(data.get("paths"), dict):
        raise UniFiError(f"Invalid OpenAPI JSON document at '{path}': missing object 'paths'.")
    return data


def _resolve_local_ref(
    spec: dict[str, Any],
    obj: Any,
    *,
    _seen: frozenset[str] = frozenset(),
    _depth: int = 0,
) -> dict[str, Any] | None:
    """Resolve local JSON Pointer $ref ('#/...') safely with cycle and depth protection."""
    if _depth > MAX_REF_DEPTH:
        return None
    if not isinstance(obj, dict):
        return None
    ref = obj.get("$ref")
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return obj
    if ref in _seen:
        return None
    node: Any = spec
    for part in ref[2:].split("/"):
        token = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, dict) or token not in node:
            return None
        node = node[token]
    if not isinstance(node, dict):
        return None
    resolved = _resolve_local_ref(spec, node, _seen=_seen | {ref}, _depth=_depth + 1)
    if resolved is None:
        return None
    # Preserve sibling overrides when present (OpenAPI 3.1).
    siblings = {k: v for k, v in obj.items() if k != "$ref"}
    return {**resolved, **siblings} if siblings else resolved


def _extract_merged_params(
    spec: dict[str, Any],
    path_item: dict[str, Any],
    op: dict[str, Any],
) -> dict[tuple[str, str], dict[str, Any]]:
    """Merge path-level and op-level parameters keyed by (name, in), resolving local $ref."""
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for source in (path_item.get("parameters"), op.get("parameters")):
        if not isinstance(source, list):
            continue
        for raw_param in source:
            param = _resolve_local_ref(spec, raw_param)
            if not isinstance(param, dict):
                continue
            name = param.get("name")
            location = str(param.get("in") or "")
            if isinstance(name, str) and name:
                merged[(name, location)] = param
    return merged


def _extract_param_names(spec: dict[str, Any], path_item: dict[str, Any], op: dict[str, Any]) -> tuple[str, ...]:
    merged = _extract_merged_params(spec, path_item, op)
    names: list[str] = []
    seen: set[str] = set()
    for name, _loc in merged:
        if name not in seen:
            seen.add(name)
            names.append(name)
    return tuple(names)


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _first_summary_line(op: dict[str, Any]) -> str:
    for field in ("summary", "description"):
        raw = op.get(field)
        if raw is None:
            continue
        cleaned = str(raw).strip()
        if cleaned:
            lines = cleaned.splitlines()
            if lines:
                return lines[0].strip()
    return ""


def _iter_operations(spec: dict[str, Any]) -> dict[tuple[str, str], tuple[dict[str, Any], dict[str, Any]]]:
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        raise UniFiError("OpenAPI document is missing a valid 'paths' object.")
    ops: dict[tuple[str, str], tuple[dict[str, Any], dict[str, Any]]] = {}
    for route, raw_path_item in paths.items():
        if not isinstance(route, str):
            continue
        path_item = _resolve_local_ref(spec, raw_path_item)
        if not isinstance(path_item, dict):
            continue
        for raw_method, op in path_item.items():
            method_l = raw_method.lower()
            if method_l not in _HTTP_METHODS or not isinstance(op, dict):
                continue
            ops[(method_l.upper(), route)] = (path_item, op)
    return ops


def extract_endpoints(spec: dict[str, Any]) -> dict[tuple[str, str], EndpointRecord]:
    """Extract all HTTP operations keyed by (METHOD, path)."""
    records: dict[tuple[str, str], EndpointRecord] = {}
    for (method, route), (path_item, op) in _iter_operations(spec).items():
        tags_raw = op.get("tags")
        tags = tuple(str(t) for t in tags_raw) if isinstance(tags_raw, list) else ()
        records[(method, route)] = EndpointRecord(
            method=method,
            path=route,
            operation_id=str(op.get("operationId") or ""),
            summary=_first_summary_line(op),
            tags=tags,
            parameters=_extract_param_names(spec, path_item, op),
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
    old_ops = _iter_operations(old_spec)
    new_ops = _iter_operations(new_spec)

    old_keys = set(old_map.keys())
    new_keys = set(new_map.keys())

    added = [new_map[k].to_dict() for k in sorted(new_keys - old_keys, key=lambda x: (x[1], x[0]))]
    removed = [old_map[k].to_dict() for k in sorted(old_keys - new_keys, key=lambda x: (x[1], x[0]))]
    changed: list[dict[str, Any]] = []

    for key in sorted(old_keys & new_keys, key=lambda x: (x[1], x[0])):
        prev = old_map[key]
        curr = new_map[key]
        prev_pi, prev_op = old_ops[key]
        curr_pi, curr_op = new_ops[key]
        diffs: dict[str, Any] = {}

        if set(prev.parameters) != set(curr.parameters):
            diffs["parameters_added"] = sorted(set(curr.parameters) - set(prev.parameters))
            diffs["parameters_removed"] = sorted(set(prev.parameters) - set(curr.parameters))

        prev_params = _extract_merged_params(old_spec, prev_pi, prev_op)
        curr_params = _extract_merged_params(new_spec, curr_pi, curr_op)
        if set(prev_params.keys()) != set(curr_params.keys()):
            added_locs = sorted(f"{n}:{loc}" for n, loc in set(curr_params.keys()) - set(prev_params.keys()))
            removed_locs = sorted(f"{n}:{loc}" for n, loc in set(prev_params.keys()) - set(curr_params.keys()))
            if added_locs or removed_locs:
                diffs["parameters_locations_changed"] = {"added": added_locs, "removed": removed_locs}
        req_changes = []
        for pk in sorted(set(prev_params.keys()) & set(curr_params.keys())):
            old_req = bool(prev_params[pk].get("required", False))
            new_req = bool(curr_params[pk].get("required", False))
            if old_req != new_req:
                req_changes.append({"name": pk[0], "in": pk[1], "from": old_req, "to": new_req})
        if req_changes:
            diffs["parameters_required_changed"] = req_changes

        if _canonical_json(prev_op.get("requestBody")) != _canonical_json(curr_op.get("requestBody")):
            diffs["request_body_changed"] = True
        if _canonical_json(prev_op.get("responses")) != _canonical_json(curr_op.get("responses")):
            diffs["responses_changed"] = True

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
    if not isinstance(url, str):
        raise InvalidTargetError("Spec URL must be a string.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise InvalidTargetError("Spec URL must not contain control characters.")
    cleaned = url.strip()
    if "\\" in cleaned or any(ch.isspace() for ch in cleaned):
        raise InvalidTargetError("Spec URL must not contain backslashes or whitespace.")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme != "https":
        raise InvalidTargetError(f"Refusing non-HTTPS spec URL scheme '{parsed.scheme or 'missing'}'.")
    host = (parsed.hostname or "").rstrip(".").lower()
    if not host:
        raise InvalidTargetError("Spec URL is missing a hostname.")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise InvalidTargetError(f"Invalid port in spec URL: {exc}") from exc
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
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
    ca_bundle: str | None = None,
    use_env_proxies: bool = False,
) -> dict[str, Any]:
    """Download and validate an OpenAPI JSON spec over HTTPS (never sends API keys)."""
    safe_url = validate_spec_url(url, allowed_hosts=allowed_hosts)
    req = urllib.request.Request(
        safe_url,
        method="GET",
        headers={"Accept": "application/json", "User-Agent": "titanhold-unifi/0.1.0"},
    )
    try:
        ctx = ssl.create_default_context(cafile=ca_bundle) if ca_bundle else ssl.create_default_context()
    except (OSError, ssl.SSLError, ValueError) as exc:
        raise UniFiError(f"Failed to load TLS configuration: {exc}") from exc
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
    except RecursionError as exc:
        raise UniFiError("Downloaded OpenAPI spec exceeded maximum nesting depth.") from exc
    if not isinstance(parsed, dict) or not isinstance(parsed.get("paths"), dict):
        raise UniFiError("Downloaded JSON does not look like an OpenAPI spec (missing 'paths').")
    return parsed
