"""Shared formatting, fixture loading, and CLI subcommands for unifiui."""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import sys
from typing import Any, Sequence

from .audit import audit_inventory, format_audit_table, render_audit_html
from .client import UniFiClient, UniFiError, redact_payload, redact_secret
from .config import UniFiConfig, load_config, load_dotenv
from .container_lab import verify_container_stack
from .mcp_server import build_server_from_env
from .openapi import (
    DEFAULT_ALLOWED_SPEC_HOSTS,
    diff_openapi_specs,
    fetch_openapi_spec,
    load_openapi_spec,
    search_openapi_spec,
)
from .protect_ws import iter_events_from_fixture, stream_protect_events
from .webhook import verify_access_webhook_signature


def _configure_utf8_stdio() -> None:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
            except (OSError, ValueError, AttributeError):
                pass


def _finite_number(val: Any) -> float | None:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    f = float(val)
    return f if math.isfinite(f) else None


def _config_secrets(cfg: UniFiConfig | None) -> tuple[str, ...]:
    if cfg is None:
        return ()
    return tuple(v for v in (cfg.api_key, cfg.local_api_key, cfg.access_token, cfg.legacy_pass) if v)


def _dump_redacted_json(obj: Any, secrets: Sequence[str] = ()) -> str:
    scrubbed = redact_payload(obj, secrets)
    return redact_secret(json.dumps(scrubbed, indent=2), secrets)


def _resolve_env_file(arg_value: str | None) -> tuple[str, bool]:
    """Return (env_file_path, explicit_env_file) distinguishing default CWD .env from explicit --env-file."""
    if arg_value is None:
        return ".env", False
    return arg_value, True


def load_fixture_json(path: str | Path) -> Any:
    try:
        raw = Path(path).read_text(encoding="utf-8")
        return json.loads(raw)
    except (OSError, UnicodeDecodeError) as exc:
        raise UniFiError(f"Failed reading JSON file '{path}': {exc}") from exc
    except json.JSONDecodeError as exc:
        raise UniFiError(f"Invalid JSON in file '{path}': {exc.msg}") from exc


def _make_cloud_client(cfg: UniFiConfig, *, allow_writes: bool = False, timeout: float = 25.0) -> UniFiClient:
    if not cfg.api_key:
        raise UniFiError(
            "UNIFI_API_KEY is not set. Copy .env.example to .env and configure your key, "
            "or pass --offline-fixture."
        )
    return UniFiClient(
        api_key=cfg.api_key,
        base_url=cfg.api_base_url,
        channel=cfg.api_channel,
        ca_bundle=cfg.effective_cloud_ca_bundle(),
        allow_writes=allow_writes,
        timeout_seconds=timeout,
    )


def summarize_inventory(data: dict[str, Any]) -> str:
    """Format a compact text table summarizing hosts, sites, and devices."""
    lines: list[str] = []
    hosts = data.get("hosts", [])
    sites = data.get("sites", [])
    devices = data.get("devices", [])

    lines.append(f"Hosts ({len(hosts)}):")
    if hosts:
        lines.append(f"  {'ID':<26} {'NAME':<28} {'TYPE':<14} {'STATE':<12}")
        for host in hosts:
            if not isinstance(host, dict):
                continue
            reported = host.get("reportedState") if isinstance(host.get("reportedState"), dict) else {}
            hardware = reported.get("hardware") if isinstance(reported.get("hardware"), dict) else {}
            host_id = str(host.get("id", "-"))
            name = str(reported.get("name") or host.get("name") or "-")
            h_type = str(host.get("type") or hardware.get("shortname") or "-")
            state = str(reported.get("state") or host.get("state") or "-")
            lines.append(f"  {host_id:<26} {name:<28} {h_type:<14} {state:<12}")
    else:
        lines.append("  (none)")

    lines.append("")
    lines.append(f"Sites ({len(sites)}):")
    if sites:
        lines.append(f"  {'SITE_ID':<26} {'HOST_ID':<26} {'NAME':<28}")
        for site in sites:
            if not isinstance(site, dict):
                continue
            meta = site.get("meta") if isinstance(site.get("meta"), dict) else {}
            site_id = str(site.get("siteId") or site.get("id") or "-")
            host_id = str(site.get("hostId") or "-")
            name = str(meta.get("desc") or meta.get("name") or site.get("name") or "-")
            lines.append(f"  {site_id:<26} {host_id:<26} {name:<28}")
    else:
        lines.append("  (none)")

    lines.append("")
    total_devices = 0
    for entry in devices:
        if isinstance(entry, dict) and isinstance(entry.get("devices"), list):
            total_devices += len(entry["devices"])
        else:
            total_devices += 1
    lines.append(f"Devices: {total_devices}")
    if "connector_probe" in data:
        lines.append("")
        lines.append(f"Connector Probe: {_dump_redacted_json(data['connector_probe'])}")
    return "\n".join(lines)


def summarize_isp_metrics(payload: Any) -> str:
    """Summarize ISP metrics payloads cleanly across varying API field layouts."""
    raw_items = payload.get("data") if isinstance(payload, dict) else payload
    items = [e for e in raw_items if isinstance(e, dict)] if isinstance(raw_items, list) else []
    lines = [f"ISP Metric Entries: {len(items)}"]
    for idx, entry in enumerate(items, start=1):
        site_id = entry.get("siteId") or entry.get("hostId") or f"entry-{idx}"
        metric_type = entry.get("metricType") or "-"
        periods = entry.get("periods") if isinstance(entry.get("periods"), list) else []
        latencies: list[float] = []
        losses: list[float] = []
        uptimes: list[float] = []
        for period in periods:
            if not isinstance(period, dict):
                continue
            data = period.get("data") if isinstance(period.get("data"), dict) else {}
            wan = data.get("wan") if isinstance(data.get("wan"), dict) else {}
            lat = _finite_number(wan.get("avgLatency"))
            if lat is not None:
                latencies.append(lat)
            loss = _finite_number(wan.get("packetLoss"))
            if loss is not None:
                losses.append(loss)
            up = _finite_number(wan.get("uptime"))
            if up is not None:
                uptimes.append(up)
        avg_lat = f"{sum(latencies)/len(latencies):.1f}ms" if latencies else "n/a"
        avg_loss = f"{sum(losses)/len(losses):.2f}%" if losses else "n/a"
        avg_up = f"{sum(uptimes)/len(uptimes):.2f}%" if uptimes else "n/a"
        lines.append(
            f"  - {site_id} ({metric_type}, periods={len(periods)}): "
            f"avgLatency={avg_lat}, avgPacketLoss={avg_loss}, avgUptime={avg_up}"
        )
    return "\n".join(lines)


def run_health_check(argv: Sequence[str] | None = None) -> int:
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(description="Check local UniFi env config and optional /v1/whoami.")
    parser.add_argument("--env-file", default=None, help="Path to optional .env file (default: .env if present).")
    parser.add_argument("--online", action="store_true", help="Verify UNIFI_API_KEY via GET /v1/whoami.")
    parser.add_argument("--offline-fixture", help="JSON fixture representing a whoami response.")
    args = parser.parse_args(argv)

    env_path, is_explicit = _resolve_env_file(args.env_file)
    cfg = load_config(env_path, explicit_env_file=is_explicit)
    report: dict[str, Any] = {"config": cfg.redacted_summary()}
    if args.offline_fixture:
        report["whoami"] = load_fixture_json(args.offline_fixture)
        report["mode"] = "offline-fixture"
    elif args.online:
        client = _make_cloud_client(cfg)
        report["whoami"] = client.whoami()
        report["mode"] = "online"
    else:
        report["mode"] = "config-only"

    print(_dump_redacted_json(report, _config_secrets(cfg)))
    return 0


def run_inventory(argv: Sequence[str] | None = None) -> int:
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(description="Fetch UniFi Site Manager hosts, sites, and devices.")
    parser.add_argument("--env-file", default=None, help="Path to optional .env file (default: .env if present).")
    parser.add_argument("--format", choices=("table", "json"), default="table", help="Output format.")
    parser.add_argument("--page-size", type=int, default=50, help="Page size for nextToken pagination.")
    parser.add_argument("--console-id", help="Optional console/host ID to probe via Cloud Connector.")
    parser.add_argument("--offline-fixture", help="JSON fixture with hosts/sites/devices keys.")
    args = parser.parse_args(argv)

    secrets: tuple[str, ...] = ()
    if args.offline_fixture:
        data = load_fixture_json(args.offline_fixture)
        if not isinstance(data, dict):
            raise UniFiError("Inventory fixture JSON must be an object.")
    else:
        env_path, is_explicit = _resolve_env_file(args.env_file)
        cfg = load_config(env_path, explicit_env_file=is_explicit)
        secrets = _config_secrets(cfg)
        client = _make_cloud_client(cfg)
        data = {
            "hosts": client.list_hosts(page_size=args.page_size),
            "sites": client.list_sites(page_size=args.page_size),
            "devices": client.list_devices(page_size=args.page_size),
        }
        target_console = args.console_id or cfg.console_id
        if target_console:
            data["connector_probe"] = {
                "console_id": target_console,
                "network_info": client.connector_proxy(target_console, "network", "info"),
                "network_sites": client.connector_proxy(target_console, "network", "sites"),
            }

    if args.format == "json":
        print(_dump_redacted_json(data, secrets))
    else:
        print(redact_secret(summarize_inventory(redact_payload(data, secrets)), secrets))
    return 0


def run_isp_report(argv: Sequence[str] | None = None) -> int:
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(description="Fetch and summarize UniFi ISP WAN metrics.")
    parser.add_argument("--env-file", default=None, help="Path to optional .env file (default: .env if present).")
    parser.add_argument("--metric-type", choices=("5m", "1h"), default="1h", help="Metric rollup interval.")
    parser.add_argument("--duration", help="Relative window (e.g., 24h for 5m; 7d or 30d for 1h).")
    parser.add_argument("--begin-timestamp", help="ISO-8601 start timestamp.")
    parser.add_argument("--end-timestamp", help="ISO-8601 end timestamp.")
    parser.add_argument("--query-file", help="Optional JSON file for POST /v1/isp-metrics/{type}/query.")
    parser.add_argument("--format", choices=("table", "json"), default="table", help="Output format.")
    parser.add_argument("--offline-fixture", help="JSON fixture representing an isp-metrics response.")
    args = parser.parse_args(argv)

    secrets: tuple[str, ...] = ()
    if args.offline_fixture:
        payload = load_fixture_json(args.offline_fixture)
    else:
        env_path, is_explicit = _resolve_env_file(args.env_file)
        cfg = load_config(env_path, explicit_env_file=is_explicit)
        secrets = _config_secrets(cfg)
        client = _make_cloud_client(cfg)
        if args.query_file:
            query_body = load_fixture_json(args.query_file)
            payload = client.query_isp_metrics(args.metric_type, query_body)
        else:
            payload = client.get_isp_metrics(
                args.metric_type,
                duration=args.duration,
                begin_timestamp=args.begin_timestamp,
                end_timestamp=args.end_timestamp,
            )

    if args.format == "json":
        print(_dump_redacted_json(payload, secrets))
    else:
        print(redact_secret(summarize_isp_metrics(payload), secrets))
    return 0


def run_connector_proxy(argv: Sequence[str] | None = None) -> int:
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(
        description="Send a read-only-by-default request via the UniFi Cloud Connector proxy."
    )
    parser.add_argument("--env-file", default=None, help="Path to optional .env file (default: .env if present).")
    parser.add_argument("--console-id", help="Target console/host ID (defaults to UNIFI_CONSOLE_ID).")
    parser.add_argument(
        "--app",
        required=True,
        choices=("network", "protect", "access", "talk", "connect", "innerspace"),
    )
    parser.add_argument("--path", required=True, help="Relative path under integration/v1/ (e.g., info, sites).")
    parser.add_argument("--method", default="GET", help="HTTP method (default: GET).")
    parser.add_argument("--body-file", help="Optional JSON payload file for write calls.")
    parser.add_argument("--timeout", type=float, default=25.0, help="Request timeout (clamped <= 25s).")
    parser.add_argument("--allow-writes", action="store_true", help="Explicitly allow non-GET mutations.")
    parser.add_argument("--offline-fixture", help="JSON fixture to print instead of calling the API.")
    args = parser.parse_args(argv)

    if args.offline_fixture:
        print(_dump_redacted_json(load_fixture_json(args.offline_fixture)))
        return 0

    env_path, is_explicit = _resolve_env_file(args.env_file)
    cfg = load_config(env_path, explicit_env_file=is_explicit)
    console_id = args.console_id or cfg.console_id
    if not console_id:
        raise UniFiError("Pass --console-id or set UNIFI_CONSOLE_ID.")

    body = load_fixture_json(args.body_file) if args.body_file else None
    client = _make_cloud_client(cfg, allow_writes=args.allow_writes, timeout=args.timeout)
    resp = client.connector_proxy(
        console_id,
        args.app,
        args.path,
        method=args.method,
        body=body,
        timeout=args.timeout,
    )
    print(_dump_redacted_json(resp, _config_secrets(cfg)))
    return 0


def run_openapi_tool(argv: Sequence[str] | None = None) -> int:
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(description="Search, diff, or fetch UniFi OpenAPI JSON specs.")
    sub = parser.add_subparsers(dest="action", required=True)

    p_search = sub.add_parser("search", help="Search endpoints in a local OpenAPI JSON file.")
    p_search.add_argument("--spec", required=True, help="Path to OpenAPI JSON file.")
    p_search.add_argument("--query", default="", help="Substring to match against path/summary/tag/operationId.")
    p_search.add_argument("--method", help="Filter by HTTP method (GET, POST, PATCH, ...).")
    p_search.add_argument("--limit", type=int, default=25, help="Maximum matching operations to return.")
    p_search.add_argument("--format", choices=("table", "json"), default="table")

    p_diff = sub.add_parser("diff", help="Diff two local OpenAPI JSON files (old vs new).")
    p_diff.add_argument("--old", required=True, help="Path to older OpenAPI JSON file.")
    p_diff.add_argument("--new", required=True, help="Path to newer OpenAPI JSON file.")
    p_diff.add_argument("--format", choices=("table", "json"), default="table")

    p_fetch = sub.add_parser("fetch", help="Download an OpenAPI JSON spec over HTTPS (no API key sent).")
    p_fetch.add_argument("--url", required=True, help="HTTPS URL of the OpenAPI JSON spec.")
    p_fetch.add_argument("--out", required=True, help="Destination JSON path (e.g., exports/openapi/network.json).")
    p_fetch.add_argument(
        "--allow-host",
        action="append",
        dest="allow_hosts",
        help="Override default allowed HTTPS host(s) (defaults to developer.ui.com, api.ui.com, unifi.ui.com).",
    )

    args = parser.parse_args(argv)
    if args.action == "search":
        spec = load_openapi_spec(args.spec)
        results = search_openapi_spec(spec, args.query, method=args.method, limit=args.limit)
        if args.format == "json":
            print(json.dumps([r.to_dict() for r in results], indent=2))
        else:
            if not results:
                print("No matching endpoints.")
            for rec in results:
                dep = " [DEPRECATED]" if rec.deprecated else ""
                print(f"{rec.method:<7} {rec.path:<50} {rec.summary}{dep}")
        return 0

    if args.action == "diff":
        report = diff_openapi_specs(load_openapi_spec(args.old), load_openapi_spec(args.new))
        if args.format == "json":
            print(json.dumps(report, indent=2))
        else:
            s = report["summary"]
            print(
                f"OpenAPI diff ({report['old_version']} -> {report['new_version']}): "
                f"total {s['old_total']} -> {s['new_total']} "
                f"(+{s['added']} added, -{s['removed']} removed, ~{s['changed']} changed)"
            )
            for item in report["added"]:
                print(f"  + {item['method']:<7} {item['path']}  {item['summary']}")
            for item in report["removed"]:
                print(f"  - {item['method']:<7} {item['path']}  {item['summary']}")
            for item in report["changed"]:
                print(f"  ~ {item['method']:<7} {item['path']}  {json.dumps(item['changes'])}")
        return 0

    if args.action == "fetch":
        hosts = args.allow_hosts if args.allow_hosts else sorted(DEFAULT_ALLOWED_SPEC_HOSTS)
        spec = fetch_openapi_spec(args.url, allowed_hosts=hosts)
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(spec, indent=2) + "\n", encoding="utf-8")
        info = spec.get("info") if isinstance(spec.get("info"), dict) else {}
        print(
            json.dumps(
                {
                    "saved_to": str(out_path),
                    "title": info.get("title"),
                    "version": info.get("version"),
                    "paths": len(spec.get("paths", {})),
                },
                indent=2,
            )
        )
        return 0

    parser.error(f"Unknown action: {args.action}")
    return 1


def run_sdwan(argv: Sequence[str] | None = None) -> int:
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(description="List UniFi Site Magic / SD-WAN configs and optional status.")
    parser.add_argument("--env-file", default=None, help="Path to optional .env file (default: .env if present).")
    parser.add_argument("--config-id", help="Optional SD-WAN config ID to query live status.")
    parser.add_argument("--format", choices=("table", "json"), default="table")
    parser.add_argument("--offline-fixture", help="JSON fixture for sd-wan-configs or status response.")
    args = parser.parse_args(argv)

    secrets: tuple[str, ...] = ()
    if args.offline_fixture:
        data = load_fixture_json(args.offline_fixture)
    else:
        env_path, is_explicit = _resolve_env_file(args.env_file)
        cfg = load_config(env_path, explicit_env_file=is_explicit)
        secrets = _config_secrets(cfg)
        client = _make_cloud_client(cfg)
        if args.config_id:
            data = client.get_sd_wan_config_status(args.config_id)
        else:
            data = client.list_sd_wan_configs()

    if args.format == "json":
        print(_dump_redacted_json(data, secrets))
    else:
        items = data.get("data", []) if isinstance(data, dict) else (data if isinstance(data, list) else [data])
        print(f"SD-WAN Entries ({len(items)}):")
        if not items:
            print("  (none)")
        for item in items:
            if not isinstance(item, dict):
                continue
            cid = item.get("id") or "-"
            name = item.get("name") or "-"
            status = item.get("status") or item.get("state") or "unknown"
            print(redact_secret(f"  - {cid}  name={name}  status={status}", secrets))
    return 0


def _audit_should_fail(counts: dict[str, int], fail_on: str) -> bool:
    if fail_on == "never":
        return False
    if fail_on == "critical":
        return counts.get("critical", 0) > 0
    if fail_on == "warning":
        return counts.get("critical", 0) > 0 or counts.get("warning", 0) > 0
    if fail_on == "unknown":
        return (
            counts.get("critical", 0) > 0
            or counts.get("warning", 0) > 0
            or counts.get("unknown", 0) > 0
        )
    return False


def run_audit(argv: Sequence[str] | None = None) -> int:
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(
        description="Read-only UniFi fleet posture audit (UNKNOWN is never treated as HEALTHY)."
    )
    parser.add_argument("--env-file", default=None, help="Path to optional .env file (default: .env if present).")
    parser.add_argument("--page-size", type=int, default=50, help="Pagination page size.")
    parser.add_argument("--include-isp", action="store_true", help="Include 1h/7d ISP metrics in online audit.")
    parser.add_argument("--include-sdwan", action="store_true", help="Include SD-WAN configs in online audit.")
    parser.add_argument("--offline-fixture", help="JSON fixture with hosts/sites/devices (and optional isp_metrics/sdwan_configs).")
    parser.add_argument("--format", choices=("table", "json"), default="table")
    parser.add_argument("--html-out", help="Optional path to write standalone escaped HTML dashboard.")
    parser.add_argument(
        "--fail-on",
        choices=("never", "critical", "warning", "unknown"),
        default="never",
        help="Exit non-zero when findings reach the given severity (default: never).",
    )
    args = parser.parse_args(argv)

    isp_data = None
    sdwan_data = None
    secrets: tuple[str, ...] = ()
    if args.offline_fixture:
        raw = load_fixture_json(args.offline_fixture)
        if not isinstance(raw, dict):
            raise UniFiError("Audit fixture JSON must be an object with hosts/sites/devices keys.")
        inv = raw
        isp_data = raw.get("isp_metrics")
        sdwan_data = raw.get("sdwan_configs")
    else:
        env_path, is_explicit = _resolve_env_file(args.env_file)
        cfg = load_config(env_path, explicit_env_file=is_explicit)
        secrets = _config_secrets(cfg)
        client = _make_cloud_client(cfg)
        inv = {
            "hosts": client.list_hosts(page_size=args.page_size),
            "sites": client.list_sites(page_size=args.page_size),
            "devices": client.list_devices(page_size=args.page_size),
        }
        if args.include_isp:
            isp_data = client.get_isp_metrics("1h", duration="7d")
        if args.include_sdwan:
            sdwan_data = client.list_sd_wan_configs()

    report = redact_payload(audit_inventory(inv, isp_metrics=isp_data, sdwan_configs=sdwan_data), secrets)
    if args.html_out:
        out_path = Path(args.html_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(render_audit_html(report), encoding="utf-8")

    if args.format == "json":
        print(_dump_redacted_json(report, secrets))
    else:
        print(redact_secret(format_audit_table(report), secrets))
        if args.html_out:
            print(f"\nHTML report written to: {args.html_out}")
    return 1 if _audit_should_fail(report.get("counts", {}), args.fail_on) else 0


def run_search(argv: Sequence[str] | None = None) -> int:
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(
        description="Human CLI equivalent of MCP unifi_search (OpenAPI JSON + knowledge/ docs)."
    )
    parser.add_argument("--query", default="", help="Substring query.")
    parser.add_argument("--scope", choices=("all", "openapi", "knowledge"), default="all")
    parser.add_argument("--app", help="Filter spec/doc filename (e.g., network, protect, innerspace).")
    parser.add_argument("--method", help="Filter OpenAPI HTTP method.")
    parser.add_argument("--path", help="Exact OpenAPI path filter (pairs with --detail).")
    parser.add_argument("--detail", action="store_true", help="Include full OpenAPI operation schema.")
    parser.add_argument("--limit", type=int, default=15, help="Max matches per category (1..50).")
    parser.add_argument("--openapi-dir", help="Override OpenAPI JSON directory.")
    parser.add_argument("--knowledge-dir", help="Override knowledge Markdown directory.")
    parser.add_argument("--format", choices=("table", "json"), default="table")
    args = parser.parse_args(argv)

    server = build_server_from_env(
        env_file=None,
        openapi_dir=args.openapi_dir,
        knowledge_dir=args.knowledge_dir,
    )
    payload, is_err = server.search(
        {
            k: v
            for k, v in {
                "query": args.query,
                "scope": args.scope,
                "app": args.app,
                "method": args.method.upper() if args.method else None,
                "path": args.path,
                "detail": args.detail,
                "limit": args.limit,
            }.items()
            if v is not None
        }
    )
    if args.format == "json" or is_err:
        print(redact_secret(json.dumps(payload, indent=2), server._all_secrets()))  # noqa: SLF001
        return 1 if is_err else 0

    eps = payload.get("endpoint_matches", [])
    kbs = payload.get("knowledge_matches", [])
    print(f"OpenAPI specs loaded: {', '.join(payload.get('openapi_specs_loaded', [])) or '(none)'}")
    if payload.get("spec_errors"):
        print("Spec errors:")
        for err_msg in payload["spec_errors"]:
            print(f"  - {err_msg}")
    if payload.get("hint"):
        print(f"Hint: {payload['hint']}")
    print(f"\nEndpoints ({len(eps)}):")
    for rec in eps:
        print(f"  {rec['method']:<7} {rec['path']:<48} {rec['summary']} [{rec['spec']}]")
        if args.detail:
            if "operation_detail" in rec:
                print(json.dumps(rec["operation_detail"], indent=4))
            elif "operation_detail_preview" in rec:
                print("  [truncated preview]")
                print(rec["operation_detail_preview"])
    print(f"\nKnowledge ({len(kbs)}):")
    for hit in kbs:
        print(f"  {hit['file']}:{hit['line']} ({hit['heading']}): {hit['snippet']}")
    return 0


def run_request(argv: Sequence[str] | None = None) -> int:
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(
        description="Human CLI equivalent of MCP unifi_execute across all 4 UniFi API surfaces."
    )
    parser.add_argument("--env-file", default=None, help="Path to optional .env file (default: .env if present).")
    parser.add_argument(
        "--surface",
        required=True,
        choices=("site_manager", "cloud_connector", "local_integration", "access_local"),
    )
    parser.add_argument("--path", required=True, help="Target API path.")
    parser.add_argument("--method", default="GET", help="HTTP verb (default: GET).")
    parser.add_argument("--console-id", help="Host/console ID for cloud_connector.")
    parser.add_argument(
        "--app",
        choices=("network", "protect", "access", "talk", "connect", "innerspace"),
        help="App for cloud_connector or local_integration.",
    )
    parser.add_argument("--params-json", help="Optional JSON string of query parameters.")
    parser.add_argument("--body-file", help="Optional JSON payload file.")
    parser.add_argument("--paginate", action="store_true", help="Follow nextToken pages (site_manager GET).")
    parser.add_argument("--max-pages", type=int, default=10, help="Max pagination pages (1..20).")
    parser.add_argument("--timeout", type=float, default=25.0, help="Timeout seconds (clamped <=25s on proxy).")
    parser.add_argument("--allow-writes", action="store_true", help="Explicitly allow non-read-only methods.")
    parser.add_argument("--insecure-local", action="store_true", help="Allow self-signed TLS on LAN console only.")
    parser.add_argument("--offline-fixture", help="JSON fixture to print instead of hitting network.")
    args = parser.parse_args(argv)

    if args.offline_fixture:
        print(_dump_redacted_json(load_fixture_json(args.offline_fixture)))
        return 0

    env_path, is_explicit = _resolve_env_file(args.env_file)
    server = build_server_from_env(env_file=env_path, explicit_env_file=is_explicit)
    server.allow_writes_env = bool(args.allow_writes)
    server.allow_insecure_local = bool(args.insecure_local)

    req_args: dict[str, Any] = {
        "surface": args.surface,
        "path": args.path,
        "method": args.method.upper(),
        "paginate": args.paginate,
        "max_pages": args.max_pages,
        "timeout_seconds": args.timeout,
        "confirm_write": bool(args.allow_writes),
    }
    if args.console_id:
        req_args["console_id"] = args.console_id
    if args.app:
        req_args["app"] = args.app
    if args.params_json:
        try:
            req_args["params"] = json.loads(args.params_json)
        except json.JSONDecodeError as exc:
            raise UniFiError(f"Invalid JSON passed to --params-json: {exc.msg}") from exc
    if args.body_file:
        req_args["body"] = load_fixture_json(args.body_file)

    payload, is_err = server.execute(req_args)
    print(_dump_redacted_json(payload, server._all_secrets()))  # noqa: SLF001
    return 1 if is_err else 0


def run_webhook_verify(argv: Sequence[str] | None = None) -> int:
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(description="Verify a UniFi Access HMAC-SHA256 webhook signature.")
    parser.add_argument("--env-file", default=None, help="Path to optional .env file (default: .env if present).")
    parser.add_argument("--body-file", required=True, help="Path to raw webhook request body bytes.")
    parser.add_argument("--signature", required=True, help="Signature header value (t=...,v1=..., sha256=..., or hex).")
    parser.add_argument(
        "--secret-env",
        default="UNIFI_ACCESS_WEBHOOK_SECRET",
        help="Environment variable holding the shared webhook secret.",
    )
    parser.add_argument("--tolerance", type=int, default=300, help="Replay window seconds for t=/v1= headers.")
    args = parser.parse_args(argv)

    import os

    env_path, _ = _resolve_env_file(args.env_file)
    secret = os.environ.get(args.secret_env, "")
    if not secret and env_path:
        secret = load_dotenv(env_path, mutate_environ=False).get(args.secret_env, "")
    try:
        raw_body = Path(args.body_file).read_bytes()
    except OSError as exc:
        raise UniFiError(f"Failed reading webhook body file '{args.body_file}': {exc}") from exc
    try:
        result = verify_access_webhook_signature(
            raw_body,
            args.signature,
            secret,
            tolerance_seconds=args.tolerance,
        )
    except ValueError as exc:
        raise UniFiError(str(exc)) from exc
    print(redact_secret(json.dumps(result.to_dict(), indent=2), (secret,) if secret else ()))
    return 0 if result.valid else 1


def run_protect_ws(argv: Sequence[str] | None = None) -> int:
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(
        description="Stream local UniFi Protect WebSocket events (WS /proxy/protect/integration/v1/subscribe/events)."
    )
    parser.add_argument("--env-file", default=None, help="Path to optional .env file (default: .env if present).")
    parser.add_argument("--console-url", help="Local console https:// URL (defaults to UNIFI_CONSOLE_URL).")
    parser.add_argument("--max-events", type=int, help="Stop after N events.")
    parser.add_argument("--duration", type=float, help="Stop after N seconds.")
    parser.add_argument("--ca-bundle", help="Optional CA certificate PEM for self-signed console.")
    parser.add_argument("--insecure-local", action="store_true", help="Skip TLS verify on trusted LAN only.")
    parser.add_argument("--offline-fixture", help="JSON array or NDJSON fixture file for offline playback.")
    args = parser.parse_args(argv)

    if args.offline_fixture:
        for ev in iter_events_from_fixture(args.offline_fixture, max_events=args.max_events):
            print(json.dumps(ev))
        return 0

    env_path, is_explicit = _resolve_env_file(args.env_file)
    cfg = load_config(env_path, explicit_env_file=is_explicit)
    console_url = args.console_url or cfg.console_url
    if not console_url:
        raise UniFiError("Pass --console-url or set UNIFI_CONSOLE_URL.")
    for text in stream_protect_events(
        console_url,
        cfg.local_api_key,
        ca_bundle=args.ca_bundle or cfg.effective_local_ca_bundle(),
        insecure=args.insecure_local,
        max_events=args.max_events,
        duration_seconds=args.duration,
    ):
        print(text, flush=True)
    return 0


def run_container_verify(argv: Sequence[str] | None = None) -> int:
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(
        description="Verify a running containerized UniFi Network App or UniFi OS Server instance."
    )
    parser.add_argument("--env-file", default=None, help="Path to optional .env file (default: .env if present).")
    parser.add_argument("--url", required=True, help="Container HTTPS base URL (e.g., https://127.0.0.1:8443).")
    parser.add_argument(
        "--mode",
        choices=("unifi-network", "unifi-os-server"),
        default="unifi-network",
        help="Container flavor to verify.",
    )
    parser.add_argument("--wait-seconds", type=float, default=120.0, help="Seconds to wait for readiness.")
    parser.add_argument("--poll-interval", type=float, default=2.0, help="Seconds between readiness polls.")
    parser.add_argument("--ca-bundle", help="Optional PEM CA/cert bundle for self-signed container TLS.")
    parser.add_argument(
        "--insecure-local",
        action="store_true",
        help="Allow self-signed TLS on local container (strictly forbidden for *.ui.com / ui.com and non-local hosts).",
    )
    parser.add_argument("--export-cert", help="Optional path to save the container's TLS certificate PEM.")
    parser.add_argument(
        "--probe-auth",
        action="store_true",
        help="Explicitly send UNIFI_LOCAL_API_KEY to probe /proxy/network/integration/v1/ endpoints.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero if report status is not 'ok'.",
    )
    args = parser.parse_args(argv)

    env_path, is_explicit = _resolve_env_file(args.env_file)
    cfg = load_config(env_path, explicit_env_file=is_explicit)
    local_key = cfg.local_api_key if args.probe_auth else ""
    report = verify_container_stack(
        args.url,
        mode=args.mode,
        wait_seconds=args.wait_seconds,
        poll_interval=args.poll_interval,
        ca_bundle=args.ca_bundle or cfg.effective_local_ca_bundle(),
        insecure_local=bool(args.insecure_local),
        export_cert=args.export_cert,
        local_api_key=local_key,
    )
    print(_dump_redacted_json(report, _config_secrets(cfg)))
    if args.strict and report.get("status") != "ok":
        return 1
    return 0


def run_mock_server(argv: Sequence[str] | None = None) -> int:
    _configure_utf8_stdio()
    import time
    from .mock_server import MockUniFiLab

    parser = argparse.ArgumentParser(
        description="Start a local real-TLS/WSS Mock UniFi Lab bound strictly to 127.0.0.1."
    )
    parser.add_argument("--http-port", type=int, default=0, help="Port for HTTPS/HTTP API server (0 = ephemeral).")
    parser.add_argument("--ws-port", type=int, default=0, help="Port for WSS/WS Protect stream server (0 = ephemeral).")
    parser.add_argument("--tls-dir", default="exports/mock-tls", help="Directory for ephemeral CA/cert files (gitignored).")
    parser.add_argument("--no-tls", action="store_true", help="Run HTTP/WS without TLS if openssl is unavailable.")
    parser.add_argument("--duration", type=float, help="Automatically stop after N seconds.")
    args = parser.parse_args(argv)

    with MockUniFiLab(
        use_tls=not args.no_tls,
        http_port=args.http_port,
        ws_port=args.ws_port,
        tls_dir=None if args.no_tls else args.tls_dir,
    ) as lab:
        print(json.dumps(lab.public_connection_info(), indent=2), flush=True)
        try:
            if args.duration is not None:
                time.sleep(max(0.0, args.duration))
            else:
                while True:
                    time.sleep(1.0)
        except KeyboardInterrupt:
            pass
    return 0


def run_mcp_server(argv: Sequence[str] | None = None) -> int:
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(
        description="Run the 2-tool (unifi_search + unifi_execute) UniFi MCP stdio server."
    )
    parser.add_argument(
        "--env-file",
        default=None,
        help="Optional explicit path to a .env file (not auto-loaded from CWD for safety).",
    )
    parser.add_argument("--openapi-dir", help="Directory containing cached OpenAPI JSON specs.")
    parser.add_argument("--knowledge-dir", help="Directory containing Markdown knowledge docs.")
    args = parser.parse_args(argv)

    server = build_server_from_env(
        env_file=args.env_file,
        openapi_dir=args.openapi_dir,
        knowledge_dir=args.knowledge_dir,
    )
    return server.serve_stdio()


def main(argv: Sequence[str] | None = None) -> int:
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(prog="unifiui", description="UniFi Site Manager & Integration API CLI.")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("health", help="Check env readiness and optional /v1/whoami.")
    sub.add_parser("inventory", help="List hosts, sites, and devices.")
    sub.add_parser("isp-report", help="Summarize ISP WAN metrics.")
    sub.add_parser("sdwan", help="List Site Magic / SD-WAN configs and status.")
    sub.add_parser("audit", help="Run read-only fleet posture audit (table/JSON/HTML).")
    sub.add_parser("search", help="Search OpenAPI specs and knowledge/ docs.")
    sub.add_parser("request", help="Execute validated call across all 4 API surfaces.")
    sub.add_parser("proxy", help="Query a console via Cloud Connector proxy.")
    sub.add_parser("openapi", help="Search, diff, or fetch OpenAPI JSON specs.")
    sub.add_parser("webhook-verify", help="Verify UniFi Access HMAC-SHA256 webhook signature.")
    sub.add_parser("protect-ws", help="Stream local UniFi Protect WebSocket events.")
    sub.add_parser("mock-server", help="Start local real-TLS/WSS Mock UniFi Lab (127.0.0.1).")
    sub.add_parser("container-verify", help="Verify a running containerized self-hosted UniFi stack.")
    sub.add_parser("mcp", help="Run the 2-tool MCP stdio server.")

    args_list = list(sys.argv[1:] if argv is None else argv)
    if not args_list or args_list[0] in ("-h", "--help"):
        parser.print_help()
        return 0

    cmd, rest = args_list[0], args_list[1:]
    try:
        if cmd == "health":
            return run_health_check(rest)
        if cmd == "inventory":
            return run_inventory(rest)
        if cmd == "isp-report":
            return run_isp_report(rest)
        if cmd == "sdwan":
            return run_sdwan(rest)
        if cmd == "audit":
            return run_audit(rest)
        if cmd == "search":
            return run_search(rest)
        if cmd == "request":
            return run_request(rest)
        if cmd == "proxy":
            return run_connector_proxy(rest)
        if cmd == "openapi":
            return run_openapi_tool(rest)
        if cmd == "webhook-verify":
            return run_webhook_verify(rest)
        if cmd == "protect-ws":
            return run_protect_ws(rest)
        if cmd == "mock-server":
            return run_mock_server(rest)
        if cmd == "container-verify":
            return run_container_verify(rest)
        if cmd == "mcp":
            return run_mcp_server(rest)
        parser.error(f"Unknown command: {cmd}")
    except UniFiError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0
