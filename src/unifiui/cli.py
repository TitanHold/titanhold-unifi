"""Shared formatting, fixture loading, and CLI subcommands for unifiui."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Sequence

from .client import UniFiClient, UniFiError
from .config import UniFiConfig, load_config
from .openapi import (
    DEFAULT_ALLOWED_SPEC_HOSTS,
    diff_openapi_specs,
    fetch_openapi_spec,
    load_openapi_spec,
    search_openapi_spec,
)
from .mcp_server import build_server_from_env


def load_fixture_json(path: str | Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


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
        ca_bundle=cfg.ca_bundle or None,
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
            reported = host.get("reportedState") if isinstance(host.get("reportedState"), dict) else {}
            host_id = str(host.get("id", "-"))
            name = str(reported.get("name") or host.get("name") or "-")
            h_type = str(host.get("type") or reported.get("hardware", {}).get("shortname") or "-")
            state = str(reported.get("state") or host.get("state") or "-")
            lines.append(f"  {host_id:<26} {name:<28} {h_type:<14} {state:<12}")
    else:
        lines.append("  (none)")

    lines.append("")
    lines.append(f"Sites ({len(sites)}):")
    if sites:
        lines.append(f"  {'SITE_ID':<26} {'HOST_ID':<26} {'NAME':<28}")
        for site in sites:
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
        lines.append(f"Connector Probe: {json.dumps(data['connector_probe'], indent=2)}")
    return "\n".join(lines)


def summarize_isp_metrics(payload: Any) -> str:
    """Summarize ISP metrics payloads cleanly across varying API field layouts."""
    items = payload.get("data", []) if isinstance(payload, dict) else (payload if isinstance(payload, list) else [])
    lines = [f"ISP Metric Entries: {len(items)}"]
    for idx, entry in enumerate(items, start=1):
        if not isinstance(entry, dict):
            continue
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
            if isinstance(wan.get("avgLatency"), (int, float)):
                latencies.append(float(wan["avgLatency"]))
            if isinstance(wan.get("packetLoss"), (int, float)):
                losses.append(float(wan["packetLoss"]))
            if isinstance(wan.get("uptime"), (int, float)):
                uptimes.append(float(wan["uptime"]))
        avg_lat = f"{sum(latencies)/len(latencies):.1f}ms" if latencies else "n/a"
        avg_loss = f"{sum(losses)/len(losses):.2f}%" if losses else "n/a"
        avg_up = f"{sum(uptimes)/len(uptimes):.2f}%" if uptimes else "n/a"
        lines.append(
            f"  - {site_id} ({metric_type}, periods={len(periods)}): "
            f"avgLatency={avg_lat}, avgPacketLoss={avg_loss}, avgUptime={avg_up}"
        )
    return "\n".join(lines)


def run_health_check(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check local UniFi env config and optional /v1/whoami.")
    parser.add_argument("--env-file", default=".env", help="Path to optional .env file (default: .env).")
    parser.add_argument("--online", action="store_true", help="Verify UNIFI_API_KEY via GET /v1/whoami.")
    parser.add_argument("--offline-fixture", help="JSON fixture representing a whoami response.")
    args = parser.parse_args(argv)

    cfg = load_config(args.env_file)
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

    print(json.dumps(report, indent=2))
    return 0


def run_inventory(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fetch UniFi Site Manager hosts, sites, and devices.")
    parser.add_argument("--env-file", default=".env", help="Path to optional .env file.")
    parser.add_argument("--format", choices=("table", "json"), default="table", help="Output format.")
    parser.add_argument("--page-size", type=int, default=50, help="Page size for nextToken pagination.")
    parser.add_argument("--console-id", help="Optional console/host ID to probe via Cloud Connector.")
    parser.add_argument("--offline-fixture", help="JSON fixture with hosts/sites/devices keys.")
    args = parser.parse_args(argv)

    if args.offline_fixture:
        data = load_fixture_json(args.offline_fixture)
    else:
        cfg = load_config(args.env_file)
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
        print(json.dumps(data, indent=2))
    else:
        print(summarize_inventory(data))
    return 0


def run_isp_report(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fetch and summarize UniFi ISP WAN metrics.")
    parser.add_argument("--env-file", default=".env", help="Path to optional .env file.")
    parser.add_argument("--metric-type", choices=("5m", "1h"), default="1h", help="Metric rollup interval.")
    parser.add_argument("--duration", help="Relative window (e.g., 24h for 5m; 7d or 30d for 1h).")
    parser.add_argument("--begin-timestamp", help="ISO-8601 start timestamp.")
    parser.add_argument("--end-timestamp", help="ISO-8601 end timestamp.")
    parser.add_argument("--query-file", help="Optional JSON file for POST /v1/isp-metrics/{type}/query.")
    parser.add_argument("--format", choices=("table", "json"), default="table", help="Output format.")
    parser.add_argument("--offline-fixture", help="JSON fixture representing an isp-metrics response.")
    args = parser.parse_args(argv)

    if args.offline_fixture:
        payload = load_fixture_json(args.offline_fixture)
    else:
        cfg = load_config(args.env_file)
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
        print(json.dumps(payload, indent=2))
    else:
        print(summarize_isp_metrics(payload))
    return 0


def run_connector_proxy(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Send a read-only-by-default request via the UniFi Cloud Connector proxy."
    )
    parser.add_argument("--env-file", default=".env", help="Path to optional .env file.")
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
        print(json.dumps(load_fixture_json(args.offline_fixture), indent=2))
        return 0

    cfg = load_config(args.env_file)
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
    print(json.dumps(resp, indent=2))
    return 0


def run_openapi_tool(argv: Sequence[str] | None = None) -> int:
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


def run_mcp_server(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the 2-tool (unifi_search + unifi_execute) UniFi MCP stdio server."
    )
    parser.add_argument("--env-file", default=".env", help="Path to optional .env file.")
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
    parser = argparse.ArgumentParser(prog="unifiui", description="UniFi Site Manager & Integration API CLI.")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("health", help="Check env readiness and optional /v1/whoami.")
    sub.add_parser("inventory", help="List hosts, sites, and devices.")
    sub.add_parser("isp-report", help="Summarize ISP WAN metrics.")
    sub.add_parser("proxy", help="Query a console via Cloud Connector proxy.")
    sub.add_parser("openapi", help="Search, diff, or fetch OpenAPI JSON specs.")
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
        if cmd == "proxy":
            return run_connector_proxy(rest)
        if cmd == "openapi":
            return run_openapi_tool(rest)
        if cmd == "mcp":
            return run_mcp_server(rest)
        parser.error(f"Unknown command: {cmd}")
    except UniFiError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0
