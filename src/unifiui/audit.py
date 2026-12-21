"""Read-only UniFi fleet posture auditor and escaped standalone HTML report.

Invariant: UNKNOWN is never coerced to HEALTHY. Missing metrics, unrecognized
states, or absent firmware versions are recorded explicitly as 'unknown'.
"""

from __future__ import annotations

from datetime import datetime, timezone
import html
import re
from typing import Any

_SEMVER_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")
MIN_CLOUD_CONNECTOR_OS = (5, 0, 3)


def _parse_version_tuple(raw: Any) -> tuple[int, int, int] | None:
    if not isinstance(raw, str):
        return None
    m = _SEMVER_RE.search(raw)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _add_finding(
    findings: list[dict[str, str]],
    *,
    scope: str,
    target: str,
    check: str,
    status: str,
    detail: str,
) -> None:
    findings.append(
        {
            "scope": scope,
            "target": target,
            "check": check,
            "status": status,
            "detail": detail,
        }
    )


def audit_inventory(
    inventory: dict[str, Any],
    *,
    isp_metrics: Any | None = None,
    sdwan_configs: Any | None = None,
) -> dict[str, Any]:
    """Produce a read-only posture audit from inventory and optional telemetry."""
    findings: list[dict[str, str]] = []
    hosts = inventory.get("hosts") if isinstance(inventory.get("hosts"), list) else []
    sites = inventory.get("sites") if isinstance(inventory.get("sites"), list) else []
    devices = inventory.get("devices") if isinstance(inventory.get("devices"), list) else []

    if not hosts:
        _add_finding(
            findings,
            scope="fleet",
            target="hosts",
            check="hosts_present",
            status="unknown",
            detail="No hosts reported; connectivity and firmware status could not be assessed.",
        )

    for host in hosts:
        if not isinstance(host, dict):
            continue
        reported = host.get("reportedState") if isinstance(host.get("reportedState"), dict) else {}
        host_id = str(host.get("id") or "unknown-host")
        name = str(reported.get("name") or host.get("name") or host_id)
        label = f"{name} ({host_id})" if name != host_id else host_id

        raw_state = reported.get("state") or host.get("state")
        state = str(raw_state).strip().lower() if raw_state is not None else ""
        if state in ("connected", "online", "up"):
            _add_finding(findings, scope="host", target=label, check="connectivity", status="healthy", detail=f"Reported state: {state}.")
        elif state in ("disconnected", "offline", "down"):
            _add_finding(findings, scope="host", target=label, check="connectivity", status="critical", detail=f"Reported state: {state}.")
        else:
            _add_finding(
                findings,
                scope="host",
                target=label,
                check="connectivity",
                status="unknown",
                detail=f"Unrecognized or missing host state ({raw_state!r}).",
            )

        raw_ver = reported.get("version") or host.get("version")
        ver = _parse_version_tuple(raw_ver)
        if ver is None:
            _add_finding(
                findings,
                scope="host",
                target=label,
                check="cloud_connector_os",
                status="unknown",
                detail="UniFi OS version missing; Cloud Connector (>= 5.0.3) compatibility unknown.",
            )
        elif ver >= MIN_CLOUD_CONNECTOR_OS:
            _add_finding(
                findings,
                scope="host",
                target=label,
                check="cloud_connector_os",
                status="healthy",
                detail=f"Version {ver[0]}.{ver[1]}.{ver[2]} meets >= 5.0.3.",
            )
        else:
            _add_finding(
                findings,
                scope="host",
                target=label,
                check="cloud_connector_os",
                status="warning",
                detail=f"Version {ver[0]}.{ver[1]}.{ver[2]} is below Cloud Connector minimum 5.0.3.",
            )

    if not sites:
        _add_finding(
            findings,
            scope="fleet",
            target="sites",
            check="sites_present",
            status="unknown",
            detail="No sites returned; per-site health cannot be verified.",
        )

    device_count = 0
    offline_devices = 0
    unknown_device_states = 0
    for entry in devices:
        nested = entry.get("devices") if isinstance(entry, dict) and isinstance(entry.get("devices"), list) else [entry]
        for dev in nested:
            if not isinstance(dev, dict):
                continue
            device_count += 1
            raw_ds = dev.get("status") or dev.get("state")
            ds = str(raw_ds).strip().lower() if raw_ds is not None else ""
            if ds in ("online", "connected", "up", "1"):
                continue
            if ds in ("offline", "disconnected", "down", "0"):
                offline_devices += 1
            else:
                unknown_device_states += 1

    if device_count == 0:
        _add_finding(
            findings,
            scope="fleet",
            target="devices",
            check="device_inventory",
            status="unknown",
            detail="No devices reported in inventory snapshot.",
        )
    elif offline_devices > 0:
        _add_finding(
            findings,
            scope="fleet",
            target="devices",
            check="device_inventory",
            status="critical",
            detail=f"{offline_devices} of {device_count} device(s) offline ({unknown_device_states} unknown).",
        )
    elif unknown_device_states > 0:
        _add_finding(
            findings,
            scope="fleet",
            target="devices",
            check="device_inventory",
            status="unknown",
            detail=f"{unknown_device_states} of {device_count} device(s) have unknown status.",
        )
    else:
        _add_finding(
            findings,
            scope="fleet",
            target="devices",
            check="device_inventory",
            status="healthy",
            detail=f"All {device_count} reported device(s) online.",
        )

    # Optional ISP metrics assessment
    if isp_metrics is None:
        _add_finding(
            findings,
            scope="wan",
            target="isp-metrics",
            check="wan_telemetry",
            status="unknown",
            detail="ISP metrics not provided; WAN latency, loss, and uptime not assessed.",
        )
    else:
        entries = (
            isp_metrics.get("data", [])
            if isinstance(isp_metrics, dict)
            else (isp_metrics if isinstance(isp_metrics, list) else [])
        )
        if not entries:
            _add_finding(
                findings,
                scope="wan",
                target="isp-metrics",
                check="wan_telemetry",
                status="unknown",
                detail="ISP metrics response was empty.",
            )
        for idx, entry in enumerate(entries, start=1):
            if not isinstance(entry, dict):
                continue
            target = str(entry.get("siteId") or entry.get("hostId") or f"entry-{idx}")
            periods = entry.get("periods") if isinstance(entry.get("periods"), list) else []
            lats: list[float] = []
            losses: list[float] = []
            uptimes: list[float] = []
            for p in periods:
                if not isinstance(p, dict):
                    continue
                wan = (p.get("data") or {}).get("wan") if isinstance(p.get("data"), dict) else None
                if not isinstance(wan, dict):
                    continue
                if isinstance(wan.get("avgLatency"), (int, float)):
                    lats.append(float(wan["avgLatency"]))
                if isinstance(wan.get("packetLoss"), (int, float)):
                    losses.append(float(wan["packetLoss"]))
                if isinstance(wan.get("uptime"), (int, float)):
                    uptimes.append(float(wan["uptime"]))
            if not lats and not losses and not uptimes:
                _add_finding(findings, scope="wan", target=target, check="wan_telemetry", status="unknown", detail="No numeric WAN samples in periods.")
                continue
            issues: list[str] = []
            severity = "healthy"
            if losses and (sum(losses) / len(losses)) >= 1.0:
                issues.append(f"avgPacketLoss={sum(losses)/len(losses):.2f}%")
                severity = "critical"
            if uptimes and (sum(uptimes) / len(uptimes)) < 99.5:
                issues.append(f"avgUptime={sum(uptimes)/len(uptimes):.2f}%")
                if severity == "healthy":
                    severity = "warning"
            if lats and (sum(lats) / len(lats)) >= 100.0:
                issues.append(f"avgLatency={sum(lats)/len(lats):.1f}ms")
                if severity == "healthy":
                    severity = "warning"
            detail = (
                "Thresholds exceeded: " + ", ".join(issues)
                if issues
                else f"Healthy WAN metrics across {len(periods)} period(s)."
            )
            _add_finding(findings, scope="wan", target=target, check="wan_telemetry", status=severity, detail=detail)

    # Optional SD-WAN config assessment
    if sdwan_configs is None:
        _add_finding(
            findings,
            scope="sdwan",
            target="sd-wan-configs",
            check="sdwan_status",
            status="unknown",
            detail="SD-WAN configs not queried.",
        )
    else:
        cfgs = (
            sdwan_configs.get("data", [])
            if isinstance(sdwan_configs, dict)
            else (sdwan_configs if isinstance(sdwan_configs, list) else [])
        )
        if not cfgs:
            _add_finding(
                findings,
                scope="sdwan",
                target="sd-wan-configs",
                check="sdwan_status",
                status="unknown",
                detail="No SD-WAN configs returned.",
            )
        for cfg in cfgs:
            if not isinstance(cfg, dict):
                continue
            cid = str(cfg.get("id") or cfg.get("name") or "sdwan")
            raw_st = cfg.get("status") or cfg.get("state")
            st = str(raw_st).strip().lower() if raw_st is not None else ""
            if st in ("ok", "healthy", "connected", "active", "up"):
                _add_finding(findings, scope="sdwan", target=cid, check="sdwan_status", status="healthy", detail=f"Reported status: {st}.")
            elif st in ("degraded", "warning"):
                _add_finding(findings, scope="sdwan", target=cid, check="sdwan_status", status="warning", detail=f"Reported status: {st}.")
            elif st in ("error", "down", "disconnected", "failed"):
                _add_finding(findings, scope="sdwan", target=cid, check="sdwan_status", status="critical", detail=f"Reported status: {st}.")
            else:
                _add_finding(findings, scope="sdwan", target=cid, check="sdwan_status", status="unknown", detail=f"Unrecognized or missing SD-WAN status ({raw_st!r}).")

    counts = {"healthy": 0, "warning": 0, "critical": 0, "unknown": 0}
    for f in findings:
        counts[f["status"]] = counts.get(f["status"], 0) + 1

    total = len(findings)
    # Score penalizes unknown rather than treating unknown as healthy.
    known_healthy = counts["healthy"]
    score_pct = round((known_healthy / total) * 100.0, 1) if total > 0 else 0.0
    if counts["critical"] > 0:
        overall = "critical"
    elif counts["warning"] > 0:
        overall = "warning"
    elif counts["unknown"] > 0:
        overall = "unknown"
    else:
        overall = "healthy"

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "overall_status": overall,
        "verified_healthy_pct": score_pct,
        "counts": counts,
        "inventory_summary": {
            "hosts": len(hosts),
            "sites": len(sites),
            "devices": device_count,
        },
        "findings": findings,
    }


def format_audit_table(report: dict[str, Any]) -> str:
    counts = report["counts"]
    lines = [
        f"UniFi Fleet Posture Audit — Overall: {report['overall_status'].upper()} "
        f"(verified healthy: {report['verified_healthy_pct']}%)",
        f"Counts: healthy={counts['healthy']} warning={counts['warning']} "
        f"critical={counts['critical']} unknown={counts['unknown']}",
        "",
        f"{'STATUS':<10} {'SCOPE':<8} {'CHECK':<20} {'TARGET':<28} DETAIL",
    ]
    for f in report["findings"]:
        lines.append(
            f"{f['status'].upper():<10} {f['scope']:<8} {f['check']:<20} {f['target'][:28]:<28} {f['detail']}"
        )
    return "\n".join(lines)


def render_audit_html(report: dict[str, Any]) -> str:
    """Render an escaped, offline, zero-JS HTML dashboard for an audit report."""
    esc = lambda v: html.escape(str(v), quote=True)  # noqa: E731
    counts = report["counts"]
    overall = str(report["overall_status"])
    rows: list[str] = []
    for f in report["findings"]:
        st = str(f["status"])
        rows.append(
            "<tr>"
            f'<td><span class="badge badge-{esc(st)}">{esc(st.upper())}</span></td>'
            f"<td>{esc(f['scope'])}</td>"
            f"<td><code>{esc(f['check'])}</code></td>"
            f"<td>{esc(f['target'])}</td>"
            f"<td>{esc(f['detail'])}</td>"
            "</tr>"
        )
    table_rows = "\n".join(rows) if rows else '<tr><td colspan="5">No findings.</td></tr>'
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">
<title>UniFi Fleet Posture Audit</title>
<style>
  :root {{ color-scheme: light dark; font-family: system-ui, -apple-system, Segoe UI, sans-serif; }}
  body {{ margin: 0; padding: 2rem; line-height: 1.45; }}
  main {{ max-width: 1100px; margin: 0 auto; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 0.75rem; margin: 1.25rem 0; }}
  .card {{ border: 1px solid rgba(128,128,128,0.35); border-radius: 8px; padding: 0.85rem 1rem; }}
  .card .num {{ font-size: 1.6rem; font-weight: 700; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 1rem; font-size: 0.92rem; }}
  th, td {{ text-align: left; padding: 0.55rem 0.65rem; border-bottom: 1px solid rgba(128,128,128,0.25); vertical-align: top; }}
  .badge {{ display: inline-block; padding: 0.15rem 0.5rem; border-radius: 999px; font-size: 0.75rem; font-weight: 700; }}
  .badge-healthy {{ background: #14532d; color: #dcfce7; }}
  .badge-warning {{ background: #78350f; color: #fef3c7; }}
  .badge-critical {{ background: #7f1d1d; color: #fee2e2; }}
  .badge-unknown {{ background: #334155; color: #e2e8f0; }}
  .note {{ font-size: 0.85rem; opacity: 0.8; }}
</style>
</head>
<body>
<main>
  <h1>UniFi Fleet Posture Audit</h1>
  <p class="note">Generated: {esc(report['generated_at'])} · Overall: <span class="badge badge-{esc(overall)}">{esc(overall.upper())}</span> · Verified healthy: {esc(report['verified_healthy_pct'])}%</p>
  <p class="note">Policy: <strong>UNKNOWN</strong> is never counted as <strong>HEALTHY</strong>.</p>
  <section class="cards">
    <div class="card"><div>Healthy</div><div class="num">{esc(counts['healthy'])}</div></div>
    <div class="card"><div>Warning</div><div class="num">{esc(counts['warning'])}</div></div>
    <div class="card"><div>Critical</div><div class="num">{esc(counts['critical'])}</div></div>
    <div class="card"><div>Unknown</div><div class="num">{esc(counts['unknown'])}</div></div>
  </section>
  <table>
    <thead><tr><th>Status</th><th>Scope</th><th>Check</th><th>Target</th><th>Detail</th></tr></thead>
    <tbody>
{table_rows}
    </tbody>
  </table>
</main>
</body>
</html>
"""
