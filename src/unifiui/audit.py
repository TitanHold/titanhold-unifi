"""Read-only UniFi fleet posture auditor and escaped standalone HTML report.

Invariant: UNKNOWN is never coerced to HEALTHY. Missing metrics, unrecognized
states, or absent firmware versions are recorded explicitly as 'unknown'.
"""

from __future__ import annotations

from datetime import datetime, timezone
import html
import math
import re
from typing import Any

_SEMVER_RE = re.compile(r"^\s*(?:unifi\s+os\s+)?v?(\d+)\.(\d+)(?:\.(\d+))?(?:\b|[-+_])", re.IGNORECASE)
MIN_CLOUD_CONNECTOR_OS = (5, 0, 3)


def _first_defined(*vals: Any) -> Any:
    """Return the first value that is neither None nor empty string (preserves 0/False)."""
    for v in vals:
        if v is not None and v != "":
            return v
    return None


def _finite_number(val: Any) -> float | None:
    """Return float(val) for finite ints/floats, rejecting bool, NaN, and Infinity."""
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    f = float(val)
    return f if math.isfinite(f) else None


def _bounded_number(val: Any, min_val: float | None = None, max_val: float | None = None) -> float | None:
    """Return finite float within optional [min_val, max_val] bounds, rejecting bool/NaN/Inf."""
    num = _finite_number(val)
    if num is None:
        return None
    if min_val is not None and num < min_val:
        return None
    if max_val is not None and num > max_val:
        return None
    return num


_WAN_METRIC_SPECS: tuple[tuple[str, float | None, float | None], ...] = (
    ("avgLatency", 0.0, None),
    ("packetLoss", 0.0, 100.0),
    ("uptime", 0.0, 100.0),
)


def _parse_version_tuple(raw: Any) -> tuple[int, int, int] | None:
    if not isinstance(raw, str):
        return None
    m = _SEMVER_RE.match(raw)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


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
    inv = inventory if isinstance(inventory, dict) else {}
    raw_hosts = inv.get("hosts")
    raw_sites = inv.get("sites")
    raw_devices = inv.get("devices")
    hosts = [h for h in raw_hosts if isinstance(h, dict)] if isinstance(raw_hosts, list) else []
    sites = [s for s in raw_sites if isinstance(s, dict)] if isinstance(raw_sites, list) else []
    devices = raw_devices if isinstance(raw_devices, list) else []

    if not hosts:
        _add_finding(
            findings,
            scope="fleet",
            target="hosts",
            check="hosts_present",
            status="unknown",
            detail="No hosts reported; connectivity and firmware status could not be assessed.",
        )

    offline_host_ids: list[str] = []
    for host in hosts:
        reported = host.get("reportedState") if isinstance(host.get("reportedState"), dict) else {}
        raw_host_id = _first_defined(host.get("id"))
        host_id = str(raw_host_id or "unknown-host")
        name = str(_first_defined(reported.get("name"), host.get("name")) or host_id)
        label = f"{name} ({host_id})" if name != host_id else host_id

        raw_state = _first_defined(reported.get("state"), host.get("state"))
        state = "" if isinstance(raw_state, bool) or raw_state is None else str(raw_state).strip().lower()
        if state in ("connected", "online", "up"):
            _add_finding(findings, scope="host", target=label, check="connectivity", status="healthy", detail=f"Reported state: {state}.")
        elif state in ("disconnected", "offline", "down"):
            _add_finding(findings, scope="host", target=label, check="connectivity", status="critical", detail=f"Reported state: {state}.")
            if raw_host_id is not None and str(raw_host_id) not in offline_host_ids:
                offline_host_ids.append(str(raw_host_id))
        else:
            _add_finding(
                findings,
                scope="host",
                target=label,
                check="connectivity",
                status="unknown",
                detail=f"Unrecognized or missing host state ({raw_state!r}).",
            )

        raw_ver = _first_defined(reported.get("version"), host.get("version"))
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
    malformed_device_entries = 0
    has_host_ids = False
    host_ids_with_devices: set[str] = set()
    explicit_empty_offline_hosts: set[str] = set()
    offline_host_id_set = set(offline_host_ids)
    for entry in devices:
        entry_host_id: str | None = None
        if isinstance(entry, dict) and _first_defined(entry.get("hostId")) is not None:
            entry_host_id = str(entry.get("hostId"))
            has_host_ids = True
        nested = entry.get("devices") if isinstance(entry, dict) and isinstance(entry.get("devices"), list) else [entry]
        valid_in_group = 0
        for dev in nested:
            if not isinstance(dev, dict):
                malformed_device_entries += 1
                continue
            valid_in_group += 1
            device_count += 1
            dev_host_id = _first_defined(dev.get("hostId"), entry_host_id)
            if dev_host_id is not None:
                has_host_ids = True
                host_ids_with_devices.add(str(dev_host_id))
            raw_ds = _first_defined(dev.get("status"), dev.get("state"))
            ds = "" if isinstance(raw_ds, bool) or raw_ds is None else str(raw_ds).strip().lower()
            if ds in ("online", "connected", "up", "1"):
                continue
            if ds in ("offline", "disconnected", "down", "0"):
                offline_devices += 1
            else:
                unknown_device_states += 1
        if entry_host_id is not None and valid_in_group == 0 and entry_host_id in offline_host_id_set:
            explicit_empty_offline_hosts.add(entry_host_id)

    unaccounted_offline_hosts = sorted(
        explicit_empty_offline_hosts
        | ({hid for hid in offline_host_ids if hid not in host_ids_with_devices} if has_host_ids else set())
    )

    malformed_note = (
        f"; {malformed_device_entries} malformed device entr{'y' if malformed_device_entries == 1 else 'ies'}"
        if malformed_device_entries > 0
        else ""
    )
    if device_count == 0:
        _add_finding(
            findings,
            scope="fleet",
            target="devices",
            check="device_inventory",
            status="unknown",
            detail=f"No valid devices reported in inventory snapshot{malformed_note}.",
        )
    elif offline_devices > 0:
        extra = (
            f"; offline host(s) with no reported devices: {', '.join(unaccounted_offline_hosts)}"
            if unaccounted_offline_hosts
            else ""
        )
        _add_finding(
            findings,
            scope="fleet",
            target="devices",
            check="device_inventory",
            status="critical",
            detail=f"{offline_devices} of {device_count} device(s) offline ({unknown_device_states} unknown){malformed_note}{extra}.",
        )
    elif unknown_device_states > 0 or malformed_device_entries > 0:
        extra = (
            f"; offline host(s) with no reported devices: {', '.join(unaccounted_offline_hosts)}"
            if unaccounted_offline_hosts
            else ""
        )
        _add_finding(
            findings,
            scope="fleet",
            target="devices",
            check="device_inventory",
            status="unknown",
            detail=f"{unknown_device_states} of {device_count} device(s) have unknown status{malformed_note}{extra}.",
        )
    elif unaccounted_offline_hosts:
        _add_finding(
            findings,
            scope="fleet",
            target="devices",
            check="device_inventory",
            status="unknown",
            detail=(
                f"All {device_count} reported device(s) online, but offline host(s) "
                f"{', '.join(unaccounted_offline_hosts)} have no reported device entries to verify."
            ),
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
        raw_entries = isp_metrics.get("data") if isinstance(isp_metrics, dict) else isp_metrics
        entries = [e for e in raw_entries if isinstance(e, dict)] if isinstance(raw_entries, list) else []
        if not entries:
            _add_finding(
                findings,
                scope="wan",
                target="isp-metrics",
                check="wan_telemetry",
                status="unknown",
                detail="ISP metrics response contained no valid entries.",
            )
        for idx, entry in enumerate(entries, start=1):
            target = str(_first_defined(entry.get("siteId"), entry.get("hostId")) or f"entry-{idx}")
            periods = entry.get("periods") if isinstance(entry.get("periods"), list) else []
            buckets: dict[str, list[float]] = {k: [] for k, _, _ in _WAN_METRIC_SPECS}
            missing_keys: set[str] = set()
            invalid_samples = 0
            for p in periods:
                if not isinstance(p, dict):
                    invalid_samples += 1
                    continue
                p_data = p.get("data")
                wan = p_data.get("wan") if isinstance(p_data, dict) else None
                if not isinstance(wan, dict):
                    invalid_samples += 1
                    continue
                for key, min_val, max_val in _WAN_METRIC_SPECS:
                    if key not in wan or wan[key] is None:
                        missing_keys.add(key)
                        continue
                    num = _bounded_number(wan[key], min_val, max_val)
                    if num is None:
                        invalid_samples += 1
                    else:
                        buckets[key].append(num)
            lats = buckets["avgLatency"]
            losses = buckets["packetLoss"]
            uptimes = buckets["uptime"]
            if not lats and not losses and not uptimes:
                reason = (
                    f"No valid in-range WAN samples in periods (invalidSamples={invalid_samples})."
                    if invalid_samples > 0
                    else "No valid finite numeric WAN samples in periods."
                )
                _add_finding(
                    findings,
                    scope="wan",
                    target=target,
                    check="wan_telemetry",
                    status="unknown",
                    detail=reason,
                )
                continue
            for key, _, _ in _WAN_METRIC_SPECS:
                if not buckets[key]:
                    missing_keys.add(key)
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
            if missing_keys:
                issues.append("missingMetrics=" + ",".join(sorted(missing_keys)))
                if severity == "healthy":
                    severity = "unknown"
            if invalid_samples > 0:
                issues.append(f"invalidSamples={invalid_samples}")
                if severity == "healthy":
                    severity = "unknown"
            if severity == "healthy":
                detail = f"Healthy WAN metrics across {len(periods)} period(s)."
            elif severity == "unknown":
                detail = "WAN metrics incomplete or out-of-range: " + ", ".join(issues)
            else:
                detail = "Thresholds exceeded: " + ", ".join(issues)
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
        raw_cfgs = sdwan_configs.get("data") if isinstance(sdwan_configs, dict) else sdwan_configs
        cfgs = [c for c in raw_cfgs if isinstance(c, dict)] if isinstance(raw_cfgs, list) else []
        if not cfgs:
            _add_finding(
                findings,
                scope="sdwan",
                target="sd-wan-configs",
                check="sdwan_status",
                status="unknown",
                detail="No valid SD-WAN configs returned.",
            )
        for cfg in cfgs:
            cid = str(_first_defined(cfg.get("id"), cfg.get("name")) or "sdwan")
            raw_st = _first_defined(cfg.get("status"), cfg.get("state"))
            st = "" if isinstance(raw_st, bool) or raw_st is None else str(raw_st).strip().lower()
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
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';">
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
