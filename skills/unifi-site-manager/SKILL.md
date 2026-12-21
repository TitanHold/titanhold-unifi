---
name: unifi-site-manager
description: >-
  Use this skill when querying or automating the UniFi Site Manager Cloud API
  (api.ui.com/v1 or /ea) for cross-site inventory, whoami identity checks,
  hosts, sites, devices, ISP metrics, SD-WAN configs, token pagination, or
  429 rate-limit handling.
---

# UniFi Site Manager API

Use the Site Manager Cloud API (`https://api.ui.com/v1`) for multi-site visibility before falling back to per-console proxies or legacy endpoints.

## Core Workflow

Run commands from the repo/plugin root (or add `--directory <repo_or_plugin_root>` after `uv run --offline`).

1. Confirm configuration without printing secrets:
   `uv run --offline python scripts/unifi_health_check.py`
2. Verify active key identity and scope:
   `uv run --offline python scripts/unifi_health_check.py --online`
   (calls `GET /v1/whoami`).
3. Pull fleet inventory (hosts, sites, devices) with automatic `nextToken` pagination and `429 Retry-After` backoff:
   `uv run --offline python scripts/unifi_inventory.py --format table`
4. Pull WAN telemetry (`5m` or `1h` rollup):
   `uv run --offline python scripts/unifi_isp_report.py --metric-type 1h --duration 7d`

## Guardrails

- Prefer `/v1` over `/ea`; treat `/ea` response schemas as unstable.
- Treat API keys as inheriting the creating account's role (no per-key read-only checkbox). Recommend a dedicated Viewer/View-Only account for monitoring keys.
- Cap pagination loops and honor `Retry-After` on HTTP `429`.
- Keep all writes behind explicit confirmation and `--allow-writes`.

## References

- [Site Manager API Reference](../../knowledge/site-manager-api.md)
- [Troubleshooting & Errors](../../knowledge/troubleshooting-and-errors.md)
- [Human SD-WAN Script](../../scripts/unifi_sdwan.py)
- [Human Posture Audit Script](../../scripts/unifi_audit.py)
- [Auth & Security](../../knowledge/auth-and-security.md)
- [PowerShell 5.1 Snippets](../../scripts/snippets/powershell.ps1)
- [POSIX curl Snippets](../../scripts/snippets/curl.sh)
