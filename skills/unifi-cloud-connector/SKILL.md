---
name: unifi-cloud-connector
description: >-
  Use this skill when making remote per-console UniFi Integration API calls
  through the Site Manager Cloud Connector proxy
  (api.ui.com/v1/connector/consoles/{consoleId}/proxy/{app}/integration/v1/...)
  or deciding between cloud proxy routing and direct LAN/VPN console access.
---

# UniFi Cloud Connector Proxy

Route remote REST calls through `api.ui.com` to a UniFi OS console without opening inbound ports or standing up a VPN.

## Prerequisites & Hard Limits

- Console firmware: **UniFi OS >= 5.0.3**.
- Auth: `X-API-Key` generated at `unifi.ui.com` (*Settings -> API Keys*). Organization-scoped keys reach org consoles; non-org keys reach the owner's consoles.
- Limits: **100 req/min per console**, **25s request timeout**, **10 MB max upstream response body**.

## Core Workflow

Run commands from the repo/plugin root (or add `--directory <repo_or_plugin_root>` after `uv run --offline`).

1. Discover valid `consoleId` values via `unifi_inventory.py` (`GET /v1/hosts`).
2. Probe the console through the proxy (read-only by default):
   - Network info: `uv run --offline python scripts/unifi_connector_proxy.py --console-id <HOST_ID> --app network --path info`
   - Network sites: `uv run --offline python scripts/unifi_connector_proxy.py --console-id <HOST_ID> --app network --path sites`
   - Protect meta: `uv run --offline python scripts/unifi_connector_proxy.py --console-id <HOST_ID> --app protect --path meta/info`
   - InnerSpace floor plans: `uv run --offline python scripts/unifi_connector_proxy.py --console-id <HOST_ID> --app innerspace --path floor_plans`
3. If the task needs high request rates, large payloads (> 10 MB), or WebSockets (e.g., Protect event stream), switch to the direct Local Integration API instead.

## Guardrails

- Validate `--path` segments to avoid unintended traversal or hitting legacy routes by accident.
- Default to `GET`; require explicit confirmation and `--allow-writes` before sending `POST`/`PUT`/`PATCH`/`DELETE`.

## References

- [Cloud Connector Reference](../../knowledge/cloud-connector.md)
- [Network API](../../knowledge/app-apis/network.md)
- [Protect API](../../knowledge/app-apis/protect.md)
