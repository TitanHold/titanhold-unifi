# UniFi Knowledge Base

Curated, source-dated reference documentation for `unifi.ui.com`, `api.ui.com`, UniFi OS consoles, application APIs, legacy endpoints, SSH/CLI diagnostics, and web UI workflows.

> **Verification baseline:** `2026-12-21` (official `developer.ui.com` documentation summaries and UniFi OS 4/5 conventions). Always verify exact request/response schemas against your live console's OpenAPI spec or [developer.ui.com](https://developer.ui.com/).

## Contents

| Document | Covers |
| --- | --- |
| [site-manager-api.md](./site-manager-api.md) | `api.ui.com/v1` and `/ea`, `whoami`, hosts, sites, devices, ISP metrics, SD-WAN, pagination, `429` limits |
| [cloud-connector.md](./cloud-connector.md) | Remote proxy URL structure, UniFi OS >= 5.0.3 requirement, rate/timeout/body limits |
| [app-apis/network.md](./app-apis/network.md) | Official Network Integration API (`integration/v1`) resource groups & OpenAPI notes |
| [app-apis/protect.md](./app-apis/protect.md) | Official Protect Integration API (`integration/v1`) & WebSocket events |
| [app-apis/access-talk-connect-mobility.md](./app-apis/access-talk-connect-mobility.md) | Access (`:12445` Bearer API + webhooks), InnerSpace (`v1`), Talk/Connect, Drive/Intelligence status, Carrier Fabric & Mobility |
| [legacy-and-ssh.md](./legacy-and-ssh.md) | Unofficial cookie + `X-CSRF-Token` API, UniFi OS & device SSH CLI commands |
| [web-ui-runbooks.md](./web-ui-runbooks.md) | `unifi.ui.com` UI-only workflows, Viewer account pattern, browser-automation safety |
| [auth-and-security.md](./auth-and-security.md) | Secret storage, least-privilege keys, TLS verification, safe mutation checklist |
| [api-changelog-and-sources.md](./api-changelog-and-sources.md) | Upstream links, verification log, and drift-tracking template |
| [ecosystem-landscape.md](./ecosystem-landscape.md) | Public UniFi API/MCP/skill/CLI/IaC projects surveyed `2026-12-21` + license hygiene |
| [mcp-architecture-design.md](./mcp-architecture-design.md) | Compact 2-tool (`unifi_search` + `unifi_execute`) MCP blueprint |
| [parity-matrix.md](./parity-matrix.md) | Living AI tool / skill ↔ human-equivalent parity matrix |
| [troubleshooting-and-errors.md](./troubleshooting-and-errors.md) | HTTP status playbook, Cloud Connector limits, TLS, CSRF, L3 adoption, SSH triage |
| [websockets-and-webhooks.md](./websockets-and-webhooks.md) | Protect `WS /subscribe/events`, Access HMAC webhooks, unofficial Network WS notes |
| [testing-without-hardware.md](./testing-without-hardware.md) | 5-tier verification guide (real-TLS Mock Lab, public OpenAPI specs, free `unifi.ui.com`, UniFi OS Server) |

## Decision Matrix: Which Surface Should I Use?

1. **Need fleet-wide consoles, sites, device inventory, WAN health, or SD-WAN status?** → Site Manager API (`api.ui.com/v1`).
2. **Need per-console Network or Protect data remotely (no VPN / no port forward)?** → Cloud Connector proxy (if UniFi OS >= 5.0.3 and within 100 req/min, 25s, 10 MB).
3. **Need high throughput, large responses, or Protect WebSockets on LAN/VPN?** → Local Integration API (`https://{console}/proxy/{app}/integration/v1/...`).
4. **Need door access control, NFC/PIN credentials, or access webhooks?** → UniFi Access Developer API (`:12445/api/v1/developer/`).
5. **Need floor plans, RF layouts, or placed AP/switch coordinates?** → InnerSpace API (`/proxy/innerspace/integration/v1/...`).
6. **Need cellular/mobile router fleet management?** → Mobility API (`api.ui.com/v1/mobility`).
7. **Field genuinely missing from official `integration/v1`?** → Legacy controller API (`/proxy/network/api/s/{site}/...`) — mark as fragile.
8. **Console/device unreachable, unadopted, or need thermals/low-level agent state?** → SSH CLI.
9. **Need to create API keys, manage SSO/MFA, configure Viewer accounts, or change update channels?** → `unifi.ui.com` Web UI.
