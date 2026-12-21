# UniFi Protect Integration API (`integration/v1`)

**Verified:** `2026-12-21` via `developer.ui.com/protect` summaries.

Official REST + WebSocket API for UniFi Protect NVRs, cameras, sensors, lights, chimes, users, live views, and real-time detection events.

## Base URLs

- **Local (LAN/VPN):** `https://{console-ip-or-fqdn}/proxy/protect/integration/v1/...`
- **Remote (Cloud Connector, UniFi OS >= 5.0.3):** `https://api.ui.com/v1/connector/consoles/{consoleId}/proxy/protect/integration/v1/...`

## Authentication

- Header: `X-API-Key: <API_KEY>`
- Local keys are created inside **UniFi Protect -> Integrations** (local) or `unifi.ui.com` (remote Cloud Connector).

## Core Endpoints

| Method | Path (relative to `integration/v1`) | Purpose |
| --- | --- | --- |
| `GET` | `/meta/info` | Protect application version and metadata |
| `GET` | `/nvrs` | Detailed NVR system information |
| `GET` | `/cameras` | List cameras, specs, state, and configuration |
| `GET` | `/cameras/{id}` | Retrieve a single camera |
| `PATCH` | `/cameras/{id}` | Update settings (e.g., OSD, LCD message, LED) — confirm payload in OpenAPI |
| `POST` | `/cameras/{id}/ptz/patrol/start/{slot}` | Start PTZ camera patrol slot |
| `GET` | `/sensors` | List Protect sensors |
| `GET` | `/lights` | List Protect floodlights |
| `GET` | `/chimes` | List Protect chimes |
| `GET` | `/users` | List Protect users (filterable by permission) |
| `GET` | `/liveviews/{id}` | Retrieve custom live view layout and slots |
| `WS` | `/subscribe/events` | Real-time WebSocket stream (motion, smart detections, system alarms) |

## Operational Notes

- **WebSockets require direct local connectivity** (or VPN) to the console; Cloud Connector is HTTP request/response only with a 25s timeout.
- Confirm PTZ and `PATCH /cameras/{id}` writes with the user before execution.
- Camera snapshots/video exports and live-view details can contain sensitive physical-security data — never commit captures to Git (`captures/` and `exports/` are gitignored).
- Verify exact JSON schemas on [developer.ui.com/protect](https://developer.ui.com/protect) when upgrading Protect major versions.
