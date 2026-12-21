# Authoritative Sources & Drift Log

## Primary Upstream Documentation

- **UniFi Developer Portal (OpenAPI specs & guides):** https://developer.ui.com/
- **Site Manager API Getting Started:** https://developer.ui.com/site-manager-api/gettingstarted/
- **Network Application API Docs:** https://developer.ui.com/network
- **Protect Application API Docs:** https://developer.ui.com/protect
- **UniFi Site Manager Portal (API keys, UI):** https://unifi.ui.com/

## Verification Log

| Date | Area | Status | Notes |
| --- | --- | --- | --- |
| `2026-12-21` | Site Manager API (`v1` & `ea`) | Verified via docs summary | `whoami`, `hosts`, `sites`, `devices`, `isp-metrics/{type}` (`5m`/`1h` GET + POST `/query`), `sd-wan-configs`, `nextToken` pagination, `429 Retry-After`. |
| `2026-12-21` | Cloud Connector Proxy | Verified via docs summary | `/v1/connector/consoles/{consoleId}/proxy/{app}/integration/v1/...`, UniFi OS >= 5.0.3, 100 req/min/console, 25s timeout, 10 MB body limit. |
| `2026-12-21` | Network Integration API | Verified via docs summary | Local & proxied `/proxy/network/integration/v1/...`; confirm exact Wi-Fi/hotspot/traffic-list sub-paths against live OpenAPI spec. |
| `2026-12-21` | Protect Integration API | Verified via docs summary | `/meta/info`, `/nvrs`, `/cameras`, `/sensors`, `/lights`, `/chimes`, `/users`, `/liveviews/{id}`, `WS /subscribe/events`. |
| `2026-12-21` | Access Developer API | Verified via docs summary | Local `:12445/api/v1/developer/`, Bearer token, users/credentials/policies/doors/webhooks. |
| `2026-12-21` | Talk / Connect | Placeholder | Verify app-specific OpenAPI availability on target firmware before scripting. |
| `2026-12-21` | Mobility API | Verified base path only | `https://api.ui.com/v1/mobility`; confirm exact sub-endpoints in live docs. |
| `2026-12-21` | InnerSpace Integration API | Verified via docs summary | `/proxy/innerspace/integration/v1/`: `project`, `floor_plans`, `access_points`, `switches`, `unplaced_device_inventory`, `assets/{planId}/{filename}`. |
| `2026-12-21` | Drive / Intelligence / Carrier Fabric | Status noted | Carrier Fabric appears in official spec mirrors (confirm access on `developer.ui.com`); Drive (UNAS) uses local auth; Intelligence features sit inside Network/Protect APIs. |
| `2026-12-21` | Legacy Controller & SSH | Community/vendor baseline | `/api/auth/login`, cookie + `X-CSRF-Token`, `/proxy/network/api/s/{site}/`, `ubnt-device-info`, `ubnt-systool`, `mca-cli`/`mca-dump`, `set-inform`. |

## Planned Drift Checks

When connecting to a live console or refreshing docs:
- Record the exact UniFi OS, Network, Protect, and Access versions tested.
- Note any deprecated `/ea` routes promoted to `/v1`.
- Document exact query parameter names and JSON field shapes for `isp-metrics` and `sd-wan-configs` once observed against live responses (scrubbed of real IDs).
