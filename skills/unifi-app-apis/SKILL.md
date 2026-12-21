---
name: unifi-app-apis
description: >-
  Use this skill when working with UniFi application APIs — Network, Protect
  (including WebSocket event streaming), Access (local port 12445 Bearer API
  and webhooks), Talk, Connect, or Mobility (api.ui.com/v1/mobility).
---

# UniFi Application Integration APIs

Choose the matching application surface and base URL before drafting requests or automation.

## Routing Quick Check

- **Network:** `/proxy/network/integration/v1/...` (local or via Cloud Connector) — sites, devices, adoptions, switch port actions, clients, networks/VLANs, Wi-Fi broadcasts, hotspot vouchers/PSK, firewall policies/zones, ACL rules, DNS policies, traffic matching lists.
- **Protect:** `/proxy/protect/integration/v1/...` (local or via Cloud Connector) — `nvrs`, `meta/info`, `cameras` (status, `PATCH`, PTZ patrol), `sensors`, `lights`, `chimes`, `users`, `liveviews/{id}`, plus local `WS /v1/subscribe/events`.
- **Access:** Local `https://<console-ip>:12445/api/v1/developer/` with `Authorization: Bearer <TOKEN>` — users, credentials, access policies, doors, and signed webhooks (`/api/v1/developer/webhooks/endpoints`).
- **Talk / Connect:** Check the local console's version-specific developer docs and OpenAPI schema before assuming endpoints; surface coverage varies by firmware/app release.
- **Mobility:** Cloud `https://api.ui.com/v1/mobility` with `X-API-Key`.

## Guardrails

- Confirm against the live OpenAPI spec on `developer.ui.com` or the console before mutating firewall policies, VLANs, Wi-Fi broadcasts, ACL rules, PoE ports, camera settings, or door unlocks.
- Never disable TLS verification against `api.ui.com`; on local consoles with self-signed certs, prefer `--ca-bundle <pem>` over `--insecure`.
- Back up site/console settings or snapshot the current resource JSON before any write operation.

## References

- [Network API Reference](../../knowledge/app-apis/network.md)
- [Protect API Reference](../../knowledge/app-apis/protect.md)
- [Access, Talk, Connect & Mobility](../../knowledge/app-apis/access-talk-connect-mobility.md)
- [Auth & Security](../../knowledge/auth-and-security.md)
