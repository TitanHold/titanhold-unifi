# UniFi Cloud Connector Proxy

**Verified:** `2026-12-21` via `developer.ui.com` documentation summaries.

Routes RESTful HTTP requests through `api.ui.com` directly to a remote UniFi OS console's local Integration API — no inbound port forwarding or VPN required.

## URL Template

```http
https://api.ui.com/v1/connector/consoles/{consoleId}/proxy/{application}/integration/v1/{endpoint}
```

Where:
- `{consoleId}` is the host ID returned by `GET /v1/hosts`.
- `{application}` is the UniFi app name (e.g., `network`, `protect`).
- `{endpoint}` is the app's local `integration/v1/` path.

### Verified Examples

- Network app info:
  `GET https://api.ui.com/v1/connector/consoles/{consoleId}/proxy/network/integration/v1/info`
- Network sites:
  `GET https://api.ui.com/v1/connector/consoles/{consoleId}/proxy/network/integration/v1/sites`
- Protect metadata:
  `GET https://api.ui.com/v1/connector/consoles/{consoleId}/proxy/protect/integration/v1/meta/info`
- Protect NVRs:
  `GET https://api.ui.com/v1/connector/consoles/{consoleId}/proxy/protect/integration/v1/nvrs`
- Protect users:
  `GET https://api.ui.com/v1/connector/consoles/{consoleId}/proxy/protect/integration/v1/users`

## Requirements & Hard Limits

| Constraint | Value |
| --- | --- |
| Minimum console firmware | **UniFi OS >= 5.0.3** |
| Authentication | `X-API-Key` from `unifi.ui.com` (*Settings -> API Keys*) |
| Key scope | Organization-scoped keys reach org consoles; non-org keys reach the owner's consoles |
| Rate limit | **100 requests / minute per console** |
| Timeout | **25 seconds** per proxied request |
| Upstream response body limit | **10 MB** |

## When to Switch to Direct Local Integration API

Switch from Cloud Connector to `https://{console-ip-or-fqdn}/proxy/{application}/integration/v1/...` when:
- Console runs UniFi OS < 5.0.3.
- Polling exceeds 100 req/min/console.
- Payloads exceed 10 MB or queries take > 25s.
- You need persistent WebSocket streams (e.g., Protect `WS /v1/subscribe/events`).

## Repo Script

```powershell
uv run --offline python scripts/unifi_connector_proxy.py --console-id <HOST_ID> --app network --path info
uv run --offline python scripts/unifi_connector_proxy.py --console-id <HOST_ID> --app protect --path meta/info
```

`unifi_connector_proxy.py` enforces a <= 25s timeout, rejects path traversal (`..`), and defaults to `GET`.
