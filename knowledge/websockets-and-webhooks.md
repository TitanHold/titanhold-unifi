# WebSockets & Webhooks

**Verified:** `2026-12-21` via `developer.ui.com` summaries.

Cloud Connector (`/v1/connector/consoles/{consoleId}/proxy/...`) is strictly **HTTP request/response** (25s timeout, 10 MB cap) and does **not** carry persistent WebSocket streams.

---

## 1. UniFi Protect Event WebSocket (Official)

- **Endpoint (local / VPN only):** `wss://{console-ip-or-fqdn}/proxy/protect/integration/v1/subscribe/events`
- **Auth:** `X-API-Key: <UNIFI_LOCAL_API_KEY>` (sent during the HTTP Upgrade handshake).
- **Events:** Real-time motion, smart detections, and system alarms.
- **Human CLI tool:**
  ```powershell
  # Local TLS (prefer --ca-bundle over --insecure-local)
  uv run --offline python scripts/unifi_protect_ws.py --console-url https://192.168.1.1 --max-events 10 --duration 60

  # Offline fixture playback
  uv run --offline python scripts/unifi_protect_ws.py --offline-fixture path/to/events.ndjson
  ```
- **Privacy note:** Event payloads can reference camera IDs, zones, and physical activity. Keep captures inside gitignored `captures/` or `exports/`.

---

## 2. UniFi Access Signed Webhooks (Official, Local `:12445`)

- **Management endpoint:** `https://{console-ip}:12445/api/v1/developer/webhooks/endpoints`
- **Auth:** `Authorization: Bearer <UNIFI_ACCESS_TOKEN>`
- **Typical events:** e.g., `access.door.unlock`
- **Signature verification:** Always verify the HMAC-SHA256 signature over the **exact raw request body bytes** (never re-serialized JSON!) using constant-time comparison (`hmac.compare_digest` / `crypto.timingSafeEqual`).
- **Human CLI verifier:**
  ```powershell
  $env:UNIFI_ACCESS_WEBHOOK_SECRET = "<your-webhook-secret>"
  uv run --offline python scripts/unifi_access_webhook_verify.py --body-file raw_body.json --signature "<header-value>"
  ```
- **Unverified / Confirm in Tenant:** Supports `t=<unix>,v1=<hex>` (with replay tolerance window), `sha256=<hex>`, and bare 64-char hex formats — always confirm the exact header name and signing format against your installed UniFi Access version's developer documentation.

---

## 3. Classic UniFi Network WebSocket (Unofficial)

- Older community libraries (e.g., `aiounifi`, `unifi-best-practices`) connect to a cookie-authenticated classic Network WebSocket for live client/device events.
- Treat exact paths and event envelopes as **unofficial and firmware-dependent** — verify against your target Network release before building production listeners.
