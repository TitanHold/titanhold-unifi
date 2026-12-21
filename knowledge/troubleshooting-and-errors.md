# Troubleshooting & HTTP Error Playbook

**Verified:** `2026-12-21`.

Concrete triage steps for the most common UniFi cloud, proxy, local, legacy, and SSH failures.

---

## 1. HTTP Status Code Matrix

| Status | Likely Cause | Immediate Check / Fix |
| --- | --- | --- |
| `400 Bad Request` | Malformed JSON body, missing `X-CSRF-Token` on legacy writes, invalid `beginTimestamp`/`duration` | Verify payload against cached OpenAPI spec (`scripts/unifi_search.py --query ... --detail`); check `X-CSRF-Token` on legacy routes. |
| `401 Unauthorized` | Missing/expired/wrong key type (`X-API-Key` vs Access `Bearer`), bad legacy session cookie | Run `scripts/unifi_health_check.py --online`. Confirm you didn't send a cloud key to a local Access `:12445` endpoint or vice versa. |
| `403 Forbidden` | Key belongs to a **Viewer / View-Only** account attempting a write, OR non-org key accessing another org's console | Inspect `GET /v1/whoami`. Do **not** work around with a broader key without verifying whether the write is approved. |
| `404 Not Found` | Wrong API channel (`v1` vs `ea`), outdated app version lacking endpoint, wrong `siteId`/`consoleId` | Confirm IDs from `unifi_inventory.py`, verify console app version, and check OpenAPI diff (`unifi_openapi_tool.py diff`). |
| `429 Too Many Requests` | Rate limit exceeded (e.g., Cloud Connector **100 req/min/console**, or high-frequency `5m` ISP metrics) | Honor `Retry-After` header with bounded jittered backoff (`UniFiClient` does this automatically). Record `traceId` if persistent. |
| `502` / `504` | Cloud Connector **25s timeout**, offline console, or console rebooting/upgrading | Check console connectivity in `unifi_inventory.py`; retry once or switch to local LAN/VPN Integration API. |

---

## 2. UniFi-Specific Failure Modes

- **Cloud Connector rejects console:** Verify firmware is **UniFi OS >= 5.0.3** (`unifi_audit.py` flags older versions as `warning` and missing versions as `unknown`).
- **Response body truncated / rejected (`> 10 MB`):** Cloud Connector caps upstream bodies at 10 MB. Paginate smaller (`--page-size`) or switch to the direct Local Integration API.
- **Self-signed TLS failure on LAN console:** Export the console's CA certificate PEM and pass `UNIFI_CA_BUNDLE` / `--ca-bundle <path>`. Only use `--insecure-local` on a trusted private LAN/VPN. `*.ui.com` always refuses insecure TLS.
- **Pagination loop / runaway calls:** Token-based `nextToken` loops are halted automatically if a token repeats or `max_pages` is exceeded.
- **Legacy `X-CSRF-Token` rejection:** Re-authenticate via `POST /api/auth/login` and pass **both** the session cookie and `X-CSRF-Token` header on mutating calls. Avoid legacy routes whenever `integration/v1` supports the task.
- **L3 adoption (`set-inform`) stays "Pending" or reverts:** Run `info` to verify the exact Inform URL, confirm port `8080/tcp` reachability from the device VLAN, and run `set-inform` a second time *after* clicking Adopt in the controller (classic L3 behavior).
- **SSH host-key mismatch after reset/re-adoption:** Expected when a device regenerates keys after factory reset; confirm MAC/IP out-of-band before removing the stale `known_hosts` entry.
- **`UNKNOWN` reported by `unifi_audit.py`:** Intentional — missing host states, omitted ISP metrics, or unqueried SD-WAN configs are **never** treated as `HEALTHY`.
