# UniFi Site Manager API (`api.ui.com`)

**Verified:** `2026-12-21` via `developer.ui.com` documentation summaries.

Centralized cloud REST API backing `unifi.ui.com` for cross-site inventory, host/console metadata, ISP WAN telemetry, and SD-WAN topologies.

## Base URLs & Channels

| Channel | Base URL | Stability |
| --- | --- | --- |
| Official (`v1`) | `https://api.ui.com/v1` | Stable, backward-compatible |
| Early Access (`ea`) | `https://api.ui.com/ea` | Evaluation endpoints; payload shapes may change |

## Authentication

Pass the API key generated at `unifi.ui.com` -> **Settings** -> **API Keys** in the header:

```http
Accept: application/json
X-API-Key: <YOUR_API_KEY>
```

Verify active token identity and scope with:

```http
GET https://api.ui.com/v1/whoami
```

## Core Endpoints (`v1`)

| Method | Path | Purpose | Notes |
| --- | --- | --- | --- |
| `GET` | `/v1/whoami` | Identify API key owner/scope | Safe health/auth check |
| `GET` | `/v1/hosts` | Paginated list of UniFi OS consoles (hosts) | Accepts `pageSize`, `nextToken` |
| `GET` | `/v1/hosts/{hostId}` | Detailed metadata for a single console | Hardware, version, uptime, state |
| `GET` | `/v1/sites` | Paginated list of managed Network sites | Rolled-up statistics and metadata |
| `GET` | `/v1/devices` | Fleet-wide adopted device inventory | Supports pagination / host filtering (check OpenAPI for exact filter params) |
| `GET` | `/v1/isp-metrics/{type}` | WAN metrics for linked sites | `{type}` is `5m` or `1h`; query params may include `beginTimestamp`, `endTimestamp`, `duration` (e.g., `24h` for `5m`; `7d`/`30d` for `1h`) |
| `POST` | `/v1/isp-metrics/{type}/query` | Batch query ISP metrics for specific hosts/sites/time windows | Read-only POST; verify exact body schema against `developer.ui.com` |
| `GET` | `/v1/sd-wan-configs` | List SD-WAN configurations (e.g., Site Magic) | Read-only listing |
| `GET` | `/v1/sd-wan-configs/{id}` | Retrieve a single SD-WAN configuration | — |
| `GET` | `/v1/sd-wan-configs/{id}/status` | Live status of an SD-WAN configuration | — |

> **Write routes & read-only enforcement:** Write operations (where offered) return HTTP `403 Forbidden` when invoked with a read-only/Viewer-backed API key. Treat exact EA/write route availability as version-dependent and verify on `developer.ui.com`.

## Pagination (`nextToken`)

List endpoints use opaque token-based pagination rather than numeric offsets:

- Pass `pageSize` (optional) and `nextToken` (from prior response) as query parameters.
- Typical response envelope:

```json
{
  "data": [],
  "httpStatusCode": 200,
  "traceId": "example-trace-id",
  "nextToken": "opaque-token-if-more-pages"
}
```

Stop when `nextToken` is missing, `null`, or empty. Always cap maximum pages in scripts (default `100` in `src/unifiui/client.py`) to avoid runaway loops on unexpected server responses.

## Rate Limits & Error Schema

- Site Manager cloud routes apply rate limits (reported at up to ~10,000 req/min globally on standard tiers, with tighter throttling on high-granularity metric/SD-WAN routes such as `5m` ISP metrics).
- HTTP `429` responses carry a `Retry-After` header and/or error envelope:

```json
{
  "code": "RATE_LIMIT",
  "httpStatusCode": 429,
  "message": "rate limit exceeded, retry after 5s",
  "traceId": "example-trace-id"
}
```

Clients must honor `Retry-After` with bounded retries and jitter. Always capture `traceId` (never the API key) when filing Ubiquiti support tickets.

## Repo Scripts

- `scripts/unifi_health_check.py --online`
- `scripts/unifi_inventory.py --format table|json`
- `scripts/unifi_isp_report.py --metric-type 5m|1h --duration 24h|7d|30d`
