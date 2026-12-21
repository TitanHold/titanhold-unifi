# Testing & Verification Without Physical UniFi Hardware

**Verified:** `2026-12-21`.

While physical UniFi consoles, APs, switches, cameras, or Access hubs are being procured, you can verify almost the entire `titanhold-unifi` stack using the five progressive tiers below — from zero-network offline tests up to a real self-hosted UniFi OS Server linked to `unifi.ui.com`.

---

## Tier 1 — Offline Unit + Real-TLS/WSS Loopback E2E Suite

Runs completely offline with zero external dependencies and zero mocked HTTP/TLS stacks for the E2E suite:

```powershell
uv run --offline python -m unittest discover -s tests -v
```

`tests/test_mock_lab_e2e.py` generates an ephemeral loopback CA + `127.0.0.1` server certificate via `openssl` and verifies:
- Strict TLS rejection when `UNIFI_CA_BUNDLE` is omitted and verification succeeds with `--ca-bundle`.
- Site Manager (`whoami`, 2-page `nextToken` pagination, `hostIds[]`, `isp-metrics`, read-only `query` POST, `sd-wan-configs`, `/v1/mobility/devices`).
- Cloud Connector proxy (`network`, `protect`, `innerspace`), real `429 Retry-After` recovery, and `302` redirect blocking (zero leaked headers).
- Real HTTPS `fetch_openapi_spec` + redirect allowlist blocking.
- Real TLS `wss://` Protect WebSocket streaming (`Ping` -> `Pong`, fragmented binary suppression, JSON event decoding, clean `Close`).
- MCP stdio subprocess across all 4 surfaces and dual-lock write gating (`UNIFI_MCP_ALLOW_WRITES=0/1` + `confirm_write`).
- Human CLI scripts (`unifi_health_check.py --online`, `unifi_audit.py --html-out`, `unifi_protect_ws.py`).
- Real HTTPS `curl.sh` (`unifi_local_network_sites`, `unifi_legacy_get` cookie + `X-CSRF-Token`, zero `/tmp` leaks) on `ubuntu-latest` CI.

---

## Tier 2 — Interactive Local Real-TLS/WSS Mock UniFi Lab

Start a persistent loopback lab (`127.0.0.1`) to test MCP clients, CLI scripts, `curl.sh`, and `powershell.ps1` interactively:

```powershell
uv run --offline python scripts/unifi_mock_server.py
# Or via the unified CLI:
uv run --offline python scripts/unifiui.py mock-server --http-port 9443 --ws-port 9444
```

The server prints ready-to-use JSON connection details and synthetic environment variables (`UNIFI_API_BASE_URL`, `UNIFI_ALLOW_CUSTOM_CLOUD_HOST=1`, `UNIFI_CA_BUNDLE`, `UNIFI_CONSOLE_URL`, `UNIFI_ACCESS_URL`, and mock keys). Ephemeral TLS certs are stored under gitignored `exports/mock-tls/`.

---

## Tier 3 — Live Public `developer.ui.com` OpenAPI Specs (No Account Needed)

Validate `openapi.py` search, diff, and `unifi_search` against real Ubiquiti schemas without creating an account or owning hardware:

```powershell
# Substitute the current published version from https://developer.ui.com/
uv run --offline python scripts/unifi_openapi_tool.py fetch `
  --url https://developer.ui.com/network/v11.1.61/openapi.json `
  --out exports/openapi/network.json

uv run --offline python scripts/unifi_search.py --query firewall --detail --limit 3
```

---

## Tier 4 — Free `unifi.ui.com` Cloud Account + Site Manager API Key

Even with zero consoles adopted, you can create a free UI account at `unifi.ui.com`, generate an API key under *Settings -> API Keys*, and test live `api.ui.com` TLS, authentication, headers, and empty-envelope handling:

- `scripts/unifi_health_check.py --online` (`GET /v1/whoami`)
- `scripts/unifi_inventory.py --format table` (`GET /v1/hosts`, `/v1/sites`, `/v1/devices` — empty lists verify `UNKNOWN != HEALTHY` behavior)
- `scripts/unifi_sdwan.py --format table` (`GET /v1/sd-wan-configs`)

---

## Tier 5 — Containerized Self-Hosted UniFi Stacks (Closest to Real Hardware)

Two digest-pinned, loopback-bound (`127.0.0.1`) compose stacks live under [containers/](../containers/README.md):

1. **`containers/unifi-os-server/` (Full UniFi OS Server `v2.0.0`):**
   - Exposes real UniFi OS reverse proxy (`/proxy/network/integration/v1/...`), Control Plane -> Integrations local `X-API-Key`, real self-signed TLS certs, legacy cookie + `X-CSRF-Token`, and Remote Access / **Cloud Connector proxy** once linked to a free `unifi.ui.com` account.
   - Requires Linux cgroup v2 (`cgroup: host`, `NET_RAW`, `NET_ADMIN`).
2. **`containers/unifi-network/` (UniFi Network Application `10.6.109-ls159` + MongoDB `8.0.40`):**
   - Unprivileged / rootless Docker, Podman, and CI-friendly. Automatically smoke-tested on real Ubiquiti software by `.github/workflows/container-smoke.yml`.
   - Use `scripts/unifi_container_verify.py` (or `scripts/unifiui.py container-verify`) to verify readiness, export the self-signed cert, confirm strict default TLS rejection, and probe API boundaries:

```powershell
uv run --offline python scripts/unifi_container_verify.py `
  --url https://127.0.0.1:8443 `
  --mode unifi-network `
  --wait-seconds 180 `
  --insecure-local `
  --export-cert exports\unifi-network.pem
```

You can also install Ubiquiti's native **UniFi OS Server** installer for Windows, Linux, or macOS directly from [ui.com/download](https://ui.com/download).

---

## Coverage Matrix: What Can Be Verified Now vs Hardware Arrival

| Capability | Verifiable Without Hardware | Best Tier |
| --- | --- | --- |
| Auth, headers, TLS/CA verification, redirects, `429` backoff | Yes | Tier 1, 2, 4 |
| OpenAPI parsing, `$ref` resolution, diffing, `unifi_search` | Yes | Tier 1, 3 |
| MCP stdio framing, `cp1252`, dual-lock writes, redaction | Yes | Tier 1, 2 |
| Network Integration API (`/proxy/network/integration/v1/`) + Cloud Connector | Yes | Tier 5 (UniFi OS Server) |
| Legacy cookie + `X-CSRF-Token` API | Yes | Tier 2, 5 |
| Protect `wss://` protocol framing & HMAC webhook verifier | Protocol/unit verified | Tier 1, 2 (camera payloads wait for Protect hardware) |
| Access `:12445` hubs/doors, live ISP/WAN telemetry, Site Magic meshes | Mocked only | Wait for hardware |
| AP/switch SSH (`ubnt-systool`, `mca-dump`, `set-inform`) | Redactor verified | Wait for hardware |
