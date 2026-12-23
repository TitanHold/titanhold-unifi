# Auth, Secret Handling & Security Guardrails

**Verified:** `2026-12-21`.

## Credential Matrix

| Surface | Env Variable(s) | Header / Mechanism | Storage Rule |
| --- | --- | --- | --- |
| Site Manager API & Cloud Connector | `UNIFI_API_KEY` | `X-API-Key: <key>` | `.env` (gitignored) or OS keyring |
| Local Network / Protect Integration | `UNIFI_CONSOLE_URL`, `UNIFI_LOCAL_API_KEY`, `UNIFI_CA_BUNDLE` | `X-API-Key: <key>` | `.env` (gitignored) |
| UniFi Access Developer API (`:12445`) | `UNIFI_ACCESS_URL`, `UNIFI_ACCESS_TOKEN` | `Authorization: Bearer <token>` | `.env` (gitignored) |
| Legacy Controller API | `UNIFI_LEGACY_USER`, `UNIFI_LEGACY_PASS` | Session cookie + `X-CSRF-Token` | Avoid unless required; never persist cookies in repo |

## Core Security Practices

1. **Zero secrets in Git or logs:**
   - `.env`, `*.pem`, `*.key`, `*.unf`, `*.unifi`, `*.backup`, `captures/`, and `exports/` are gitignored.
   - `src/unifiui/client.py` redacts API keys from exception messages and `repr()` output.
   - Never print full HTTP headers when debugging curl/PowerShell calls (watch out for `curl -v` echoing `X-API-Key`!).
2. **Least-privilege API keys:**
   - Use a Viewer / View-Only account for monitoring keys (`unifi.ui.com` keys inherit account privileges).
   - Verify active key identity via `GET /v1/whoami`.
   - Rotate keys immediately if exposed or when retiring an automation host.
3. **TLS verification:**
   - Keep TLS certificate verification **always enabled** for `https://api.ui.com`.
   - For local consoles using self-signed certificates, export the console CA cert and set `UNIFI_LOCAL_CA_BUNDLE` (preferred) or `UNIFI_CA_BUNDLE` (and pass `--ca-bundle <path>` on `unifi_protect_ws.py` / `unifi_container_verify.py`).
   - Only pass `--insecure-local` on a trusted private LAN/VPN when the user explicitly requests it.
4. **Safe mutation checklist:**
   - Read current state first (and save a snapshot under gitignored `exports/` if changing firewall/VLAN/Wi-Fi/ACL/SD-WAN configs).
   - Confirm exact target `consoleId`, `siteId`, or device MAC/hostname.
   - Explicitly opt in via `--allow-writes` (scripts refuse mutating HTTP verbs by default).
   - Verify expected state after the change with a follow-up `GET`.
   - Have a rollback plan (backup or previous JSON payload) before touching production uplinks, firewall rules, or switch PoE ports.
5. **Untrusted / sensitive data hygiene:**
   - Network inventories, client MAC/hostnames, camera live views, and `mca-dump` outputs may contain PII or PSKs. Store locally in `exports/` or `local-inventory/` (gitignored) and scrub before sharing.
