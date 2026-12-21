# UniFi Network Integration API (`integration/v1`)

**Verified:** `2026-12-21` via `developer.ui.com/network` summaries.

Official REST API for managing UniFi Network application sites, devices, clients, VLANs, Wi-Fi, hotspot vouchers, firewall policies, ACLs, and DNS.

## Base URLs

- **Local (LAN/VPN):** `https://{console-ip-or-fqdn}/proxy/network/integration/v1/...`
- **Remote (Cloud Connector, UniFi OS >= 5.0.3):** `https://api.ui.com/v1/connector/consoles/{consoleId}/proxy/network/integration/v1/...`

## Authentication

- Header: `X-API-Key: <API_KEY>`
- Local keys are generated in the console's **UniFi Network -> Integrations** settings; remote Cloud Connector uses a `unifi.ui.com` key.

## Core Resource Groups

### Application & Sites
- `GET /info` — Network application runtime details, version, and identifiers.
- `GET /sites` — List local sites managed by the Network application.

### Site-Scoped Resources (`/sites/{siteId}/...`)

Check the live OpenAPI spec at [developer.ui.com/network](https://developer.ui.com/network) for exact field schemas, HTTP verbs, and pagination parameters before writing mutating payloads:

| Resource Path | Capabilities |
| --- | --- |
| `/sites/{siteId}/devices` | List adopted devices, inspect pending adoptions, adopt/unadopt, live stats, device actions (e.g., restart), switch port actions (e.g., PoE power-cycle) |
| `/sites/{siteId}/clients` | List connected clients (wired, wireless, VPN, guest), retrieve details, execute client actions (authorize/revoke guest, block/unblock) |
| `/sites/{siteId}/networks` | Create, read, update, delete VLANs/subnets and network configs |
| `/sites/{siteId}/wifi` | Wi-Fi broadcasts (SSIDs) CRUD (verify exact sub-path in OpenAPI; may use `broadcasts` or similar depending on version) |
| Hotspot / vouchers | Generate, list, delete hotspot vouchers; manage guest access filters and personal Wi-Fi PSKs |
| `/sites/{siteId}/firewall/policies` | Create, read, patch, update, reorder, and delete firewall policies and custom zones |
| `/sites/{siteId}/acl-rules` | Access Control List (ACL) rules CRUD and ordering |
| `/sites/{siteId}/dns-policies` | Custom DNS policies CRUD |
| Traffic matching lists | IP/port/application match lists referenced by security rules |

## Operational Safety

- Before mutating `/firewall/policies`, `/acl-rules`, `/networks`, or Wi-Fi broadcasts: snapshot the current `GET` response to a local gitignored `exports/` file so you have a rollback reference.
- Prefer read-only Viewer-backed keys for inventory and monitoring jobs.
- If a classic Network field is missing from `integration/v1` (e.g., older site settings or legacy DPI tables), consult [legacy-and-ssh.md](../legacy-and-ssh.md) and note the unofficial risk.

## Zone-Based Firewall & Version Compatibility Notes

- **Network 9.x–11.x / UniFi OS 4.x–5.x:** Modern releases expose zone-based firewall policies and custom zones; exact sub-paths and enum fields evolve across `9.x`, `10.x`, and `11.x` releases. Always confirm against the live console's OpenAPI spec (`scripts/unifi_openapi_tool.py diff`) before pushing rule edits.
- **Cloud Connector requirement:** Remote proxied calls require **UniFi OS >= 5.0.3** (local direct calls work independently of Cloud Connector).
- **Backup-before-write recipe:**
  ```powershell
  uv run --offline python scripts/unifi_request.py --surface cloud_connector --console-id <HOST_ID> --app network --path sites/<SITE_ID>/firewall/policies > exports/fw-backup.json
  ```
