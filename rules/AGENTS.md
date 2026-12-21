# UniFi UI & API Safety Rules

- Prefer official UniFi APIs in order: Site Manager Cloud API (`api.ui.com/v1`), Cloud Connector proxy (`api.ui.com/v1/connector/consoles/{consoleId}/proxy/{app}/integration/v1/...`), Local Integration APIs (including Access `:12445/api/v1/developer/`), Legacy Controller API, SSH/CLI, then `unifi.ui.com` web UI runbooks.
- Treat `X-API-Key`, Bearer tokens, session cookies, `X-CSRF-Token`, SSH passwords, and `.unf`/console backups as secrets: read them from environment variables or local gitignored `.env`, never log or echo them, and never commit them.
- Default all automation to read-only operations. Require explicit user confirmation (plus target console/site ID and rollback plan) before any state-changing API call, firewall/VLAN/Wi-Fi mutation, PoE cycle, reboot, door unlock, or destructive SSH command (`set-default`, `restore-default`).
- Keep TLS verification enabled for `api.ui.com`; use a CA bundle or explicit user opt-in before skipping TLS verification on a local self-signed UniFi console.
- Note UniFi API limits: honor `429 Retry-After` with bounded backoff, cap `nextToken` pagination loops, and respect Cloud Connector constraints (UniFi OS >= 5.0.3, 100 req/min per console, 25s timeout, 10 MB body limit).
- UniFi cloud API keys generally inherit the creating account's role privileges (no per-key read-only checkbox on `unifi.ui.com`); recommend a dedicated Viewer/View-Only account for monitoring tokens and check `GET /v1/whoami` when diagnosing access.
- Mark `/ea` endpoints and firmware-specific local routes as subject to change, and verify against the live OpenAPI spec on `developer.ui.com` when behavior diverges.
