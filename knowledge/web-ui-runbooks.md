# `unifi.ui.com` Web UI & Browser-Automation Runbooks

**Verified:** `2026-12-21`.

Some workflows are intentionally UI-only or safer to perform interactively inside `unifi.ui.com` rather than via unofficial APIs.

## 1. Generating a Cloud API Key (Site Manager & Cloud Connector)

1. Sign in directly to `https://unifi.ui.com` (complete MFA/SSO interactively).
2. Navigate to **Settings -> API Keys**.
3. Create a named key with a clear purpose label (e.g., `readonly-inventory-laptop`).
4. Copy the key directly into your local gitignored `.env` (`UNIFI_API_KEY=...`) or OS keyring/secrets manager — **never paste it into chat, tickets, or Git**.
5. Validate immediately with:
   ```powershell
   uv run --offline python scripts/unifi_health_check.py --online
   ```

## 2. Creating a Least-Privilege Read-Only Key (Important Gotcha)

`unifi.ui.com` does **not** currently expose a granular per-key "Read-Only" checkbox or per-application toggle (e.g., Talk vs. Connect) on cloud API keys; keys inherit the permissions of the creating account/role.

Recommended pattern for monitoring and AI agent tooling:
1. Create a dedicated local admin or secondary UI account assigned the **View Only / Viewer** role.
2. Sign into that account and generate the API key used by automation scripts.
3. Verify write rejection safely only if testing in a non-production sandbox (expect HTTP `403 Forbidden` on writes).
4. Keep separate, short-lived or tightly stored admin-scoped keys strictly for approved change workflows.

## 3. Other UI-Only / Best-in-UI Workflows

- **Organization ownership, SSO, and MFA enrollment.**
- **Local console API keys:** Console -> **UniFi Network / Protect -> Integrations**.
- **Access API tokens:** Console -> **UniFi Access -> Settings -> Security / General -> API Token**.
- **Site Magic visual mesh configuration** (inspect status later via `GET /v1/sd-wan-configs/{id}/status`).
- **Update channels & firmware rollout reviews:** Take/verify a cloud backup before changing channels or approving major UniFi OS upgrades (note UniFi OS >= 5.0.3 requirement for Cloud Connector).
- **Backup downloads / restores:** Keep downloaded `.unf`/`.unifi`/`.backup` files out of Git.

## 4. Browser-Automation Guardrails

When automating `unifi.ui.com` in a browser subagent or manual session:
- Let the user perform login, SSO, MFA, payment, and CAPTCHA steps directly.
- Perform read-only inspection first and confirm the exact console/site name before clicking **Apply**, **Upgrade**, **Restart**, **Remove**, **Reset**, or **Delete**.
- Avoid screenshotting or storing pages that display visible API keys, Wi-Fi PSKs, VPN secrets, or recovery codes.

## 5. Printable Key Rotation & Upgrade Checklist

1. [ ] Create a **replacement** API key under the same Viewer / role account first (do not revoke the old key yet).
2. [ ] Update `.env` / secrets manager and verify with `uv run --offline python scripts/unifi_health_check.py --online`.
3. [ ] Update any scheduled jobs / MCP configs, then revoke the old key in `unifi.ui.com` -> *Settings -> API Keys*.
4. [ ] Before UniFi OS / Network upgrades: download/verify a backup (keep `.unf`/`.backup` outside Git), note current version from `unifi_inventory.py`, and review release notes for breaking API changes.
5. [ ] After upgrades: run `unifi_audit.py --include-isp --include-sdwan` and diff OpenAPI specs (`unifi_openapi_tool.py diff`).
