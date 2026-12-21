# UniFi Access, Talk, Connect & Mobility APIs

**Verified:** `2026-12-21` via `developer.ui.com` documentation summaries.

---

## 1. UniFi Access Local Developer API

UniFi Access exposes a dedicated local developer server on port **`12445`** (separate from the main UniFi OS `/proxy/` `X-API-Key` gateway on many releases).

- **Base URL:** `https://{console-ip}:12445/api/v1/developer/`
- **Authentication:** `Authorization: Bearer <API_TOKEN>`
- **Token creation:** Inside the UniFi Access application settings (*Settings -> Security -> Advanced* or *General -> API Token*, wording varies by version). Tokens support scoped permission categories (e.g., Users & Groups, Credentials, Access Policies, Devices, Webhooks).
- **Core resource groups:**
  - **Users:** Identity records and group assignments.
  - **Credentials:** NFC cards, PINs, mobile keys, and access tokens.
  - **Access Policies:** Schedules and door-entry permissions.
  - **Doors / Devices:** Hardware topology, lock/hub status, and remote unlock actions (confirm before invoking!).
  - **Webhooks:** `GET/POST /api/v1/developer/webhooks/endpoints` — real-time event notifications (e.g., `access.door.unlock`) with cryptographic signature verification.

> **Security note:** Verify webhook signatures on every inbound event before acting on them, and treat remote door unlocks as high-impact physical-security mutations requiring explicit human confirmation.

---

## 2. UniFi Talk & UniFi Connect

- As of `2026-12-21`, official REST surface coverage for **Talk** (VoIP routing/devices) and **Connect** (displays/lighting/EV) is more limited and firmware-version-dependent than Network, Protect, and Access.
- Before scripting against Talk or Connect:
  1. Check [developer.ui.com](https://developer.ui.com/) for newly published OpenAPI specs.
  2. Inspect the local console's own Integrations / API settings page for enabled paths and token types.
  3. Record verified endpoints, minimum app version, and date in this file and [api-changelog-and-sources.md](../api-changelog-and-sources.md).

---

## 3. UniFi Mobility API (Cloud)

- **Base URL:** `https://api.ui.com/v1/mobility`
- **Authentication:** `X-API-Key` (cloud-scoped API key).
- **Purpose:** Programmatic monitoring and management of UniFi mobile/cellular routing products at scale.
- Verify exact sub-routes, pagination, and write permissions in the live `developer.ui.com` Mobility docs before scripting against production routers.
