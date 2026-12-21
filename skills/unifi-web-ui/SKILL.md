---
name: unifi-web-ui
description: >-
  Use this skill when performing or documenting unifi.ui.com web UI tasks not
  covered by APIs — creating API keys, configuring dedicated Viewer/View-Only
  monitoring accounts, SSO/MFA, Site Magic visual setup, update channels,
  backups, or browser-automation workflows.
---

# unifi.ui.com Web UI Runbooks

Use web UI workflows strictly for tasks that Ubiquiti does not expose via REST APIs (or where interactive verification is required).

## Key UI-Only Tasks

- **Cloud API Keys:** `unifi.ui.com` -> *Settings* -> *API Keys*.
- **Least-Privilege Monitoring Key:** Because `unifi.ui.com` ties key permissions to the creating account rather than offering a per-key read-only checkbox, create a dedicated **Viewer / View-Only** local admin or UI account and generate the key from that account.
- **MFA / SSO & Org Ownership:** Managed interactively in UI account/organization settings.
- **Visual Topology / Site Magic / Firmware / Backups:** Confirm console backups exist before changing update channels or SD-WAN meshes.

## Browser & Automation Guardrails

- Never ask the user to paste passwords, MFA codes, or generated API keys into chat. Stop and let the user sign in / copy the key directly into `.env` or a secrets manager.
- Never bypass CAPTCHAs, SSO, MFA, or device-verification prompts.
- Read-only navigation first: capture state/screenshots before clicking **Apply**, **Remove**, **Reset**, **Upgrade**, or **Delete**.

## References

- [Web UI Runbooks](../../knowledge/web-ui-runbooks.md)
- [Auth & Security](../../knowledge/auth-and-security.md)
