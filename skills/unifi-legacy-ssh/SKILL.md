---
name: unifi-legacy-ssh
description: >-
  Use this skill only when official UniFi Integration APIs do not cover the task
  and you need the legacy/unofficial controller API (/proxy/network/api/s/{site}/
  with cookie and X-CSRF-Token) or UniFi OS / device SSH CLI diagnostics
  (ubnt-device-info, ubnt-systool, mca-cli, mca-dump, info, set-inform).
---

# UniFi Legacy Controller API & SSH CLI

Fallback toolkit when official `integration/v1` APIs lack an endpoint or when troubleshooting offline/unadopted hardware over SSH.

## When to Escalate Here

1. First verify whether `api.ui.com/v1` or `/proxy/{app}/integration/v1/` already supports the field or action.
2. Use the **legacy controller API** only for missing classic Network fields:
   - Authenticate with `POST /api/auth/login` (local admin creds, stored in env).
   - Persist session cookie (`TOKEN` / `UOS_TOKEN`) and send `X-CSRF-Token` on all mutating calls.
   - Route site endpoints under `https://<console>/proxy/network/api/s/{site}/...` (direct port `8443` is deprecated on UniFi OS).
3. Use **SSH / CLI** for diagnostics and adoption recovery:
   - Console read-only vitals: `ubnt-device-info summary`, `ubnt-systool cputemp`, `ubnt-systool cpuload`, `ubnt-systool portstatus`.
   - AP/switch read-only diagnostics: `info`, `mca-dump`, `mca-cli`.
   - Adoption recovery (confirm target URL first): `set-inform http://<controller-ip>:8080/inform`.

## Safety Guardrails

- Never run `set-default` or `syswrapper.sh restore-default` without explicit confirmation of the target device MAC/hostname and backup/re-adoption plan.
- Treat legacy endpoints as unofficial and fragile across UniFi OS / Network upgrades.
- Never paste `mca-dump` output or session cookies/CSRF tokens verbatim without scrubbing secrets, keys, and PSKs.

## References

- [Legacy API & SSH CLI Reference](../../knowledge/legacy-and-ssh.md)
- [Read-Only SSH Diagnostics](../../scripts/snippets/ssh_diagnostics.sh)
- [Troubleshooting & Errors](../../knowledge/troubleshooting-and-errors.md)
- [Auth & Security](../../knowledge/auth-and-security.md)
