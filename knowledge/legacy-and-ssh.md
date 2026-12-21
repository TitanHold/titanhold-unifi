# Legacy Controller API & UniFi OS / Device SSH CLI

**Verified:** `2026-12-21` (community/vendor conventions; **unofficial** HTTP routes may change without notice).

Use these surfaces **only** when the official Site Manager, Cloud Connector, or `integration/v1` APIs do not expose the needed data or action.

---

## 1. Legacy / Unofficial UniFi OS Network API

On modern UniFi OS consoles (versions 4/5), applications sit behind the UniFi OS reverse proxy. Direct legacy port `8443` access is deprecated or restricted.

### Base Path

```http
https://{console-ip-or-fqdn}/proxy/network/api/s/{site_name}/...
```

(Default `{site_name}` is commonly `default`.)

### Authentication Flow (Cookie + CSRF)

1. `POST https://{console}/api/auth/login` with JSON body `{"username": "...", "password": "..."}`.
2. Store the returned session cookie (`TOKEN` or `UOS_TOKEN`) **and** capture the `X-CSRF-Token` response header.
3. For every subsequent state-changing request (`POST`/`PUT`/`PATCH`/`DELETE`), send both the session cookie and:
   ```http
   X-CSRF-Token: <token_value>
   ```
   Omitting `X-CSRF-Token` results in `400 Bad Request` or `401 Unauthorized`.

> **Caution:** Legacy sessions require a local admin account (do not use an interactive MFA cloud SSO login for automation). Do not commit cookies, passwords, or CSRF tokens. Prefer the official `X-API-Key` Integration API wherever possible.

---

## 2. UniFi OS Console SSH CLI (UDM, UCG, Cloud Key, UNVR)

Use SSH keys over a dedicated management VLAN where possible.

### Read-Only Diagnostic Commands

| Command | Purpose |
| --- | --- |
| `ubnt-device-info summary` | Hardware platform, firmware, and system vitals |
| `ubnt-systool cputemp` | Console CPU temperature |
| `ubnt-systool cpuload` | Console CPU load |
| `ubnt-systool portstatus` | Switch port link/diagnostic status |

---

## 3. Managed Device SSH CLI (APs, Switches, Legacy Gateways)

| Command | Risk | Purpose |
| --- | --- | --- |
| `info` | Read-only | Shows adoption state, firmware, MAC, and current Inform URL |
| `mca-cli` | Interactive | Drops into the UniFi management CLI interpreter |
| `mca-dump` | Read-only (sensitive output) | Dumps active JSON state/config held by the device agent — **scrub PSKs/keys before sharing** |
| `mca-top` / `mca-monitor` | Read-only | Legacy daemon/socket monitoring utilities |
| `set-inform http://<controller-ip>:8080/inform` | **State-changing** | Points an unadopted or moved device at a controller |
| `set-default` / `syswrapper.sh restore-default` | **DESTRUCTIVE** | Factory resets the device and wipes config |

### Safety Checklist for SSH Mutations

- Confirm exact target hostname, MAC address, IP, and console/site before running `set-inform`.
- Never run `set-default` or `syswrapper.sh restore-default` without explicit user approval and a verified recovery path (physical access or confirmed backup).
- Never paste raw `mca-dump` output into documentation or commits.
