# AI Tool / Skill ↔ Human Equivalent Parity Matrix

**Standing repo invariant:** Every AI-facing tool or skill in `titanhold-unifi` should have a human-accessible equivalent (CLI subcommand, script, shell snippet, or printable runbook). Prefer sharing a single underlying Python function so AI and human paths behave identically.

| AI Tool or Skill | Human Equivalent(s) | Shared Implementation / Notes |
| --- | --- | --- |
| MCP `unifi_search` | [scripts/unifi_search.py](../scripts/unifi_search.py) · `scripts/unifiui.py search` | Calls `UniFiMCPServer.search()` directly (OpenAPI JSON + `knowledge/` + `--detail` + redaction) |
| MCP `unifi_execute` | [scripts/unifi_request.py](../scripts/unifi_request.py) · `scripts/unifiui.py request` | Calls `UniFiMCPServer.execute()` directly across `site_manager`, `cloud_connector`, `local_integration`, `access_local` (with redaction) |
| Skill `unifi-site-manager` | [unifi_health_check.py](../scripts/unifi_health_check.py), [unifi_inventory.py](../scripts/unifi_inventory.py), [unifi_isp_report.py](../scripts/unifi_isp_report.py), [unifi_sdwan.py](../scripts/unifi_sdwan.py), [unifi_audit.py](../scripts/unifi_audit.py) + `curl.sh` / `powershell.ps1` (`Get-UniFiIspMetrics`, `Get-UniFiLocalNetworkSites`) | Fleet inventory, WAN metrics, SD-WAN status, and `UNKNOWN != HEALTHY` posture audit (table/JSON/HTML) |
| Skill `unifi-cloud-connector` | [unifi_connector_proxy.py](../scripts/unifi_connector_proxy.py) · `unifiui.py proxy` + `unifi_proxy_get` / `Invoke-UniFiCloudConnectorGet` | Enforces `<= 25s` timeout, subpath validation, and read-only default |
| Skill `unifi-app-apis` | [unifi_request.py](../scripts/unifi_request.py), [unifi_openapi_tool.py](../scripts/unifi_openapi_tool.py), [unifi_protect_ws.py](../scripts/unifi_protect_ws.py), [unifi_access_webhook_verify.py](../scripts/unifi_access_webhook_verify.py) | Covers Network, Protect (+ `WS /subscribe/events`), Access (`:12445` + HMAC verify), InnerSpace, Mobility |
| Skill `unifi-legacy-ssh` | [ssh_diagnostics.sh](../scripts/snippets/ssh_diagnostics.sh), `unifi_legacy_get` (`curl.sh`), `Invoke-UniFiLegacyGet` (`powershell.ps1`), [legacy-and-ssh.md](./legacy-and-ssh.md) | Read-only SSH vitals + key/PSK-redacted `mca-dump` + cookie/`X-CSRF-Token` helper |
| Skill `unifi-web-ui` | [web-ui-runbooks.md](./web-ui-runbooks.md) | Human-executable UI checklist (API keys, Viewer role, backups, key rotation, upgrades) |
| Hardware-free E2E Lab | [unifi_mock_server.py](../scripts/unifi_mock_server.py) · `unifiui.py mock-server` | Real-TLS/WSS loopback mock lab for all 4 API surfaces, legacy cookie+CSRF, OpenAPI, Protect WSS, and webhooks |
| Containerized Self-Hosted Lab | [containers/](../containers/README.md) · [unifi_container_verify.py](../scripts/unifi_container_verify.py) · `unifiui.py container-verify` | Digest-pinned `unifi-os-server` & `unifi-network` stacks + automated readiness, cert export, TLS-guard & optional `integration/v1` verifier |
