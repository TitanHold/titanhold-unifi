# titanhold-unifi — Workspace Instructions

This repository is a dual-use standalone toolkit and Antigravity plugin for anything related to `unifi.ui.com`, `api.ui.com`, UniFi OS consoles, application Integration APIs, legacy controller endpoints, SSH/CLI diagnostics, and browser runbooks.

## Surface Selection Order

Always prefer the safest, most official interface that supports the task:

1. **Official Site Manager Cloud API** (`https://api.ui.com/v1`, or `/ea` when explicitly required) for cross-site inventory, `whoami`, ISP metrics, and SD-WAN configs.
2. **Official Cloud Connector Proxy** (`https://api.ui.com/v1/connector/consoles/{consoleId}/proxy/{app}/integration/v1/...`) for remote per-console calls (requires UniFi OS >= 5.0.3).
3. **Official Local Integration APIs** (`https://{console}/proxy/{app}/integration/v1/...`, or Access `:12445/api/v1/developer/`) when directly on LAN/VPN or needing WebSockets/webhooks/high throughput.
4. **Legacy / Unofficial Controller API** (`/proxy/network/api/s/{site}/...` with cookie + `X-CSRF-Token`) only when the official Integration API does not expose the needed field or action.
5. **UniFi OS / Device SSH CLI** for diagnostics, adoption recovery (`set-inform`), and host vitals not exposed by HTTP APIs.
6. **`unifi.ui.com` Web UI Runbooks** for UI-only tasks (API key creation, MFA/SSO, Site Magic visual setup, Viewer account setup, console backups).

## Safety & Secret Guardrails

- **Never commit secrets or real network exports.** Keep credentials in `.env` (gitignored) or environment variables (`UNIFI_API_KEY`, `UNIFI_LOCAL_API_KEY`, `UNIFI_ACCESS_TOKEN`, `UNIFI_LEGACY_PASS`). Never paste raw API keys, session cookies, CSRF tokens, or backup files into Markdown, commit messages, logs, or issue text.
- **Read-only by default.** Scripts refuse `POST`/`PUT`/`PATCH`/`DELETE` unless `--allow-writes` is explicitly passed (except explicitly allowlisted read-only query POST routes such as `/v1/isp-metrics/{type}/query`). Confirm target host, site, blast radius, and rollback/backup plan before executing mutating actions or destructive SSH commands (`set-default`, `syswrapper.sh restore-default`, reboots, firewall deletes, port power-cycles).
- **TLS verification stays enabled by default.** Do not pass `--insecure` / disable certificate verification against `api.ui.com` or untrusted networks. For local consoles with self-signed certificates, prefer `--ca-bundle <path>` when available; use `--insecure` only on a trusted LAN with explicit user intent.
- **Verify scopes before assuming permissions.** UniFi keys inherit account/admin role privileges rather than granular per-service scopes; verify active identity with `GET /v1/whoami` and use a dedicated Viewer/View-Only account for monitoring keys.
- **Respect limits.** Cloud Connector allows 100 req/min per console, 25s request timeout, and 10 MB upstream response body. Handle HTTP `429` by honoring `Retry-After` with bounded backoff.

## Runtime & Repo Conventions

- **Python (`uv`) primary, stdlib-first:** Core client code in `src/unifiui/` uses only Python 3.11+ standard library modules so scripts work cleanly offline (`uv run --offline`) with zero third-party runtime dependency churn.
- **AI ↔ Human Parity:** Every AI tool (`unifi_search`, `unifi_execute`) or skill should have a matching human-accessible CLI script, snippet, or runbook (reuse shared logic in `src/unifiui/`). Update [knowledge/parity-matrix.md](knowledge/parity-matrix.md) when adding tools or skills.
- **Verification before commit:** Run:
  - `uv run --offline python -m unittest discover -s tests -v`
  - Keep `plugin.json` restricted to documented top-level fields (`name`, `displayName`, `version`, `description`, `logo`, `suggestedPrompts`, `author`, `homepage`, `repository`, `disabled`).
  - Keep `SKILL.md` frontmatter minimal (`name`, `description`) and matching directory names; put deep reference docs in `knowledge/` instead of duplicating them inside `SKILL.md`.
- **Cross-platform shell snippets:** Keep `scripts/snippets/powershell.ps1` compatible with Windows PowerShell 5.1 (no `&&`, no `??`, BOM-free UTF-8, explicit `$LASTEXITCODE` checks) and `scripts/snippets/curl.sh` POSIX-friendly.
- **Source hygiene:** When adding endpoints or CLI flags to `knowledge/`, record the verification date and flag firmware/version-dependent or EA behavior explicitly.
