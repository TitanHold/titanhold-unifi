# Compact 2-Tool MCP Architecture Design (`search` + `execute`)

**Status:** Implemented (`2026-12-21`) in [src/unifiui/mcp_server.py](../src/unifiui/mcp_server.py) and [scripts/unifi_mcp_server.py](../scripts/unifi_mcp_server.py) (zero third-party dependencies, stdio JSON-RPC 2.0). Copy [mcp_config.example.json](../mcp_config.example.json) into your MCP client config to register it.

Inspired by code-mode MCP designs (e.g., `jmpijll/unifi-code-mode-mcp`) and credential-free doc-search MCPs (e.g., `KallistoX/mcp-unifi-applications`), this blueprint avoids dumping 200–350+ individual UniFi tool schemas into an LLM's context window.

---

## Why 2 Tools Instead of 300+

Registering one MCP tool per UniFi endpoint burns tens of thousands of prompt tokens per turn, increases tool-selection confusion, and breaks whenever Ubiquiti releases a new Network (`10.x` -> `11.x`) or Protect schema.

Instead, expose **two** tightly scoped MCP tools backed directly by the existing `unifiui` library:

### 1. `unifi_search` (No credentials required)
Queries local cached OpenAPI specs via `unifiui.openapi.search_openapi_spec(...)` (and optionally indexes Markdown runbooks in `knowledge/`).

- **Inputs:** `query` (string), optional `app` (`site-manager` | `network` | `protect` | `innerspace` | `mobility`), optional `method` (`GET`/`POST`/...), optional `limit` (default `15`).
- **Outputs:** Compact endpoint cards (`method`, `path`, `operationId`, `summary`, parameter names, `deprecated`), plus a drill-down mode (`detail=true` or `path=...`) returning only that single endpoint's request/response schema.
- **Safety:** Purely local read-only lookup — works with zero API keys or network access.

### 2. `unifi_execute` (Read-only by default, gated writes)
Executes a single structured request through `unifiui.client.UniFiClient` — **no arbitrary shell or JavaScript `eval` needed** unless explicitly sandboxed later.

- **Inputs:**
  - `surface`: `"site_manager"` | `"cloud_connector"` | `"local_integration"` | `"access_local"` (use `surface="site_manager"` for `/v1/mobility/...`)
  - `method`: HTTP verb (defaults to `"GET"`)
  - `path`: validated route path (passes `validate_proxy_subpath` / `validate_identifier`)
  - `console_id` / `app` (required when `surface == "cloud_connector"`)
  - `params`: optional query dict
  - `body`: optional JSON body
  - `confirm_write`: boolean (default `false`; server enforces read-only unless BOTH server env `UNIFI_MCP_ALLOW_WRITES=1` AND `confirm_write=true` are set!)
- **Outputs:** Normalized JSON envelope plus `status_code`, `traceId` (on errors), truncation metadata if oversized, and strict secret redaction (`redact_secret`).

---

## Security & Guardrails

1. **Dual-lock writes:** Keep `UNIFI_MCP_ALLOW_WRITES=0` by default. Even if an agent passes `confirm_write=true`, the server refuses mutations unless the operator opted in at process startup.
2. **Allowlisted read-only query POSTs:** Reuse `_READ_ONLY_POST_PATTERN` (e.g., `/v1/isp-metrics/{5m|1h}/query`).
3. **Never expose secrets in tool inputs or outputs:** Credentials stay in server process env (or an explicit `--env-file <path>`; the MCP server **never** auto-loads CWD `.env` from untrusted workspaces). Set `"PYTHONUTF8": "1"` and `"--directory"` in `mcp_config.example.json`.
4. **TLS pinning & limits:** Refuse `insecure=True` for `*.ui.com`; enforce Cloud Connector's 25s timeout, 10 MB body limit, and `429 Retry-After` bounded backoff.
5. **No `UNKNOWN -> HEALTHY` coercion:** Follow the `gershom-lewis/guardian` auditing invariant — missing/unreachable telemetry must always report `unknown` or `error`, never healthy.
6. **Optional future step:** Bundle `mcp_config.json` at the plugin root only after the server passes offline mock tests and ships with `disabled: true` by default (per Antigravity plugin best practices for credentialed MCP servers).
