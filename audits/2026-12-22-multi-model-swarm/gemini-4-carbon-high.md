# TitanHold UniFi (`titanhold-unifi`) — Independent Security & Architecture Audit

- **Model ID**: `gemini-4-carbon-high`
- **Audit Date**: `2026-12-22`
- **Repository**: `adpaolucci/titanhold-unifi`
- **HEAD Commit (SHA-256)**: `ae04caa7510d0e743929b11063bda53976930316bb20922fdc0b2e4deaece343`
- **Executive Verdict**: `CONDITIONAL GO`
- **Overall Score**: `89/100`

---

## 1. Executive Summary & Audit Scope

`titanhold-unifi` is a stdlib-only Python 3.11+ toolkit, 2-tool stdio MCP server (`unifi_search` + `unifi_execute`), containerized lab verifier, and Antigravity plugin covering the full Ubiquiti UniFi operational hierarchy: Site Manager Cloud API (`api.ui.com/v1` and `/ea`), Cloud Connector proxy, Local Integration APIs (`network`, `protect`, `access`, `talk`, `connect`, `innerspace`), Access Developer API (`:12445`), Protect RFC 6455 WebSocket event streaming, Access HMAC-SHA256 webhook verification, Legacy cookie + `X-CSRF-Token` controller fallback, and POSIX `sh` / Windows PowerShell 5.1+ diagnostic snippets.

Among the three TitanHold repositories, `titanhold-unifi`'s core Python client and MCP server exhibit the strongest defensive engineering: HTTP redirects and ambient proxies are blocked via `_NoRedirectHandler` and `ProxyHandler({})`, cloud hosts are allowlisted to `api.ui.com` (`*.ui.com` refuses `insecure=True` unconditionally), path segments undergo multi-round percent-decode traversal/control-byte checks, MCP dual-lock write gating enforces strict boolean types with zero CWD `.env` auto-loading, `audit.py` rigorously upholds `UNKNOWN != HEALTHY`, Docker Compose lab images are pinned by `sha256` digest and loopback-bound to `127.0.0.1`, and all 65 offline + real-TLS/WSS tests pass cleanly with zero socket warnings.

A fresh, adversarial audit of `HEAD` (`ae04caa7510d0e743929b11063bda53976930316bb20922fdc0b2e4deaece343`) identified **9 findings** (`0 Critical`, `2 High`, `4 Medium`, `3 Low`). Notably, both **High-severity findings** reside in the human parity shell/PowerShell snippets and CI lint wiring rather than the Python core:
1. **`U-01` (High)**: Both `scripts/snippets/curl.sh` (which passes `-L` alongside `-K -` `header = "X-API-Key: ..."` and fails to require `https://` on `UNIFI_CONSOLE_URL` / `UNIFI_ACCESS_URL`) and `scripts/snippets/powershell.ps1` (which omits `-MaximumRedirection 0` and `https://` scheme validation) follow cross-origin and `https -> http` downgrade redirects while forwarding API keys/CSRF tokens — directly reintroducing the credential-leak vector that `src/unifiui/client.py`'s `_NoRedirectHandler` was built to prevent.
2. **`U-02` (High)**: `Invoke-UniFiLegacyGet` in `scripts/snippets/powershell.ps1:181` accepts `[string]$Password = $env:UNIFI_LEGACY_PASS` as a plaintext string parameter — a direct violation of `PSAvoidUsingPlainTextForPassword` enabled in the repository's own `PSScriptAnalyzerSettings.psd1:14-16` that escaped detection because `.github/workflows/ci.yml` never executes `Invoke-ScriptAnalyzer`.

### Audit Scope Inspected
- **Python Core & Entrypoints**: `src/unifiui/__init__.py`, `src/unifiui/client.py`, `src/unifiui/config.py`, `src/unifiui/mcp_server.py`, `src/unifiui/audit.py`, `src/unifiui/cli.py`, `src/unifiui/protect_ws.py`, `src/unifiui/webhook.py`, `src/unifiui/openapi.py`, `src/unifiui/container_lab.py`, `src/unifiui/mock_server.py`, and all 14 `scripts/unifi*.py` CLI scripts.
- **Shell & PowerShell Snippets**: `scripts/snippets/curl.sh`, `scripts/snippets/powershell.ps1`, `scripts/snippets/ssh_diagnostics.sh`.
- **Container Labs & Workflows**: `containers/README.md`, `containers/unifi-network/{docker-compose.yml,init-mongo.sh,.env.example}`, `containers/unifi-os-server/{docker-compose.yml,.env.example}`, `.github/workflows/ci.yml`, `.github/workflows/container-smoke.yml`, `PSScriptAnalyzerSettings.psd1`.
- **Tests, Plugin Metadata & Knowledge**: All 8 `tests/test_*.py` modules (65 unit/E2E tests), `plugin.json`, `.agents/skills.json`, `mcp_config.example.json`, `skills/*/SKILL.md`, `docs/*.md`, `knowledge/**/*.md`, `AGENTS.md`, `rules/AGENTS.md`.

---

## 2. Findings Summary Table

| ID | Severity | Category | File(s) | One-Line Summary |
| :--- | :--- | :--- | :--- | :--- |
| `U-01` | High | Security / Redirect Credential Leak & Cleartext Scheme | `scripts/snippets/curl.sh`, `scripts/snippets/powershell.ps1` | `curl.sh` uses `-L` with custom `-K -` `X-API-Key`/`X-CSRF-Token` headers and unvalidated `UNIFI_CONSOLE_URL`/`UNIFI_ACCESS_URL` schemes; `powershell.ps1` omits `-MaximumRedirection 0` and `https://` checks. |
| `U-02` | High | Security & CI Policy / Plaintext Password Parameter | `scripts/snippets/powershell.ps1`, `PSScriptAnalyzerSettings.psd1`, `.github/workflows/ci.yml` | `Invoke-UniFiLegacyGet` declares plaintext `[string]$Password`, violating `PSScriptAnalyzerSettings.psd1` (`PSAvoidUsingPlainTextForPassword`), masked because `ci.yml` omits `Invoke-ScriptAnalyzer` and `pwsh`. |
| `U-03` | Medium | Security / Console-Returned Secret Redaction | `src/unifiui/client.py`, `src/unifiui/mcp_server.py`, `src/unifiui/cli.py` | `redact_secret` only scrubs pre-configured client auth keys, leaving console-returned secrets (`x_passphrase`, `wpa_psk`, `radius_secret`, VPN keys, cookies, CSRF tokens) unredacted in MCP/CLI output. |
| `U-04` | Medium | Security / `.env` Directory Escape in `unifi_search` | `src/unifiui/config.py`, `src/unifiui/mcp_server.py` | `ALLOWED_DOTENV_KEYS` permits `UNIFI_KNOWLEDGE_DIR` and `UNIFI_OPENAPI_DIR` in `.env` without constraining them inside the repo root, allowing external `.md`/`.json` indexing via `--env-file`. |
| `U-05` | Medium | Protocol Correctness / RFC 6455 WebSocket Framing | `src/unifiui/protect_ws.py` | Protect WS parser ignores non-zero `RSV1`–`RSV3` bits without extensions (RFC 6455 §5.2), raises raw `ValueError`/`struct.error` on short stream reads, drops base URL paths, and can echo 1-byte Close payloads. |
| `U-06` | Medium | Security & Operations / Container Lab Hardening | `src/unifiui/cli.py`, `src/unifiui/container_lab.py`, `containers/unifi-os-server/docker-compose.yml`, `containers/unifi-network/docker-compose.yml`, `containers/unifi-network/init-mongo.sh` | `unifi_container_verify.py` auto-sends `.env` `UNIFI_LOCAL_API_KEY` to `--url` (and crashes on `401`); `unifi-os-server` mounts `/sys/fs/cgroup:rw`, and `unifi-network` lacks `no-new-privileges` / DB network isolation / minimal Mongo roles. |
| `U-07` | Low | Reliability & Portability / MCP Stdio Framing | `src/unifiui/mcp_server.py` | `serve_stdio` has no max line-length cap on `in_stream` and writes `ensure_ascii=False` without reconfiguring custom `stdout` streams (risking `UnicodeEncodeError` on `cp1252` wrappers). |
| `U-08` | Low | Correctness & Monitoring / Fleet Posture Audit | `src/unifiui/cli.py`, `src/unifiui/audit.py` | `unifi_audit.py` always exits `0` even on `critical` posture findings, does not evaluate individual site records when `sites` is non-empty, and masks missing devices on offline/empty host groups. |
| `U-09` | Low | CI & Repository Hygiene | `.github/workflows/ci.yml`, `.github/workflows/container-smoke.yml`, `tests/test_repo_structure.py` | Workflows omit `persist-credentials: false`, `concurrency:`, and `ci.yml` job `timeout-minutes:`; `test_repo_structure.py` lacks LF ending checks, repo-root link containment, `containers/README.md` link scanning, and `AKIA`/`UNIFI_*` secret regexes. |

---

## 3. Detailed Findings

### `U-01` — Cross-Origin HTTP Redirect Credential Leakage and Cleartext Scheme Acceptance in `curl.sh` and `powershell.ps1`
- **Severity**: High
- **Category**: Security / Credential Exfiltration & TLS Enforcement
- **Verified Location(s)**:
  - `scripts/snippets/curl.sh:23-29, 64-65, 76-77, 88-89, 105-106, 124-126, 134-141, 148-152, 160-161, 193-211`
  - `scripts/snippets/powershell.ps1:82-92, 138-168, 175-201`
  - Contrast with `src/unifiui/client.py:232-236` (`_NoRedirectHandler`)
- **Failure / Attack Scenario**:
  1. In `src/unifiui/client.py:232-236`, the Python client enforces `_NoRedirectHandler` specifically *"so auth headers cannot leak cross-origin or downgrade."*
  2. In `scripts/snippets/curl.sh`, **every** `curl` invocation passes `-L` (`--location`) together with custom headers injected via `-K -` (`header = "X-API-Key: ..."` at `lines 65, 77, 89, 106, 125, 140, 161` and `header = "X-CSRF-Token: ..."` at `line 206`). In `curl`, user-supplied custom headers such as `X-API-Key` and `X-CSRF-Token` (unlike built-in Basic credentials, and on older `curl` even `Authorization`) are **forwarded verbatim to every redirect target across origins and across `https:// -> http://` scheme downgrades** unless redirects are disabled or `--proto '=https'` + single-origin checks are used.
  3. Furthermore, `unifi_local_network_sites` (`curl.sh:134-140`), `unifi_access_doors` (`curl.sh:148-151`), and `unifi_legacy_get` (`curl.sh:182-211`) do not validate that `UNIFI_CONSOLE_URL` or `UNIFI_ACCESS_URL` starts with `https://` (nor pass `--` before the URL if an env var starts with `-`), allowing silent cleartext `http://` transmission of `UNIFI_LOCAL_API_KEY`, `UNIFI_ACCESS_TOKEN`, and `UNIFI_LEGACY_PASS`.
  4. `scripts/snippets/powershell.ps1` has the exact same parity gap: `Invoke-UniFiSiteManagerGet` (`line 91`), `Get-UniFiLocalNetworkSites` (`line 151`), `Get-UniFiAccessDoors` (`line 167`), and `Invoke-UniFiLegacyGet` (`lines 191, 200`) omit `-MaximumRedirection 0` (PowerShell defaults to following 5 redirects) and never validate that `$BaseUrl`, `$ConsoleUrl`, or `$AccessUrl` uses `https://` without embedded UserInfo/query/fragment components.
- **Remediation**:
  - Remove `-L` from all authenticated calls in `scripts/snippets/curl.sh`, add `--proto '=https' --connect-timeout 10 --max-time 25`, and add a `_unifi_validate_https_url` helper rejecting non-`https://` or control/whitespace/option-prefixed URLs.
  - Add an `Assert-UniFiHttpsBaseUrl` validator (enforcing `Scheme -eq 'https'` and empty `UserInfo`/`Query`/`Fragment`) and `-MaximumRedirection 0` to every `Invoke-RestMethod` / `Invoke-WebRequest` call in `scripts/snippets/powershell.ps1`.

### `U-02` — Plaintext `[string]$Password` in `Invoke-UniFiLegacyGet` Violates `PSScriptAnalyzerSettings.psd1`, Masked by Missing CI Analyzer Execution
- **Severity**: High
- **Category**: Security & CI Policy Enforcement
- **Verified Location(s)**:
  - `scripts/snippets/powershell.ps1:175-191` (`Invoke-UniFiLegacyGet`)
  - `PSScriptAnalyzerSettings.psd1:1-22` (`PSAvoidUsingPlainTextForPassword`)
  - `.github/workflows/ci.yml:77-111`
- **Failure / Attack Scenario**:
  1. `PSScriptAnalyzerSettings.psd1:2, 14-16` explicitly enables `PSAvoidUsingPlainTextForPassword` at `Warning`/`Error` enforcement level.
  2. `Invoke-UniFiLegacyGet` (`scripts/snippets/powershell.ps1:181`) declares `[string]$Password = $env:UNIFI_LEGACY_PASS`, exposing plaintext password strings in PowerShell parameter binding, command history, and Script Block Logging (Event ID 4104), and directly triggering `PSAvoidUsingPlainTextForPassword`.
  3. Unlike `titanhold-level` and `titanhold-synology`, `.github/workflows/ci.yml:77-111` in `titanhold-unifi` parses `powershell.ps1` via `[System.Management.Automation.Language.Parser]::ParseFile` but **never installs or runs `Invoke-ScriptAnalyzer`** against `PSScriptAnalyzerSettings.psd1`, and never tests under PowerShell 7 (`pwsh`).
- **Remediation**:
  - Change `Invoke-UniFiLegacyGet` to accept `[PSCredential]$Credential` or `[SecureString]$Password` (converting via `Marshal::SecureStringToBSTR` / `ZeroFreeBSTR` in `try`/`finally` only when building the request payload, or reading from `$env:UNIFI_LEGACY_PASS` internally when `-Credential` is omitted).
  - Add `Invoke-ScriptAnalyzer -Path "$PWD\scripts\snippets\powershell.ps1" -Settings "$PWD\PSScriptAnalyzerSettings.psd1" -Severity Error,Warning` under both Windows PowerShell 5.1 and PowerShell 7 (`pwsh`) in `.github/workflows/ci.yml`.

### `U-03` — Console-Returned Secrets (Wi-Fi PSKs, RADIUS Secrets, VPN Keys, Cookies, CSRF Tokens) Not Redacted in MCP or CLI Responses
- **Severity**: Medium
- **Category**: Security / Sensitive Data Exposure in LLM & Console Contexts
- **Verified Location(s)**:
  - `src/unifiui/client.py:77-92` (`redact_secret`)
  - `src/unifiui/mcp_server.py:104-106, 144-156, 337-345` (`_redact_value`, `execute`)
  - `src/unifiui/cli.py:212-213, 248-249, 294, 401-402`
- **Failure / Attack Scenario**:
  - `redact_secret` (`src/unifiui/client.py:77-92`) and `_redact_value` (`src/unifiui/mcp_server.py:144-156`) only replace literal occurrences of the client's own configured authentication credentials (`UNIFI_API_KEY`, `UNIFI_LOCAL_API_KEY`, `UNIFI_ACCESS_TOKEN`, `UNIFI_LEGACY_PASS`).
  - When `unifi_execute` (MCP) or `unifi_request.py` / `unifi_connector_proxy.py` queries UniFi Network / Console configuration endpoints (e.g., WLAN details, RADIUS profiles, site/VPN settings, device settings), secrets **stored on the console** — such as `x_passphrase`, `passphrase`, `wpa_psk`, `x_psk`, `radius_secret`, `x_ssh_keys`, `snmp_community`, `private_key`, `Set-Cookie: TOKEN=...`, or `X-CSRF-Token` — do not match `_all_secrets()` and are returned in plaintext into the AI model's context window or terminal output. Notably, `scripts/snippets/ssh_diagnostics.sh:37-62` already implements recursive key-based scrubbing (`SECRET_KEY_RE`) for `mca-dump`, but the Python client/MCP layer lacks an equivalent key-name scrubber.
- **Remediation**:
  - Add recursive dictionary-key and header-pattern redaction in `src/unifiui/client.py` / `mcp_server.py` covering UniFi secret field names (`x_passphrase`, `passphrase`, `x_password`, `password`, `wpa_psk`, `x_psk`, `preshared_key`, `radius_secret`, `x_iapp_key`, `x_mgmt_key`, `x_ssh_keys`, `private_key`, `cookie`, `set-cookie`, `x-csrf-token`), and wrap `cli.py` JSON outputs (`run_connector_proxy`, `run_inventory`, etc.) through the shared redactor.

### `U-04` — `.env`-Controlled `UNIFI_KNOWLEDGE_DIR` and `UNIFI_OPENAPI_DIR` Allow Indexing Arbitrary Local Directories in `unifi_search`
- **Severity**: Medium
- **Category**: Security / Path Containment
- **Verified Location(s)**:
  - `src/unifiui/config.py:13-31` (`ALLOWED_DOTENV_KEYS`)
  - `src/unifiui/mcp_server.py:96-102` (`_safe_within`), `389-400, 430-461` (`_run_search`), `902-927` (`build_server_from_env`)
- **Failure / Attack Scenario**:
  - `ALLOWED_DOTENV_KEYS` (`src/unifiui/config.py:28-29`) permits `UNIFI_OPENAPI_DIR` and `UNIFI_KNOWLEDGE_DIR` to be loaded from `.env` files.
  - When `unifi_mcp_server.py --env-file <path>` (or `unifi_request.py` / `build_server_from_env`) loads a `.env` file setting `UNIFI_KNOWLEDGE_DIR=/home/operator` or `UNIFI_OPENAPI_DIR=/etc/...`, `_safe_within(self.knowledge_dir, md_file)` (`mcp_server.py:432`) only checks that each file resolves inside `self.knowledge_dir` itself, **not** that `self.knowledge_dir` or `self.openapi_dir` resides within `_default_repo_root()`. As a result, `unifi_search` recursively scans `*.md` across the external directory and returns line snippets to the MCP caller.
- **Remediation**:
  - Remove `UNIFI_OPENAPI_DIR` and `UNIFI_KNOWLEDGE_DIR` from `ALLOWED_DOTENV_KEYS` (so `.env` files cannot redirect filesystem search roots), or validate in `build_server_from_env` that `.env`-supplied `openapi_dir` / `knowledge_dir` paths resolve within `_default_repo_root()` unless explicitly overridden via CLI flags (`--openapi-dir` / `--knowledge-dir`).

### `U-05` — RFC 6455 Reserved-Bit (`RSV1`–`RSV3`), Short-Read Exception, Base-Path, and Close-Payload Defects in `protect_ws.py`
- **Severity**: Medium
- **Category**: Protocol Correctness / WebSocket Hardening
- **Verified Location(s)**:
  - `src/unifiui/protect_ws.py:52-69` (`build_protect_ws_url`)
  - `src/unifiui/protect_ws.py:95-115` (`decode_frame_from_stream`)
  - `src/unifiui/protect_ws.py:117-153` (`_try_parse_frame`)
  - `src/unifiui/protect_ws.py:321-323, 353-358` (`stream_protect_events`)
- **Failure / Attack Scenario**:
  1. **Non-zero `RSV1`/`RSV2`/`RSV3` bits accepted without extensions**: `stream_protect_events` explicitly rejects any `Sec-WebSocket-Extensions` header (`lines 321-323`), yet neither `decode_frame_from_stream` (`line 98`) nor `_try_parse_frame` (`line 122`) checks `b0 & 0x70 != 0`. Under RFC 6455 §5.2, non-zero RSV bits when no extension was negotiated MUST fail the WebSocket connection; currently `bytearray(b"\xc1\x05hello")` (`RSV1=1`) is silently accepted (verified empirically), causing compressed or corrupt frames to yield garbled replacement text instead of raising `UniFiError`.
  2. **Uncaught `ValueError` / `struct.error` on short reads in `decode_frame_from_stream`**: If `read_fn(n)` returns fewer than `n` bytes at EOF (e.g., `b""` or 1 byte), `b0, b1 = read_fn(2)` (`line 97`) raises raw `ValueError: not enough values to unpack` (verified empirically), `struct.unpack` (`lines 103, 105`) raises `struct.error`, and `len(data) < length` (`line 111`) silently returns truncated frame payloads.
  3. **1-byte Close frame echo & dropped `console_url` path prefix**: In `stream_protect_events` (`line 355`), if a peer sends an invalid 1-byte Close frame payload, `encode_client_frame(payload[:2], opcode=0x8)` echoes a 1-byte Close body (violating RFC 6455 §5.5.1, which requires 0 or >= 2 bytes). In `build_protect_ws_url` (`lines 52-69`), any non-empty `parsed.path` on `console_url` (e.g., a reverse-proxy prefix) is silently discarded without error.
- **Remediation**:
  - Check `if b0 & 0x70: raise UniFiError("WebSocket frame set reserved RSV bits without negotiated extension.")` in both frame parsers.
  - Add a `_read_exact(read_fn, n)` helper in `decode_frame_from_stream` that raises `UniFiError` on premature EOF.
  - Echo `payload[:2] if len(payload) >= 2 else b""` on Close (`0x8`), and reject or preserve non-empty `parsed.path` in `build_protect_ws_url`.

### `U-06` — `unifi_container_verify.py` Ambient `.env` Key Leak/Crash and Container Stack Privilege Hardening
- **Severity**: Medium
- **Category**: Security & Operational Safety
- **Verified Location(s)**:
  - `src/unifiui/cli.py:689-701` (`run_container_verify`)
  - `src/unifiui/container_lab.py:228-245` (`verify_container_stack`)
  - `containers/unifi-os-server/docker-compose.yml:5-9, 22`
  - `containers/unifi-network/docker-compose.yml:2-56`
  - `containers/unifi-network/init-mongo.sh:30-36`
- **Failure / Attack Scenario**:
  1. `run_container_verify` (`src/unifiui/cli.py:689`) auto-loads CWD `.env` by default (`--env-file` defaults to `".env"`) and passes `local_api_key=cfg.local_api_key` into `verify_container_stack`. Whenever an operator has a real console's `UNIFI_LOCAL_API_KEY` in `.env` and runs `unifi_container_verify.py --url https://127.0.0.1:8443` against a fresh uninitialized container stack, `verify_container_stack` (`container_lab.py:229-238`) automatically sends the real production `X-API-Key` to `--url` and **crashes with an uncaught `UniFiAPIError` (`HTTP 401`)** because the fresh container does not recognize that key (evidenced by `.github/workflows/container-smoke.yml:73` passing `--env-file /nonexistent.env` as a workaround).
  2. `containers/unifi-os-server/docker-compose.yml:5, 7-9, 22` combines `cgroup: host`, `cap_add: [NET_RAW, NET_ADMIN]`, and a read-write host cgroup bind mount (`/sys/fs/cgroup:/sys/fs/cgroup:rw`), which carries significant container-escape exposure on shared Linux hosts if not isolated in a dedicated VM; `containers/README.md:16, 19` notes `cgroup: host` briefly without warning against shared-host production co-tenancy.
  3. `containers/unifi-network/docker-compose.yml` does not set `security_opt: ["no-new-privileges:true"]` or place `unifi-db` on an `internal: true` compose network, and `containers/unifi-network/init-mongo.sh:31` grants the cluster-wide `"clusterMonitor"` role to the application user `MONGO_USER`.
- **Remediation**:
  - Do not send `UNIFI_LOCAL_API_KEY` during `unifi_container_verify.py` unless an explicit `--verify-integration-auth` flag is passed, and catch `UniFiAPIError` inside `verify_container_stack` (`lines 237-238`) so auth failures are reported cleanly in the JSON report rather than aborting verification.
  - Add an explicit dedicated-VM / lab-only isolation callout in `containers/README.md` for `unifi-os-server`'s `/sys/fs/cgroup:rw` mount, add `security_opt: ["no-new-privileges:true"]` and an `internal: true` backend DB network to `containers/unifi-network/docker-compose.yml`, and scope `MONGO_USER` roles in `init-mongo.sh` to database-level `dbOwner` unless `clusterMonitor` is strictly required by the LSIO entrypoint.

### `U-07` — Unbounded Line Read and Custom-Stream `cp1252` Encoding Risk in `UniFiMCPServer.serve_stdio`
- **Severity**: Low
- **Category**: Reliability & Windows Portability
- **Verified Location(s)**:
  - `src/unifiui/mcp_server.py:159-165, 871-899`
- **Failure / Attack Scenario**:
  1. `for raw_line in in_stream:` (`src/unifiui/mcp_server.py:879`) reads arbitrarily long lines without a byte/character cap prior to `json.loads`, allowing a malformed client stream without `\n` to exhaust process memory.
  2. Lines `874-875` only call `_configure_utf8_stream(sys.stdout)` when `stdout is None`, and `_configure_utf8_stream` (`lines 160-164`) silently ignores `reconfigure` failures while lines `891` and `897` serialize responses with `json.dumps(..., ensure_ascii=False)`. On a caller-supplied or non-reconfigurable Windows `cp1252` `TextIO` stream, returning `knowledge/*.md` snippets containing Unicode punctuation (`·`, `—`, `↔`) raises `UnicodeEncodeError`.
- **Remediation**:
  - Bound per-message line reads (e.g., 2 MiB max line size, returning JSON-RPC `-32600`/`-32700` on overflow) and either pass `ensure_ascii=True` on JSON-RPC wire output (valid UTF-8 JSON everywhere and immune to `cp1252` `UnicodeEncodeError`) or also reconfigure non-`None` streams with an `ensure_ascii=True` fallback.

### `U-08` — `unifi_audit.py` Always Exits `0` on `critical` Findings and Masks Offline-Host Empty Device Groups
- **Severity**: Low
- **Category**: Correctness & Operational Monitoring
- **Verified Location(s)**:
  - `src/unifiui/cli.py:418-466` (`run_audit`)
  - `src/unifiui/audit.py:142-206` (`audit_inventory`)
- **Failure / Attack Scenario**:
  1. `run_audit` (`src/unifiui/cli.py:466`) unconditionally returns exit code `0` even when `report["overall_status"] == "critical"`, preventing CI jobs or monitoring wrappers from detecting degraded/critical fleet posture via exit status.
  2. In `audit_inventory` (`src/unifiui/audit.py:142-150`), when `sites` is non-empty, no site-level checks or findings are emitted at all; and in `device_inventory` (`lines 152-205`), if 1 of 2 consoles in `hosts` is `disconnected` and returns `{"hostId": "h2", "devices": []}` (or omits its devices) while the online console reports 3 online devices, `device_inventory` emits `status="healthy"` (`"All 3 reported device(s) online."`), masking the unassessed devices behind the offline console.
- **Remediation**:
  - Add `--fail-on {critical,warning,unknown}` (or exit `1` on `critical` by default with `--no-fail`) to `run_audit`.
  - Cross-check `hosts` against `devices` host groups in `audit_inventory` so offline hosts or empty per-host device arrays downgrade `device_inventory` from `healthy` to `unknown` or `warning`.

### `U-09` — GitHub Actions Hardening (`persist-credentials`, `timeout-minutes`, `concurrency`) and `test_repo_structure.py` Hygiene Checks
- **Severity**: Low
- **Category**: CI & Repository Validator Completeness
- **Verified Location(s)**:
  - `.github/workflows/ci.yml:1-111`
  - `.github/workflows/container-smoke.yml:1-31`
  - `tests/test_repo_structure.py:25-30, 225-249`
- **Failure / Attack Scenario**:
  - Unlike `titanhold-level` and `titanhold-synology`, `.github/workflows/ci.yml` (`lines 16, 57`) and `.github/workflows/container-smoke.yml` (`line 28`) do not set `persist-credentials: false` on `actions/checkout`, omit top-level `concurrency:` workflow deduplication, and omit `timeout-minutes:` on both jobs in `ci.yml` (defaulting to 360 minutes on hung sockets).
  - `tests/test_repo_structure.py` does not verify LF-only (`\n`) line endings (`.github/workflows/ci.yml:35-51` only checks UTF-8 BOM, not CRLF/CR), omits `containers/README.md` and `audits/README.md` from `test_relative_markdown_links` (`lines 226-229`), does not verify `resolved.is_relative_to(ROOT)` on Markdown link targets (`line 235`), and omits `AKIA` AWS key and hardcoded `UNIFI_API_KEY=` / `UNIFI_LOCAL_API_KEY=` / `UNIFI_ACCESS_TOKEN=` patterns from `_SECRET_PATTERNS` (`lines 26-30`).
- **Remediation**:
  - Add `persist-credentials: false`, `concurrency:`, and `timeout-minutes: 15` to `.github/workflows/ci.yml` and `container-smoke.yml`.
  - Expand `tests/test_repo_structure.py` (or add `tools/validate_repo.py` for cross-repo parity) to enforce LF line endings, repo-root Markdown link containment across all non-archived `.md` files, and `AKIA` / `UNIFI_*` secret-assignment patterns.

---

## 4. Repo-Specific Invariant Audit

| Invariant | Status | Evidence & Notes |
| :--- | :--- | :--- |
| **0. Git SHA-256 Object Format** | **PASS** | `git rev-parse --show-object-format` confirms `sha256` (`HEAD` is 64-char `ae04caa7...`). Zero 40-char SHA-1 assumptions in Python/shell/PS tooling; CI uses SHA-256-compatible `actions/checkout` v7.0.1. |
| **1. Surface Selection & SSRF / Redirect / Path-Traversal Guards** | **PASS in Python / FAIL in Snippets (`U-01`)** | Python core (`src/unifiui/client.py`, `config.py`, `openapi.py`) blocks HTTP redirects (`_NoRedirectHandler`), isolates env proxies (`ProxyHandler({})`), restricts cloud `UNIFI_API_BASE_URL` to `api.ui.com`, validates OpenAPI redirect hops (`_ValidatedRedirectHandler`), and iteratively unquotes/blocks `%2e`, `%2f`, `%5c`, `%7f`, `%00`–`%1f`, `..`, `.`, `//`, `\`, `?`, `#`. Snippets `curl.sh` (`-L`) and `powershell.ps1` must match (`U-01`). Minor `.env` search-dir scoping needed (`U-04`). |
| **2. Read-Only Default + Query-POST Allowlist + MCP Dual-Lock** | **PASS** | `client.py:26-27, 185-193` permits only `GET`/`HEAD`/`OPTIONS` plus exact `^/(?:v1\|ea)/isp-metrics/(?:5m\|1h)/query\Z`. `mcp_server.py:521-523, 547, 918-926` enforces strict `isinstance(confirm_write, bool)` + process-only `UNIFI_MCP_ALLOW_WRITES=1`, rejects unknown/credential tool args, and never auto-loads CWD `.env`. |
| **3. TLS Verification Enabled by Default** | **PASS in Python / PARTIAL in Snippets (`U-01`)** | `validate_https_url` rejects `http://` by default; `is_ubiquiti_cloud_host` (`client.py:123-132`, `protect_ws.py:216`, `container_lab.py:35`) refuses `insecure=True` on `ui.com` / `*.ui.com` (including trailing FQDN dot `api.ui.com.`). Add `https://` validation to `curl.sh` and `powershell.ps1` (`U-01`). |
| **4. HTTP `429` / `Retry-After` & Pagination Bounds** | **PASS** | `parse_retry_after` (`client.py:195-221`) handles integer/float seconds and RFC 7231 HTTP-dates, rejects `NaN`/`Inf`, clamps to `[0, 60s]` with jitter, and never retries non-idempotent write `POST`s on `429`/`5xx`. `paginate_next_token` (`client.py:479-514`) enforces `max_pages` (`<= 20` in MCP) and `seen_tokens` cycle abort; Cloud Connector clamps timeout `<= 25s` and body `<= 10 MiB`. |
| **5. Secret, Cookie & CSRF Redaction** | **PARTIAL (`U-02`, `U-03`)** | Configured keys are redacted longest-first across raw, URL-encoded (`quote`/`quote_plus`), and JSON-escaped forms in `UniFiClient` and `UniFiMCPServer`, and `ssh_diagnostics.sh` recursively scrubs compound keys (`x_password`, `wpa_psk`, `radius_secret`, etc.). Needs response-key scrubbing in Python (`U-03`) and `SecureString`/`PSCredential` in `Invoke-UniFiLegacyGet` (`U-02`). |
| **6. Protect WebSocket & Webhook Verification Hardening** | **PARTIAL (`U-05`)** | `webhook.py` verifies `t=...,v1=...`, `sha256=...`, and raw 64-hex digests over raw bytes via `hmac.compare_digest` with multi-`v1` key-rotation support and `tolerance_seconds=0` replay enforcement. `protect_ws.py` enforces 64 KiB header and 16 MiB frame/fragment caps, strict `101` + `Sec-WebSocket-Accept`, and extension rejection, needing only RFC 6455 `RSV` bit and short-read fixes (`U-05`). |
| **7. Container Lab Security (Digest Pinning & Loopback Binding)** | **PARTIAL (`U-06`)** | All 3 container images (`mongo:8.0.40`, `unifi-network-application:10.6.109-ls159`, `unifi-os-server:v2.0.0`) are pinned to `@sha256:...` digests, bind ports to `${UNIFI_BIND_ADDR:-127.0.0.1}`, and require non-default `.env` passwords (`:?`). Harden `unifi_container_verify.py` ambient key handling and `no-new-privileges` / cgroup docs (`U-06`). |
| **8. POSIX `sh` & PowerShell 5.1 Snippet Compatibility** | **PARTIAL (`U-01`, `U-02`)** | `curl.sh`, `ssh_diagnostics.sh`, and `init-mongo.sh` pass `sh -n`, isolate subshell state (`$-` and caller `trap` preserved, secrets passed via `curl -K -` stdin with `umask 077`). `powershell.ps1` preserves `SystemDefault`/`Tls13` and avoids PS7 syntax, but fails `PSScriptAnalyzerSettings.psd1` `PSAvoidUsingPlainTextForPassword` (`U-02`). |
| **9. `UNKNOWN` Never Coerced to `HEALTHY`** | **PASS (minor `U-08`)** | `src/unifiui/audit.py` rejects `bool`/`NaN`/`Inf` metrics, marks missing hosts/sites/devices/ISP/SD-WAN/versions as `unknown`, penalizes `unknown` in `verified_healthy_pct`, and sets CSP `default-src 'none'` + `html.escape(..., quote=True)` in HTML reports. |
| **10. OpenAPI Tooling & AI-Human Parity** | **PASS** | `openapi.py` safely resolves `#/...` `$ref` pointers with cycle detection, merges path/op parameters, and diffs schemas offline. `knowledge/parity-matrix.md` and `plugin.json` / `skills/*/SKILL.md` pass all 65 unit & E2E tests. |

---

## 5. Strengths & Verified-Clean Areas

- **Defense-in-Depth HTTP Transport (`src/unifiui/client.py`)**: Explicit `_NoRedirectHandler`, `ProxyHandler({})`, iterative URL-decode path smuggling detection (`_iteratively_unquote_checked`), response size caps (`max_response_bytes + 1`), proper `exc.close()` cleanup on `HTTPError` (zero `ResourceWarning` leaks), and unconditional cloud-host `insecure=True` refusal (`is_ubiquiti_cloud_host` normalizing trailing FQDN dots).
- **Exemplary `.env` & MCP Dual-Lock Architecture (`src/unifiui/config.py`, `src/unifiui/mcp_server.py`)**: Quote-aware `.env` parser that never mutates `os.environ`, never loads policy flags (`UNIFI_MCP_ALLOW_WRITES`, `UNIFI_ALLOW_INSECURE_LOCAL`, `UNIFI_ALLOW_CUSTOM_CLOUD_HOST`) from `.env`, rejects credential arguments on MCP tools, supports MCP protocol version negotiation (`2024-11-05` through `2025-06-18` batching rules), and bounds serialized output via binary-search JSON preview truncation (`_serialize_bounded`).
- **CSP-Locked Escaped HTML Dashboard (`src/unifiui/audit.py:370-432`)**: Zero-JS standalone report with `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';">` and full attribute escaping.
- **High-Signal Real-TLS / Real-WSS Loopback & Live-Container Test Suites**: 65 automated tests in `tests/` exercise genuine X.509 CA validation, WSS framing, `curl.sh` subshell execution, and `.github/workflows/container-smoke.yml` boots and verifies the actual digest-pinned `unifi-network-application` + MongoDB 8.0 stack.

---

## 6. Prioritized Remediation Roadmap

### `P0` — Immediate Security & Policy Fixes
1. **Eliminate Redirect Credential Leakage & Enforce `https://` in `curl.sh` and `powershell.ps1` (`U-01`)**: Drop `-L` from authenticated `curl` snippets (adding `--proto '=https'` and explicit `https://` URL validation on `UNIFI_CONSOLE_URL` / `UNIFI_ACCESS_URL`), and add `-MaximumRedirection 0` plus `Assert-UniFiHttpsBaseUrl` across `scripts/snippets/powershell.ps1`.
2. **Replace Plaintext `[string]$Password` & Enable `PSScriptAnalyzer` + `pwsh` in CI (`U-02`)**: Refactor `Invoke-UniFiLegacyGet` to use `[PSCredential]` / `[SecureString]` (or internal env lookup) so it passes `PSScriptAnalyzerSettings.psd1`, and run `Invoke-ScriptAnalyzer` under both `powershell` (5.1) and `pwsh` (7) in `.github/workflows/ci.yml`.

### `P1` — Core Hardening & Protocol Completeness
3. **Add Console-Returned Secret Key/Header Redaction (`U-03`)**: Scrub sensitive dictionary keys (`x_passphrase`, `wpa_psk`, `radius_secret`, `x_password`, `private_key`, `cookie`, `x-csrf-token`, etc.) in `mcp_server.py` and `cli.py` outputs so console-stored secrets are never leaked into LLM contexts or logs.
4. **Constrain `.env` Search Directories & Container Verifier Key Transmission (`U-04`, `U-06`)**: Remove `UNIFI_KNOWLEDGE_DIR` / `UNIFI_OPENAPI_DIR` from `ALLOWED_DOTENV_KEYS` (or enforce repo-root containment), gate `UNIFI_LOCAL_API_KEY` probing in `unifi_container_verify.py` behind an opt-in flag with `UniFiAPIError` handling, document dedicated-VM isolation for `unifi-os-server` `/sys/fs/cgroup:rw`, and add `no-new-privileges:true` + internal DB networking to `containers/unifi-network/docker-compose.yml`.
5. **Tighten RFC 6455 `RSV` Bits & Short-Read Handling in `protect_ws.py` (`U-05`)**: Reject non-zero `b0 & 0x70` reserved bits, raise `UniFiError` on short reads in `decode_frame_from_stream`, validate non-empty `console_url` paths, and avoid echoing 1-byte Close payloads.

### `P2` — Operational & CI Polish
6. **Cap MCP Stdio Line Size, Harden `cp1252` Stream Output, Add Audit Exit Flags & Expand CI Hygiene (`U-07`, `U-08`, `U-09`)**: Cap `in_stream` line length and use `ensure_ascii=True` (or reconfigure custom streams) in `serve_stdio`, add `--fail-on` exit codes and offline-host device cross-checks to `unifi_audit.py`, and add `persist-credentials: false`, `concurrency:`, `timeout-minutes:`, CRLF checks, and `AKIA`/`UNIFI_*` secret patterns to CI and `test_repo_structure.py`.
