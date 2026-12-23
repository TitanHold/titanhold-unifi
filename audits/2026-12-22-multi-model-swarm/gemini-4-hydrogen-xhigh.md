# Security, Architecture & Invariant Audit — `titanhold-unifi`

- **Model ID:** `gemini-4-hydrogen-xhigh`
- **Audit Date:** `2026-12-22`
- **Repository:** `titanhold-unifi`
- **HEAD Commit (SHA-256):** `ae04caa7510d0e743929b11063bda53976930316bb20922fdc0b2e4deaece343`
- **Executive Verdict:** `GO`
- **Overall Score:** `93/100`

---

## 1. Executive Summary & Audit Scope

`titanhold-unifi` is a mature, well-hardened zero-dependency Python 3.11+ toolkit, 2-tool MCP server (`unifi_search` + `unifi_execute`), OpenAPI v3 search/diff/fetch utility, RFC 6455 Protect WebSocket client, Access HMAC-SHA256 webhook verifier, posture auditor, loopback real-TLS/WSS mock lab, digest-pinned container test stacks, and shell/PowerShell operational reference library for UniFi OS and `api.ui.com`.

### Audit Scope
- **Python Core & MCP:** Inspected all modules in `src/unifiui/` (`__init__.py`, `config.py`, `client.py`, `mcp_server.py`, `audit.py`, `cli.py`, `openapi.py`, `webhook.py`, `protect_ws.py`, `container_lab.py`, `mock_server.py`) and CLI entrypoints in `scripts/`.
- **Snippets, Containers, Docs & CI:** Inspected `scripts/snippets/{curl.sh,powershell.ps1,ssh_diagnostics.sh}`, `containers/unifi-network/*`, `containers/unifi-os-server/*`, `containers/README.md`, `plugin.json`, `mcp_config.example.json`, `rules/AGENTS.md`, `skills/*/SKILL.md`, `knowledge/parity-matrix.md`, `.github/workflows/{ci.yml,container-smoke.yml}`, and all 6 test suites under `tests/`.
- **Runtime Verification:** Ran `uv run --offline python -B -m unittest discover -s tests -v` read-only (`37` tests passed in `2.67s` with zero `ResourceWarning`s).

The Python core and MCP layer enforce strong security boundaries (iterative URL-decoding traversal defense, `_NoRedirectHandler`, proxy isolation, strict boolean/int JSON-RPC checks, `HTTPError.close()` cleanup, `*.ui.com` TLS protection, CSP-hardened HTML audit reports, and `UNKNOWN != HEALTHY` invariants). Remaining issues are concentrated in the POSIX `curl.sh` / PowerShell snippets and minor defense-in-depth edge cases.

---

## 2. Findings Summary Table

| ID | Severity | Category | File(s) | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `U-01` | Medium | Transport / Redirect Security (Snippets) | `scripts/snippets/curl.sh`, `scripts/snippets/powershell.ps1` | `curl.sh` passes `-L` (`--location`), following 3xx redirects with `X-API-Key`/`Authorization`/cookies; `unifi_access_doors` omits `UNIFI_CA_BUNDLE`; neither snippet blocks `http://` or caps PS redirects. |
| `U-02` | Low | WebSocket Teardown Resilience | `src/unifiui/protect_ws.py` | Sending WebSocket Close (`0x8`) after reaching `max_events` is not wrapped in `try/except OSError`, causing spurious `UniFiError` if the peer closes immediately after event `N`. |
| `U-03` | Low | CLI Output Redaction & `repr` Hygiene | `src/unifiui/cli.py`, `src/unifiui/config.py` | Several CLI subcommands print responses without explicit `redact_secret(..., secrets)` (unlike `run_request`/`run_container_verify`), and `UniFiConfig` lacks `repr=False` on secret fields. |
| `U-04` | Low | OpenAPI URL & Redirect Validation | `src/unifiui/openapi.py` | `validate_spec_url` does not guard `parsed.port` against `ValueError` (raising `ValueError` instead of `InvalidTargetError`), and `redirect_request` relies on `super()` without closing `fp` on loop errors. |
| `U-05` | Low | POSIX `awk` Redactor Fallback | `scripts/snippets/ssh_diagnostics.sh` | Fallback `awk` redactor in `unifi_redact_mca_dump` (when Python is unavailable) uses `sub(...)`, scrubbing only the first string field on single-line minified JSON. |
| `U-06` | Info | Container Port Comment Discrepancy | `containers/unifi-os-server/docker-compose.yml` | Commented discovery port maps `10001:10002/udp` vs `10001:10001/udp` in `containers/unifi-network/docker-compose.yml`; verify against upstream `unifi-os-server` behavior. |

---

## 3. Detailed Findings

### `U-01` — `curl.sh` Follows 3xx Redirects With Auth Headers (`-L`) & Snippet HTTPS/CA Gaps
- **Severity:** Medium
- **Category:** Transport Security / Credential Leakage
- **Location:** `scripts/snippets/curl.sh:65,77,89,106,125,136,145-153,161,199,206`, `scripts/snippets/powershell.ps1:82-201`
- **Details:**
  1. Every helper in `scripts/snippets/curl.sh` invokes `curl -fsSL ...` (`-L` / `--location`) while supplying `X-API-Key` or `Authorization: Bearer` via `-K -` (custom `header =` entries) or session cookies via `-b`. Unlike Python `UniFiClient` (which uses `_NoRedirectHandler` and verifies zero redirect leakage in `tests/test_client.py` and `tests/test_mock_lab_e2e.py`), `curl -L` follows `301`/`302`/`307`/`308` redirects and forwards custom `header =` auth headers to the redirect target.
  2. `unifi_access_doors` (`scripts/snippets/curl.sh:145-153`) omits `--cacert "${UNIFI_CA_BUNDLE}"`, unlike `unifi_local_network_sites` (`curl.sh:137-139`) and `unifi_legacy_get` (`curl.sh:194-196`), even though UniFi Access (`:12445`) on local consoles uses the same self-signed CA.
  3. Neither `curl.sh` (`UNIFI_CONSOLE_URL`, `UNIFI_ACCESS_URL`) nor `powershell.ps1` (`Invoke-UniFiSiteManagerGet`, `Get-UniFiLocalNetworkSites`, `Get-UniFiAccessDoors`, `Invoke-UniFiLegacyGet`) rejects `http://` URLs or passes `-MaximumRedirection 0` in PowerShell.
- **Remediation:** Drop `-L` (`curl -fsS`) in `scripts/snippets/curl.sh`, add `--cacert "${UNIFI_CA_BUNDLE}"` support to `unifi_access_doors`, enforce `https://` prefixes on `UNIFI_CONSOLE_URL` / `UNIFI_ACCESS_URL` / `$BaseUrl`, and pass `-MaximumRedirection 0` to `Invoke-RestMethod` / `Invoke-WebRequest` in `scripts/snippets/powershell.ps1`.

### `U-02` — Unprotected `sock.sendall` on WebSocket Close Frame After `max_events`
- **Severity:** Low
- **Category:** WebSocket Teardown Resilience
- **Location:** `src/unifiui/protect_ws.py:381,397` (compare `331-334`, `354-357`)
- **Details:** When `duration_seconds` expires (`protect_ws.py:330-335`) or a server Close (`0x8`) arrives (`protect_ws.py:353-358`), `stream_protect_events` wraps `sock.sendall(encode_client_frame(...))` in `try: ... except OSError: pass`. However, when `max_events` is reached on a fragmented or single text frame (`protect_ws.py:381,397`), `sock.sendall(encode_client_frame(b"", opcode=0x8))` is called without `try/except OSError`. If a server sends `N` events and immediately closes TCP/TLS, `sendall` raises `BrokenPipeError` / `SSLEOFError`, which line 409 converts into a post-stream `UniFiError`.
- **Remediation:** Wrap the close-frame `sock.sendall` calls at `src/unifiui/protect_ws.py:381` and `397` in `try: ... except OSError: pass`.

### `U-03` — Inconsistent CLI Output Redaction & Plaintext `UniFiConfig` `repr` Fields
- **Severity:** Low
- **Category:** Secret Hygiene / Defense-in-Depth
- **Location:** `src/unifiui/cli.py:178,213,249,294,402,461,815`, `src/unifiui/config.py:113-129`
- **Details:**
  1. While `run_request` (`src/unifiui/cli.py:593`) and `run_container_verify` (`src/unifiui/cli.py:700`) explicitly pass serialized JSON output through `redact_secret(..., secrets)`, `run_health_check` (`cli.py:178`), `run_inventory` (`cli.py:213`), `run_isp_report` (`cli.py:249`), `run_connector_proxy` (`cli.py:294`), `run_sdwan` (`cli.py:402`), and `run_audit` (`cli.py:461`) print JSON directly (so a `200 OK` response echoing an API key would not be scrubbed).
  2. `UniFiConfig` (`src/unifiui/config.py:113-129`) does not mark `api_key`, `local_api_key`, `access_token`, or `legacy_pass` with `field(default="", repr=False)`, meaning `repr(cfg)` exposes raw credentials even though `redacted_summary()` redacts them.
- **Remediation:** Add `field(default="", repr=False)` on all 4 secret fields in `UniFiConfig` and route JSON stdout in CLI handlers through a shared `_print_redacted_json(payload, cfg)` helper.

### `U-04` — Unchecked Port Format in `validate_spec_url`
- **Severity:** Low
- **Category:** Input Validation
- **Location:** `src/unifiui/openapi.py:279-295,305-313`
- **Details:** Unlike `validate_https_url` (`src/unifiui/client.py:104-107`) and `build_protect_ws_url` (`src/unifiui/protect_ws.py:57-60`), `validate_spec_url` (`src/unifiui/openapi.py:279-295`) does not access `parsed.port` inside `try/except ValueError`, so an invalid port such as `https://developer.ui.com:bad/spec.json` raises a raw `ValueError` instead of `InvalidTargetError`. It also permits query strings/fragments without error (unlike `validate_https_url`).
- **Remediation:** Align `validate_spec_url` (`src/unifiui/openapi.py:279-295`) with `validate_https_url`'s port check and reject embedded userinfo consistently.

### `U-05` — POSIX `awk` Fallback Redactor Handles Only One Field Per Line
- **Severity:** Low
- **Category:** SSH Output Redaction
- **Location:** `scripts/snippets/ssh_diagnostics.sh:74-83`
- **Details:** When neither `python3` nor `python` is installed locally, `unifi_redact_mca_dump` falls back to `awk` (`ssh_diagnostics.sh:74-83`), using `sub(/:[[:space:]]*"(\\.|[^"\\])*"/, ": \"[REDACTED]\"", line)`. If a remote device emits minified single-line JSON containing multiple fields on one line, `sub` replaces only the first matching `:"..."` substring on that line rather than the secret field(s).
- **Remediation:** Use `gsub` anchored per secret key pattern or iterate tokens so every sensitive field on single-line JSON is scrubbed even when Python is absent.

### `U-06` — Commented Discovery Port Mapping in `unifi-os-server` Compose
- **Severity:** Info
- **Category:** Documentation / Compose Configuration
- **Location:** `containers/unifi-os-server/docker-compose.yml:35` (vs `containers/unifi-network/docker-compose.yml:47`)
- **Details:** `containers/unifi-os-server/docker-compose.yml:35` lists `# - "10001:10002/udp"`, whereas `containers/unifi-network/docker-compose.yml:47` lists `# - "10001:10001/udp"`. Verify whether `lemker/unifi-os-server` expects container port `10001` or `10002` for L2 discovery before uncommenting for LAN adoption tests.
- **Remediation:** Confirm against upstream `lemker/unifi-os-server` documentation and clarify in an inline comment.

---

## 4. Repo-Specific Invariant Audit (`titanhold-unifi`)

| Invariant | Status | Verification Evidence |
| :--- | :--- | :--- |
| **Surface Selection, SSRF, Redirect & Traversal Guards** | **Pass (with `U-01`)** | `src/unifiui/client.py:134-183` iteratively unquotes up to 8 rounds, rejects `%2e`, `%2f`, `%5c`, `%7f`, `%00`-`%1f`, `\`, `?`, `#`, `//`, `.` and `..` while allowing valid filenames like `assets/floor..plan.png`. `_NoRedirectHandler` (`client.py:232-236`) and `ProxyHandler({})` (`client.py:265`) prevent redirect/proxy leaks. `U-01` notes `curl.sh` `-L` discrepancy. |
| **Read-Only Default, Query-POST Allowlist & MCP Dual-Lock** | **Pass** | `_READ_ONLY_POST_PATTERN` (`src/unifiui/client.py:27`) strictly allowlists `POST ^/(?:v1|ea)/isp-metrics/(?:5m|1h)/query\Z`; all other mutations require `allow_writes=True`. MCP `unifi_execute` enforces strict `isinstance(..., bool)` for `confirm_write` (`src/unifiui/mcp_server.py:521-523`), rejects unknown args/keys (`mcp_server.py:331-335`), and reads `UNIFI_MCP_ALLOW_WRITES` exclusively from server process env (`mcp_server.py:923`). |
| **TLS Default & Cloud Host Protection** | **Pass** | `validate_https_url` (`client.py:94-110`) enforces `https://` by default; `UniFiClient`, `stream_protect_events`, and `verify_container_stack` reject `insecure=True` on `ui.com` / `*.ui.com` (including trailing FQDN dot `api.ui.com.`); `load_config` enforces `DEFAULT_CLOUD_HOSTS` (`api.ui.com`) unless `UNIFI_ALLOW_CUSTOM_CLOUD_HOST=1` is in process env. |
| **`429 Retry-After` & Pagination Bounds** | **Pass** | `parse_retry_after` (`client.py:195-221`) handles numeric seconds and naive/UTC HTTP-dates, rejects `NaN`/`Inf`, and clamps to `[0, 60]`s with floor `0.25s` + jitter. Only read-only `429` and `GET/HEAD/OPTIONS` `502`/`503`/`504` retry (`client.py:437-440`). `paginate_next_token` (`client.py:479-513`) detects repeated tokens and caps `max_pages`. |
| **Secret, Cookie & CSRF Redaction** | **Pass (with `U-03`, `U-05`)** | `redact_secret` (`client.py:77-91`) scrubs raw, URL-encoded (`quote`, `quote_plus`), and JSON-escaped variants longest-first; `UniFiClient.__repr__` redacts `api_key`; `curl.sh` uses stdin `-K -` and `mktemp` + `umask 077` + `trap` cleanup; `ssh_diagnostics.sh` Python redactor recursively scrubs keys matching `pass|secret|psk|token|key|auth|community|shadow|priv`. |
| **Protect WebSocket & Access Webhook Hardening** | **Pass (with `U-02`)** | `protect_ws.py` blocks CRLF/control chars (`209`), validates strict HTTP `101` + single `Upgrade: websocket` + `Connection: Upgrade` + exact `Sec-WebSocket-Accept` + no extensions (`293-324`), caps frame sizes (`16 MB`), ignores binary frames, and honors `duration_seconds` deadlines. `webhook.py` handles `t=,v1=`, `sha256=`, and raw hex via `hmac.compare_digest` over exact raw bytes with strict `tolerance_seconds`/`now` validation. |
| **Container Lab Security** | **Pass (with `U-06`)** | Both `containers/unifi-network/docker-compose.yml` and `containers/unifi-os-server/docker-compose.yml` pin images by `@sha256:` digest, default port binds to `UNIFI_BIND_ADDR:-127.0.0.1`, and `init-mongo.sh` reads credentials from `process.env` instead of shell interpolation (`test_container_lab.py`). |
| **POSIX `sh` + PS 5.1 Snippet Compatibility** | **Pass (with `U-01`)** | `curl.sh` and `ssh_diagnostics.sh` run inside subshells `( set -eu ... )` so sourcing never mutates caller shell options or traps. `powershell.ps1` preserves `SystemDefault` (`0`) and `Tls13` on Windows PS 5.1 (`ci.yml:87-97`) and passes segment checks (`assets/floor..plan.png`). |
| **`UNKNOWN` Never Coerced to `HEALTHY`** | **Pass** | `src/unifiui/audit.py` handles missing hosts/sites/devices, `status=0` vs `status=1`, `NaN`/`Inf`/boolean WAN metrics, and missing SD-WAN statuses explicitly as `unknown`, penalizes `verified_healthy_pct` for unknowns, and renders escaped HTML with strict CSP (`audit.py:393`). |
| **OpenAPI Tooling & AI ↔ Human Parity** | **Pass (with `U-04`)** | `src/unifiui/openapi.py` enforces `DEFAULT_ALLOWED_SPEC_HOSTS`, 20 MB cap, `_ValidatedRedirectHandler` per-hop validation, and cycle-safe local `$ref` resolution. `knowledge/parity-matrix.md` pairs every MCP tool and skill with matching CLI scripts (`tests/test_repo_structure.py`). |

---

## 5. Strengths & Verified-Clean Areas

- **Defense-in-Depth MCP & Client Architecture:** `src/unifiui/mcp_server.py` and `src/unifiui/client.py` demonstrate clean separation of config, transport, and authorization: zero CWD `.env` auto-load in `build_server_from_env()`, strict JSON-RPC `id` / `batch` / `cp1252` handling, binary-search `_serialize_bounded` truncation under `60,000` chars, and explicit `HTTPError.close()` cleanup.
- **Exhaustive Real-TLS/WSS Mock Lab & CI Coverage:** `src/unifiui/mock_server.py` exercises all 4 HTTP surfaces, legacy cookie + `X-CSRF-Token`, redirect traps, `429 Retry-After`, OpenAPI redirect rejection, Protect WSS ping/binary/text streaming, and Access HMAC webhooks over ephemeral OpenSSL CA certs—with CI verifying both Ubuntu (`shellcheck`, BOM, unit/E2E) and Windows PowerShell 5.1 (`cp1252` stdio + `SecurityProtocol` + `ConvertTo-UniFiSafeSubPath`).
- **Git SHA-256 & Hygiene Compliance:** Zero 40-char SHA-1 assumptions, no UTF-8 BOMs, no secret-pattern hits, valid `plugin.json` and `SKILL.md` frontmatter.

---

## 6. Prioritized Remediation Roadmap

- **P0 (Immediate):**
  - None (`GO` verdict; no Critical or High blockers identified).
- **P1 (Next Maintenance Release):**
  1. Fix `U-01` in `scripts/snippets/curl.sh` (drop `-L`, add `--cacert "${UNIFI_CA_BUNDLE}"` to `unifi_access_doors`, validate `https://`) and `scripts/snippets/powershell.ps1` (`-MaximumRedirection 0` and `https://` validation).
  2. Fix `U-02` in `src/unifiui/protect_ws.py:381,397` to guard close-frame `sendall` with `try/except OSError`.
- **P2 (Backlog / Polish):**
  1. Fix `U-03` (`repr=False` on `UniFiConfig` secrets and uniform `redact_secret` formatting across all CLI print paths).
  2. Fix `U-04` (`parsed.port` validation in `src/unifiui/openapi.py:279-295`), `U-05` (`awk` multi-field scrubbing in `ssh_diagnostics.sh`), and `U-06` (verify discovery port `10001` vs `10002` comment in `containers/unifi-os-server/docker-compose.yml`).
