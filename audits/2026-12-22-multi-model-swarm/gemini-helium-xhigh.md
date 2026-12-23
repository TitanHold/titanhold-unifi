# Security, Architecture & Invariant Audit — `titanhold-unifi`

## 1. Header Metadata

| Field | Value |
| :--- | :--- |
| **Model ID** | `gemini-helium-xhigh` |
| **Audit Date** | `2026-12-22` |
| **Repository** | `titanhold-unifi` (`adpaolucci/titanhold-unifi`) |
| **Commit (`HEAD`, SHA-256)** | `ae04caa7510d0e743929b11063bda53976930316bb20922fdc0b2e4deaece343` |
| **Executive Verdict** | **CONDITIONAL GO** *(core Python/MCP/WS/webhook stack is strong; fix snippet redirect & HTTPS parity before using `curl.sh`/`powershell.ps1` with live credentials)* |
| **Overall Score** | **90 / 100** |

> Independent read-only audit conducted directly from source at `HEAD`. `shellcheck` and `pwsh`/`powershell.exe` were unavailable on this Linux host; PowerShell and shell scripts were audited statically alongside read-only execution of all 65 Python unit and real-TLS/WSS loopback E2E tests.

## 2. Executive Summary & Audit Scope

`titanhold-unifi` is a mature, defense-in-depth, stdlib-only toolkit and Antigravity plugin covering Site Manager Cloud API, Cloud Connector proxy, local Integration APIs (Network, Protect, Access, Talk, Connect, InnerSpace), legacy controller cookie+CSRF API, SSH/CLI diagnostics, OpenAPI fetch/search/diff, Protect WebSocket streaming, Access HMAC webhook verification, a 2-tool stdio MCP server, a real-TLS/WSS loopback mock lab, and digest-pinned containerized self-hosted labs.

Baseline check executed read-only with `PYTHONDONTWRITEBYTECODE=1`:
- `uv run --offline python -m unittest discover -s tests -v` — **PASS** (`Ran 65 tests in 7.302s`, zero warnings).

Scope inspected:
- Core Python package: `src/unifiui/config.py`, `src/unifiui/client.py`, `src/unifiui/mcp_server.py`, `src/unifiui/audit.py`, `src/unifiui/protect_ws.py`, `src/unifiui/webhook.py`, `src/unifiui/openapi.py`, `src/unifiui/container_lab.py`, `src/unifiui/cli.py`, `src/unifiui/mock_server.py`.
- Containers & snippets: `containers/unifi-network/docker-compose.yml`, `containers/unifi-network/init-mongo.sh`, `containers/unifi-network/.env.example`, `containers/unifi-os-server/docker-compose.yml`, `containers/unifi-os-server/.env.example`, `scripts/snippets/curl.sh`, `scripts/snippets/powershell.ps1`, `scripts/snippets/ssh_diagnostics.sh`.
- CI, tests & governance: `.github/workflows/ci.yml`, `.github/workflows/container-smoke.yml`, `tests/test_repo_structure.py`, `plugin.json`, `mcp_config.example.json`, `.env.example`, `rules/AGENTS.md`, `knowledge/parity-matrix.md`.

No Critical or High findings were found. The Python runtime exhibits exemplary engineering discipline (no-redirect handler, 8-round iterative percent-decoding traversal guard, strict `isinstance(confirm_write, bool)` dual-lock, zero CWD `.env` auto-load in MCP, longest-first multi-encoding secret redaction, strict RFC 6455 handshake validation, CSP-protected HTML audit report, and `UNKNOWN != HEALTHY` enforcement). The two Medium findings (`U-01`, `U-02`) are parity gaps in the human shell/PowerShell snippets (`curl.sh` and `powershell.ps1`), which still follow redirects and omit `https://` enforcement unlike `src/unifiui/client.py`.

## 3. Findings Summary Table

| ID | Severity | Category | File(s) | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `U-01` | Medium | Security / Redirect Token Leak (Snippets) | `scripts/snippets/curl.sh`, `scripts/snippets/powershell.ps1` | `curl.sh` passes `-L` on every call and `powershell.ps1` omits `-MaximumRedirection 0`, allowing cross-origin redirects and downgrades to forward `X-API-Key` / `X-CSRF-Token`. |
| `U-02` | Medium | Security / Transport & CA Parity (Snippets) | `scripts/snippets/curl.sh`, `scripts/snippets/powershell.ps1` | Snippets do not enforce `https://` on `UNIFI_CONSOLE_URL`, `UNIFI_ACCESS_URL`, or `$BaseUrl`, and `unifi_access_doors` omits `--cacert "${UNIFI_CA_BUNDLE}"`. |
| `U-03` | Low | Security / Double-Encoding in Shell Snippet | `scripts/snippets/curl.sh` | `_unifi_validate_subpath` runs only a single-pass `case` check, missing double-encoded sequences like `%252e%252e`. |
| `U-04` | Low | Reliability / Input Bounds & Uncaught Errors | `src/unifiui/mcp_server.py`, `src/unifiui/webhook.py`, `src/unifiui/cli.py`, `src/unifiui/client.py` | Unbounded MCP stdio line length; unbounded `t=` digit count crashes `int(ts_raw)` on >4300 digits; `cli.py` misses `ValueError` from `--tolerance -1`; `client.py` does not eagerly reject control chars in `api_key`. |
| `U-05` | Low | Security / Container Hardening & Healthcheck | `containers/unifi-os-server/docker-compose.yml`, `containers/unifi-network/docker-compose.yml` | `unifi-os-server` requires privileged systemd container flags (residual isolation risk); `mongosh` healthcheck exits `0` even if `ok` is `0`; `unifi-network` lacks `no-new-privileges` / PID / memory caps. |
| `U-06` | Low | Correctness / Container Verifier Logic | `src/unifiui/container_lab.py` | Broad `except UniFiError` falsely marks timeouts/resets as `default_tls_rejected_self_signed: true`; returns `"status": "ok"` even if strict TLS failed to reject or unauth probe returned `200`. |
| `U-07` | Low | Correctness & CI Hygiene | `src/unifiui/audit.py`, `.github/workflows/ci.yml`, `tests/test_repo_structure.py` | Partial WAN period metrics (`avgLatency` without `packetLoss`/`uptime`) still score `healthy`; `ci.yml` lacks `persist-credentials: false`, `concurrency`, `timeout-minutes`; secret/link tests miss `AKIA`/JWT/`containers/`/`audits/README.md`. |
| `U-08` | Low | Correctness / SSH Redactor & Error Masking | `scripts/snippets/ssh_diagnostics.sh` | Pipe masks SSH failures as exit `0` (no `pipefail` in POSIX `sh`); `awk` fallback uses `sub` (redacts only the first match per line) and ignores non-string values. |
| `U-09` | Info | Defense-in-Depth & Protocol Notes | `src/unifiui/mcp_server.py`, `src/unifiui/cli.py`, `src/unifiui/openapi.py`, `src/unifiui/client.py`, `src/unifiui/config.py`, `src/unifiui/protect_ws.py`, `src/unifiui/mock_server.py` | Response-body secret keys (Wi-Fi PSKs, cookies, CSRF) aren't scrubbed beyond configured client secrets; `validate_spec_url` omits `parsed.port`/control-char checks; `json.dumps` allows `NaN`; empty env vars override `.env`; WS client unmasks server frames instead of closing per RFC 6455 §5.1; mock server wraps accept socket directly and compares synthetic keys with `==`. |

## 4. Detailed Findings

### `U-01` — HTTP Redirect Following Forwards Custom Auth Headers in Snippets (Medium)
- **Locations**:
  - `scripts/snippets/curl.sh:65,77,89,106,125,136,151,161,193`
  - `scripts/snippets/powershell.ps1:91,151,167,191,200`
- **Detail**: While `src/unifiui/client.py:232-236` enforces `_NoRedirectHandler` specifically to prevent credential/header leakage, **every** `curl` invocation in `curl.sh` passes `-L` (`--location`), and **every** `Invoke-RestMethod` / `Invoke-WebRequest` call in `powershell.ps1` omits `-MaximumRedirection 0`.
- **Concrete Scenario**: Although modern `curl` strips `Authorization` and `Cookie` on cross-host redirects, it **does** forward custom headers such as `X-API-Key` and `X-CSRF-Token` to cross-origin redirect targets and across HTTPS→HTTP downgrades. PowerShell's `Invoke-RestMethod` similarly follows redirects by default. A captive portal, rogue LAN console redirect, or compromised upstream endpoint responding with `302 Location: https://attacker.example` captures the UniFi API key or CSRF token.
- **Remediation**: Remove `-L` from `scripts/snippets/curl.sh` (use `-fsS` instead of `-fsSL`, optionally adding `--proto '=https'` for cloud endpoints) and pass `-MaximumRedirection 0` on all `Invoke-RestMethod` / `Invoke-WebRequest` calls in `scripts/snippets/powershell.ps1`.

### `U-02` — Missing `https://` Enforcement & CA Bundle Gap in Snippets (Medium)
- **Locations**:
  - `scripts/snippets/curl.sh:131-153,178-213`
  - `scripts/snippets/powershell.ps1:82-92,138-168,175-201`
- **Detail**:
  1. Neither `curl.sh` (`unifi_local_network_sites`, `unifi_access_doors`, `unifi_legacy_get`) nor `powershell.ps1` (`Invoke-UniFiSiteManagerGet`, `Get-UniFiLocalNetworkSites`, `Get-UniFiAccessDoors`, `Invoke-UniFiLegacyGet`) checks that the target base URL uses `https://` or rejects embedded UserInfo/query/fragment.
  2. `unifi_access_doors` (`curl.sh:145-153`) omits `--cacert "${UNIFI_CA_BUNDLE}"`, breaking pinned-CA workflows against local UniFi Access port `12445` self-signed certificates.
- **Concrete Scenario**: Exporting `UNIFI_CONSOLE_URL=http://192.168.1.1` or `UNIFI_ACCESS_URL=http://192.168.1.1:12445` transmits `X-API-Key`, Bearer tokens, or legacy username/password in plaintext HTTP.
- **Remediation**: Add a helper validating `https://` scheme (and rejecting UserInfo/query/fragment) in both `curl.sh` and `powershell.ps1` (allowing `http://` only for explicit loopback testing opt-in if desired), and add `--cacert "${UNIFI_CA_BUNDLE}"` support to `unifi_access_doors`.

### `U-03` — Single-Pass Percent-Encoding Check in `curl.sh` (Low)
- **Location**: `scripts/snippets/curl.sh:40-57` (`_unifi_validate_subpath`)
- **Detail**: Unlike `src/unifiui/client.py:134-146` and `scripts/snippets/powershell.ps1:42-55` (which decode iteratively up to 8 rounds), `_unifi_validate_subpath` runs a single `case` check matching `%2e`, `%2f`, `%5c`, `%7f`, `%0[0-9a-f]`, and `%1[0-9a-f]`.
- **Concrete Scenario**: Double-encoded traversal sequences such as `%252e%252e/api/s/default` pass `_unifi_validate_subpath` and reach upstream proxies that perform secondary URL decoding.
- **Remediation**: Reject `%25` when followed by hex (`*%25[0-9a-f][0-9a-f]*` or `%25` in sensitive segments) or loop decoding via POSIX tools / reject any `%25` double-encoding in `_unifi_validate_subpath`.

### `U-04` — Input Bound & Error-Handling Edge Cases in MCP, Webhook, CLI & Client (Low)
- **Locations**:
  - `src/unifiui/mcp_server.py:879` (`serve_stdio`): Reads lines from `in_stream` with no max byte/char bound before `json.loads(line)` (oversized input DoS).
  - `src/unifiui/webhook.py:121` (`verify_access_webhook_signature`): Checks `ts_raw.isdigit()` and calls `int(ts_raw)` without bounding string length. In Python 3.11+, a >4300-digit `t=` header raises unhandled `ValueError: Exceeds the limit (4300 digits)` instead of returning `WebhookVerificationResult(False, ...)`.
  - `src/unifiui/cli.py:620-625,804,814`: Passing `--tolerance -1` triggers `ValueError` from `verify_access_webhook_signature`, which `main()` does not catch (only `UniFiError` is caught at line 814), printing a raw traceback.
  - `src/unifiui/client.py:326,362-366`: `self._api_key = api_key.strip()` does not eagerly reject embedded `\r`/`\n`/control chars (contrast with `protect_ws.py:209`); `http.client` raises `InvalidHeader` later (caught and redacted as `UniFiError`), so no header injection occurs, though fail-fast validation is cleaner.
- **Remediation**: Cap MCP stdio line length (e.g., 1–2 MB); bound `ts_raw` to `1 <= len(ts_raw) <= 20` in `webhook.py`; catch `ValueError` (or validate `tolerance >= 0`) in `cli.py`; reject control chars in `UniFiClient.__init__`.

### `U-05` — Container Hardening & MongoDB Healthcheck Correctness (Low)
- **Locations**:
  - `containers/unifi-os-server/docker-compose.yml:5-22`
  - `containers/unifi-network/docker-compose.yml:16,1-59`
- **Detail**:
  1. `unifi-os-server` requires high-privilege systemd-in-container configuration (`cgroup: host`, `pids_limit: 65536`, `cap_add: [NET_RAW, NET_ADMIN]`, `/sys/fs/cgroup:/sys/fs/cgroup:rw`, and `exec` on `/run` and `/tmp`). While inherent to that image and mitigated by digest pinning + `127.0.0.1` binding, it significantly narrows container isolation if run on a shared host.
  2. In `containers/unifi-network/docker-compose.yml:16`, `mongosh --quiet --eval "db.runCommand({ ping: 1 }).ok" >/dev/null || exit 1` exits `0` even when `ok` evaluates to `0` (it never tests the JS return value). Also, neither service sets `security_opt: ["no-new-privileges:true"]`, `mem_limit`, or `pids_limit`.
- **Remediation**: Document `unifi-os-server` clearly as dedicated lab-VM/isolated-host only (never co-located with production workloads on a multi-tenant Docker host). Fix the MongoDB healthcheck to `quit(db.runCommand({ ping: 1 }).ok ? 0 : 1)` and consider adding `no-new-privileges:true` and resource limits to `unifi-network`.

### `U-06` — Broad Exception Handling & Always-OK Status in `verify_container_stack` (Low)
- **Location**: `src/unifiui/container_lab.py:173-177,195-211`
- **Detail**:
  1. Lines 175–177 catch broad `UniFiError` and set `default_tls_rejected = True`. Network timeouts, DNS failures, connection refused, or HTTP `500` responses also raise `UniFiError`/`UniFiAPIError` and falsely indicate that strict default TLS rejected the self-signed certificate.
  2. Lines 196–198 record `unauth_status = 200` (`"unexpected-200"`), and line 211 still returns `"status": "ok"` even if `default_tls_rejected` is `False` or `unauth_status == 200`! (Network failures on `unauth_client` also propagate uncaught.)
- **Remediation**: Verify the chained exception cause includes `ssl.SSLCertVerificationError` (and is not `UniFiAPIError`/timeout/connection-refused) before setting `default_tls_rejected = True`. Derive `"status"` (`"ok"` vs `"fail"`/`"unknown"`) from actual TLS rejection and expected unauthenticated boundary codes (`401`/`403`/`302`).

### `U-07` — Partial WAN Metric Scoring & CI/Test Hygiene Gaps (Low)
- **Locations**:
  - `src/unifiui/audit.py:245-285`: If a WAN period includes `avgLatency: 20` (valid finite float) while omitting `packetLoss` and `uptime` (or setting them to `None`), lines 246–251 skip missing keys without incrementing `invalid_samples`, scoring the site `healthy` with incomplete telemetry.
  - `.github/workflows/ci.yml:15-18,56-59`: Missing `persist-credentials: false` on `actions/checkout`, missing `concurrency:` cancellation, and missing `timeout-minutes:` (contrast with `container-smoke.yml`, which sets `timeout-minutes: 10`).
  - `tests/test_repo_structure.py:26-30,226-230`: `_SECRET_PATTERNS` checks only 3 patterns (omits AWS `AKIA`, Slack tokens, JWTs, `UNIFI_*=` assignments), and `test_relative_markdown_links` omits `containers/` and `audits/README.md` (and does not check `resolved.relative_to(ROOT)`).
- **Remediation**: Flag missing core WAN keys (`avgLatency`, `packetLoss`, `uptime`) as partial/`unknown` when none of the sub-metric is present across periods; add `persist-credentials: false`, `concurrency`, and `timeout-minutes` to `.github/workflows/ci.yml`; expand secret patterns and link-check scope + root-escape guard in `tests/test_repo_structure.py`.

### `U-08` — Masked SSH Errors & Single-Match `awk` Redactor Fallback (Low)
- **Location**: `scripts/snippets/ssh_diagnostics.sh:74-83,121-128`
- **Detail**:
  1. `unifi_ssh_mca_dump_redacted` (line 126) pipes `ssh -- "${target}" 'mca-dump' | unifi_redact_mca_dump`. Because POSIX `sh` lacks `set -o pipefail`, a failed `ssh` command is masked by `unifi_redact_mca_dump` exiting `0` on empty stdin.
  2. When neither `python3` nor `python` is present, the `awk` fallback (`74-83`) uses `sub(...)` (replacing only the **first** secret match on a line — leaking subsequent secrets on minified single-line JSON) and only redacts quoted string values.
- **Remediation**: Capture `mca-dump` output to a `mktemp` file (inside subshell with `umask 077` + `trap` cleanup) before piping to `unifi_redact_mca_dump` so `ssh` exit status is preserved; switch `sub` to `gsub` (or warn clearly when Python is absent and output may be partially redacted).

### `U-09` — Minor Defense-in-Depth & Protocol Notes (Info)
- `src/unifiui/mcp_server.py:105` & `src/unifiui/cli.py:593`: Redaction scrubs configured client credentials (`_all_secrets()`), not server-returned cookies, `X-CSRF-Token`, Wi-Fi PSKs, or RADIUS secrets embedded in API responses.
- `src/unifiui/openapi.py:279-295,305-313`: `validate_spec_url` does not access `parsed.port` (to reject malformed ports) or reject control characters before `urljoin`.
- `src/unifiui/client.py:413`: `json.dumps(body)` defaults to `allow_nan=True`, permitting non-standard JSON `NaN`/`Infinity` in outgoing bodies.
- `src/unifiui/config.py:169` & `src/unifiui/mcp_server.py:914`: `merged.update(base_env)` lets an empty string in `os.environ` override a non-empty value from `.env` (can surprise users with blank placeholder env vars).
- `src/unifiui/protect_ws.py:112,150`: Unmasks server-to-client frames rather than closing the connection per RFC 6455 §5.1 (servers MUST NOT mask frames).
- `src/unifiui/mock_server.py:298-302,652`: Wraps the HTTP listening socket directly (synchronous TLS handshake on the accept thread; note the WS server correctly wraps per-connection at line 691) and compares synthetic mock tokens with `==` instead of `hmac.compare_digest`.

## 5. Repo-Specific Invariant Audit

| Invariant | Status | Notes |
| :--- | :--- | :--- |
| **Surface selection & SSRF/redirect/traversal guards** | **PASS (Python) / PARTIAL (Snippets)** | `src/unifiui/client.py` enforces `_NoRedirectHandler`, `ProxyHandler({})`, 8-round iterative URL-decoding traversal checks, `validate_identifier`, and `DEFAULT_CLOUD_HOSTS` allowlisting. Snippets need redirect and `https://` parity (`U-01`, `U-02`, `U-03`). |
| **Read-only default + query-POST allowlist + MCP dual-lock** | **PASS** | `is_read_only_request` allowlists only `GET`/`HEAD`/`OPTIONS` and `^/(?:v1|ea)/isp-metrics/(?:5m|1h)/query\Z`. MCP strictly checks `isinstance(confirm_write, bool)` (`mcp_server.py:522`), enforces `allow_writes_env and confirm_write` *before* constructing `UniFiClient`, never accepts credentials as tool args, and never auto-loads CWD `.env`. |
| **TLS default** | **PASS (Python) / PARTIAL (Snippets)** | `validate_https_url(..., allow_http=False)` enforced by default; `insecure=True` is explicitly forbidden for `ui.com` / `*.ui.com` across `client.py`, `protect_ws.py`, and `container_lab.py`. See `U-02` for snippet gaps. |
| **429 / `Retry-After` & pagination bounds** | **PASS** | Parses numeric and HTTP-date `Retry-After` clamped to `[0, 60.0]` (`client.py:195-221`), handles `NaN`/`Infinity`, retries `429` only on read-only requests and `502/503/504` on idempotent methods, and `paginate_next_token` aborts on repeated `nextToken` or `max_pages`. |
| **Secret/cookie/CSRF redaction** | **PASS** | `redact_secret` (`client.py:77-91`) scrubs raw, URL-encoded, `quote_plus`, and JSON-escaped forms longest-first; `UniFiClient.__repr__` redacts `api_key`; `ssh_diagnostics.sh` includes JSON-aware recursive redactor for `mca-dump` compound keys. Minor response-body note in `U-09`. |
| **Protect WebSocket & webhook verification** | **PASS** | `protect_ws.py` enforces `wss://`, rejects control chars/whitespace, checks `HTTP/1.1 101`, `Upgrade: websocket`, `Connection: Upgrade`, exact single `Sec-WebSocket-Accept`, rejects `Sec-WebSocket-Extensions`, caps frames at 16 MB and headers at 64 KB, and redacts yielded events. `webhook.py` uses `hmac.compare_digest` over raw bytes with default 300s replay window and no early exit across rotation candidates (minor digit-length bound in `U-04`). |
| **Container lab security (digest pinning, loopback)** | **PASS (with notes `U-05`)** | Both compose stacks pin images by `@sha256:` digest, default to `127.0.0.1` binding, keep adoption ports commented out, and pass MongoDB passwords via `process.env` in `init-mongo.sh`. See `U-05` for `unifi-os-server` systemd privileges and `mongosh` healthcheck. |
| **POSIX `sh` + PS 5.1 snippet compat** | **PASS (with notes `U-01`–`U-03`, `U-08`)** | `curl.sh` and `ssh_diagnostics.sh` isolate options/traps in subshells and pass credentials via `curl -K -` stdin; `powershell.ps1` avoids PS7-only syntax and preserves `SystemDefault` (`0`) and `Tls13`. Tested in CI (`sh -n`, `shellcheck -s sh`, PS 5.1 parse & runtime checks). |
| **`UNKNOWN` never coerced to `HEALTHY`** | **PASS** | `audit.py` handles missing hosts/sites/devices, unrecognized states, booleans, missing versions, `NaN`/`Infinity`, empty metrics, and unrecognized SD-WAN states as `unknown`, penalizing `verified_healthy_pct` and setting `overall_status = "unknown"`. Minor partial-metric note in `U-07`. |
| **OpenAPI tooling & AI ↔ Human parity** | **PASS** | `openapi.py` enforces HTTPS + host allowlist + hop-by-hop `_ValidatedRedirectHandler`, 20 MB cap, local `$ref` cycle protection, and OpenAPI 3.1 sibling merge. `knowledge/parity-matrix.md` covers both MCP tools, all 5 skills, mock lab, and container lab (verified by tests); `unifi_search.py` and `unifi_request.py` reuse `UniFiMCPServer.search()`/`.execute()` directly. |

## 6. Strengths & Verified-Clean Areas

- **Best-in-class stdlib-only HTTP/URL hardening**: `src/unifiui/client.py` combines `_NoRedirectHandler`, `ProxyHandler({})`, strict `allow_http=False` default, `ui.com` `insecure=True` block, 8-round iterative percent-decoding traversal blocking, and longest-first multi-encoding secret redaction.
- **Exemplary MCP server engineering**: `src/unifiui/mcp_server.py` enforces strict JSON-RPC `id` typing, protocol-version-aware batching rules, strict boolean `confirm_write`, zero CWD `.env` auto-load, bounded binary-search JSON truncation (`_serialize_bounded`), and redacted internal error handling.
- **Zero-JS CSP-hardened HTML audit report**: `src/unifiui/audit.py:393` sets `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';` and escapes every value with `html.escape(..., quote=True)`.
- **Comprehensive offline & real-TLS/WSS verification**: 65/65 unit and loopback E2E tests pass cleanly with zero warnings, covering real HTTPS, `429` recovery, redirect traps, Protect WSS framing/fragmentation/control frames, webhook key rotation, and `curl.sh` CSRF flows.
- **Git SHA-256 & encoding hygiene**: Zero 40-char SHA-1 commit regexes, zero UTF-8 BOMs, LF line endings throughout; `plugin.json` and `SKILL.md` frontmatter pass automated schema checks.

## 7. Prioritized Remediation Roadmap

### `P0` — Fix Before Using Snippets with Live Credentials
1. **`U-01`**: Remove `-L` from all `curl` calls in `scripts/snippets/curl.sh` and add `-MaximumRedirection 0` to all `Invoke-RestMethod` / `Invoke-WebRequest` calls in `scripts/snippets/powershell.ps1`.
2. **`U-02`**: Enforce `https://` validation (blocking UserInfo/query/fragment) on `$BaseUrl`, `UNIFI_CONSOLE_URL`, and `UNIFI_ACCESS_URL` in both `curl.sh` and `powershell.ps1`, and add `--cacert "${UNIFI_CA_BUNDLE}"` to `unifi_access_doors`.

### `P1` — Robustness, Container & CI Hardening
1. **`U-03`**: Harden `_unifi_validate_subpath` in `scripts/snippets/curl.sh` against double-encoded sequences (`%252e`, `%252f`, etc.).
2. **`U-04`**: Cap MCP stdio line length (`mcp_server.py:879`), bound `ts_raw` length before `int()` (`webhook.py:121`), catch `ValueError` in `cli.py`, and eagerly reject control chars in `UniFiClient.__init__`.
3. **`U-05`**: Fix `mongosh` healthcheck exit code in `containers/unifi-network/docker-compose.yml:16`, add `no-new-privileges:true` / resource limits where compatible, and reinforce dedicated-VM guidance for `unifi-os-server`.
4. **`U-06`**: Tighten `verify_container_stack` (`src/unifiui/container_lab.py:173-211`) to confirm TLS verification cause specifically and fail overall `"status"` when TLS rejection or unauth boundary checks fail.
5. **`U-07`**: Add `persist-credentials: false`, `concurrency`, and `timeout-minutes` to `.github/workflows/ci.yml`; handle missing WAN sub-metrics explicitly in `audit.py`; expand secret/link test coverage in `tests/test_repo_structure.py`.

### `P2` — Polish & Defense-in-Depth
1. **`U-08`**: Preserve `ssh` exit code in `unifi_ssh_mca_dump_redacted` via temp file instead of unguarded pipe, and upgrade `awk` fallback from `sub` to `gsub`.
2. **`U-09`**: Optionally redact sensitive response-body keys (`psk`, `passphrase`, `csrf`, `cookie`) in MCP/CLI output; validate `parsed.port`/control chars in `openapi.py`; use `allow_nan=False` in `client.py:413`; close connection on masked server WS frames in `protect_ws.py`; wrap accepted sockets per-thread in `mock_server.py`.
