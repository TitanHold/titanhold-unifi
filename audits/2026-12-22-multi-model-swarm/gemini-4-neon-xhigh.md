# Independent Security, Architecture, Correctness & Invariant Audit — `titanhold-unifi`

## 1. Header Metadata

| Field | Value |
| :--- | :--- |
| **Model ID** | `gemini-4-neon-xhigh` |
| **Audit Date** | `2026-12-22` |
| **Repository** | `titanhold-unifi` (`adpaolucci/titanhold-unifi`) |
| **Audited Commit (`HEAD`, SHA-256)** | `ae04caa7510d0e743929b11063bda53976930316bb20922fdc0b2e4deaece343` |
| **Executive Verdict** | **CONDITIONAL GO** |
| **Overall Score** | **87 / 100** |

---

## 2. Executive Summary & Audit Scope

`titanhold-unifi` is the most mature and thoroughly hardened of the three TitanHold repositories. Its zero-dependency Python 3.11+ core (`src/unifiui/`) cleanly implements the full UniFi surface hierarchy (Site Manager Cloud API, Cloud Connector proxy, Local Integration APIs, Access Developer API, Protect WebSocket listener, Access HMAC webhook verification, OpenAPI search/diff/fetch, fleet posture auditing, containerized self-hosted lab verification, and a compact 2-tool stdio MCP server) backed by 65 passing unit and real-TLS/WSS loopback integration tests.

Security controls in the Python core are notably strong: `UniFiClient` enforces HTTPS-by-default, refuses `insecure=True` on `*.ui.com`/`ui.com`, blocks all HTTP redirects (`_NoRedirectHandler`), isolates proxy env vars (`ProxyHandler({})`), caps response bodies at 10 MB, iteratively URL-decodes paths to block multi-encoded traversal and DEL/control characters, refuses to retry non-idempotent mutations on `429`/`5xx`, and enforces strict boolean type checks on the MCP dual-lock write guard while rejecting unknown/credential arguments.

Even against this high baseline, a fresh audit of current `HEAD` identified **10 verified findings** (**1 High**, **6 Medium**, **3 Low**) — primarily at the boundary where shell/PowerShell snippets, config `repr()`, WebSocket/webhook edge cases, audit partial-metric checks, and CI hygiene lag behind the hardened Python client.

### Audit Scope

- **Core Python Package**: `src/unifiui/config.py`, `src/unifiui/client.py`, `src/unifiui/mcp_server.py`, `src/unifiui/audit.py`, `src/unifiui/openapi.py`, `src/unifiui/webhook.py`, `src/unifiui/protect_ws.py`, `src/unifiui/container_lab.py`, `src/unifiui/cli.py`, `src/unifiui/mock_server.py`.
- **CLI Entrypoints & Snippets**: `scripts/unifi_*.py`, `scripts/unifiui.py`, `scripts/snippets/curl.sh`, `scripts/snippets/powershell.ps1`, `scripts/snippets/ssh_diagnostics.sh`, `mcp_config.example.json`.
- **Container Lab & CI**: `containers/README.md`, `containers/unifi-network/docker-compose.yml`, `containers/unifi-network/init-mongo.sh`, `containers/unifi-network/.env.example`, `containers/unifi-os-server/docker-compose.yml`, `containers/unifi-os-server/.env.example`, `.github/workflows/ci.yml`, `.github/workflows/container-smoke.yml`, `PSScriptAnalyzerSettings.psd1`.
- **Plugin, Skills, Parity & Tests**: `plugin.json`, `.agents/skills.json`, `rules/AGENTS.md`, `skills/*/SKILL.md`, `knowledge/parity-matrix.md`, `tests/test_repo_structure.py`.
- **Offline Verification Executed (Read-Only)**: `PYTHONDONTWRITEBYTECODE=1 uv run --offline python -m unittest discover -s tests -v` (65/65 tests passed), `sh -n` across all 3 `.sh` files, and targeted read-only Python reproductions of `U-02` and `U-06`.

---

## 3. Findings Summary Table

| ID | Severity | Category | File(s) | One-Line Summary |
| :--- | :--- | :--- | :--- | :--- |
| `U-01` | **High** | Security | `scripts/snippets/curl.sh`, `scripts/snippets/powershell.ps1` | Shell (`curl -L`) and PowerShell snippets follow arbitrary HTTP redirects (forwarding `X-API-Key`/`X-CSRF-Token` cross-origin and allowing HTTPS downgrade) and omit `https://` URL validation on local/Access/legacy helpers. |
| `U-02` | **Medium** | Security | `src/unifiui/config.py`, `src/unifiui/client.py`, `src/unifiui/openapi.py` | `UniFiConfig.__repr__` dumps all 4 plaintext secrets; `validate_https_url` and `validate_spec_url` fail to reject embedded `\r\n` control characters. |
| `U-03` | **Medium** | Reliability / Protocol | `src/unifiui/protect_ws.py` | `stream_protect_events` ignores `timeout_seconds` indefinitely after handshake when `duration_seconds=None` (infinite loop on dead sockets with no Ping keepalive), and omits RFC 6455 RSV-bit and server-masking checks. |
| `U-04` | **Medium** | Security / Reliability | `src/unifiui/config.py`, `src/unifiui/mcp_server.py` | Allowing `UNIFI_KNOWLEDGE_DIR`/`UNIFI_OPENAPI_DIR` in `.env` enables arbitrary directory reads via `--env-file`; `serve_stdio` lacks a line-size cap; JSON-RPC batching lacks a batch-count cap; `ensure_ascii=False` risks non-UTF-8 stream crashes. |
| `U-05` | **Medium** | Security | `src/unifiui/webhook.py` | `verify_access_webhook_signature` auto-accepts un-timestamped formats (`sha256=` / raw hex) even when `tolerance_seconds=300` is specified, with no `require_timestamp` / `allowed_modes` enforcement and no cap on repeated `v1=` segments. |
| `U-06` | **Medium** | Correctness / Invariant | `src/unifiui/audit.py` | Partial WAN telemetry (missing `packetLoss` and `uptime`) and physically impossible out-of-range values (negative latency/loss, `uptime > 100`) are classified as `healthy`, weakening `UNKNOWN != HEALTHY`. |
| `U-07` | **Medium** | Reliability / Security | `src/unifiui/container_lab.py`, `src/unifiui/mock_server.py` | `verify_container_stack` treats any `UniFiError` (including HTTP 404/timeout) as `default_tls_rejected_self_signed = True`; `MockUniFiLab` wraps the listening HTTP socket synchronously with `ssl.wrap_socket` (head-of-line blocking) and lacks `PUT`/`PATCH`/`HEAD`/`OPTIONS`. |
| `U-08` | **Low** | Security / Operations | `containers/unifi-os-server/docker-compose.yml`, `containers/unifi-network/docker-compose.yml`, `containers/unifi-network/init-mongo.sh` | `unifi-os-server` mounts `/sys/fs/cgroup:rw` with `NET_ADMIN`/`NET_RAW` and healthchecks plain `http://`; `unifi-network` omits `no-new-privileges:true` / `cap_drop` and grants broad `clusterMonitor` role in MongoDB. |
| `U-09` | **Low** | Consistency / UX | `src/unifiui/cli.py`, `src/unifiui/config.py`, `scripts/snippets/curl.sh` | `_make_cloud_client` and `run_openapi_tool` ignore `UNIFI_USE_ENV_PROXY`; explicit missing `--env-file` silently returns `{}`; `curl.sh` hardcodes `python3` and skips `%25` double-encoding checks. |
| `U-10` | **Low** | CI / Hygiene | `.github/workflows/ci.yml`, `.github/workflows/container-smoke.yml`, `PSScriptAnalyzerSettings.psd1`, `scripts/snippets/powershell.ps1`, `tests/test_repo_structure.py` | `ci.yml` omits `persist-credentials: false`, `concurrency:`, `timeout-minutes:`, and `PSScriptAnalyzer` (whose shipped settings would flag `[string]$Password` at `powershell.ps1:181`); `test_repo_structure.py` omits `AKIA`/UniFi secret patterns and skips `containers/README.md` in link checks. |

---

## 4. Detailed Findings

### `U-01` — Cross-Origin Credential Leakage via Redirects and Missing HTTPS Validation in Shell/PowerShell Snippets
- **Severity**: High | **Category**: Security
- **Location**: `scripts/snippets/curl.sh:65,77,89,106,125,134-153,161,182-211`, `scripts/snippets/powershell.ps1:82-92,138-201`
- **Evidence**:
  1. Every helper in `scripts/snippets/curl.sh` invokes `curl` with `-L` (`-fsSL`, lines 65, 77, 89, 106, 125, 136, 151, 161, 193). Unlike `Authorization:`, `curl -L` **forwards custom headers (`X-API-Key`, `X-CSRF-Token`) across cross-origin 3xx redirects** and allows HTTPS-to-HTTP downgrades — directly contradicting the redirect-blocking security control in `src/unifiui/client.py:232-236` (`_NoRedirectHandler`).
  2. `unifi_local_network_sites` (line 134), `unifi_access_doors` (line 148), and `unifi_legacy_get` (line 182) do not verify that `UNIFI_CONSOLE_URL` / `UNIFI_ACCESS_URL` starts with `https://` or lacks control characters/query strings; `unifi_access_doors` (lines 145-153) also omits `--cacert "${UNIFI_CA_BUNDLE}"` support even though Access on `:12445` uses the console's self-signed TLS certificate.
  3. In `scripts/snippets/powershell.ps1`, `Invoke-UniFiSiteManagerGet` (line 91), `Get-UniFiLocalNetworkSites` (line 151), `Get-UniFiAccessDoors` (line 167), and `Invoke-UniFiLegacyGet` (lines 191, 200) omit `-MaximumRedirection 0` (following up to 5 redirects by default, forwarding `X-API-Key`/`X-CSRF-Token` cross-origin and permitting HTTPS-to-HTTP downgrade under PS 5.1) and perform no `https://` scheme or `UserInfo`/query validation on `$BaseUrl`, `$ConsoleUrl`, or `$AccessUrl`.
- **Attack / Failure Scenario**:
  A misconfigured local reverse proxy, captive portal, or compromised console endpoint returning `302 Location: http://attacker.example/...` causes `curl.sh` or `powershell.ps1` to exfiltrate `X-API-Key` or `X-CSRF-Token` to the redirect target. Likewise, setting `UNIFI_CONSOLE_URL=http://192.168.1.1` sends local API keys, Bearer tokens, or legacy admin credentials over cleartext HTTP.
- **Remediation**:
  1. Remove `-L` from all `curl` calls in `scripts/snippets/curl.sh`, add `--proto '=https'` and `--max-time 25`, validate `https://` (no control chars/whitespace/query/fragment/userinfo) on `UNIFI_CONSOLE_URL` and `UNIFI_ACCESS_URL`, and wire `UNIFI_CA_BUNDLE` into `unifi_access_doors`.
  2. Add `-MaximumRedirection 0` and an `Assert-UniFiHttpsUrl` validator (requiring `https://`, rejecting `UserInfo`/query/fragment/control chars) to all functions in `scripts/snippets/powershell.ps1`.

### `U-02` — Plaintext Secrets in `UniFiConfig.__repr__` and Missing CRLF Guards in URL Validators
- **Severity**: Medium | **Category**: Security
- **Location**: `src/unifiui/config.py:113-129` (`UniFiConfig`), `src/unifiui/client.py:94-110` (`validate_https_url`), `src/unifiui/openapi.py:279-295` (`validate_spec_url`)
- **Evidence**:
  Empirically reproduced against current `HEAD`:
  1. `UniFiConfig` (`config.py:113-129`) is a `@dataclass(frozen=True)` with no custom `__repr__` and no `repr=False` on `api_key`, `local_api_key`, `access_token`, or `legacy_pass` (despite `UniFiClient.__repr__` carefully masking `api_key='[REDACTED]'`). Calling `repr(cfg)` prints all four secrets verbatim.
  2. Neither `validate_https_url` (`client.py:94-110`) nor `validate_spec_url` (`openapi.py:279-295`) checks for ASCII control characters (`\x00`–`\x1F`, `\x7F`) or whitespace. Because Python's `urllib.parse.urlparse()` silently ignores `\r`/`\n`/`\t` while both validators return the original `cleaned` string, `validate_https_url("https://api.ui.com/foo\r\nX-Evil: 1")` and `validate_spec_url("https://developer.ui.com/spec\r\nX-Evil: 1")` both return the CRLF-containing string without raising.
- **Remediation**:
  1. Add `field(default="", repr=False)` on `api_key`, `local_api_key`, `access_token`, and `legacy_pass` (or implement a redacted `UniFiConfig.__repr__`).
  2. Reject control characters (`ord(ch) < 32 or ord(ch) == 127`) and embedded whitespace in both `validate_https_url` and `validate_spec_url` (matching `protect_ws.py:37-39`), and validate `parsed.port` in `validate_spec_url`.

### `U-03` — Protect WebSocket Infinite Timeout Loop and Missing RFC 6455 Frame Invariants
- **Severity**: Medium | **Category**: Reliability / Protocol
- **Location**: `src/unifiui/protect_ws.py:95-153,337-349` (`decode_frame_from_stream`, `_try_parse_frame`, `stream_protect_events`)
- **Evidence**:
  1. At lines 339-345, when `duration_seconds` is `None` (the default for continuous streaming) and `sock.recv(4096)` times out after `timeout_seconds`, the handler executes:
     ```python
     except socket.timeout:
         if deadline is not None and time.monotonic() >= deadline:
             return
         continue
     ```
     Because `deadline` is `None`, `timeout_seconds` never terminates or probes a half-open/stalled TCP connection; the stream loops forever without sending a Ping frame or raising a timeout error.
  2. Neither `decode_frame_from_stream` (lines 97-101) nor `_try_parse_frame` (lines 122-126) rejects non-zero RSV bits (`b0 & 0x70 != 0`, prohibited by RFC 6455 §5.2 when no extensions were negotiated — and line 322 explicitly rejects extensions) or server-to-client masked frames (`masked == True`, prohibited by RFC 6455 §5.1).
- **Remediation**:
  1. Reject frames with `(b0 & 0x70) != 0` and enforce `masked is False` on server-to-client frames inside `stream_protect_events`.
  2. On idle `socket.timeout` when `deadline is None`, send an RFC 6455 Ping (`opcode=0x9`) and close/raise `UniFiError` if no Pong/data arrives within one keepalive interval (or raise timeout when keepalive is disabled).

### `U-04` — `.env` Directory Redirection and MCP Input/Batch/Encoding Bounds
- **Severity**: Medium | **Category**: Security / Reliability
- **Location**: `src/unifiui/config.py:28-29`, `src/unifiui/mcp_server.py:431-440,851-899,916-917`
- **Evidence**:
  1. `ALLOWED_DOTENV_KEYS` (`config.py:28-29`) permits `UNIFI_OPENAPI_DIR` and `UNIFI_KNOWLEDGE_DIR`. When `build_server_from_env(env_file=...)` runs (lines 912-917), a `.env` file can redirect `knowledge_dir` or `openapi_dir` to an arbitrary filesystem path (e.g., `/home/user`), causing `unifi_search` to recursively read any `*.md` file via `rglob("*.md")` (line 431) with no per-file byte limit (unlike `load_openapi_spec`, which enforces `MAX_SPEC_BYTES = 20 MB`).
  2. `serve_stdio` (line 879: `for raw_line in in_stream:`) imposes no maximum line length (memory exhaustion on oversized stdin line).
  3. `handle_message` (lines 851-868) imposes no cap on JSON-RPC batch array length under protocol `2025-03-26`, allowing a single message containing thousands of `unifi_execute` calls to run synchronously.
  4. `serve_stdio` (lines 891, 897) writes `ensure_ascii=False`; while `_configure_utf8_stream` reconfigures `sys.stdout` on Windows, passing a custom non-UTF-8 `TextIO` (such as a `cp1252` stream) can raise `UnicodeEncodeError`.
- **Remediation**:
  Remove `UNIFI_OPENAPI_DIR` and `UNIFI_KNOWLEDGE_DIR` from `ALLOWED_DOTENV_KEYS` (read directory overrides strictly from process env or CLI flags), cap Markdown file size (e.g., 2 MB) in `_run_search`, cap stdin line size (e.g., 1 MB) and batch array size (e.g., 20 items) in `mcp_server.py`, and consider `ensure_ascii=True` on stdio framing for unconditional cross-encoding safety.

### `U-05` — Webhook Verifier Allows Un-Timestamped Format Without Opt-In When Replay Tolerance Is Requested
- **Severity**: Medium | **Category**: Security
- **Location**: `src/unifiui/webhook.py:44-92,134-145` (`verify_access_webhook_signature`)
- **Evidence**:
  `verify_access_webhook_signature` defaults to `tolerance_seconds=300` (suggesting replay protection is active) yet automatically accepts Format 2 (`sha256=<hex>`, lines 74-81) and Format 3 (bare 64-char hex, lines 84-91), neither of which carries a timestamp or checks `tolerance_seconds`, and exposes no `require_timestamp` or `allowed_modes` parameter. Additionally, Format 1 (lines 98-112, 134-142) places no cap on the number of `v1=` segments parsed and compared per header.
- **Attack / Failure Scenario**:
  An integrator relying on `verify_access_webhook_signature(..., tolerance_seconds=300)` against a webhook endpoint emitting `sha256=` or bare hex receives `valid=True` with zero replay protection; if the same secret is ever used across a non-timestamped and timestamped integration, captured non-timestamped requests remain indefinitely replayable.
- **Remediation**:
  Add `require_timestamp: bool = False` (or `allowed_modes: tuple[str, ...]`) so receivers expecting replay protection can reject non-timestamped headers outright, and cap `v1` candidate count (e.g., `<= 8` entries for key rotation).

### `U-06` — Partial or Out-of-Range WAN Metrics Classified as `healthy` in `audit.py`
- **Severity**: Medium | **Category**: Correctness / Invariant Violation
- **Location**: `src/unifiui/audit.py:245-285` (`audit_inventory`)
- **Evidence**:
  Empirically reproduced against current `HEAD`:
  1. When an ISP metric period includes `avgLatency: 15.0` while `packetLoss` and `uptime` are omitted or `None`, `lats = [15.0]`, `losses = []`, `uptimes = []`, `invalid_samples = 0`. Line 252 (`if not lats and not losses and not uptimes`) is false, and lines 263-280 emit `status: "healthy"` (`"Healthy WAN metrics across 1 period(s)."`), coercing missing packet-loss and uptime telemetry into `healthy`.
  2. `_finite_number` accepts negative latencies (`-10.0`), negative packet loss (`-5.0`), and uptime `> 100.0` (`250.0`), classifying corrupt/impossible WAN metrics as `healthy` (empirically reproduced).
- **Remediation**:
  Validate domain bounds (`avgLatency >= 0`, `0 <= packetLoss <= 100`, `0 <= uptime <= 100`, incrementing `invalid_samples` when out of range), and require all three core WAN metrics (or mark missing metrics as `unknown` rather than `healthy` when `not losses or not uptimes or not lats`).

### `U-07` — Broad `UniFiError` Catch in Container TLS Check and Mock HTTP Accept-Thread TLS Wrapping
- **Severity**: Medium | **Category**: Reliability / Security
- **Location**: `src/unifiui/container_lab.py:173-177`, `src/unifiui/mock_server.py:641-653`
- **Evidence**:
  1. In `container_lab.py:173-177`, `verify_container_stack` probes with `strict_client.request("GET", probe_path)` and sets `default_tls_rejected = True` on *any* `UniFiError`. Because `UniFiAPIError` subclasses `UniFiError`, an HTTP 404/500, connection reset, or timeout on a container with a valid/public cert (or broken endpoint) is falsely reported as `default_tls_rejected_self_signed: true`.
  2. In `mock_server.py:650-652`, `MockUniFiLab.start()` wraps the listening HTTP socket directly (`srv.socket = self._ssl_ctx.wrap_socket(srv.socket, server_side=True)`), executing TLS handshakes synchronously on the single accept thread (unlike its own WebSocket server on lines 684-694, which properly wraps per-connection in worker threads). Also, `Handler` implements only `do_GET`, `do_POST`, `do_DELETE` (lines 641-648), omitting `do_PUT`, `do_PATCH`, `do_HEAD`, and `do_OPTIONS`.
- **Remediation**:
  1. In `container_lab.py:176`, exclude `UniFiAPIError` and verify `isinstance(exc.__cause__, (ssl.SSLCertVerificationError, ssl.SSLError))` (or `isinstance(getattr(exc.__cause__, "reason", None), ssl.SSLCertVerificationError)`) before setting `default_tls_rejected = True`.
  2. Perform per-connection TLS wrapping inside a `ThreadingHTTPServer` subclass (`process_request_thread`) with clean socket close on `ssl.SSLError`, and add `do_PUT`/`do_PATCH`/`do_HEAD`/`do_OPTIONS` handlers to `MockUniFiLab`.

### `U-08` — Container Lab Privilege & Hardening Gaps
- **Severity**: Low | **Category**: Security / Operations
- **Location**: `containers/unifi-os-server/docker-compose.yml:5,7-9,22,37`, `containers/unifi-network/docker-compose.yml:6-9,33-34`, `containers/unifi-network/init-mongo.sh:31`
- **Evidence**:
  1. `containers/unifi-os-server/docker-compose.yml` configures `cgroup: host`, `/sys/fs/cgroup:/sys/fs/cgroup:rw`, and `cap_add: [NET_RAW, NET_ADMIN]` (required by `lemker/unifi-os-server`'s systemd runtime, noted in `containers/README.md` but lacking an inline warning in `docker-compose.yml`), and line 37 healthchecks plain `http://127.0.0.1/api/ping`.
  2. `containers/unifi-network/docker-compose.yml` passes MongoDB passwords via environment variables (readable via `docker inspect`) and omits `security_opt: [no-new-privileges:true]` on `unifi-db` / `unifi-network-application`.
  3. `containers/unifi-network/init-mongo.sh:31` grants the application user `"clusterMonitor"` in addition to `dbOwner` on the 4 UniFi databases, which is broader than strict least privilege unless WiredTiger metrics are required.
- **Remediation**:
  Add an inline privilege warning comment in `containers/unifi-os-server/docker-compose.yml`, consider `security_opt: [no-new-privileges:true]` where compatible in `containers/unifi-network/docker-compose.yml`, and document why `clusterMonitor` is granted (or restrict to database-scoped roles if unused by Network App 10.6).

### `U-09` — CLI Proxy Parity, Silent Missing `--env-file`, and Minor `curl.sh` Portability Gaps
- **Severity**: Low | **Category**: Consistency / UX
- **Location**: `src/unifiui/cli.py:54-67,360`, `src/unifiui/config.py:84-86,167-168`, `scripts/snippets/curl.sh:50-56,198`
- **Evidence**:
  1. `_make_cloud_client` (`cli.py:54-67`, used by `health`, `inventory`, `isp-report`, `proxy`, `sdwan`, `audit`) and `run_openapi_tool` (`cli.py:360`) never read `UNIFI_USE_ENV_PROXY`, whereas `mcp_server.py:926` (and therefore `unifi_request.py`) does.
  2. `load_config` (`config.py:167-168`) calls `load_dotenv`, which silently returns `{}` when an explicit `--env-file` does not exist (hiding typos; `container-smoke.yml:73` relies on `--env-file /nonexistent.env` instead of a dedicated `--no-env-file` flag).
  3. `scripts/snippets/curl.sh:198` hardcodes `python3` (whereas `ssh_diagnostics.sh:25-29` gracefully falls back to `python`), and `_unifi_validate_subpath` (lines 50-56) does not reject `%25` double-encoding (unlike `client.py` and `powershell.ps1`).
- **Remediation**:
  Wire `UNIFI_USE_ENV_PROXY` consistently into `_make_cloud_client` and `fetch_openapi_spec` CLI calls; add `--no-env-file` and error on missing explicit `--env-file`; add `python` fallback and `%25` rejection to `curl.sh`.

### `U-10` — CI Hardening Omissions, Unused `PSScriptAnalyzerSettings.psd1`, and Hygiene Test Gaps
- **Severity**: Low | **Category**: CI / Hygiene
- **Location**: `.github/workflows/ci.yml:1-111`, `.github/workflows/container-smoke.yml:27-28`, `PSScriptAnalyzerSettings.psd1:14-16`, `scripts/snippets/powershell.ps1:181`, `tests/test_repo_structure.py:25-30,225-236`
- **Evidence**:
  1. `.github/workflows/ci.yml` omits `concurrency:`, job `timeout-minutes:`, and `persist-credentials: false` on `actions/checkout` (`container-smoke.yml:27-28` also omits `persist-credentials: false` and `concurrency:`).
  2. `PSScriptAnalyzerSettings.psd1` is committed at the repo root with `PSAvoidUsingPlainTextForPassword = @{ Enable = $true }`, yet `ci.yml` never runs `PSScriptAnalyzer` on `scripts/snippets/powershell.ps1` — if enabled today, line 181 (`[string]$Password = $env:UNIFI_LEGACY_PASS`) would fail lint.
  3. `tests/test_repo_structure.py:25-30` checks only 3 secret patterns (missing AWS `AKIA` and UniFi-specific key patterns), and `test_relative_markdown_links` (lines 225-236) omits `containers/README.md`, does not strip fenced code blocks, and does not verify repo-root containment.
- **Remediation**:
  Add `concurrency:`, `timeout-minutes: 15`, and `persist-credentials: false` to both workflows; convert `Invoke-UniFiLegacyGet`'s `$Password` to `[SecureString]` (or read strictly from `$env:UNIFI_LEGACY_PASS`) and wire `PSScriptAnalyzer` into `test-windows-ps51`; include `containers/*.md`, fenced-block stripping, root containment, and additional secret patterns in `test_repo_structure.py`.

---

## 5. Repo-Specific Invariant Audit (`titanhold-unifi`)

| Invariant | Status | Verified Details |
| :--- | :--- | :--- |
| **Surface Selection & SSRF / Redirect / Path-Traversal Guards** | **PARTIAL** | Python core (`src/unifiui/client.py`, `mcp_server.py`, `openapi.py`) is rock-solid: enforces cloud host allowlist (`api.ui.com`), `_NoRedirectHandler`, `_ValidatedRedirectHandler`, `ProxyHandler({})`, and 8-round iterative URL-decoding traversal guards. Gaps: **`curl.sh` (`-L`) and `powershell.ps1` follow redirects and skip `https://` checks (`U-01`)**, and `validate_https_url`/`validate_spec_url` miss CRLF (`U-02`). |
| **Read-Only Default + Query-POST Allowlist + MCP Dual-Lock** | **PASS** | `UniFiClient` defaults `allow_writes=False`; `_READ_ONLY_POST_PATTERN` strictly matches `^/(?:v1|ea)/isp-metrics/(?:5m|1h)/query\Z`; `UniFiMCPServer` enforces strict `isinstance(confirm_write, bool)` AND `UNIFI_MCP_ALLOW_WRITES=1`, rejects unknown/secret arguments, and never auto-loads CWD `.env`. |
| **TLS Default** | **PASS** | Python core enforces `https://`, uses `ssl.create_default_context()` by default, supports `--ca-bundle`, and explicitly forbids `insecure=True` for `*.ui.com` / `ui.com` across `client.py`, `protect_ws.py`, and `container_lab.py`. (Snippet URL/TLS gaps tracked under `U-01` and container probe check under `U-07`.) |
| **429 / `Retry-After` & Pagination Bounds** | **PASS** | `parse_retry_after` handles integer, float, and HTTP-date values with `math.isfinite` and `[0, 60]` clamping; non-idempotent writes are never retried on `429`/`5xx`; `paginate_next_token` enforces `max_pages` and aborts on repeated `nextToken`. |
| **Secret / Cookie / CSRF Redaction** | **PARTIAL** | `redact_secret` scrubs raw, URL-encoded (`quote`/`quote_plus`), and JSON-escaped variants longest-first; `UniFiClient.__repr__` redacts `api_key`; `ssh_diagnostics.sh` redacts compound UniFi `mca-dump` keys (`x_psk`, `x_password`, `x_ssh_keys`, etc.) with escaped-quote fallback; `curl.sh` passes secrets via `-K -` stdin. Gap: **`UniFiConfig.__repr__` exposes all 4 secrets in plaintext (`U-02`)**. |
| **Protect WebSocket & Webhook Verification Hardening** | **PARTIAL** | RFC 6455 handshake validation, 16 MB frame cap, fragmentation assembly, and constant-time HMAC-SHA256 (`hmac.compare_digest`) over raw bytes are well implemented. Gaps: **Protect WS idle `timeout_seconds` loop + missing RSV/server-mask checks (`U-03`)**, and **webhook un-timestamped format acceptance without `require_timestamp` (`U-05`)**. |
| **Container Lab Security (Digest Pinning, Loopback Binding)** | **PASS** | Both `containers/unifi-network/docker-compose.yml` and `containers/unifi-os-server/docker-compose.yml` pin all images by full `sha256` digest, default published ports to `127.0.0.1`, require non-empty DB credentials via `:?`, and read passwords via `process.env` in `init-mongo.sh` (zero JS injection). Minor hardening notes in `U-08`. |
| **POSIX `sh` + PS 5.1 Snippet Compatibility** | **PARTIAL** | All 3 `.sh` files pass `sh -n`, isolate options/traps in subshells so sourcing never mutates caller state, and `powershell.ps1` preserves `SystemDefault`/TLS 1.3 without PS7 syntax. Gaps: redirect/HTTPS guards (`U-01`), `python3` hardcode (`U-09`), and `[string]$Password` vs `PSScriptAnalyzerSettings.psd1` (`U-10`). |
| **`UNKNOWN` Never Coerced to `HEALTHY`** | **PARTIAL** | Strong overall design (`audit.py` penalizes `unknown` in `overall_status` and `verified_healthy_pct`, rejects `bool`/`NaN`/`Inf`), **except partial WAN metrics (missing `packetLoss`/`uptime`) and negative/out-of-range WAN numbers are still scored `healthy` (`U-06`)**. |
| **OpenAPI Tooling & AI-Human Parity** | **PASS** | `openapi.py` resolves local `$ref` safely with cycle detection, caps specs at 20 MB, validates redirect hops against `DEFAULT_ALLOWED_SPEC_HOSTS`, and shares `UniFiMCPServer.search()` / `execute()` directly with `unifi_search.py` and `unifi_request.py`; `knowledge/parity-matrix.md` is complete and CI-verified. |

---

## 6. Strengths & Verified-Clean Areas

- **Best-in-Class Core HTTP & MCP Defense-in-Depth**: `src/unifiui/client.py` and `src/unifiui/mcp_server.py` set a strong benchmark across the TitanHold suite — blocking redirects, isolating env proxies, enforcing 10 MB response limits, preventing multi-round percent-encoded path traversal, refusing retries on non-idempotent mutations, strictly validating JSON-RPC IDs and boolean types, rejecting unexpected/credential tool arguments, and using binary search to bound MCP output size while guaranteeing valid JSON.
- **Zero-Secret Shell Patterns**: `scripts/snippets/curl.sh` avoids leaking secrets in process `argv`/`ps` by piping escaped curl config via `-K -`, runs every function in a subshell so `set -eu` and `trap` never pollute the caller's shell, and `scripts/snippets/ssh_diagnostics.sh` implements JSON-aware recursive redaction of compound UniFi `mca-dump` secrets with escaped-quote fallback.
- **Hardened HTML Dashboard & Container Hygiene**: `render_audit_html` (`src/unifiui/audit.py:370-432`) pairs complete `html.escape(..., quote=True)` escaping with a strict `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';">`; both Docker Compose stacks pin multi-arch `sha256` digests and bind `127.0.0.1` by default, and `init-mongo.sh` avoids shell-to-JS password interpolation completely.
- **Comprehensive 65-Test Suite**: Exercises real HTTPS/WSS loopback servers, strict TLS rejection vs CA-bundle verification, redirect-sink zero-hit verification, `429 Retry-After` recovery, pagination loop guards, MCP stdio E2E, OpenAPI redirect blocking, webhook key rotation, and container stack verification.

---

## 7. Prioritized Remediation Roadmap

### `P0` — Fix Immediately
1. **Remove redirect forwarding and add `https://` URL guards in snippets (`U-01`)**: Drop `-L` from `scripts/snippets/curl.sh`, add `--proto '=https'`, `--max-time 25`, `https://` validation, and `UNIFI_CA_BUNDLE` in `unifi_access_doors`; add `-MaximumRedirection 0` and `https://` URL validation to `scripts/snippets/powershell.ps1`.

### `P1` — Next Sprint (Security & Correctness Hardening)
2. **Redact `UniFiConfig.__repr__` and reject CRLF/control chars in URL validators (`U-02`)** (`src/unifiui/config.py`, `src/unifiui/client.py`, `src/unifiui/openapi.py`).
3. **Harden Protect WebSocket listener (`U-03`)**: Add idle Ping keepalive / timeout enforcement when `duration_seconds=None`, and enforce RFC 6455 RSV-bit (`0x70`) and unmasked server-frame invariants in `src/unifiui/protect_ws.py`.
4. **Tighten MCP bounds and `.env` directory isolation (`U-04`)**: Remove `UNIFI_OPENAPI_DIR`/`UNIFI_KNOWLEDGE_DIR` from `ALLOWED_DOTENV_KEYS`, cap Markdown file sizes, stdin line lengths, and JSON-RPC batch sizes in `src/unifiui/mcp_server.py`.
5. **Add `require_timestamp` / `allowed_modes` and `v1=` cap to `src/unifiui/webhook.py` (`U-05`)**.
6. **Close partial/out-of-range WAN metric gap in `src/unifiui/audit.py` (`U-06`)** so missing `packetLoss`/`uptime` or impossible values never score `healthy`.
7. **Tighten `container_lab.py` TLS rejection check and fix `mock_server.py` per-connection HTTP TLS wrapping (`U-07`)**.

### `P2` — Operations, Parity & CI Polish
8. **Document/harden container compose defaults (`U-08`)** (inline cgroup/cap warning, `no-new-privileges:true` where compatible, review `clusterMonitor`).
9. **Align CLI proxy handling, explicit `--env-file` errors, and `curl.sh` `python` fallback / `%25` check (`U-09`)**.
10. **Harden CI workflows and `test_repo_structure.py` (`U-10`)**: Add `persist-credentials: false`, `concurrency:`, `timeout-minutes: 15`, fix `powershell.ps1:181` `[string]$Password` and wire `PSScriptAnalyzer` into CI, and expand link/secret checks.
