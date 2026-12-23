# Cross-Model Audit Synthesis — `titanhold-unifi`

## 1. Header Metadata

| Field | Value |
| :--- | :--- |
| **Audit Date** | `2026-12-22` |
| **Synthesis Verified** | `2026-12-23` |
| **Repository** | `adpaolucci/titanhold-unifi` |
| **Audited `HEAD` (SHA-256)** | `ae04caa7510d0e743929b11063bda53976930316bb20922fdc0b2e4deaece343` |
| **Last Commit** | `ae04caa` (`Standardize titanhold-unifi editorconfig, LF .ps1, docs/, PSScriptAnalyzer settings, and branding`) |
| **Participating Models** | 5 of 6 completed (`claude-sonnet-5-5-high`, `gemini-4-carbon-high`, `gemini-4-hydrogen-xhigh`, `gemini-4-neon-xhigh`, `gemini-helium-xhigh`); 1 pending due to Claude 5-hour third-party quota (`claude-opus-5-5-high`) |
| **Aggregate Consensus Verdict** | **CONDITIONAL GO** (4 `CONDITIONAL GO`, 1 `GO`; score range `84–93`, mean `88.6/100`) |
| **Baseline Verification** | `unittest`: `65/65 OK` (`6.802s`, zero `ResourceWarning`s). Static `sh`/PS review only (`shellcheck`/`pwsh` unavailable on Linux VM). |

> **Quota Coverage Note:** `claude-opus-5-5-high` is **pending** on `titanhold-unifi` because the Claude 5-hour third-party quota was exhausted before it wrote any reports. `claude-sonnet-5-5-high` completed its full audit (including a read-only proof appendix) right before quota exhaustion (`CONDITIONAL GO`, `84/100`, 22 findings).

---

## 2. Verdict & Score Comparison Matrix

| Model ID | Status | Report File | Verdict | Score | C / H / M / L / I | Total |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `claude-opus-5-5-high` | Pending (quota) | — | — | — | — | — |
| `claude-sonnet-5-5-high` | Complete | `claude-sonnet-5-5-high.md` | `CONDITIONAL GO` | `84/100` | `0 / 1 / 7 / 13 / 1` | `22` |
| `gemini-4-carbon-high` | Complete | `gemini-4-carbon-high.md` | `CONDITIONAL GO` | `89/100` | `0 / 2 / 4 / 3 / 0` | `9` |
| `gemini-4-hydrogen-xhigh` | Complete | `gemini-4-hydrogen-xhigh.md` | `GO` | `93/100` | `0 / 0 / 1 / 4 / 1` | `6` |
| `gemini-4-neon-xhigh` | Complete | `gemini-4-neon-xhigh.md` | `CONDITIONAL GO` | `87/100` | `0 / 1 / 6 / 3 / 0` | `10` |
| `gemini-helium-xhigh` | Complete | `gemini-helium-xhigh.md` | `CONDITIONAL GO` *(fix snippets first)* | `90/100` | `0 / 0 / 2 / 6 / 1` | `9` |

---

## 3. High-Confidence Consensus Findings (2+ Models, Source-Verified)

Across all three TitanHold repositories, `titanhold-unifi` has the strongest Python core (`_NoRedirectHandler`, `ProxyHandler({})`, 8-round percent-decode traversal checks, strict `isinstance(confirm_write, bool)` dual-lock, CSP-hardened HTML audit reports, digest-pinned containers, and 65 clean tests). Most consensus findings sit at the **snippet parity boundary** and edge-case hardening layers.

1. **Shell (`curl.sh`) & PowerShell (`powershell.ps1`) snippets follow redirects with custom auth headers and omit `https://` URL checks** — **5/5 models** (`sonnet-5-5` `U-01`/`U-02` H/M; `carbon-4` `U-01` H; `hydrogen-4` `U-01` M; `neon-4` `U-01` H; `helium` `U-01`/`U-02` M/M)
   - **Verified source**: `scripts/snippets/curl.sh:65,77,89,106,125,136,151,161,193` (all use `curl -fsSL` with `-K -` `X-API-Key` / `X-CSRF-Token`), `scripts/snippets/powershell.ps1:91,151,167,191,200` (no `-MaximumRedirection 0` and no `https://` scheme validation).
   - **Confirmation**: Directly contradicts `src/unifiui/client.py:232-236` (`_NoRedirectHandler`). `sonnet-5-5` also reproduced `X-API-Key` forwarding to a cross-host redirect target via `curl -fsSL`.
2. **Partial WAN telemetry (e.g., `avgLatency` only) scores `healthy` in `audit.py`** — **4/5 models** (`sonnet-5-5` `U-06` M; `neon-4` `U-06` M; `helium` `U-07` L; `carbon-4` notes `sites`/offline-host gaps in `U-08`)
   - **Verified source & reproduced**: `src/unifiui/audit.py:245-285`. Calling `audit_inventory` with `{"avgLatency": 5.0}` (missing `packetLoss` and `uptime`) returned `status: 'healthy'`; negative/out-of-range values (`avgLatency: -10.0, packetLoss: -5.0, uptime: 250.0`) also returned `status: 'healthy'` (`neon-4` catch).
3. **`UniFiConfig.__repr__` exposes all 4 plaintext secrets** — **3/5 models** (`sonnet-5-5` `U-07` M; `hydrogen-4` `U-03` L; `neon-4` `U-02` M)
   - **Verified source & reproduced**: `src/unifiui/config.py:113-129`. `api_key`, `local_api_key`, `access_token`, and `legacy_pass` lack `repr=False`; `sonnet-5-5` notes `UniFiMCPServer` inherits this exposure via its `config` field.
4. **CI workflow hardening & `test_repo_structure.py` hygiene gaps** — **4/5 models** (`sonnet-5-5` `U-18` L; `carbon-4` `U-09` L; `neon-4` `U-10` L; `helium` `U-07` L)
   - **Verified source**: `.github/workflows/ci.yml:16,57` and `container-smoke.yml:28` omit `persist-credentials: false`, `concurrency:`, and `ci.yml` `timeout-minutes:`; `tests/test_repo_structure.py` omits `AKIA`/UniFi secret patterns, LF checks, root-escape containment, and `containers/README.md`.
5. **Single-pass `%252e%252e` bypass in `curl.sh` `_unifi_validate_subpath` & missing `UNIFI_CA_BUNDLE` in `unifi_access_doors`** — **3/5 models each**
   - **Verified source & reproduced**: `scripts/snippets/curl.sh:40-57` (exited `0` on `%252e%252e/x` while Python rejected it — `sonnet-5-5` `U-03`, `neon-4` `U-09`, `helium` `U-03`); `scripts/snippets/curl.sh:145-153` (`unifi_access_doors` omits `--cacert "${UNIFI_CA_BUNDLE}"` — `hydrogen-4` `U-01`, `neon-4` `U-01`, `helium` `U-02`).
6. **Protect WebSocket RFC 6455 gaps (RSV bits `0x70`, masked server frames, idle `timeout_seconds` loop)** — **4/5 models** (`sonnet-5-5` `U-14` L; `carbon-4` `U-05` M; `neon-4` `U-03` M; `helium` `U-09` I)
   - **Verified source & reproduced**: `_try_parse_frame(bytearray(b"\xc1\x05hello"))` parsed `RSV1=1` without error; `src/unifiui/protect_ws.py:339-345` loops forever on `socket.timeout` when `duration_seconds=None`.
7. **Container lab hardening (`unifi-os-server` `/sys/fs/cgroup:rw`, `unifi-network` `no-new-privileges`, `verify_container_stack` broad `except UniFiError` / always-OK status)** — **4/5 models** (`sonnet-5-5` `U-16`/`U-17` L; `carbon-4` `U-06` M; `neon-4` `U-07`/`U-08` M/L; `helium` `U-05`/`U-06` L)
   - **Verified source**: `src/unifiui/container_lab.py:173-177,195-212`, `containers/unifi-os-server/docker-compose.yml:5-9,22`, `containers/unifi-network/docker-compose.yml`.
8. **Webhook `t=` digit-length `ValueError`/`OverflowError` & un-timestamped replay protection gap** — **3/5 models** (`sonnet-5-5` `U-04`/`U-05` M; `neon-4` `U-05` M; `helium` `U-04` L)
   - **Verified source & reproduced**: `t=` with 400 digits raises `OverflowError`; 4,301 digits raises `ValueError` (`4300`-digit limit); `sha256=` returns `valid=True` even with `tolerance_seconds=0, now=9e12`.
9. **MCP stdio unbounded line read & `ensure_ascii=False` on custom streams** — **3/5 models** (`carbon-4` `U-07` L; `neon-4` `U-04` M; `helium` `U-04` L).
10. **`.env`-controlled `UNIFI_KNOWLEDGE_DIR` / `UNIFI_OPENAPI_DIR` directory redirection** — **2/5 models** (`carbon-4` `U-04` M; `neon-4` `U-04` M)
    - **Verified source**: `src/unifiui/config.py:28-29`, `src/unifiui/mcp_server.py:431-438`.
11. **Plaintext `[string]$Password` in `Invoke-UniFiLegacyGet` violates `PSScriptAnalyzerSettings.psd1` (masked because `ci.yml` never runs `Invoke-ScriptAnalyzer`)** — **2/5 models** (`carbon-4` `U-02` High; `neon-4` `U-10` Low)
    - **Verified source**: `scripts/snippets/powershell.ps1:181`, `PSScriptAnalyzerSettings.psd1:14-16`, `.github/workflows/ci.yml:77-98`.
12. **Console-returned secret keys (Wi-Fi PSKs, RADIUS secrets, VPN keys, cookies, CSRF) not redacted in Python MCP/CLI responses** — **2/5 models** (`carbon-4` `U-03` M; `helium` `U-09` I).
13. **`MockUniFiLab` synchronous listening-socket TLS wrapping** — **3/5 models** (`sonnet-5-5` `U-15` L; `neon-4` `U-07` M; `helium` `U-09` I)
    - **Verified source**: `src/unifiui/mock_server.py:650-652` (note its WS server wraps per-connection properly).
14. **`ssh_diagnostics.sh` pipe masks `ssh` failures & `awk` fallback uses `sub` (single match per line)** — **3/5 models** (`sonnet-5-5` `U-20` L; `hydrogen-4` `U-05` L; `helium` `U-08` L)
    - **Verified source**: `scripts/snippets/ssh_diagnostics.sh:79,126`.
15. **CRLF accepted in `validate_https_url`/`validate_spec_url`; `parsed.port` unchecked in `validate_spec_url`** — **2/5 models each** (`neon-4` `U-02` M reproduced; `hydrogen-4` `U-04` L, `helium` `U-09` I).

---

## 4. High-Value Unique Catches (Spot-Checked Against Source)

- **`claude-sonnet-5-5-high` `U-08` (Medium) — `--insecure-local` / `insecure=True` only blocks `*.ui.com` (allows public hosts)**:
  - **Verified source & reproduced**: `UniFiClient(base_url="https://example.com", api_key="k", insecure=True)` succeeded (`https://example.com`).
- **`claude-sonnet-5-5-high` `U-09` (Low) — CWD `.env` can redirect process-env credentials** (`UNIFI_CONSOLE_URL` / `UNIFI_ACCESS_URL`).
- **`claude-sonnet-5-5-high` `U-10` (Low) — Single `UNIFI_CA_BUNDLE` replaces system CA roots on cloud clients too** (121 -> 1 CA, breaking `api.ui.com` calls when configured for a self-signed local console).
- **`claude-sonnet-5-5-high` `U-11` (Low) — Non-ASCII path escapes error contract**:
  - **Reproduced**: `c_pub.request("GET", "/v1/caf\u00e9")` raised raw `UnicodeEncodeError`, not `UniFiError`.
- **`claude-sonnet-5-5-high` `U-12` (Low) — Numeric `nextToken` or non-list `data` silently truncates pagination**.
- **`claude-sonnet-5-5-high` `U-13` (Low) — No total wall-clock deadline** (worst case ~281s per request across retries * up to 20 pages).
- **`claude-sonnet-5-5-high` `U-15` (Low) — Mock CA lacks `nameConstraints`, leaves `ca.key` (0600) in `exports/mock-tls`, and prints `UNIFI_ALLOW_CUSTOM_CLOUD_HOST=1` for copy/paste**.
- **`claude-sonnet-5-5-high` `U-19` (Low) — Docs cite `--insecure` instead of `--insecure-local`** (`knowledge/auth-and-security.md:27` verified!) and `--ca-bundle` on commands that only read `UNIFI_CA_BUNDLE`.
- **`claude-sonnet-5-5-high` `U-21` (Low) — `openapi.py` deep JSON raises uncaught `RecursionError`** (`json.loads("[" * 10000)` verified; `_resolve_local_ref` also recurses without depth cap).
- **`gemini-4-carbon-high` `U-05` (Medium, detail) — `decode_frame_from_stream` short-read `ValueError` & 1-byte Close echo**:
  - **Verified source & reproduced**: `decode_frame_from_stream(lambda n: b"")` raised raw `ValueError: not enough values to unpack`; `src/unifiui/protect_ws.py:355` echoes `payload[:2]` (1 byte if peer sent 1 byte).
- **`gemini-4-carbon-high` `U-06` (Medium, detail) — `unifi_container_verify.py` sends ambient `.env` `UNIFI_LOCAL_API_KEY` to `--url`**:
  - **Verified source**: `src/unifiui/cli.py:689-698`, `src/unifiui/container_lab.py:228-238` (crashes on `401` against fresh stacks).
- **`gemini-4-carbon-high` `U-08` (Low) — `unifi_audit.py` always exits `0` on `critical` posture & masks offline hosts with empty devices**.
- **`gemini-4-hydrogen-xhigh` `U-02` (Low) — Unprotected `sock.sendall` on Close after `max_events`**:
  - **Verified source**: `src/unifiui/protect_ws.py:381,397` (unlike lines `331-334,354-357`).
- **`gemini-4-helium-xhigh` `U-05` (Low) — `mongosh` healthcheck ignores `ok: 0`**:
  - **Verified source**: `containers/unifi-network/docker-compose.yml:16` redirects stdout to `/dev/null` and never passes `ok` to `quit(...)`.
- **`gemini-4-neon-xhigh` `U-04` (Medium, detail) — Unbounded JSON-RPC batch array length** under protocol `2025-03-26`.
- **`gemini-4-hydrogen-xhigh` `U-06` (Info) — Commented discovery port `10001:10002/udp` vs `10001:10001/udp`** in `containers/unifi-os-server/docker-compose.yml:35`.

---

## 5. Notable Divergences & Verified Corrections

- **Verdict split (`GO` vs `CONDITIONAL GO`)**: `gemini-4-hydrogen-xhigh` issued `GO` (`93/100`, `0H`/`1M`) focusing primarily on the strong Python core; the other 4 models (`sonnet-5-5`, `carbon-4`, `neon-4`, `helium`) issued `CONDITIONAL GO` (`84–90/100`) because the `curl.sh` / `powershell.ps1` snippet parity bugs (`U-01`) allow cross-origin API key / CSRF token leakage and plaintext HTTP transmission.
- **Test count mismatch in `gemini-4-hydrogen-xhigh` (`line 19`)**: Reported "`37` tests passed in `2.67s`" (and "all 6 test suites under `tests/`") — ground truth verified on disk and via `unittest` is **`65` tests across `8` test files** (`test_cli.py`: 4, `test_client.py`: 18, `test_container_lab.py`: 3, `test_extras.py`: 10, `test_mcp_server.py`: 9, `test_mock_lab_e2e.py`: 7, `test_openapi.py`: 6, `test_repo_structure.py`: 8).
- **Webhook format labeling**: First-party UniFi Access webhook signing formats remain **Unverified / Confirm in Tenant**; `knowledge/websockets-and-webhooks.md:72` should carry that explicit label matching `webhook.py:1-10`.

---

## 6. Unified Prioritized Remediation Backlog

### `P0` — Immediate Snippet & Policy Fixes
1. **Eliminate redirect credential leakage & enforce `https://` in snippets** (`scripts/snippets/curl.sh`, `scripts/snippets/powershell.ps1`): Drop `-L` via a single `_unifi_curl` wrapper (`--proto '=https' --proto-redir '=https' --max-redirs 0 --connect-timeout 10 --max-time 25 -fsS`), add `https://` validation on `UNIFI_CONSOLE_URL`/`UNIFI_ACCESS_URL`, wire `UNIFI_CA_BUNDLE` into `unifi_access_doors`, reject `%25` double-encoding in `_unifi_validate_subpath`, and add `-MaximumRedirection 0` + `Assert-UniFiHttpsUrl` across `powershell.ps1`.
2. **Fix plaintext `[string]$Password` & enable `PSScriptAnalyzer` + `pwsh` in CI** (`scripts/snippets/powershell.ps1:181`, `.github/workflows/ci.yml:77-98`): Switch `Invoke-UniFiLegacyGet` to `[PSCredential]` / `[SecureString]` (or internal env read) and run `Invoke-ScriptAnalyzer` under both Windows PS 5.1 and `pwsh`.

### `P1` — Core Security, Invariant & Protocol Hardening
3. **Fix `audit.py` partial/out-of-range WAN metrics** (`src/unifiui/audit.py:142-285`): Require complete core metrics (`avgLatency`, `packetLoss`, `uptime`) and validate domain bounds (`>= 0`, `<= 100`) before reporting `healthy`; cross-check offline hosts against device groups; add `--fail-on` exit code support in `unifi_audit.py`.
4. **Redact `UniFiConfig`/`UniFiMCPServer` `repr()` & console-returned secret keys** (`src/unifiui/config.py:113-129`, `src/unifiui/mcp_server.py:167-179`, `src/unifiui/cli.py`): Add `field(repr=False)` on the 4 secrets; add recursive response-key scrubbing (`x_passphrase`, `wpa_psk`, `radius_secret`, `x_password`, `private_key`, `cookie`, `x-csrf-token`); route all CLI JSON prints through `redact_secret`.
5. **Harden `webhook.py` replay & timestamp bounds** (`src/unifiui/webhook.py:24-37,73-145`): Cap `len(ts_raw) <= 12` (returning `valid=False` instead of `ValueError`/`OverflowError`), compare integer timestamps, add `replay_protected: bool` + `require_timestamp` / `allowed_modes`, cap `v1=` candidates, and catch `ValueError` for `--tolerance -1` in `cli.py`.
6. **Tighten `insecure=True` scope, separate `UNIFI_LOCAL_CA_BUNDLE`, and lock `.env` dir keys**: Restrict `insecure=True` to loopback/private/LAN hosts; separate local vs cloud CA bundles so system roots aren't dropped for `api.ui.com`; remove `UNIFI_KNOWLEDGE_DIR`/`UNIFI_OPENAPI_DIR` from `ALLOWED_DOTENV_KEYS`; warn or confirm when CWD `.env` supplies URLs alongside process-env credentials.
7. **Fix `protect_ws.py` RFC 6455 & idle keepalive gaps** (`src/unifiui/protect_ws.py:52-69,95-153,339-398`): Reject non-zero RSV bits (`0x70`) and masked server frames, add `_read_exact` for short reads, echo valid Close payloads only, preserve/reject non-empty `console_url` paths, wrap `max_events` Close `sendall` in `try/except OSError`, and add Ping keepalive / idle timeout when `duration_seconds=None`.
8. **Harden `container_lab.py` & `unifi_container_verify.py`**: Gate ambient `UNIFI_LOCAL_API_KEY` probing behind an explicit flag, catch `UniFiAPIError`, require `ssl.SSLCertVerificationError` cause before setting `default_tls_rejected = True`, and fail `"status"` / exit non-zero on adverse checks under `--strict`.

### `P2` — Operations, Bounds, Docs & CI Polish
9. **Bound MCP, pagination, client & OpenAPI edge cases**: Cap stdin line size, batch array count, and Markdown search file size in `mcp_server.py` (use `ensure_ascii=True` or reconfigure custom streams); reject CRLF/control chars and non-ASCII paths in `validate_https_url`/`validate_spec_url`/`validate_proxy_subpath`; validate `parsed.port` in `validate_spec_url`; catch `RecursionError` / cap `$ref` depth in `openapi.py`; fail on non-list `data` / non-string `nextToken` and add total request `deadline_seconds` in `client.py`.
10. **Container lab, mock server & SSH snippet polish**: Fix `mongosh` healthcheck exit code (`quit(ok ? 0 : 1)`), add `no-new-privileges:true` / internal DB network / `CHANGE_ME` check / `${UNIFI_BIND_ADDR:-127.0.0.1}:` prefixes on commented ports, review `clusterMonitor`, document dedicated-VM isolation for `unifi-os-server`, verify `10001:10002/udp` vs `10001:10001/udp`, add `nameConstraints` + per-connection HTTP TLS wrap in `mock_server.py`, and fix `ssh_diagnostics.sh` pipe exit masking + `awk` `gsub`.
11. **CI, docs & regression tests**: Add `persist-credentials: false`, `concurrency:`, `timeout-minutes: 15`, shell validator negative tests, webhook/audit edge tests, LF + `AKIA`/UniFi secret checks + `containers/README.md` link scanning in `test_repo_structure.py`, and fix `--insecure` -> `--insecure-local` + `--ca-bundle` doc drift (`knowledge/auth-and-security.md:26-27`, `skills/unifi-app-apis/SKILL.md:25`, `knowledge/parity-matrix.md:10`).
