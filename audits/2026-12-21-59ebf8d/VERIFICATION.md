# Independent Read-Only Verification of Audit `2026-12-21-59ebf8d`

- **Verification Date:** `2026-12-21`
- **Repository HEAD Checked:** `main` @ `81fa9bf` (audit itself targeted `59ebf8d6bd70fd65aac9622623c3f7e948e74beb96aff2bfe609b41039c40cae`)
- **Mode:** Strictly read-only verification against source files on disk, CPython 3.14 stdlib source (`urllib.request.HTTPRedirectHandler.redirect_request`), Windows PowerShell 5.1 runtime checks, and GitHub Actions run records.
- **Companion Machine-Readable File:** [verification.json](./verification.json)
- **Original Audit Preserved Unmodified:** [REPORT.md](./REPORT.md) · [findings.json](./findings.json)

---

## 1. Summary Verdict

- **23 / 23 findings confirmed** — **zero false positives**.
- **1 stale entry in `REPORT.md` Section 6** (remote GitHub Actions SHA-256 execution *was* already verified green).
- **4 precision nuances** identified (including one gap in `REPORT.md`'s own proposed `C-02` fix snippet).
- **4 additional bugs** found during verification that were not listed in `REPORT.md`.

---

## 2. Finding-by-Finding Verification

| ID | Audit Severity | Verdict | Independent Verification Evidence & Nuances |
| --- | --- | --- | --- |
| `C-01` | Critical | **Confirmed** | [src/unifiui/config.py:11-41](../../src/unifiui/config.py#L11-L41), [src/unifiui/mcp_server.py:770-788](../../src/unifiui/mcp_server.py#L770-L788), [src/unifiui/cli.py:606](../../src/unifiui/cli.py#L606). `load_dotenv` exports arbitrary keys into `os.environ` (`HTTPS_PROXY`, `SSL_CERT_FILE`, `UNIFI_MCP_ALLOW_WRITES`, `UNIFI_API_BASE_URL`), and MCP defaults `--env-file` to CWD `.env`. *(Nuance: exploitation requires running from an untrusted directory containing `.env` while target vars are unset in parent `os.environ` — still Critical for an MCP server.)* |
| `C-02` | Critical | **Confirmed** *(fix snippet nuance)* | Inspected CPython 3.14 `urllib.request.HTTPRedirectHandler.redirect_request`: strips only `content-length` and `content-type`, preserving `X-API-Key` and `Authorization` across hosts and `https → http` downgrades; `GET`/`HEAD` redirect on `301/302/303/307/308`, `POST` rewrites to `GET` on `301/302/303`. [src/unifiui/openapi.py:204](../../src/unifiui/openapi.py#L204) checks host/scheme only before the first hop. *(Fix nuance: `REPORT.md:57-64`'s `build_opener(HTTPSHandler(...), _NoRedirectHandler())` still inherits default `ProxyHandler()`, leaving `C-01`'s `HTTPS_PROXY` env vector open unless `ProxyHandler` is also controlled or `.env` loading is fixed first.)* |
| `H-01` | High | **Confirmed** | [src/unifiui/client.py:104-115](../../src/unifiui/client.py#L104-L115), [src/unifiui/mcp_server.py:81-97](../../src/unifiui/mcp_server.py#L81-L97), [src/unifiui/client.py:291](../../src/unifiui/client.py#L291). Raw `/` split misses `%2e%2e`, `%2f`, `%5c`, and `0x7f`; `UniFiClient.request()` performs no path validation; `access_local` (`mcp_server.py:592-595`) double-prefixes `"api/v1/developer"` lacking a trailing slash. |
| `H-02` | High | **Confirmed** | Independently reproduced: `UniFiClient(api_key='k', base_url='https://api.ui.com.', insecure=True, ...)` accepted the trailing dot and stored `https://api.ui.com.`. Same check in [src/unifiui/protect_ws.py:140-142](../../src/unifiui/protect_ws.py#L140-L142). Bare `ui.com` also bypasses both. |
| `H-03` | High | **Confirmed** | [src/unifiui/webhook.py:56-89](../../src/unifiui/webhook.py#L56-L89). Formats 1 and 2 pass unvalidated `str` to `hmac.compare_digest` (`TypeError` on non-ASCII), `isdigit()` accepts `²` and `١٢٣` (`ValueError`/`UnicodeEncodeError`), `if tolerance_seconds > 0:` disables replay window at `0`/negative, duplicate `t=`/`v1=` overwrites dict entries. |
| `H-04` | High | **Confirmed** *(plus bonus `TypeError`)* | [src/unifiui/audit.py:77,142,199-254,267-285](../../src/unifiui/audit.py#L142). Falsy `0 or ...` drops `status: 0`, `NaN` fails all threshold comparisons (`healthy`), `bool` passes `isinstance(..., (int, float))` (also in `cli.py:111-116`), non-list `"data"` dict emits zero findings (`healthy 100%`). See `V-01` below for `{"data": None}` crash. |
| `H-05` | High | **Confirmed** | [src/unifiui/mcp_server.py:339,380,611-630,759,765](../../src/unifiui/mcp_server.py#L759-L765), [src/unifiui/client.py:167,181](../../src/unifiui/client.py#L167-L181). `ensure_ascii=False` fails on stock Windows `cp1252` (`\u2194` in `knowledge/parity-matrix.md`); `FileNotFoundError`, `SSLError`, `TimeoutError`, `HTTPException`, and `UnicodeDecodeError` escape uncaught. |
| `H-06` | High | **Confirmed** | [src/unifiui/protect_ws.py:30-42,68-96,155-245](../../src/unifiui/protect_ws.py#L155-L245). Raw f-string handshake permits CRLF injection; `" 101 " not in status_line` falsely accepts `"HTTP/1.1 400 Error 101"` and rejects empty reason phrases; omits `Upgrade`/`Connection` checks; `_read_exact` drops partial frame bytes on `socket.timeout`; fragmented binary `0x2`+`0x0` leaks `0x0` as UTF-8 text; control frames lack `fin`/`<= 125` validation; Close is not echoed. |
| `H-07` | High | **Confirmed** *(plus bonus globals)* | [scripts/snippets/ssh_diagnostics.sh:7,12,29,36-37](../../scripts/snippets/ssh_diagnostics.sh#L36-L37) (GNU-only `sed -E '.../gi'`, misses compound UniFi keys like `x_password`/`x_iapp_key`/`wpa_psk`/`radius_secret`, `\"` tail leak, missing `ssh --`); [scripts/snippets/curl.sh:6,13-127](../../scripts/snippets/curl.sh#L106-L127) (top-level `set -eu` in sourced library, secrets in `argv`/`ps`, global `trap` leaking `/tmp` cookies and clobbering caller trap, multi-line `awk` CSRF output). See `V-04` below. |
| `M-01` | Medium | **Confirmed** | `skills/unifi-site-manager/SKILL.md:17-24` and `skills/unifi-cloud-connector/SKILL.md:24-27` use `../../scripts/...`; `mcp_config.example.json:9` uses relative `scripts/unifi_mcp_server.py`. |
| `M-02` | Medium | **Confirmed** | [src/unifiui/openapi.py:53-66,90-92,137-150](../../src/unifiui/openapi.py#L90-L92). Whitespace-only `summary`/`description` triggers `IndexError`; `$ref` params skipped; dedupes by `name` alone instead of `(name, in)`; diff omits `requestBody`/`responses`/`required`. |
| `M-03` | Medium | **Confirmed** | [src/unifiui/client.py:128-146,191-194,320-333](../../src/unifiui/client.py#L128-L146), [src/unifiui/openapi.py:208-209](../../src/unifiui/openapi.py#L208-L209). `nan`/`inf` clamp to `60.0`; naive HTTP-date assumes local timezone; `Retry-After: 0` has no floor/jitter; `429` retries even non-idempotent writes; `HTTPError` never closed. |
| `M-04` | Medium | **Confirmed** | [src/unifiui/client.py:267-278,417-434](../../src/unifiui/client.py#L267-L278). No `doseq=True`, `bool` formats as `True`/`False`, `host_ids` comma-joined (char-iterated if bare `str`), double `?` if `path` already has `?`. |
| `M-05` | Medium | **Confirmed** | Independently verified in Windows PowerShell 5.1: `SecurityProtocol` dropped from `SystemDefault` → `Tls12` after dot-sourcing [scripts/snippets/powershell.ps1:6](../../scripts/snippets/powershell.ps1#L6); `'floor..plan.png'` falsely rejected (`True`), `'%2e%2e/legacy'` allowed (`True`); `$ConsoleId`/`$Site` unvalidated; `[string]$csrf` joins multi-headers with spaces. |
| `M-06` | Medium | **Confirmed** | [pyproject.toml:9-13](../../pyproject.toml#L9-L13). `[project.scripts]` contradicts `[tool.uv] package = false`. |
| `M-07` | Medium | **Confirmed** | [src/unifiui/mcp_server.py:69-75,108-120,680-705](../../src/unifiui/mcp_server.py#L108-L120). Re-serializing `preview` balloons output to `116,331` chars vs `60,000` limit; `_clamp_float(nan)` → `60.0`; `method.startswith("notifications/")` drops requests carrying an `id`; missing `jsonrpc == "2.0"` and `id`-type validation. |
| `M-08` | Medium | **Confirmed** *(nuance)* | [src/unifiui/cli.py:26-27,60,475,537-538,542-565](../../src/unifiui/cli.py#L537-L538). All 4 items confirmed. *(Nuance: `_run_execute` already redacts error strings at `mcp_server.py:623,629`, so `run_request`'s missing `redact_secret` specifically affects secrets echoed inside **`2xx` response `data`**, whereas MCP `call_tool` runs `_serialize_bounded` at `mcp_server.py:674`.)* |
| `L-01` | Low | **Confirmed** | [src/unifiui/config.py:23,35-37,98-100](../../src/unifiui/config.py#L23-L37). `utf-8` (not `utf-8-sig`) drops BOM-prefixed first key; inline `#` comments kept; invalid `UNIFI_API_CHANNEL` silently coerces to `"v1"`. |
| `L-02` | Low | **Confirmed** *(plus negative bounds)* | [src/unifiui/protect_ws.py:111,121,167,173,243](../../src/unifiui/protect_ws.py#L167-L173). Socket timeout never clamped to `deadline`; `duration_seconds=0` treated as `None`; `max_events=0` yields 1 event. See `V-03` below. |
| `L-03` | Low | **Confirmed** *(nuance)* | [src/unifiui/client.py:23-24,72-78,354-360](../../src/unifiui/client.py#L72-L78). Longest-first sorting missing, URL/JSON-escaped forms missed, `code`/`trace_id` unredacted, `$` vs `\Z`. *(Nuance: `validate_proxy_subpath` already rejects `ord(ch) < 32` including `\n`, so trailing `\n` only affects direct calls to `is_read_only_request` / `validate_identifier`.)* |
| `L-04` | Low | **Confirmed** | [src/unifiui/audit.py:14-24,367](../../src/unifiui/audit.py#L14-L24). Unanchored `_SEMVER_RE.search` matches secondary versions (e.g., kernel `6.6.20`) and misses 2-part `"5.1"`; CSP omits `base-uri 'none'; form-action 'none';`. |
| `L-05` | Low | **Confirmed** | [.github/workflows/ci.yml:16-63](../../.github/workflows/ci.yml#L16-L63). Mutable tags instead of full commit SHAs; lacks `shellcheck`, PS runtime tests, `cp1252` stdio test, `compileall`, and entrypoint checks. |
| `N-01` | Nit | **Confirmed** | Verified `WS /v1/subscribe/events` at `skills/unifi-app-apis/SKILL.md:16` and `knowledge/cloud-connector.md:48`; `InnerSpace` missing in `plugin.json:6` and `SKILL.md:3-6`; `UNIFI_LEGACY_*` unused in Python; `mcp_server.py:506` silently ignores `paginate=True` off `site_manager`/`GET`; no `LICENSE` file. |

---

## 3. Stale Note in Original Audit (`REPORT.md:330`)

- `REPORT.md` Section 6 lists remote GitHub Actions SHA-256 execution as **Unverified**.
- **Correction:** Commit `59ebf8d6bd70fd65aac9622623c3f7e948e74beb96aff2bfe609b41039c40cae` already executed and **passed** on GitHub Actions run [50899172627](https://github.com/adpaolucci/unifiuiapiai/actions/runs/50899172627) (`test-unix` in `11s`, `test-windows-ps51` in `31s`).

---

## 4. Additional Bugs Found During Verification (`V-01`–`V-04`)

| ID | Suggested Severity | Location | Finding & Reproduction |
| --- | --- | --- | --- |
| `V-01` | Medium | [src/unifiui/audit.py:200-213,268-281](../../src/unifiui/audit.py#L213) | **`TypeError` crash on `{"data": None}` envelopes:** `isp_metrics={"data": None}` or `sdwan_configs={"data": None}` returns `None` from `.get("data", [])`, emits an `unknown` finding, then crashes at `for idx, entry in enumerate(entries, start=1):` / `for cfg in cfgs:` with `TypeError: 'NoneType' object is not iterable`. Independently reproduced; fixed cleanly by the `H-04` `isinstance(..., list)` guard. |
| `V-02` | Low | [src/unifiui/cli.py:395-398](../../src/unifiui/cli.py#L395-L398) | **`run_audit --offline-fixture` non-dict crash:** Unconditionally calls `raw.get("isp_metrics")` / `raw.get("sdwan_configs")`; passing a JSON array or primitive fixture throws `AttributeError`. |
| `V-03` | Low | [src/unifiui/protect_ws.py:111,121,167,196,243](../../src/unifiui/protect_ws.py#L196) | **Negative bounds & duplicate accept header:** `max_events=-1` yields 1 event, negative `duration_seconds` performs the full TLS/WebSocket handshake before returning, and duplicate `Sec-WebSocket-Accept` response headers silently overwrite (`headers[k] = v`) instead of failing handshake validation. |
| `V-04` | Low | [scripts/snippets/curl.sh:106-127](../../scripts/snippets/curl.sh#L106-L127) | **Global variable pollution when sourced:** Beyond clobbering the caller's `EXIT` trap (`H-07`), `unifi_legacy_get` assigns un-scoped globals (`cookie_jar`, `hdr_file`, `csrf`, `login_body`, `ca_flag`). Wrapping the function body in a subshell `( ... )` fixes both `trap` and variable scope. |

*(Also noted: `ord(ch) < 32` in `client.py:109` and `mcp_server.py:88` permits ASCII DEL `0x7f`, which `REPORT.md` already included in `H-01`'s fix text.)*

---

## 5. Remediation Grouping Recommendation

Follow `REPORT.md`'s Top 5 fix order, folding in the extra items above:

1. `C-01` + `L-01` (stop arbitrary CWD `.env` injection into `os.environ`, allowlist `UNIFI_API_BASE_URL`, read `.env` with `utf-8-sig`).
2. `C-02` + `M-03` (block/re-validate redirects, handle `ProxyHandler` explicitly alongside `C-01`, fix `Retry-After` & close `HTTPError`).
3. `H-01` + `H-02` + `H-03` (reject percent-encoded traversal + `0x7f`, strip trailing `.` and block apex `ui.com` for `insecure=True`, harden webhook ASCII-hex/ASCII-digit/multi-`v1=`/replay checks).
4. `H-05` + `H-04` + `V-01` + `M-07` (UTF-8 stdio reconfiguration, catch non-`UniFiError` exceptions, fix `audit.py` `NaN`/`bool`/`0`/`None`/non-list handling, fix `_serialize_bounded` and JSON-RPC 2.0 validation).
5. `H-06` + `V-03` + `H-07` + `V-04` + `M-01` + `M-02` + `M-04`–`M-06` + `M-08` + `V-02` + `L-02`–`L-05` + `N-01` (plus adding loopback HTTP/TLS/WS, `cp1252`, `shellcheck`, and PS 5.1 runtime tests).
