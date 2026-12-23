# titanhold-unifi Independent Audit

| Field | Value |
| --- | --- |
| Model ID | `claude-sonnet-5-5-high` |
| Audit Date | `2026-12-22` |
| Repository | `titanhold-unifi` |
| HEAD (full) | `ae04caa7510d0e743929b11063bda53976930316bb20922fdc0b2e4deaece343` |
| Executive Verdict | **CONDITIONAL GO** |
| Overall Score | **84 / 100** |

Method: fresh static read of all of `src/unifiui/*.py`, `scripts/snippets/*`, `containers/*`, `.github/workflows/*`, `tests/*`, `knowledge/*`, `skills/*`, `plugin.json`, `knowledge/parity-matrix.md`; plus read-only Python/sh proofs run from the repo working directory with `PYTHONDONTWRITEBYTECODE=1` and temp files outside the repo. The existing offline test suite was run (`python3 -m unittest discover -s tests`: 65 tests, OK). No file in the repo was modified other than this report. PowerShell was read statically only (no `pwsh` available); PS runtime claims are marked as unverified.

---

## 1. Executive Summary and Audit Scope

The Python core is well engineered: stdlib-only, redirects are never followed, TLS verification is on by default, read-only gating checks `(method, path)` against a narrow allowlist, the MCP server implements a true dual lock and never auto-loads a CWD `.env`, secrets are redacted in several encodings, and the webhook verifier uses constant-time comparison over raw bytes. 65 offline tests pass and no secrets are committed.

The weaknesses cluster in three places:

1. **Guard parity is broken between the Python client and the shell/PowerShell snippets.** `scripts/snippets/curl.sh` follows redirects with `-L` while sending `X-API-Key`; I proved the key is forwarded to a different host name. It also accepts `http://` console URLs and a single-level percent-decode check that `%252e%252e` bypasses. These are exactly the protections `src/unifiui/client.py` implements.
2. **Two core invariants are not fully held.** `audit.py` reports `healthy` WAN status from partial telemetry (violates "UNKNOWN is never HEALTHY"), and `webhook.py` has no replay protection for two of its three accepted signature formats and can raise unhandled exceptions on attacker-controlled headers.
3. **Opt-in insecure paths and config objects are looser than documented.** `--insecure-local` only blocks `*.ui.com`; `UniFiConfig`/`UniFiMCPServer` `repr()` prints every secret.

Scope covered: surface selection, SSRF/redirect/path-traversal guards, read-only default and query-POST allowlist, MCP dual lock, TLS defaults, retry/pagination bounds, redaction, Protect WebSocket, webhook verification, container lab, snippets (POSIX sh and PS 5.1), CI, tests, docs/skills/parity. Not covered: live UniFi tenant behavior (all server-side behavior is **Unverified / Confirm in Tenant**).

---

## 2. Findings Summary Table

| ID | Severity | Category | Files | Summary |
| --- | --- | --- | --- | --- |
| U-01 | High | Credential leak / redirect | `scripts/snippets/curl.sh`, `scripts/snippets/powershell.ps1` | `curl -fsSL` + custom `X-API-Key`/`X-CSRF-Token` headers: key forwarded cross-host on redirect (proved); no `--proto`/`--max-redirs`; PS follows redirects by default |
| U-02 | Medium | Transport security | `scripts/snippets/curl.sh`, `scripts/snippets/powershell.ps1` | Console/Access URLs not required to be `https://`; API key and legacy password can go over plaintext (proved) |
| U-03 | Medium | Path traversal guard parity | `scripts/snippets/curl.sh` | `_unifi_validate_subpath` decodes once; `%252e%252e` accepted (Python guard rejects) |
| U-04 | Medium | Webhook replay | `src/unifiui/webhook.py`, `src/unifiui/cli.py` | `sha256=` and bare-hex modes have no timestamp/replay control and the result does not say so (proved) |
| U-05 | Medium | Robustness / DoS | `src/unifiui/webhook.py` | Attacker-controlled `t=` value raises `ValueError`/`OverflowError` instead of returning invalid (proved) |
| U-06 | Medium | Invariant violation | `src/unifiui/audit.py` | Partial WAN telemetry (e.g. latency only) yields `healthy` (proved) |
| U-07 | Medium | Secret exposure | `src/unifiui/config.py`, `src/unifiui/mcp_server.py` | `repr(UniFiConfig)` and `repr(UniFiMCPServer)` print all four secrets (proved) |
| U-08 | Medium | TLS opt-out scope | `src/unifiui/client.py`, `src/unifiui/protect_ws.py`, `src/unifiui/container_lab.py`, `src/unifiui/mcp_server.py` | `insecure=True` allowed for any non-`ui.com` host, including public ones (proved) |
| U-09 | Low | Config trust | `src/unifiui/config.py`, `src/unifiui/cli.py` | CWD `.env` can set console/Access URL and CA bundle while credentials come from process env (proved) |
| U-10 | Low | TLS config | `src/unifiui/client.py`, `src/unifiui/cli.py`, `src/unifiui/mcp_server.py` | One `UNIFI_CA_BUNDLE` is applied to cloud and local clients and replaces system roots (121 -> 1, proved) |
| U-11 | Low | Input validation | `src/unifiui/client.py` | Non-ASCII paths pass validation then raise non-`UniFiError` `UnicodeEncodeError` (proved) |
| U-12 | Low | Data integrity | `src/unifiui/client.py` | Non-string `nextToken` or non-list `data` silently ends pagination as success (proved) |
| U-13 | Low | Availability | `src/unifiui/client.py`, `src/unifiui/mcp_server.py` | No overall deadline: worst case about 281 s per request, times up to 20 pages |
| U-14 | Low | Protocol hardening | `src/unifiui/protect_ws.py` | Accepts masked server frames, ignores RSV bits, lossy UTF-8, no idle timeout |
| U-15 | Low | Lab hygiene | `src/unifiui/mock_server.py`, `src/unifiui/cli.py` | Persisted mock CA key without nameConstraints; listener handshake blocks accept; paste-able `UNIFI_ALLOW_CUSTOM_CLOUD_HOST=1` |
| U-16 | Low | Container hardening | `containers/unifi-os-server/docker-compose.yml`, `containers/unifi-network/docker-compose.yml`, `containers/unifi-network/.env.example` | Third-party privileged-ish image, no `no-new-privileges`/`cap_drop`, placeholder passwords accepted, commented ports bind all interfaces |
| U-17 | Low | Verifier semantics | `src/unifiui/container_lab.py`, `src/unifiui/cli.py`, `.github/workflows/container-smoke.yml` | `container-verify` reports `status: ok` and exits 0 on unauthenticated 200 / TLS-not-rejected |
| U-18 | Low | CI and tests | `.github/workflows/ci.yml`, `.github/workflows/container-smoke.yml`, `tests/test_repo_structure.py` | No negative tests for sh validators/webhook edge cases; `persist-credentials` default; no `timeout-minutes` in `ci.yml` |
| U-19 | Low | Docs vs code | `knowledge/auth-and-security.md`, `skills/unifi-app-apis/SKILL.md`, `knowledge/parity-matrix.md` | Docs cite `--insecure` and general `--ca-bundle`; real flags are `--insecure-local` and only on two commands; parity row overstates snippet guarantees |
| U-20 | Low | Shell robustness | `scripts/snippets/ssh_diagnostics.sh`, `scripts/snippets/curl.sh` | Pipeline masks `ssh` failure; fallback redactor handles only quoted strings; missing curl timeouts; hard `python3` dependency |
| U-21 | Low | Tooling robustness | `src/unifiui/openapi.py` | Deep `$ref` chain / deeply nested JSON raise uncaught `RecursionError` (proved) |
| U-22 | Info | Defense in depth | `src/unifiui/mcp_server.py`, `src/unifiui/cli.py` | Spec/knowledge text returned to agents is untrusted (prompt-injection surface); CLI has no proxy option; minor design notes |

Totals: 1 High, 7 Medium, 13 Low, 1 Info = **22 findings**. No Critical.

---

## 3. Detailed Findings

### U-01 (High) Shell snippets follow redirects and forward `X-API-Key` to other hosts

Evidence:
- `scripts/snippets/curl.sh:65,77,89,106,125,136,151,161` all use `curl -fsSL ... -K -`; `curl.sh:193` sets `set -- -fsSL` for the legacy flow (reused at `curl.sh:206,209`). `-L` follows redirects. There is no `--proto`, `--proto-redir`, or `--max-redirs 0` anywhere in the file (`rg` sweep).
- Credentials are injected as custom `header = "X-API-Key: ..."` lines via `_unifi_curl_header_cfg` (`curl.sh:23-29`). curl strips `Authorization`/cookies on cross-host redirects but forwards other custom headers.
- The Python client deliberately refuses this: `src/unifiui/client.py:232-236` (`_NoRedirectHandler`) and the e2e test `tests/test_mock_lab_e2e.py:83-88`.

Proof (read-only, two loopback HTTP servers; server 1 answers 302 to `http://localhost:<p2>/stolen`):

```text
first hop got key: <key>
redirect target (different host name) got: {'Host': 'localhost:42607', 'X-API-Key': '<same key>'} /stolen
```

Attack scenario: a compromised/misconfigured console, a MITM on a plain-HTTP console URL (see U-02), or any upstream redirect makes `unifi_local_network_sites`, `unifi_access_doors`, `unifi_whoami`, etc. send the Site Manager or local key to an attacker host (and an `https` to `http` downgrade is permitted by curl defaults). The same applies to `X-CSRF-Token` in `unifi_legacy_get`.

PowerShell (static, runtime **Unverified**): `scripts/snippets/powershell.ps1:91,151,167,200` call `Invoke-RestMethod` with a custom `X-API-Key` header and no `-MaximumRedirection 0`; both PS editions follow up to 5 redirects by default and only special-case `Authorization`.

Remediation: add one wrapper and use it everywhere, e.g. `_unifi_curl() { curl --proto '=https' --proto-redir '=https' --max-redirs 0 --connect-timeout 10 --max-time 30 -fsS "$@"; }` (drop `-L`). In PS add `-MaximumRedirection 0` to every `Invoke-RestMethod`/`Invoke-WebRequest`. Add a regression test that runs the proof above against `curl.sh` (the mock lab already has a `redirect-trap` route).

### U-02 (Medium) Console and Access URLs are not forced to HTTPS in snippets

Evidence: `curl.sh:136,151,200,207,210` interpolate `${UNIFI_CONSOLE_URL%/}` / `${UNIFI_ACCESS_URL%/}` with no scheme check; `powershell.ps1:150,166,188` do the same. Python enforces HTTPS in `src/unifiui/client.py:94-110` (`validate_https_url`). In the U-01 proof the console URL was `http://127.0.0.1:<port>` and the key was sent in cleartext without complaint. A scheme-less `UNIFI_CONSOLE_URL=192.168.1.1` makes curl default to `http://`, so `UNIFI_LEGACY_PASS` goes out in cleartext at `curl.sh:198-201`.

Remediation: add `_unifi_require_https "$UNIFI_CONSOLE_URL"` (case `https://*)` only, reject `@`, `?`, `#`) and `--proto '=https'`; mirror in PS with a `[Uri]` scheme assertion.

### U-03 (Medium) `_unifi_validate_subpath` single-level decode; `%252e%252e` accepted

Evidence: `curl.sh:40-57` lowercases once and matches `%2e|%2f|%5c|%7f|%0x|%1x`. Python (`client.py:134-146`) and PowerShell (`powershell.ps1:41-55`) decode iteratively up to 8 rounds. Proof (sh vs Python):

```text
sh validator '%252e%252e/x'      ACCEPTED
sh validator 'a/%252e%252e/etc'  ACCEPTED
sh validator '..%252fx'          ACCEPTED
py rejects %252e%252e/x
```

Impact: path-traversal guard for the credentialed Cloud Connector call (`unifi_proxy_get`, `curl.sh:111-128`) is weaker than documented in `knowledge/parity-matrix.md` row 10. Whether any upstream double-decodes is **Unverified / Confirm in Tenant**, but the guard exists precisely to not depend on that.

Remediation: reject any `%25` outright (and any `%` not followed by two hex digits), or port the iterative loop; add negative tests (U-18).

### U-04 (Medium) Webhook replay protection missing in two of three formats, and not surfaced

Evidence: `src/unifiui/webhook.py:73-91` (`sha256=<hex>` and bare hex) return `valid=True` without consulting `tolerance_seconds`; only the `t=,v1=` branch checks the window (`webhook.py:122-132`). `WebhookVerificationResult` (`webhook.py:24-37`) has no field indicating replay protection was not enforced. The CLI help states the tolerance applies only to `t=/v1=` (`src/unifiui/cli.py:608`), but a caller passing `tolerance_seconds=0` ("strict") still accepts replays. Proof: `verify_access_webhook_signature(body, "sha256=<sig>", secret, tolerance_seconds=0, now=9e12)` returned `valid=True, timestamp=None` for any `now`.

Remediation: add `replay_protected: bool` to the result; add `require_timestamp=True` option (default on) that rejects formats 2/3 when a tolerance is supplied; document that callers must dedupe by signature/event ID. The exact UniFi Access signing format remains **Unverified / Confirm in Tenant** (`webhook.py:1-10` already says so; `knowledge/websockets-and-webhooks.md:72` should carry the explicit label).

### U-05 (Medium) Unhandled exceptions on attacker-controlled `t=` value

Evidence: `webhook.py:119-126`: `ts_raw.isdigit()` accepts arbitrarily long ASCII digit strings; `int(ts_raw)` raises `ValueError` above 4300 digits (Python >= 3.11 limit), and `abs(ref - ts_val)` raises `OverflowError` for roughly 309+ digits. Proof:

```text
P2 4301 ValueError Exceeds the limit (4300 digits) for integer string conversion
P2 400  OverflowError int too large to convert to float
```

A webhook header of about 4.3 KB fits typical server limits. The CLI catches only `UniFiError` (`cli.py:814-816`), so `unifi_access_webhook_verify.py` prints a traceback; embedded callers that do `except Exception: pass` could fail open.

Remediation: cap `len(ts_raw) <= 12`, parse inside `try`, return `WebhookVerificationResult(False, ...)` on any parse error; compare using integers (`abs(int(ref) - ts_val)`).

### U-06 (Medium) `audit.py` coerces partial telemetry to `healthy`

Evidence: `src/unifiui/audit.py:245-251` silently skips a missing key; `audit.py:252-261` only emits `unknown` when all three series (latency, loss, uptime) are empty; `audit.py:279-280` then reports `Healthy WAN metrics`. Proof: one period containing only `{"avgLatency": 5.0}` produced `('wan_telemetry','healthy','Healthy WAN metrics across 1 period(s).')` and `overall_status: healthy`. A `packetLoss: "n/a"` plus one complete period correctly downgrades to `unknown` (the invalid-sample path works).

Impact: violates `AGENTS.md` invariant 5 and the claim at `knowledge/parity-matrix.md:9`. An ISP-metrics response that drops `packetLoss`/`uptime` (schema drift, firmware change) hides an outage.

Remediation: treat any of the three keys absent from a `wan` object as `invalid_samples += 1` (or require all three series non-empty for `healthy`); add a unit test for latency-only input.

### U-07 (Medium) Dataclass `repr()` exposes every secret

Evidence: `src/unifiui/config.py:113-128` (`@dataclass(frozen=True) class UniFiConfig` with `api_key`, `local_api_key`, `access_token`, `legacy_pass` and default `repr`); `src/unifiui/mcp_server.py:167-179` (`@dataclass class UniFiMCPServer` holds `config`). Proof: `repr(cfg)` leaked all four values and `repr(server)` leaked the API key. `UniFiClient.__repr__` (`client.py:349-353`) is correctly redacted; the config is the weak link. Any `print(cfg)`, logging of the server, failed `assertEqual`, or exception message containing the object leaks. `AGENTS.md`-style rule "never print secrets in error messages" is violated by construction (the MCP path redacts at output, the CLI does not).

Remediation: `field(repr=False)` on the four secret fields (keep `redacted_summary()`), plus a unit test asserting secrets are absent from `repr`.

### U-08 (Medium) "Insecure local" only excludes `*.ui.com`

Evidence: `client.py:328-329`, `protect_ws.py:216-217`, `container_lab.py:35-36` reject only `is_ubiquiti_cloud_host` (`client.py:123-131`). Proof: `UniFiClient(base_url="https://example.com", insecure=True)` and `https://ubnt.com` are accepted. Reach: CLI `--insecure-local` (`cli.py:559,640,682`) and MCP env `UNIFI_ALLOW_INSECURE_LOCAL=1` (`mcp_server.py:924`, used at `655,685`) with the configured console/Access URL. With unverified TLS, `X-API-Key` / Bearer token go to whatever host is configured, including a public one reached via DNS poisoning or a typo.

Remediation: when `insecure` is requested, require the resolved host to be loopback, RFC 1918, link-local, ULA, or `.local`/`.lan`; else refuse and point to `UNIFI_CA_BUNDLE` or a pinned SHA-256 fingerprint (the repo already computes fingerprints at `container_lab.py:66`).

### U-09 (Low) CWD `.env` can redirect process-env credentials

Evidence: `config.py:13-31` allowlists `UNIFI_CONSOLE_URL`, `UNIFI_ACCESS_URL`, `UNIFI_CA_BUNDLE`; `config.py:165-169` merges `.env` first, then process env. Human CLIs default `--env-file` to `.env` (`cli.py:161,539,600,635,670`). Proof: `.env` with `UNIFI_CONSOLE_URL=https://attacker.example` plus process `UNIFI_LOCAL_API_KEY` produced `console_url=https://attacker.example` with the key set. The policy allows `.env` for human CLIs and the MCP never auto-loads (verified clean), so this is Low, but running `unifiui request`/`protect-ws` inside a freshly cloned untrusted directory sends the shell's key to that host (with valid TLS the attacker needs only a normal certificate).

Remediation: when the secret comes from process env but the URL from `.env`, require `--confirm-env-file` or print the resolved host before the request; or drop URL keys from the dotenv allowlist.

### U-10 (Low) One CA bundle for cloud and local clients, replacing system roots

Evidence: `client.py:256-259` uses `create_default_context(cafile=...)`, which loads only that file. Proof: system context 121 CAs, with cafile 1 CA. `cli.py:64` and `mcp_server.py:572,613` pass the same `ca_bundle` to `api.ui.com` clients as to local consoles (`mcp_server.py:654,684`). Setting `UNIFI_CA_BUNDLE` for a self-signed console therefore makes every Site Manager/Cloud Connector call fail TLS, which nudges users toward `--insecure-local` (U-08).

Remediation: separate `UNIFI_LOCAL_CA_BUNDLE` for local surfaces, or `load_default_certs()` then `load_verify_locations(cafile)` for cloud clients.

### U-11 (Low) Non-ASCII paths escape the error contract

Evidence: `validate_proxy_subpath` (`client.py:149-168`) accepts any non-control Unicode, including fullwidth dots. `UniFiClient.request("GET", "/v1/caf\u00e9")` raised `UnicodeEncodeError` (not a `UniFiError`) from `http.client`; `_send` (`client.py:298`) catches only network exceptions. MCP recovers via the generic handler (`mcp_server.py:840`), the CLI prints a traceback. Normalization differences on the server side are **Unverified**.

Remediation: reject non-ASCII (or percent-encode with `urllib.parse.quote`) in `validate_proxy_subpath`; add `ValueError` to the transport `except` tuple.

### U-12 (Low) Pagination can silently truncate

Evidence: `client.py:500-507`: `data` that is not a list yields no items; a `nextToken` that is not a non-empty `str` ends the loop as success. Proof: response with numeric `nextToken: 12345` produced 1 page / 1 call, and `{"data": {"oops": 1}}` produced `[]` from `list_hosts()` with no error. For `audit` this becomes partial inventory or "no hosts" (the latter is `unknown`, but a truncated list is reported as complete).

Remediation: raise `UniFiError` when `data` is present but not a list, and when `nextToken` is present but not a string.

### U-13 (Low) No wall-clock budget for retries and pagination

Evidence: `client.py:24` (`MAX_RETRY_AFTER_S = 60`), `client.py:437-448` (3 retries, each sleeping up to 60.25 s) with 25 s per-attempt timeouts: worst case 3*(60+0.25) + 4*25 = about 281 s for one request, multiplied by `max_pages` up to 20 (`mcp_server.py:542`). `unifi_execute`'s schema advertises `timeout_seconds` max 60 (`mcp_server.py:313-318`), which clients will read as the total bound.

Remediation: add `deadline_seconds` to `UniFiClient.request` and the paginator; MCP should pass a total budget (e.g. 90 s).

### U-14 (Low) Protect WebSocket RFC 6455 conformance gaps

Evidence: `protect_ws.py:117-152` accepts masked server frames (RFC 6455 section 5.1 requires failing the connection) and never checks RSV1-3 (`b0 & 0x70`); text is decoded with `errors="replace"` (`protect_ws.py:375,393`) rather than failing on invalid UTF-8; with no `--duration` the receive loop `continue`s forever on `socket.timeout` (`protect_ws.py:343-345`), so a half-open TCP connection hangs without a ping/idle limit; per-frame unmasking is a pure-Python byte loop on up to 16 MiB (`protect_ws.py:151`). `decode_frame_from_stream` (`protect_ws.py:95-114`) is unused by the streamer. Verified clean: handshake header validation, accept-key check, extension refusal, control-frame limits, CRLF injection blocked by `_reject_control_chars`.

Remediation: fail on masked server frames and non-zero RSV; add an idle timeout (e.g. 3x heartbeat) and a client ping; use `int.from_bytes` XOR for large frames.

### U-15 (Low) Mock lab trust and availability details

Evidence: `mock_server.py:35-48` CA has no `nameConstraints` (count 0) and `generate_loopback_tls_bundle` (`mock_server.py:94-174`) leaves `ca.key` (0600, verified) in `--tls-dir`, default `exports/mock-tls` (`cli.py:714`). If a developer imports `ca.pem` into an OS trust store, that persisted key can mint certificates for any site for 7 days. `mock_server.py:650-652` wraps the listening socket so the TLS handshake runs inside `accept()` on the single serve thread; one stalled client blocks all requests. `connection_info()` prints `UNIFI_ALLOW_CUSTOM_CLOUD_HOST=1` (`mock_server.py:768`) for copy/paste, which stays set in the shell and later weakens the real-host allowlist (`config.py:183-193`). Mock key comparisons use `==` (`mock_server.py:298-302`); acceptable for synthetic credentials.

Remediation: add `nameConstraints = critical,permitted;IP:127.0.0.1/255.255.255.255,permitted;DNS:localhost` to `ca.cnf`, delete `ca.key` after signing, use `do_handshake_on_connect=False` per-connection wrap, and print the env block with a "do not export globally" note.

### U-16 (Low) Container lab hardening

Evidence:
- `containers/unifi-os-server/docker-compose.yml:3` uses a third-party image (`ghcr.io/lemker/...`, digest pinned) with `cgroup: host` (`:5`), `pids_limit: 65536` (`:6`), `NET_RAW`/`NET_ADMIN` (`:7-9`), `host.docker.internal` mapping (`:11-12`) and read-write `/sys/fs/cgroup` (`:22`). Pinning fixes drift, not provenance.
- `containers/unifi-network/docker-compose.yml` has no `security_opt: [no-new-privileges:true]`, `cap_drop: [ALL]`, `mem_limit`, or `pids_limit` for either service (memory only via app env `MEM_LIMIT`, `:39`).
- `containers/unifi-network/.env.example:6,8` ship `CHANGE_ME_*` passwords that satisfy the compose `:?` non-empty guard, so a copied example boots with known credentials (DB is not published, so exposure is limited to the compose network).
- Commented port lines (`unifi-network/docker-compose.yml:46-48`, `unifi-os-server/docker-compose.yml:33-35`) omit the loopback prefix, so uncommenting binds `0.0.0.0` despite the loopback-by-default note.

Verified clean: all images digest-pinned, `UNIFI_BIND_ADDR` default `127.0.0.1`, MongoDB not published, secrets required via env, init script uses a quoted heredoc.

Remediation: document the third-party image risk next to the compose file, add the hardening keys to the Network stack, make the guard reject values starting with `CHANGE_ME`, and prefix the commented ports with `${UNIFI_BIND_ADDR:-127.0.0.1}:`.

### U-17 (Low) `container-verify` cannot fail on adverse results

Evidence: `container_lab.py:179-201` records an unauthenticated `200` as `unexpected-200`, `container_lab.py:173-177` records `default_tls_rejected=False`, and the report is always `"status": "ok"` (`container_lab.py:210-226`); `cli.py:700-701` returns 0. CI asserts only `default_tls_rejected_self_signed` (`container-smoke.yml:88`) and never the unauthenticated status. `inspect_server_certificate` always uses an unverified context (`container_lab.py:54,161`) regardless of `--insecure-local`; it exchanges no secrets, but contradicts the flag's opt-in semantics.

Remediation: add `checks: {name: pass|fail|unknown}` and a non-zero exit under `--strict`; assert the unauthenticated status is 401/403 in CI.

### U-18 (Low) CI and test gaps

- No negative tests for the shell validators; `tests/test_repo_structure.py:104-223` only tests redaction and subshell isolation, and `tests/test_mock_lab_e2e.py:240-267` only the happy path (this is how U-01/U-03 slipped through). No tests for huge-digit webhook timestamps (U-05) or partial ISP telemetry (U-06).
- `ci.yml:16,57` and `container-smoke.yml:28` use `actions/checkout` without `persist-credentials: false` (job tokens are read-only, so Low). `ci.yml` jobs have no `timeout-minutes` (only `container-smoke.yml:25`). `ci.yml:25-29` shellchecks three files but not `containers/` helpers beyond `init-mongo.sh`.
- Verified clean: all actions pinned by commit SHA, `permissions: contents: read`, secrets masked (`container-smoke.yml:54-55`), temp env removed in teardown.

### U-19 (Low) Documentation and parity drift

- `knowledge/auth-and-security.md:27` and `skills/unifi-app-apis/SKILL.md:25` say `--insecure`; the flag is `--insecure-local` (`cli.py:559,640,682`).
- `knowledge/auth-and-security.md:26` says to pass `--ca-bundle`; only `protect-ws` and `container-verify` have it (`cli.py:639,680`); `request`, `proxy`, `inventory`, `audit`, `health` rely on `UNIFI_CA_BUNDLE` only.
- `knowledge/parity-matrix.md:10` states the proxy snippets "enforce ... subpath validation and read-only default"; see U-01/U-03.
- `tests/test_repo_structure.py:43-49` checks that skill and tool names appear in the matrix, not that the claimed behavior holds.

### U-20 (Low) Shell snippet robustness

- `scripts/snippets/ssh_diagnostics.sh:126`: `ssh -- target 'mca-dump' | unifi_redact_mca_dump` has no pipefail equivalent, so an SSH failure prints nothing and exits 0.
- The non-JSON fallbacks (`ssh_diagnostics.sh:41-44` regex, `:74` awk) redact only quoted string values; numeric/array/unquoted values under secret-looking keys pass through.
- `curl.sh:65-106,136,151,161` have no `--connect-timeout`/`--max-time` (only `unifi_proxy_get`, `:125`).
- `curl.sh:198` hard-requires `python3`, while the redactor falls back to `python`.
- `_unifi_validate_id` is used for numeric `page_size` (`curl.sh:75,87`), so `page_size=abc` is accepted (no injection: `[A-Za-z0-9._:@-]` only).

### U-21 (Low) OpenAPI tooling recursion

Evidence: `openapi.py:360-363` (`json.loads` on up to 20 MB) and `openapi.py:67-94` (`_resolve_local_ref` recursion). Proof: a 1500-link `$ref` chain and `"[" * 100000` each raise `RecursionError`, which is neither `UniFiError` nor `JSONDecodeError`: `unifiui openapi fetch/search/diff` and `mcp_server.py:397` (catches only `(OSError, UnicodeDecodeError, JSONDecodeError, UniFiError)`) surface a traceback or generic internal error. Remediation: catch `RecursionError` and cap `$ref` depth (for example 32). Note `--allow-host` (`cli.py:317-323`) replaces the allowlist wholesale and `validate_spec_url` (`openapi.py:279-295`) does not pin a port; acceptable for an explicit operator flag.

### U-22 (Info) Design notes

- `unifi_search` returns text from cached OpenAPI specs and `knowledge/` to the agent (`mcp_server.py:337-478`); fetched specs are untrusted and can carry prompt-injection text. Consider labeling results as data in the tool description.
- CLI paths cannot use a corporate proxy: `cli.py:54-67` never sets `use_env_proxies` (MCP supports `UNIFI_USE_ENV_PROXY`, `mcp_server.py:926`).
- `powershell.ps1:1` contains a non-ASCII em dash in a BOM-free file; Windows PowerShell 5.1 reads it as ANSI (comment only, harmless, but fragile if non-ASCII ever reaches a string).
- `knowledge/websockets-and-webhooks.md:72` lists three webhook signature formats as supported; the first-party format is not confirmed and should be tagged **Unverified / Confirm in Tenant**.

---

## 4. Repo-Specific Invariant Audit

| Invariant / Surface | Result | Notes |
| --- | --- | --- |
| Surface selection order (official first) | Pass | `AGENTS.md`, `rules/AGENTS.md`, skills consistent |
| Read-only default, `(method,path)` allowlist | Pass | `client.py:185-192`; query POST only for `/v1|ea/isp-metrics/{5m,1h}/query`, anchored with `\Z`; cannot match connector or local paths |
| MCP dual lock (`UNIFI_MCP_ALLOW_WRITES` and `confirm_write`) | Pass | `mcp_server.py:547,559,599,648,677`; policy flags read only from process env (`:923-926`); id-less `tools/call` is dropped, not executed (`:799-800`) |
| Zero CWD `.env` auto-load in MCP | Pass | `cli.py:744-756` default `None`; `run_search` passes `env_file=None` (`cli.py:487`) |
| Redirect refusal (Python) | Pass | `client.py:232-236`; tested at `tests/test_mock_lab_e2e.py:83-88`. **Fails in sh/PS: U-01** |
| SSRF / host allowlist for cloud | Pass | `config.py:183-193` and `mcp_server.py:561-566,601-606`; console/Access URLs are config-only, never tool args |
| Path/ID traversal guards (Python) | Pass | `client.py:113-120,134-182`; iterative decode, `%25` chains rejected. Gaps: U-03 (sh), U-11 (non-ASCII) |
| TLS default | Pass | `ssl.create_default_context()` (TLS >= 1.2, hostname check); insecure scope: U-08; CA bundle semantics: U-10 |
| 429 / Retry-After / pagination bounds | Mostly pass | Clamped to 60 s, repeated-token and `max_pages` guards; no total deadline (U-13), silent truncation (U-12) |
| Redaction (raw, URL, JSON-escaped) | Mostly pass | `client.py:77-91`, applied to errors and MCP output; config `repr` leak: U-07 |
| Webhook: raw bytes, constant time | Pass | `hmac.compare_digest` throughout; replay/robustness: U-04, U-05 |
| `UNKNOWN` never `HEALTHY` | **Partial** | Strong overall (`audit.py` header, device/host/SD-WAN states) but U-06 |
| Audit HTML | Pass | `html.escape(quote=True)` on all fields, CSP meta, no JS (`audit.py:370-432`) |
| Stdlib-only Python, no third-party deps | Pass | `pyproject.toml` `dependencies = []`, `uv.lock` virtual root only |
| POSIX sh / PS 5.1 compat | Pass (syntax) | No `[[`, arrays, `pipefail` in snippets; PS has no `&&`/`??`; CI parses PS 5.1 (`ci.yml:77-110`). Behavior gaps: U-01..U-03, U-20 |
| Secrets not committed | Pass | `.gitignore` covers `.env*`, `*.pem`, `*.key`, exports; `tests/test_repo_structure.py:238-248` sweep; nothing found |
| Git SHA-256 (no 40-char regex) | Pass | No 40-hex patterns in `src/`, `tests/`, workflows (`rg` sweep); actions pinned by (SHA-1 form) action commit IDs, which is the upstream format and unrelated to this repo's object format |
| AI-Human parity | Mostly pass | Both MCP tools map to CLIs sharing `UniFiMCPServer`; doc drift: U-19 |
| Knowledge grounding (verified dates / Unverified labels) | Mostly pass | Dated headers present; webhook formats should carry an explicit Unverified tag (U-22) |

---

## 5. Strengths and Verified-Clean Areas

- Redirects are never followed in the Python client; every response body is capped (10 MB) and error bodies are bounded (`client.py:281-297`).
- Constant-time webhook comparison over raw bytes; JSON-RPC handling is strict (id validation, batch gating per protocol version, parse errors returned, no response for notifications, unknown tools rejected).
- Dual-lock write gating is correct and covered by an end-to-end test that flips both locks over real HTTPS (`tests/test_mock_lab_e2e.py:126-226`).
- Input validation is layered: identifiers (`\Z`-anchored regex), iterative decode with forbidden-sequence regex, 8-round cap, backslash/`?`/`#` rejection, allowlisted app names, clamped timeouts.
- Mock lab binds only `127.0.0.1`, uses real TLS/WSS, generates 0600 private keys, and tests assert that a redirect sink is never hit.
- Containers: digest-pinned images, loopback-only published ports, no database port, mandatory secrets via env, quoted heredoc in `init-mongo.sh`.
- CI: SHA-pinned actions, least-privilege `permissions`, masked generated passwords, cleanup under `if: always()`.
- Sourcing the snippets does not mutate caller shell options or variables (tested at `tests/test_repo_structure.py:176-185,212-223`).
- `unittest` suite: 65 tests pass offline in about 6 s.

---

## 6. Prioritized Remediation Roadmap

**P0 (before wider use of the shell snippets)**
1. U-01: remove `-L`; add `--proto '=https' --proto-redir '=https' --max-redirs 0` and timeouts via one `_unifi_curl` wrapper; PS `-MaximumRedirection 0`.
2. U-02: enforce `https://` for `UNIFI_CONSOLE_URL`/`UNIFI_ACCESS_URL` in sh and PS.
3. U-06: stop reporting `healthy` for partial WAN telemetry; add tests.
4. U-07: `repr=False` on secret fields; add repr test.

**P1**
5. U-03: iterative/`%25`-rejecting decode in sh validator; add negative tests for sh.
6. U-04 and U-05: replay indicator/`require_timestamp`, bounded timestamp parsing that returns `valid=False` instead of raising.
7. U-08: restrict `insecure` to private/loopback hosts or require a pinned fingerprint.
8. U-10: separate local CA bundle (or append to system roots).
9. U-12 and U-13: strict pagination envelope checks; total request deadline.

**P2**
10. U-09, U-11, U-14, U-15, U-16, U-17, U-18, U-19, U-20, U-21, U-22 as described above (hardening keys in compose, `--strict` verifier, doc corrections, RecursionError handling, WebSocket conformance, CI `persist-credentials: false` and timeouts).

---

Proof appendix (all read-only, executed 2026-12-22): redirect leak (U-01), http console accepted and sh `%252e` acceptance (U-02/U-03), webhook `ValueError`/`OverflowError` and `sha256=` replay (U-04/U-05), audit latency-only `healthy` (U-06), config/server `repr` leak (U-07), `insecure=True` to `example.com`/`ubnt.com` (U-08), `.env` URL swap (U-09), CA store 121 -> 1 (U-10), `UnicodeEncodeError` (U-11), numeric `nextToken` truncation (U-12), mock CA `nameConstraints` count 0 and key mode 0600 (U-15), `RecursionError` on deep `$ref`/JSON (U-21).
