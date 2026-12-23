# titanhold-unifi

> [!WARNING]
> **Status: Alpha — Active Development, Not Ready for Public Use.** `titanhold-unifi` is in an early Alpha stage and under active development; APIs, scripts, schemas, and interfaces may change without notice and it is not yet ready for production or public use. Beta builds are planned for Q1 2027.

A dual-use standalone repository **and** Antigravity plugin containing skills, reusable Python (`uv`) scripts, cross-platform shell snippets, and curated knowledge for everything related to **`unifi.ui.com`** and the UniFi API/console ecosystem.

Part of the TitanHold.ca infrastructure toolkit family.

> **API Verification Note:** Official endpoint summaries were checked against Ubiquiti documentation (`developer.ui.com`) on `2026-12-21`. Early Access (`/ea`) and firmware-specific local routes are flagged inline and may change.

## What's Inside

```text
titanhold-unifi/
├── plugin.json                # Antigravity plugin manifest (installable as a bundle)
├── assets/logo.svg            # Square plugin icon (transparent background)
├── .github/workflows/ci.yml   # Ubuntu + Windows PowerShell 5.1 CI (SHA-256 compatible)
├── AGENTS.md                  # Workspace agent instructions & safety guardrails
├── rules/AGENTS.md            # Plugin-scoped always-on rules
├── .agents/skills.json        # Auto-exposes skills/ when opened as a workspace
├── skills/                    # Progressive-disclosure Antigravity skills
│   ├── unifi-site-manager/    # api.ui.com/v1 & /ea (whoami, hosts, sites, devices, ISP metrics, SD-WAN)
│   ├── unifi-cloud-connector/ # Remote proxy via api.ui.com/v1/connector/consoles/{consoleId}/...
│   ├── unifi-app-apis/        # Network, Protect (+WS), Access (:12445), InnerSpace, Talk, Connect, Mobility
│   ├── unifi-legacy-ssh/      # Legacy cookie+CSRF API, UniFi OS & device SSH CLI diagnostics
│   └── unifi-web-ui/          # unifi.ui.com UI-only & browser-automation runbooks
├── knowledge/                 # Deep reference docs, decision matrices, and security notes
│   ├── README.md
│   ├── site-manager-api.md
│   ├── cloud-connector.md
│   ├── app-apis/
│   │   ├── network.md
│   │   ├── protect.md
│   │   └── access-talk-connect-mobility.md
│   ├── legacy-and-ssh.md
│   ├── web-ui-runbooks.md
│   ├── auth-and-security.md
│   ├── api-changelog-and-sources.md
│   ├── ecosystem-landscape.md   # Survey of public UniFi MCP, skill, CLI & IaC repos
│   ├── mcp-architecture-design.md # 2-tool (search + execute) MCP blueprint
│   ├── parity-matrix.md         # AI tool / skill <-> human equivalent matrix
│   ├── troubleshooting-and-errors.md # HTTP status, TLS, CSRF, L3 & SSH playbook
│   ├── testing-without-hardware.md   # Real-TLS Mock Lab & UniFi OS Server verification guide
│   └── websockets-and-webhooks.md    # Protect WS, Access HMAC webhooks, Network WS notes
├── src/unifiui/               # Zero-dependency Python 3.11+ core client, OpenAPI, audit, WS & MCP
├── scripts/                   # Ready-to-run automation scripts & shell snippets
│   ├── unifiui.py             # Unified CLI entrypoint for all subcommands
│   ├── unifi_health_check.py
│   ├── unifi_inventory.py
│   ├── unifi_isp_report.py
│   ├── unifi_sdwan.py
│   ├── unifi_audit.py         # Read-only posture audit (table/JSON/HTML)
│   ├── unifi_search.py        # Human equivalent of MCP unifi_search
│   ├── unifi_request.py       # Human equivalent of MCP unifi_execute (4 surfaces)
│   ├── unifi_connector_proxy.py
│   ├── unifi_openapi_tool.py  # Search, diff, and fetch OpenAPI JSON specs
│   ├── unifi_protect_ws.py    # Local Protect WS /subscribe/events listener
│   ├── unifi_access_webhook_verify.py # Constant-time HMAC-SHA256 webhook verifier
│   ├── unifi_mock_server.py   # Local real-TLS/WSS Mock UniFi Lab (127.0.0.1)
│   ├── unifi_container_verify.py # Verify containerized UniFi Network / OS Server
│   ├── unifi_mcp_server.py    # 2-tool (unifi_search + unifi_execute) stdio MCP server
│   └── snippets/
│       ├── powershell.ps1     # Windows PowerShell 5.1+ snippets
│       ├── curl.sh            # POSIX curl one-liners
│       └── ssh_diagnostics.sh # Read-only SSH vitals & redacted mca-dump
├── containers/                # Digest-pinned loopback stacks (unifi-os-server & unifi-network)
└── tests/                     # Offline stdlib unittest suite (mocked HTTP + real-TLS E2E + plugin checks)
```

## Surface Selection Matrix

| Task | Preferred Surface | Auth | Key Limits / Notes |
| --- | --- | --- | --- |
| Multi-site inventory, `whoami`, ISP metrics, SD-WAN | Site Manager API (`api.ui.com/v1`) | `X-API-Key` | Token pagination (`nextToken`); `429 Retry-After` |
| Remote per-console Network/Protect Integration calls | Cloud Connector Proxy | `X-API-Key` | UniFi OS >= 5.0.3; 100 req/min/console; 25s timeout; 10 MB body |
| LAN/VPN Network or Protect calls, Protect WebSocket | Local Integration API | `X-API-Key` | No cloud proxy limits; TLS cert may be self-signed |
| Doors, users, NFC/PIN credentials, webhooks | Access Developer API (`:12445`) | `Authorization: Bearer` | Local port `12445`, `/api/v1/developer/` |
| Floor plans, RF layouts, placed AP/switch positions | InnerSpace API (`/proxy/innerspace/integration/v1/`) | `X-API-Key` | Local or Cloud Connector (`UniFi OS >= 5.0.3`) |
| Mobile/cellular routing fleet | Mobility API (`api.ui.com/v1/mobility`) | `X-API-Key` | Cloud-scoped keys |
| Unofficial fields missing from `integration/v1` | Legacy Controller API (`/proxy/network/api/s/{site}/`) | Session cookie + `X-CSRF-Token` | Unofficial; breaks across updates |
| Adoption recovery, host thermals, diagnostics | SSH / UniFi OS CLI | SSH key / local creds | Destructive commands (`set-default`) wipe config |
| API keys, MFA/SSO, Site Magic UI, Viewer accounts | `unifi.ui.com` Web UI | Interactive UI + MFA | No per-key read-only toggle; use Viewer role |

## Quickstart

### 1. Configure Environment (Optional for live calls)

Copy `.env.example` to `.env` (gitignored) and populate only the variables you need:

```powershell
# Windows PowerShell 5.1
Copy-Item .env.example .env
```

```sh
# macOS / Linux / Git Bash
cp .env.example .env
```

Human CLI scripts load environment variables directly and support reading a local `.env` file (`--env-file`, defaulting to `.env` if present without mutating process `os.environ` or allowing non-`UNIFI_*` / security policy flags). For safety against untrusted workspaces, the MCP server (`scripts/unifi_mcp_server.py`) does **not** auto-load CWD `.env` — pass credentials via MCP `env` or an explicit `--env-file <path>`.

### 2. Run Scripts (Offline-Safe Python 3.11+ via `uv`)

```powershell
# Check config readiness without hitting the network
uv run --offline python scripts/unifi_health_check.py

# Live identity check (requires UNIFI_API_KEY)
uv run --offline python scripts/unifi_health_check.py --online

# Fleet inventory (hosts, sites, devices) as JSON or summary table
uv run --offline python scripts/unifi_inventory.py --format table
uv run --offline python scripts/unifi_inventory.py --format json --console-id <HOST_ID>

# ISP metrics report (5m or 1h rollup)
uv run --offline python scripts/unifi_isp_report.py --metric-type 1h --duration 7d

# Read-only Cloud Connector proxy call
uv run --offline python scripts/unifi_connector_proxy.py --console-id <HOST_ID> --app network --path sites

# Search or diff cached OpenAPI JSON specs (no API key needed)
uv run --offline python scripts/unifi_openapi_tool.py search --spec exports/openapi/network.json --query firewall
uv run --offline python scripts/unifi_openapi_tool.py diff --old old.json --new new.json

# Run the compact 2-tool MCP stdio server (copy mcp_config.example.json into your client)
uv run --offline python scripts/unifi_mcp_server.py

# Human equivalents of both MCP tools & unified CLI entrypoint
uv run --offline python scripts/unifi_search.py --query firewall
uv run --offline python scripts/unifi_request.py --surface site_manager --path /v1/whoami
uv run --offline python scripts/unifi_sdwan.py --format table
uv run --offline python scripts/unifi_audit.py --include-isp --include-sdwan --html-out exports/audit.html
uv run --offline python scripts/unifiui.py --help

# Run offline tests & plugin validation
uv run --offline python -m unittest discover -s tests -v
```

> All scripts are **read-only by default**. Mutating HTTP methods (`POST`/`PUT`/`PATCH`/`DELETE`) are blocked unless `--allow-writes` is explicitly supplied (read-only query POST routes like `/v1/isp-metrics/{type}/query` are allowlisted).

### 3. Use as an Antigravity Plugin or Workspace

- **Humans**: Read [docs/README.md](./docs/README.md) and [CONTRIBUTING.md](./CONTRIBUTING.md).
- **As a workspace:** Open this folder directly — `.agents/skills.json` automatically registers `skills/`, and `AGENTS.md` loads workspace guardrails.
- **As a standalone plugin:** Copy or symlink the repo root into `~/.gemini/config/plugins/unifi-ui/` (or publish/install via your plugin workflow). `plugin.json`, `rules/AGENTS.md`, and `skills/` are already laid out in native plugin format.

## Roadmap Ideas

- Wire `mcp_config.example.json` into a live client against a Viewer/View-Only API key and cached `developer.ui.com` OpenAPI specs.
- Record live-verified firmware/app response shapes (scrubbed) in [knowledge/api-changelog-and-sources.md](./knowledge/api-changelog-and-sources.md).
- Add Talk/Connect/Carrier Fabric OpenAPI notes once verified against target firmware and `developer.ui.com`.
