# Public UniFi API, Skill, CLI & MCP Ecosystem Landscape

**Surveyed live via GitHub (`gh`) and `developer.ui.com`:** `2026-12-21`.

Reference map of public projects adjacent to `titanhold-unifi` — useful for avoiding duplicated work, spotting new Ubiquiti API surfaces, and borrowing proven design patterns while respecting licenses.

> **Official Ubiquiti GitHub note:** As of `2026-12-21`, the `Ubiquiti` GitHub organization hosts almost nothing public (`Ubiquiti/support-tools`, 2 stars). Authoritative OpenAPI specs and guides live on [developer.ui.com](https://developer.ui.com/).

---

## 1. Closest Direct Peers (Skills, Guides & Multi-App Plugins)

| Repository | Stars · License · Last Activity | What It Covers & Notable Patterns |
| --- | --- | --- |
| [sirkirby/unifi-mcp](https://github.com/sirkirby/unifi-mcp) | 1,398 · MIT · `2026-12-21` | Largest AI-facing UniFi suite (`unifimcp.com`). Modular MCP servers + Graph API + `.agents`, `.claude-plugin`, `.cursor`, `.codex`, `.cline`. `plugins/` covers `unifi-access`, `unifi-drive`, `unifi-innerspace`, `unifi-intelligence`, `unifi-network`, `unifi-protect`, and `unifi-sitemanager`. |
| [enuno/unifi-mcp-server](https://github.com/enuno/unifi-mcp-server) | 444 · Apache-2.0 · `2026-12-21` | Broad official-API MCP server with multi-controller fleet configs, `NETWORK_PLAYBOOK.md`, `COVERAGE_MATRIX.csv`, `GAP_REPORT.md`, `skills/`, and `AGENTS.md`/`CLAUDE.md`/`GEMINI.md`. |
| [t3chnaztea/unifi-skills](https://github.com/t3chnaztea/unifi-skills) | 47 · MIT · `2026-12-03` | Local-API agent skills: `unifi-clients`, `unifi-connect`, `unifi-context-map`, `unifi-firewall`, `unifi-wifi`. |
| [uchkunr/unifi-best-practices](https://github.com/uchkunr/unifi-best-practices) | 35 · CC-BY-4.0 · `2026-11-16` | Closest *docs + skill* peer: Network API, Site Manager, Cloud Connector, classic cookie/CSRF/2FA, WebSockets, troubleshooting, TypeScript examples, and `skills/unifi-network` (`.agents`, `.claude-plugin`, `.codex-plugin`). |
| [dlewis7444/unifi-claude-skill](https://github.com/dlewis7444/unifi-claude-skill) | 16 · MIT · `2026-12-03` | Claude Code skill for managing a UDM Pro via its local API. |
| [ironicbadger/codex-skill-unifi-network-ops](https://github.com/ironicbadger/codex-skill-unifi-network-ops) | 9 · Unlicensed · `2026-07-16` | Codex skill for UniFi network operations. |
| [odrobnik/unifi-skill](https://github.com/odrobnik/unifi-skill) | 0 · Unlicensed · `2026-02-15` | OpenClaw skill for Site Manager API monitoring. |

---

## 2. Official Spec Mirrors, Doc MCPs & LLM-Ready Archives

| Repository | Stars · License · Last Activity | What It Covers |
| --- | --- | --- |
| [KallistoX/mcp-unifi-applications](https://github.com/KallistoX/mcp-unifi-applications) | 45 · MIT · `2026-12-21` | **No-credentials read-only docs MCP**: makes official Network, Protect, Site Manager, and InnerSpace API docs searchable with schema drill-down and 5-language examples. |
| [beezly/unifi-apis](https://github.com/beezly/unifi-apis) | 32 · Unlicensed · `2026-12-20` | Historical OpenAPI JSON archive (`unifi-network` `9.0.99.json` through `11.2.51.json`, plus `unifi-protect`). |
| [ry-ops/unifi-mcp-server](https://github.com/ry-ops/unifi-mcp-server) | 19 · MIT · `2026-12-21` | Auto-generated MCP server from official specs (`innerspace-v1.3.23`, `mobility-v1.0.0`, `network-v11.1.61`, `protect-v7.4.119`, `site-manager-v1.0.0`), checked weekly, read-only by default (`uvx unifi-cloud-mcp`). |
| [ubiquiti-community/unifi-api](https://github.com/ubiquiti-community/unifi-api) | 15 · MPL-2.0 · `2026-11-13` | Community OpenAPI definition for the classic controller API. |
| [Altered-Tech/unifi-openapi-specs](https://github.com/Altered-Tech/unifi-openapi-specs) | 4 · MIT · `2026-11-11` | Auto-updated OpenAPI specs via GitHub Actions (`site-manager`, `network`, `protect`, `mobility`). |
| [opastorello/unifi-api-docs](https://github.com/opastorello/unifi-api-docs) | 2 · Unlicensed · `2026-12-21` | Daily CI-mirrored OpenAPI + Markdown + `llms.txt` + `skill.md` across `carrier-fabric`, `innerspace`, `mobility`, `network`, `protect`, and `site-manager`. |

---

## 3. Other Notable MCP Servers & AI Auditors

- **Specialist / alternative MCP servers:** `mattoddie/unifi-mcp` (10, MIT), `claytono/go-unifi-mcp` (8, MPL-2.0, Go), `ruashots/unifi-network-mcp` (6), `Graf3x/unifi-mcp` (4, MIT), `oliverames/ames-unifi-mcp` (4, MIT, Go — 310 tools, Network 5.x–10.x), `mbgroen/unifi-mcp` (3, MIT), `us-all/unifi-mcp-server` (3, MIT), `DataKnifeAI/unifi-manager-mcp` (0, Apache-2.0), `krispyism/mcp_unifi` (0, Site Manager read-only).
- **High-leverage patterns worth adopting:**
  - [jmpijll/unifi-code-mode-mcp](https://github.com/jmpijll/unifi-code-mode-mcp) (2, MIT) — **2-tool (`search` + `execute`) code-mode MCP** running in a QuickJS WASM sandbox (optional Cloudflare Workers entry), avoiding dumping hundreds of endpoint schemas into LLM context.
  - [gershom-lewis/guardian](https://github.com/gershom-lewis/guardian) (0, MIT) — read-only Site Manager security/health auditor where `UNKNOWN` is never treated as `HEALTHY`.

---

## 4. CLIs, TUIs & Language SDKs

- **Modern CLIs / TUIs:**
  - [hyperb1iss/unifly](https://github.com/hyperb1iss/unifly) (290, Apache-2.0, `2026-12-20`) — Rust CLI & TUI for humans and agents (dual-API engine + agent skills).
  - [rvben/unifi-cli](https://github.com/rvben/unifi-cli) (50, MIT, `2026-12-20`) — CLI + TUI dashboard.
  - `57/unifidash` (23, MIT) — private gateway telemetry/DPI/topology CLI.
  - `jhammant/unifi-cli` (4, MIT) — zero-dep CLI reading Mongo over SSH + HTTPS writes, secrets redacted.
  - `ClifHouck/unified` (19, MIT, Go) — Network & Protect client/CLI.
- **Core Libraries:**
  - PHP: `Art-of-WiFi/UniFi-API-client` (1,352, MIT), `Art-of-WiFi/UniFi-API-browser` (1,273, MIT).
  - Go: `unpoller/unifi` (154, MIT), `filipowm/go-unifi` (23, MPL-2.0), `ubiquiti-community/go-unifi` (17, MPL-2.0; replaces archived `paultyng/go-unifi`, 189), `lexfrei/go-unifi` (2, BSD-3, Site Manager v1), `miquelruiz/go-unifi-access-api` (0, MIT).
  - Python: `uilibs/uiprotect` (111, MIT), `Kane610/aiounifi` (91, MIT), `ubiquiti-community/py-unifi` (21), `KHT-Admin/pysitemanagerapi` (0), `realworldtech/aiounifiaccess` (0, MIT).
  - Other: `thib3113/unifi-client` (46, Node), `nyo16/unifi_api` (23, Elixir), `dotMorten/UnifiClient` (15, .NET).

---

## 5. Observability, IaC, Home Automation, Console Mods & Wikis

- **Observability:** `unpoller/unpoller` (2,766, MIT, `2026-12-21`) — Prometheus/InfluxDB/Grafana collector; `5hrz/unifi-exporter` (Site Manager Prometheus exporter).
- **Console mods / boot scripts:** `unifi-utilities/unifi-common` (4,395, GPL-3.0, `2026-12-13`, formerly `unifios-utilities` — `on_boot.d` scripts).
- **Home automation:** `hjdhjd/homebridge-unifi-protect` (1,822), `hjdhjd/homebridge-unifi-access` (73), `tinkerologie/ha-unifi-insights` (56, Apache-2.0 — uses official UniFi APIs).
- **Terraform:** `paultyng/terraform-provider-unifi` (580) is **archived**. Active forks/replacements: `ubiquiti-community/terraform-provider-unifi` (179, MPL-2.0), `filipowm/terraform-provider-unifi` (70, MPL-2.0), and `BadgerOps/terraform-provider-unifi` (13, MIT — uses official Integration API key auth).
- **n8n nodes:** `davejlong/n8n-nodes-unifi` (10, MIT), `cybershifttech/unifi-offline-monitor-n8n` (2, MIT), plus smaller Site Manager and Access nodes.
- **Community hubs:** `ubntwiki.com` (Ubiquiti Community Wiki) and `glennr.nl` (Glenn R.'s self-hosted Network install/update/Let's Encrypt scripts).

---

## 6. Design Takeaways & License Hygiene

1. **Track specs, not just prose:** Automated OpenAPI snapshots + version diffs (`scripts/unifi_openapi_tool.py`) catch drift across Network 9.x–11.x, Protect, InnerSpace, Mobility, and Site Manager without hand-editing hundreds of routes.
2. **Keep tool surface small for AI agents:** Prefer a compact 2-tool (`search` + `execute`) MCP design over registering 300+ tool schemas — see [mcp-architecture-design.md](./mcp-architecture-design.md).
3. **Niche of `titanhold-unifi`:** Zero-dependency stdlib Python (`uv run --offline`), strict read-only + TLS-pinned defaults, cross-platform PowerShell 5.1 + POSIX `curl` snippets, and unified coverage of official APIs + legacy/SSH fallback + `unifi.ui.com` web UI runbooks.
4. **License hygiene:** Do not copy code or content from unlicensed repos (`beezly/unifi-apis`, `opastorello/unifi-api-docs`, `odrobnik/unifi-skill`, `ironicbadger/codex-skill-unifi-network-ops`). Use them strictly as ecosystem references and pull authoritative specs directly from `developer.ui.com`.
