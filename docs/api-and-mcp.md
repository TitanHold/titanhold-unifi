# Using the UniFi CLI, OpenAPI Tool & MCP Server

```sh
# Offline readiness check (no credentials needed)
uv run --offline python scripts/unifi_health_check.py

# Human equivalents of MCP unifi_search and unifi_execute
uv run --offline python scripts/unifi_search.py --query firewall
uv run --offline python scripts/unifi_request.py --surface site_manager --path /v1/whoami

# Unified CLI entrypoint & posture audit
uv run --offline python scripts/unifiui.py --help
uv run --offline python scripts/unifi_audit.py --include-isp --include-sdwan --html-out exports/audit.html

# Start the 2-tool stdio MCP server (copy mcp_config.example.json into your client)
uv run --offline python scripts/unifi_mcp_server.py
```

All calls are read-only by default. See [knowledge/mcp-architecture-design.md](../knowledge/mcp-architecture-design.md) for the dual-lock write guardrails.
