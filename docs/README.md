# Human Operations & Contributor Guides

Every AI agent rule, skill, and MCP tool in `titanhold-unifi` has a direct human-accessible guide and CLI equivalent:

| Human Guide / Tool | AI Equivalent | Purpose |
| :--- | :--- | :--- |
| [CONTRIBUTING.md](../CONTRIBUTING.md) | [AGENTS.md](../AGENTS.md) | Repo conventions, security hygiene, Git SHA-256 note, CI gates |
| [api-and-mcp.md](./api-and-mcp.md) | [unifi-site-manager](../skills/unifi-site-manager/SKILL.md) · [unifi-cloud-connector](../skills/unifi-cloud-connector/SKILL.md) · [unifi-app-apis](../skills/unifi-app-apis/SKILL.md) | Run the Python CLI, OpenAPI tool, and 2-tool MCP server |
| [snippets-and-ssh.md](./snippets-and-ssh.md) | [unifi-legacy-ssh](../skills/unifi-legacy-ssh/SKILL.md) | Use POSIX `curl`, SSH diagnostics, and PowerShell 5.1+ snippets |
| [curating-knowledge.md](./curating-knowledge.md) | [unifi-web-ui](../skills/unifi-web-ui/SKILL.md) | Update `knowledge/`, verify sources, and scrub network exports |

See also [knowledge/parity-matrix.md](../knowledge/parity-matrix.md) for the complete AI ↔ human mapping.
