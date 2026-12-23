# Third-Party Notices

This repository contains original zero-dependency Python code, POSIX `sh` scripts, PowerShell snippets, container lab definitions, and curated documentation. No third-party source packages or vendor OpenAPI specifications are vendored or bundled.

## Referenced Specifications & Documentation

- **Ubiquiti Official Developer Portal & Documentation** (`developer.ui.com`, `unifi.ui.com`, `help.ui.com`): Referenced for the UniFi Site Manager API (`api.ui.com/v1` and `/ea`), Cloud Connector proxy, local Integration APIs (Network, Protect, Access, InnerSpace, Talk, Connect, Mobility), and UniFi OS administration runbooks. Users who wish to inspect or diff official Ubiquiti OpenAPI specs locally can download them into gitignored `exports/openapi/` rather than committing them. All trademarks and documentation copyrights remain with Ubiquiti Inc.
- **Community & Legacy Controller APIs**: Unofficial legacy controller routes (`/proxy/network/api/s/{site}/`) and community ecosystem projects surveyed in [knowledge/ecosystem-landscape.md](./knowledge/ecosystem-landscape.md) are documented for reference only; no external project code is bundled in this repository.
