# Contributing to titanhold-unifi

## Adding Knowledge

1. Place deep reference notes in `knowledge/` (not duplicated inside `SKILL.md`).
2. Record the source URL (prefer `developer.ui.com`, official release notes, or live console OpenAPI specs) and verification date (`YYYY-MM-DD`).
3. Mark Early Access (`/ea`), unofficial legacy routes, and firmware-dependent behavior explicitly.
4. Scrub all hostnames, public IPs, MAC addresses, serial numbers, console IDs, emails, site names, and tokens before committing examples.

## Adding or Updating Skills

1. Create `skills/<kebab-case-name>/SKILL.md` with YAML frontmatter containing only `name` (matching the directory name) and a clear third-person `description` stating what the skill covers and when to activate it.
2. Keep `SKILL.md` concise; link out to `../../knowledge/...` and `../../scripts/...` using relative paths.
3. Ensure a human-accessible equivalent (script, snippet, or runbook) exists and record it in [knowledge/parity-matrix.md](./knowledge/parity-matrix.md).

## Adding or Updating Scripts

1. Reuse `src/unifiui/` (`UniFiClient`, config loading, redaction, pagination, and read-only guards).
2. Keep runtime dependencies at zero (Python 3.11+ stdlib) unless a dependency is clearly justified, vetted against GitHub Advisories, and documented.
3. Default every script to read-only operations and keep TLS verification enabled by default.
4. Support `--offline-fixture` where practical so scripts can be verified without live credentials.
5. Keep `scripts/snippets/powershell.ps1` compatible with Windows PowerShell 5.1 (no `&&`, no `??`, LF line endings via `.gitattributes`, BOM-free UTF-8).

## Verification Before Commit

```powershell
uv run --offline python -m unittest discover -s tests -v
```
