# Curating Knowledge & Updating Docs

1. Place deep reference notes under `knowledge/` and keep `skills/*/SKILL.md` concise with relative links.
2. Record verification date (`YYYY-MM-DD`) and source URL (prefer `developer.ui.com`).
3. Flag Early Access (`/ea`), unofficial legacy controller routes, and firmware-dependent behavior explicitly.
4. Scrub hostnames, public IPs, MAC addresses, serial numbers, console IDs, emails, site names, and tokens.
5. Update [knowledge/parity-matrix.md](../knowledge/parity-matrix.md) whenever adding tools or skills, then run:
   ```sh
   uv run --offline python -m unittest discover -s tests -v
   ```
