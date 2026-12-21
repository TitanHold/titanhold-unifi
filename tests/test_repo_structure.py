"""Repository hygiene, Antigravity plugin schema, and link-integrity tests."""

from __future__ import annotations

import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parent.parent

ALLOWED_PLUGIN_FIELDS = {
    "name",
    "description",
    "logo",
    "suggestedPrompts",
    "displayName",
    "version",
    "author",
    "homepage",
    "repository",
    "disabled",
}

_MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)")
_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bghp_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b"),
)


class TestRepoStructure(unittest.TestCase):
    def test_plugin_manifest_schema(self) -> None:
        manifest = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))
        unknown = set(manifest.keys()) - ALLOWED_PLUGIN_FIELDS
        self.assertEqual(unknown, set(), msg=f"Disallowed top-level plugin.json fields: {unknown}")
        self.assertRegex(manifest["name"], r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
        self.assertLessEqual(len(manifest.get("suggestedPrompts", [])), 3)
        if manifest.get("logo"):
            self.assertTrue((ROOT / manifest["logo"]).is_file(), msg=f"Missing logo asset: {manifest['logo']}")

    def test_parity_matrix_covers_all_skills_and_mcp_tools(self) -> None:
        matrix = (ROOT / "knowledge" / "parity-matrix.md").read_text(encoding="utf-8")
        for skill_dir in sorted((ROOT / "skills").iterdir()):
            if skill_dir.is_dir():
                self.assertIn(skill_dir.name, matrix, msg=f"Skill missing from parity-matrix.md: {skill_dir.name}")
        for tool_name in ("unifi_search", "unifi_execute"):
            self.assertIn(tool_name, matrix, msg=f"MCP tool missing from parity-matrix.md: {tool_name}")

    def test_agents_skills_json(self) -> None:
        cfg = json.loads((ROOT / ".agents" / "skills.json").read_text(encoding="utf-8"))
        for entry in cfg.get("entries", []):
            target = (ROOT / entry["path"]).resolve()
            self.assertTrue(target.is_dir(), msg=f"Missing skills.json path: {entry['path']}")

    def test_skills_frontmatter(self) -> None:
        skills_dir = ROOT / "skills"
        found = sorted(p for p in skills_dir.iterdir() if p.is_dir())
        self.assertGreaterEqual(len(found), 1)
        for skill_dir in found:
            skill_md = skill_dir / "SKILL.md"
            self.assertTrue(skill_md.is_file(), msg=f"Missing SKILL.md in {skill_dir}")
            text = skill_md.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("---\n"), msg=f"Missing frontmatter in {skill_md}")
            fm = text.split("\n---\n", 1)[0]
            name_match = re.search(r"^name:\s*([a-z0-9-]+)\s*$", fm, re.MULTILINE)
            self.assertIsNotNone(name_match, msg=f"Missing valid name in {skill_md}")
            assert name_match is not None
            self.assertEqual(name_match.group(1), skill_dir.name)
            self.assertIn("description:", fm, msg=f"Missing description in {skill_md}")

    def test_relative_markdown_links(self) -> None:
        md_files = list(ROOT.glob("*.md")) + list((ROOT / "rules").glob("*.md"))
        md_files += list((ROOT / "skills").rglob("*.md"))
        md_files += list((ROOT / "knowledge").rglob("*.md"))
        for md_file in md_files:
            content = md_file.read_text(encoding="utf-8")
            for target in _MD_LINK_RE.findall(content):
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                resolved = (md_file.parent / target).resolve()
                self.assertTrue(resolved.exists(), msg=f"Broken link '{target}' in {md_file}")

    def test_no_committed_secrets(self) -> None:
        for path in ROOT.rglob("*"):
            if not path.is_file():
                continue
            if any(part in {".git", "__pycache__", ".venv"} for part in path.parts):
                continue
            if path.suffix in {".png", ".jpg", ".webp", ".pdf"}:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for pat in _SECRET_PATTERNS:
                self.assertIsNone(pat.search(text), msg=f"Potential secret pattern in {path}")


if __name__ == "__main__":
    unittest.main()
