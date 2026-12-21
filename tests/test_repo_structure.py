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
            fm_body = fm.removeprefix("---\n")
            keys = set(re.findall(r"^([A-Za-z0-9_-]+):", fm_body, re.MULTILINE))
            self.assertEqual(keys, {"name", "description"}, msg=f"Unexpected frontmatter keys in {skill_md}: {keys}")
            name_match = re.search(r"^name:\s*([a-z0-9-]+)\s*$", fm, re.MULTILINE)
            self.assertIsNotNone(name_match, msg=f"Missing valid name in {skill_md}")
            assert name_match is not None
            self.assertEqual(name_match.group(1), skill_dir.name)
            self.assertIn("description:", fm, msg=f"Missing description in {skill_md}")

    def test_doc_and_pyproject_consistency(self) -> None:
        # M-01: no broken ../../scripts/ shell commands in docs/skills
        doc_files = [ROOT / "README.md"] + list((ROOT / "skills").rglob("*.md")) + list((ROOT / "knowledge").rglob("*.md"))
        for doc in doc_files:
            text = doc.read_text(encoding="utf-8")
            self.assertIsNone(
                re.search(r"uv run[^\n]*\.\./\.\./scripts/", text),
                msg=f"Broken ../../scripts/ uv command in {doc}",
            )
            if "skills" in doc.parts or "knowledge" in doc.parts:
                self.assertNotIn("WS /v1/subscribe/events", text, msg=f"Double /v1 WS path in {doc}")
        # N-01: InnerSpace present in plugin.json and unifi-app-apis SKILL.md
        manifest = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))
        self.assertIn("InnerSpace", manifest["description"])
        app_skill = (ROOT / "skills" / "unifi-app-apis" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("InnerSpace", app_skill.split("\n---\n", 1)[0])
        # M-06: no dead [project.scripts] when [tool.uv] package = false
        import tomllib

        pyproj = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        if pyproj.get("tool", {}).get("uv", {}).get("package") is False:
            self.assertNotIn("scripts", pyproj.get("project", {}))
        # MIT LICENSE present and declared in pyproject.toml
        license_file = ROOT / "LICENSE"
        self.assertTrue(license_file.is_file(), msg="Missing LICENSE file")
        self.assertIn("MIT License", license_file.read_text(encoding="utf-8"))
        self.assertEqual(pyproj.get("project", {}).get("license"), "MIT")

    def test_posix_shell_snippets_functional(self) -> None:
        import os
        import shutil
        import subprocess
        import sys

        sample = json.dumps(
            {
                "name": "ap-office",
                "x_password": "pw\"quote-secret",
                "x_psk": "wifi-psk-secret",
                "x_iapp_key": "iapp-secret",
                "x_mgmt_key": "mgmt-secret",
                "x_ssh_keys": ["ssh-rsa SECRET"],
                "wpa_psk": "wpa-secret",
                "radius_secret": "rad-secret",
                "snmp_community": "priv-comm-secret",
                "ipsec_psk": "ipsec-secret",
            }
        )
        # Always verify the embedded Python JSON redactor logic on every OS (including Windows)
        ssh_text = (ROOT / "scripts" / "snippets" / "ssh_diagnostics.sh").read_text(encoding="utf-8")
        self.assertIn("# UNIFI_REDACT_PY_START", ssh_text)
        self.assertIn("# UNIFI_REDACT_PY_END", ssh_text)
        py_block = ssh_text.split("# UNIFI_REDACT_PY_START\n", 1)[1].split("\n# UNIFI_REDACT_PY_END", 1)[0]
        py_red = subprocess.run(
            [sys.executable, "-c", py_block],
            input=sample,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(py_red.returncode, 0, msg=py_red.stderr)
        for leak in (
            "quote-secret",
            "wifi-psk-secret",
            "iapp-secret",
            "mgmt-secret",
            "ssh-rsa SECRET",
            "wpa-secret",
            "rad-secret",
            "priv-comm-secret",
            "ipsec-secret",
        ):
            self.assertNotIn(leak, py_red.stdout)
        self.assertIn("ap-office", py_red.stdout)

        # Also test non-JSON escaped-quote fallback
        raw_fallback = '{"x_password": "a\\"b-tail-secret", "model": "U6-Pro"}\n'
        py_fb = subprocess.run(
            [sys.executable, "-c", py_block],
            input=raw_fallback + "{broken",
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(py_fb.returncode, 0, msg=py_fb.stderr)
        self.assertNotIn("tail-secret", py_fb.stdout)
        self.assertIn("U6-Pro", py_fb.stdout)

        # Run full POSIX sh subshell/trap/redactor checks when a real POSIX sh is available
        if os.name == "nt":
            self.skipTest("Skipping MSYS fork subshell checks on Windows; verified in ubuntu-latest CI")

        sh_bin = shutil.which("sh")
        if not sh_bin:
            self.skipTest("No POSIX sh binary available")

        env = dict(os.environ)
        py_dir = str(Path(sys.executable).resolve().parent)
        env["PATH"] = py_dir + os.pathsep + env.get("PATH", "")

        # 1. Sourcing curl.sh and ssh_diagnostics.sh must not mutate caller shell options ($-)
        script = (
            'before="$-"; '
            '. ./scripts/snippets/curl.sh; '
            '. ./scripts/snippets/ssh_diagnostics.sh; '
            'after="$-"; '
            'test "$before" = "$after"'
        )
        proc = subprocess.run([sh_bin, "-c", script], cwd=ROOT, env=env, capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, msg=f"Sourcing mutated shell options: {proc.stderr}")

        # 2. Compound-key & escaped-quote redaction in unifi_redact_mca_dump
        red_proc = subprocess.run(
            [sh_bin, "-c", ". ./scripts/snippets/ssh_diagnostics.sh && unifi_redact_mca_dump"],
            cwd=ROOT,
            env=env,
            input=sample,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(red_proc.returncode, 0, msg=red_proc.stderr)
        for leak in (
            "quote-secret",
            "wifi-psk-secret",
            "iapp-secret",
            "mgmt-secret",
            "ssh-rsa SECRET",
            "wpa-secret",
            "rad-secret",
            "priv-comm-secret",
            "ipsec-secret",
        ):
            self.assertNotIn(leak, red_proc.stdout)
        self.assertIn("ap-office", red_proc.stdout)

        # 3. Subshell isolation & header config escaping in curl.sh
        iso_script = (
            'trap "echo CALLER_TRAP" EXIT; '
            'cookie_jar=KEEP; hdr_file=KEEP; '
            '. ./scripts/snippets/curl.sh; '
            '_unifi_curl_header_cfg "X-API-Key" "abc\\"def" | grep -q "abc\\\\\\"def"; '
            'test "$cookie_jar" = "KEEP"; '
            'test "$hdr_file" = "KEEP"'
        )
        iso_proc = subprocess.run([sh_bin, "-c", iso_script], cwd=ROOT, env=env, capture_output=True, text=True, check=False)
        self.assertEqual(iso_proc.returncode, 0, msg=iso_proc.stderr)
        self.assertIn("CALLER_TRAP", iso_proc.stdout)

    def test_relative_markdown_links(self) -> None:
        md_files = list(ROOT.glob("*.md")) + list((ROOT / "rules").glob("*.md"))
        md_files += list((ROOT / "docs").glob("*.md"))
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
