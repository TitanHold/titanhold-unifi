"""Offline tests for unifiui.openapi and scripts/unifi_openapi_tool.py."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from unifiui.client import InvalidTargetError  # noqa: E402
from unifiui.openapi import (  # noqa: E402
    diff_openapi_specs,
    search_openapi_spec,
    validate_spec_url,
)

OLD_SPEC = {
    "openapi": "3.1.0",
    "info": {"title": "UniFi Network", "version": "11.1.0"},
    "paths": {
        "/v1/sites": {
            "get": {
                "operationId": "listSites",
                "summary": "List sites",
                "tags": ["sites"],
                "parameters": [{"name": "offset", "in": "query"}],
            }
        },
        "/v1/legacy": {
            "get": {
                "operationId": "oldOp",
                "summary": "Legacy endpoint",
            }
        },
    },
}

NEW_SPEC = {
    "openapi": "3.1.0",
    "info": {"title": "UniFi Network", "version": "11.2.0"},
    "paths": {
        "/v1/sites": {
            "get": {
                "operationId": "listSites",
                "summary": "List sites",
                "tags": ["sites"],
                "parameters": [{"name": "offset", "in": "query"}, {"name": "limit", "in": "query"}],
                "deprecated": True,
            }
        },
        "/v1/sites/{siteId}/acl-rules": {
            "get": {
                "operationId": "listAclRules",
                "summary": "List ACL rules",
                "tags": ["acl"],
                "parameters": [{"name": "siteId", "in": "path"}],
            }
        },
    },
}


class TestOpenApiTooling(unittest.TestCase):
    def test_search_filters_by_query_and_method(self) -> None:
        matches = search_openapi_spec(NEW_SPEC, query="acl", method="GET")
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].path, "/v1/sites/{siteId}/acl-rules")
        self.assertEqual(matches[0].parameters, ("siteId",))
        self.assertEqual(search_openapi_spec(NEW_SPEC, query="acl", method="POST"), [])

    def test_diff_detects_added_removed_and_changed(self) -> None:
        # HELI-T5-26: reordering parameters without adding/removing must NOT emit empty diff
        old_reord = {
            "openapi": "3.1.0",
            "info": {"version": "1.0"},
            "paths": {
                "/v1/items": {
                    "get": {
                        "parameters": [
                            {"name": "a", "in": "query"},
                            {"name": "b", "in": "query"},
                        ]
                    }
                }
            },
        }
        new_reord = {
            "openapi": "3.1.0",
            "info": {"version": "1.1"},
            "paths": {
                "/v1/items": {
                    "get": {
                        "parameters": [
                            {"name": "b", "in": "query"},
                            {"name": "a", "in": "query"},
                        ]
                    }
                }
            },
        }
        reord_diff = diff_openapi_specs(old_reord, new_reord)
        self.assertEqual(reord_diff["summary"]["changed"], 0)
        self.assertEqual(reord_diff["changed"], [])

        diff = diff_openapi_specs(OLD_SPEC, NEW_SPEC)
        self.assertEqual(diff["old_version"], "11.1.0")
        self.assertEqual(diff["new_version"], "11.2.0")
        self.assertEqual(diff["summary"]["added"], 1)
        self.assertEqual(diff["summary"]["removed"], 1)
        self.assertEqual(diff["summary"]["changed"], 1)
        self.assertEqual(diff["added"][0]["path"], "/v1/sites/{siteId}/acl-rules")
        self.assertEqual(diff["removed"][0]["path"], "/v1/legacy")
        changes = diff["changed"][0]["changes"]
        self.assertEqual(changes["parameters_added"], ["limit"])
        self.assertEqual(changes["deprecated"], {"from": False, "to": True})

    def test_validate_spec_url_guards(self) -> None:
        self.assertEqual(
            validate_spec_url("https://developer.ui.com/network/openapi.json"),
            "https://developer.ui.com/network/openapi.json",
        )
        with self.assertRaises(InvalidTargetError):
            validate_spec_url("http://developer.ui.com/network/openapi.json")
        with self.assertRaises(InvalidTargetError):
            validate_spec_url("https://evil.example.com/openapi.json")
        with self.assertRaises(InvalidTargetError):
            validate_spec_url("https://user:pass@developer.ui.com/openapi.json")
        # HELI-T5-25: empty credentials rejected
        for empty_cred in ("https://@developer.ui.com/openapi.json", "https://:@developer.ui.com/openapi.json"):
            with self.assertRaises(InvalidTargetError):
                validate_spec_url(empty_cred)
        # Trailing FQDN dot normalized cleanly
        self.assertEqual(
            validate_spec_url("https://developer.ui.com./network/openapi.json"),
            "https://developer.ui.com./network/openapi.json",
        )

    def test_validated_redirect_handler_blocks_evil_hops(self) -> None:
        import urllib.request
        from unifiui.openapi import _ValidatedRedirectHandler

        handler = _ValidatedRedirectHandler(allowed_hosts=("developer.ui.com",))
        req = urllib.request.Request("https://developer.ui.com/v1/openapi.json")
        with self.assertRaises(InvalidTargetError):
            handler.redirect_request(req, None, 302, "Found", {}, "http://127.0.0.1:8080/ssrf")
        with self.assertRaises(InvalidTargetError):
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example/spec.json")
        with self.assertRaises(InvalidTargetError):
            handler.redirect_request(req, None, 302, "Found", {}, "http://developer.ui.com/downgrade.json")
        next_req = handler.redirect_request(req, None, 302, "Found", {}, "/v2/openapi.json")
        self.assertIsNotNone(next_req)
        self.assertEqual(next_req.full_url, "https://developer.ui.com/v2/openapi.json")

    def test_whitespace_summary_refs_and_schema_diff(self) -> None:
        old_s = {
            "openapi": "3.1.0",
            "info": {"version": "1.0"},
            "components": {
                "parameters": {
                    "SiteId": {"name": "siteId", "in": "path", "required": True},
                    "FilterQ": {"name": "filter", "in": "query", "required": False},
                }
            },
            "paths": {
                "/v1/items/{siteId}": {
                    "parameters": [{"$ref": "#/components/parameters/SiteId"}],
                    "post": {
                        "summary": "   ",
                        "description": "\n\n",
                        "parameters": [
                            {"$ref": "#/components/parameters/FilterQ"},
                            {"name": "filter", "in": "header", "required": False},
                        ],
                        "requestBody": {"content": {"application/json": {"schema": {"type": "object"}}}},
                        "responses": {"200": {"description": "ok"}},
                    },
                }
            },
        }
        new_s = {
            "openapi": "3.1.0",
            "info": {"version": "2.0"},
            "components": {
                "parameters": {
                    "SiteId": {"name": "siteId", "in": "path", "required": True},
                    "FilterQ": {"name": "filter", "in": "query", "required": True},
                }
            },
            "paths": {
                "/v1/items/{siteId}": {
                    "parameters": [{"$ref": "#/components/parameters/SiteId"}],
                    "post": {
                        "summary": "   ",
                        "parameters": [
                            {"$ref": "#/components/parameters/FilterQ"},
                            {"name": "filter", "in": "header", "required": False},
                        ],
                        "requestBody": {"content": {"application/json": {"schema": {"type": "array"}}}},
                        "responses": {"200": {"description": "created"}},
                    },
                }
            },
        }
        eps = search_openapi_spec(old_s, query="items")
        self.assertEqual(len(eps), 1)
        self.assertEqual(eps[0].summary, "")
        self.assertEqual(eps[0].parameters, ("siteId", "filter"))

        diff = diff_openapi_specs(old_s, new_s)
        self.assertEqual(diff["summary"]["changed"], 1)
        ch = diff["changed"][0]["changes"]
        self.assertTrue(ch["request_body_changed"])
        self.assertTrue(ch["responses_changed"])
        self.assertEqual(ch["parameters_required_changed"], [{"name": "filter", "in": "query", "from": False, "to": True}])

    def test_cli_script_search_and_diff_offline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            old_p = Path(tmp) / "old.json"
            new_p = Path(tmp) / "new.json"
            old_p.write_text(json.dumps(OLD_SPEC), encoding="utf-8")
            new_p.write_text(json.dumps(NEW_SPEC), encoding="utf-8")

            p1 = subprocess.run(
                [sys.executable, "scripts/unifi_openapi_tool.py", "search", "--spec", str(new_p), "--query", "acl"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p1.returncode, 0, msg=p1.stderr)
            self.assertIn("/v1/sites/{siteId}/acl-rules", p1.stdout)

            p2 = subprocess.run(
                [
                    sys.executable,
                    "scripts/unifi_openapi_tool.py",
                    "diff",
                    "--old",
                    str(old_p),
                    "--new",
                    str(new_p),
                    "--format",
                    "json",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p2.returncode, 0, msg=p2.stderr)
            parsed = json.loads(p2.stdout)
            self.assertEqual(parsed["summary"]["added"], 1)

    def test_p2_spec_url_and_recursion_bounds(self) -> None:
        from unifiui.client import UniFiError
        from unifiui.openapi import MAX_REF_DEPTH, _resolve_local_ref, load_openapi_spec

        for bad_url in (
            "https://developer.ui.com/spec.json\r\nX-Evil: 1",
            "https://developer.ui.com/spec.json\x00",
            "https://developer.ui.com\\@evil.example/spec.json",
            "https://developer.ui.com/a b.json",
            "https://developer.ui.com:99999/spec.json",
            "https://developer.ui.com:abc/spec.json",
        ):
            with self.assertRaises(InvalidTargetError, msg=f"Allowed bad spec URL {bad_url!r}"):
                validate_spec_url(bad_url)

        # Deeply nested JSON raises UniFiError instead of raw RecursionError
        with tempfile.TemporaryDirectory() as tmp:
            deep_p = Path(tmp) / "deep.json"
            deep_p.write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
            with self.assertRaises(UniFiError):
                load_openapi_spec(deep_p)

        # Deep non-cyclic $ref chain exceeding MAX_REF_DEPTH returns None
        chain_len = MAX_REF_DEPTH + 5
        defs = {f"R{i}": {"$ref": f"#/components/schemas/R{i + 1}"} for i in range(chain_len)}
        defs[f"R{chain_len}"] = {"type": "object"}
        spec = {"components": {"schemas": defs}, "paths": {}}
        self.assertIsNone(_resolve_local_ref(spec, {"$ref": "#/components/schemas/R0"}))


if __name__ == "__main__":
    unittest.main()
