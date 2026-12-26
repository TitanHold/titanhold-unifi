"""Environment and .env configuration loader (zero secrets printed)."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
from typing import Mapping
import urllib.parse

from .client import DEFAULT_CLOUD_HOSTS, InvalidTargetError, validate_https_url

ALLOWED_DOTENV_KEYS = frozenset(
    {
        "UNIFI_API_KEY",
        "UNIFI_API_BASE_URL",
        "UNIFI_API_CHANNEL",
        "UNIFI_CONSOLE_ID",
        "UNIFI_CONSOLE_URL",
        "UNIFI_LOCAL_API_KEY",
        "UNIFI_CA_BUNDLE",
        "UNIFI_LOCAL_CA_BUNDLE",
        "UNIFI_ACCESS_URL",
        "UNIFI_ACCESS_TOKEN",
        "UNIFI_LEGACY_USER",
        "UNIFI_LEGACY_PASS",
        "UNIFI_LEGACY_SITE",
        "UNIFI_ACCESS_WEBHOOK_SECRET",
    }
)
_TRUTHY_ENV = frozenset({"1", "true", "yes", "on"})


def _parse_dotenv_value(raw_val: str) -> str:
    """Parse a single .env value, stripping matching quotes and inline # comments."""
    val = raw_val.strip()
    if not val:
        return ""
    if val[0] in ("'", '"'):
        quote = val[0]
        out: list[str] = []
        i = 1
        closed = False
        while i < len(val):
            ch = val[i]
            if quote == '"' and ch == "\\" and i + 1 < len(val):
                nxt = val[i + 1]
                if nxt in ('"', "\\"):
                    out.append(nxt)
                    i += 2
                    continue
            if ch == quote:
                closed = True
                i += 1
                break
            out.append(ch)
            i += 1
        if closed:
            trailing = val[i:].strip()
            if not trailing or trailing.startswith("#"):
                return "".join(out)
        # Malformed quote: fall back to literal value without silently dropping chars.
        return val
    for i, ch in enumerate(val):
        if ch == "#" and (i == 0 or val[i - 1].isspace()):
            return val[:i].rstrip()
    return val


def load_dotenv(
    path: str | Path = ".env",
    *,
    override: bool = False,
    mutate_environ: bool = False,
) -> dict[str, str]:
    """Load allowlisted UNIFI_* KEY=VALUE lines from a .env file.

    By default returns the parsed dict without mutating os.environ. Security
    policy flags (UNIFI_MCP_ALLOW_WRITES, UNIFI_ALLOW_INSECURE_LOCAL, etc.),
    directory overrides (UNIFI_OPENAPI_DIR, UNIFI_KNOWLEDGE_DIR), and
    non-UNIFI_* variables (HTTPS_PROXY, SSL_CERT_FILE, PATH, ...) are strictly
    ignored.
    """
    env_path = Path(path)
    if not env_path.is_file():
        return {}

    parsed: dict[str, str] = {}
    for raw_line in env_path.read_text(encoding="utf-8-sig").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, raw_value = line.split("=", 1)
        key = key.strip()
        if (
            not key
            or not key.isascii()
            or not all(ch.isalnum() or ch == "_" for ch in key)
            or key not in ALLOWED_DOTENV_KEYS
        ):
            continue
        value = _parse_dotenv_value(raw_value)
        parsed[key] = value
        if mutate_environ and (override or key not in os.environ):
            os.environ[key] = value
    return parsed


@dataclass(frozen=True)
class UniFiConfig:
    """Configuration snapshot for UniFi cloud, proxy, local, and Access APIs."""

    api_key: str = field(default="", repr=False)
    api_base_url: str = "https://api.ui.com"
    api_channel: str = "v1"
    console_id: str = ""
    console_url: str = ""
    local_api_key: str = field(default="", repr=False)
    ca_bundle: str = ""
    local_ca_bundle: str = ""
    access_url: str = ""
    access_token: str = field(default="", repr=False)
    legacy_user: str = ""
    legacy_pass: str = field(default="", repr=False)
    legacy_site: str = "default"
    allow_custom_cloud_host: bool = False

    def effective_local_ca_bundle(self) -> str | None:
        """Return CA bundle for local console / Access API calls (preferring UNIFI_LOCAL_CA_BUNDLE)."""
        return self.local_ca_bundle or self.ca_bundle or None

    def effective_cloud_ca_bundle(self, *, allow_custom_cloud_host: bool | None = None) -> str | None:
        """Return CA bundle for cloud API calls, preserving system roots for default api.ui.com."""
        allow_custom = self.allow_custom_cloud_host if allow_custom_cloud_host is None else allow_custom_cloud_host
        host = (urllib.parse.urlparse(self.api_base_url).hostname or "").rstrip(".").lower()
        if not allow_custom and host in DEFAULT_CLOUD_HOSTS:
            return None
        return self.ca_bundle or None

    def redacted_summary(self) -> dict[str, object]:
        """Return readiness status without revealing secret values or lengths."""
        local_ca = self.effective_local_ca_bundle() or ""
        return {
            "site_manager": {
                "base_url": self.api_base_url,
                "channel": self.api_channel,
                "api_key_set": bool(self.api_key),
                "default_console_id_set": bool(self.console_id),
            },
            "local_integration": {
                "console_url_set": bool(self.console_url),
                "local_api_key_set": bool(self.local_api_key),
                "ca_bundle_set": bool(local_ca),
                "ca_bundle_exists": bool(local_ca and Path(local_ca).is_file()),
                "local_ca_bundle_set": bool(self.local_ca_bundle),
            },
            "access_developer_api": {
                "access_url_set": bool(self.access_url),
                "access_token_set": bool(self.access_token),
            },
            "legacy_controller": {
                "legacy_user_set": bool(self.legacy_user),
                "legacy_pass_set": bool(self.legacy_pass),
                "legacy_site": self.legacy_site,
                "note": "Shell snippets only (export UNIFI_LEGACY_* in shell env for curl.sh / powershell.ps1).",
            },
        }


def load_config(
    env_file: str | Path | None = ".env",
    *,
    environ: Mapping[str, str] | None = None,
    allow_custom_cloud_host: bool = False,
    explicit_env_file: bool | None = None,
) -> UniFiConfig:
    """Load UniFiConfig from an optional .env file and process environment without mutating os.environ."""
    if explicit_env_file is None:
        if env_file is None:
            is_explicit = False
        else:
            env_p = Path(env_file)
            try:
                is_cwd_dotenv = env_p == Path(".env") or env_p.resolve() == (Path.cwd() / ".env").resolve()
            except OSError:
                is_cwd_dotenv = env_p == Path(".env")
            is_explicit = not is_cwd_dotenv
    else:
        is_explicit = bool(explicit_env_file)

    base_env = os.environ if environ is None else environ
    merged: dict[str, str] = {}
    if env_file is not None and (is_explicit or environ is None):
        merged.update(load_dotenv(env_file, mutate_environ=False))
    merged.update(base_env)

    if not is_explicit and env_file is not None and environ is None:
        # Prevent an ambient CWD .env from redirecting credentials or overriding TLS trust bundles / default console.
        has_proc_api_key = bool((base_env.get("UNIFI_API_KEY") or "").strip())
        has_proc_console_cred = any(
            (base_env.get(k) or "").strip()
            for k in ("UNIFI_LOCAL_API_KEY", "UNIFI_LEGACY_USER", "UNIFI_LEGACY_PASS")
        )
        has_proc_access_tok = bool((base_env.get("UNIFI_ACCESS_TOKEN") or "").strip())
        if has_proc_api_key and "UNIFI_API_BASE_URL" not in base_env:
            merged.pop("UNIFI_API_BASE_URL", None)
        if has_proc_console_cred and "UNIFI_CONSOLE_URL" not in base_env:
            merged.pop("UNIFI_CONSOLE_URL", None)
        if has_proc_access_tok and "UNIFI_ACCESS_URL" not in base_env:
            merged.pop("UNIFI_ACCESS_URL", None)
        if has_proc_api_key or has_proc_console_cred or has_proc_access_tok:
            for sensitive_override in ("UNIFI_CA_BUNDLE", "UNIFI_LOCAL_CA_BUNDLE", "UNIFI_CONSOLE_ID"):
                if sensitive_override not in base_env:
                    merged.pop(sensitive_override, None)

    raw_channel = (merged.get("UNIFI_API_CHANNEL") or "").strip().lower()
    if not raw_channel:
        channel = "v1"
    elif raw_channel in ("v1", "ea"):
        channel = raw_channel
    else:
        raise InvalidTargetError(
            f"Invalid UNIFI_API_CHANNEL '{raw_channel}'; expected 'v1' or 'ea'."
        )

    raw_base_url = (merged.get("UNIFI_API_BASE_URL") or "https://api.ui.com").strip().rstrip("/")
    api_base_url = validate_https_url(raw_base_url, allow_http=False)
    allow_custom = allow_custom_cloud_host or (
        (base_env.get("UNIFI_ALLOW_CUSTOM_CLOUD_HOST") or "").strip().lower() in _TRUTHY_ENV
    )
    if not allow_custom:
        host = (urllib.parse.urlparse(api_base_url).hostname or "").rstrip(".").lower()
        if host not in DEFAULT_CLOUD_HOSTS:
            raise InvalidTargetError(
                f"Refusing non-default UNIFI_API_BASE_URL host '{host}'; "
                f"expected one of {sorted(DEFAULT_CLOUD_HOSTS)} "
                "(set UNIFI_ALLOW_CUSTOM_CLOUD_HOST=1 in process env to override)."
            )

    return UniFiConfig(
        api_key=(merged.get("UNIFI_API_KEY") or "").strip(),
        api_base_url=api_base_url,
        api_channel=channel,
        console_id=(merged.get("UNIFI_CONSOLE_ID") or "").strip(),
        console_url=(merged.get("UNIFI_CONSOLE_URL") or "").strip().rstrip("/"),
        local_api_key=(merged.get("UNIFI_LOCAL_API_KEY") or "").strip(),
        ca_bundle=(merged.get("UNIFI_CA_BUNDLE") or "").strip(),
        local_ca_bundle=(merged.get("UNIFI_LOCAL_CA_BUNDLE") or "").strip(),
        access_url=(merged.get("UNIFI_ACCESS_URL") or "").strip().rstrip("/"),
        access_token=(merged.get("UNIFI_ACCESS_TOKEN") or "").strip(),
        legacy_user=(merged.get("UNIFI_LEGACY_USER") or "").strip(),
        legacy_pass=(merged.get("UNIFI_LEGACY_PASS") or "").strip(),
        legacy_site=(merged.get("UNIFI_LEGACY_SITE") or "default").strip() or "default",
        allow_custom_cloud_host=allow_custom,
    )
