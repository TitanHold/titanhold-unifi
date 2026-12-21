"""Environment and .env configuration loader (zero secrets printed)."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
from typing import Mapping


def load_dotenv(path: str | Path = ".env", *, override: bool = False) -> dict[str, str]:
    """Load simple KEY=VALUE lines from a .env file into os.environ.

    Skips comments and blank lines, strips matching surrounding quotes, and
    never executes shell syntax. Returns the parsed key/value dict without
    logging values.
    """
    env_path = Path(path)
    if not env_path.is_file():
        return {}

    parsed: dict[str, str] = {}
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not key or not all(ch.isalnum() or ch == "_" for ch in key):
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        parsed[key] = value
        if override or key not in os.environ:
            os.environ[key] = value
    return parsed


@dataclass(frozen=True)
class UniFiConfig:
    """Configuration snapshot for UniFi cloud, proxy, local, and Access APIs."""

    api_key: str = ""
    api_base_url: str = "https://api.ui.com"
    api_channel: str = "v1"
    console_id: str = ""
    console_url: str = ""
    local_api_key: str = ""
    ca_bundle: str = ""
    access_url: str = ""
    access_token: str = ""
    legacy_user: str = ""
    legacy_pass: str = ""
    legacy_site: str = "default"

    def redacted_summary(self) -> dict[str, object]:
        """Return readiness status without revealing secret values or lengths."""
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
                "ca_bundle_set": bool(self.ca_bundle),
                "ca_bundle_exists": bool(self.ca_bundle and Path(self.ca_bundle).is_file()),
            },
            "access_developer_api": {
                "access_url_set": bool(self.access_url),
                "access_token_set": bool(self.access_token),
            },
            "legacy_controller": {
                "legacy_user_set": bool(self.legacy_user),
                "legacy_pass_set": bool(self.legacy_pass),
                "legacy_site": self.legacy_site,
            },
        }


def load_config(
    env_file: str | Path | None = ".env",
    *,
    environ: Mapping[str, str] | None = None,
) -> UniFiConfig:
    """Load UniFiConfig from an optional .env file and process environment."""
    if env_file is not None and environ is None:
        load_dotenv(env_file, override=False)
    env = os.environ if environ is None else environ

    channel = (env.get("UNIFI_API_CHANNEL") or "v1").strip().lower()
    if channel not in ("v1", "ea"):
        channel = "v1"

    return UniFiConfig(
        api_key=(env.get("UNIFI_API_KEY") or "").strip(),
        api_base_url=(env.get("UNIFI_API_BASE_URL") or "https://api.ui.com").strip().rstrip("/"),
        api_channel=channel,
        console_id=(env.get("UNIFI_CONSOLE_ID") or "").strip(),
        console_url=(env.get("UNIFI_CONSOLE_URL") or "").strip().rstrip("/"),
        local_api_key=(env.get("UNIFI_LOCAL_API_KEY") or "").strip(),
        ca_bundle=(env.get("UNIFI_CA_BUNDLE") or "").strip(),
        access_url=(env.get("UNIFI_ACCESS_URL") or "").strip().rstrip("/"),
        access_token=(env.get("UNIFI_ACCESS_TOKEN") or "").strip(),
        legacy_user=(env.get("UNIFI_LEGACY_USER") or "").strip(),
        legacy_pass=(env.get("UNIFI_LEGACY_PASS") or "").strip(),
        legacy_site=(env.get("UNIFI_LEGACY_SITE") or "default").strip() or "default",
    )
