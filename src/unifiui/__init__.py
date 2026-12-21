"""Zero-dependency UniFi Site Manager & Integration API toolkit."""

from .client import (
    InvalidTargetError,
    ReadOnlyViolationError,
    UniFiAPIError,
    UniFiClient,
    UniFiError,
    redact_secret,
    validate_https_url,
    validate_identifier,
    validate_proxy_subpath,
)
from .config import UniFiConfig, load_config, load_dotenv

__version__ = "0.1.0"

__all__ = [
    "InvalidTargetError",
    "ReadOnlyViolationError",
    "UniFiAPIError",
    "UniFiClient",
    "UniFiConfig",
    "UniFiError",
    "__version__",
    "load_config",
    "load_dotenv",
    "redact_secret",
    "validate_https_url",
    "validate_identifier",
    "validate_proxy_subpath",
]
