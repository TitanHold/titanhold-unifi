"""Constant-time HMAC-SHA256 webhook signature verifier (stdlib-only).

Supports common header encodings seen across UniFi Access webhook setups:
1. Timestamped:  t=<unix_seconds>,v1=<hex_digest>  (signs "<t>.<raw_body>")
2. Prefixed hex: sha256=<hex_digest>               (signs "<raw_body>")
3. Bare hex:     <hex_digest>                      (signs "<raw_body>")

Always confirm the exact header name and signing format against your installed
UniFi Access application version's developer documentation.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import math
import re
import time

_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
MAX_TIMESTAMP_DIGITS = 12
MAX_V1_CANDIDATES = 10


@dataclass(frozen=True)
class WebhookVerificationResult:
    valid: bool
    mode: str
    reason: str
    timestamp: int | None = None
    replay_protected: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "valid": self.valid,
            "mode": self.mode,
            "reason": self.reason,
            "timestamp": self.timestamp,
            "replay_protected": self.replay_protected,
        }


def _hmac_hex(secret: str, message: bytes) -> str:
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def verify_access_webhook_signature(
    raw_body: bytes,
    signature_header: str,
    secret: str,
    *,
    tolerance_seconds: int | None = 300,
    now: float | int | None = None,
    require_timestamp: bool = False,
    allowed_modes: set[str] | frozenset[str] | None = None,
) -> WebhookVerificationResult:
    """Verify an HMAC-SHA256 webhook signature over exact raw request bytes.

    tolerance_seconds=0 enforces a strict 0-second replay window; pass
    tolerance_seconds=None to explicitly disable replay timestamp checking.
    """
    if tolerance_seconds is not None:
        if (
            isinstance(tolerance_seconds, bool)
            or not isinstance(tolerance_seconds, int)
            or tolerance_seconds < 0
        ):
            raise ValueError("tolerance_seconds must be a non-negative int or None.")
    if now is not None and (isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now)):
        raise ValueError("now must be a finite number or None.")

    if not secret:
        return WebhookVerificationResult(False, "none", "Webhook secret must not be empty.")
    header = (signature_header or "").strip()
    if not header:
        return WebhookVerificationResult(False, "none", "Signature header is empty.")

    # Format 2: "sha256=<hex>" (single value, no commas)
    if header.lower().startswith("sha256=") and "," not in header:
        if allowed_modes is not None and "sha256_prefix" not in allowed_modes:
            return WebhookVerificationResult(False, "sha256_prefix", "Signature mode 'sha256_prefix' is not allowed.")
        if require_timestamp:
            return WebhookVerificationResult(False, "sha256_prefix", "Timestamped signature is required.")
        sig_hex = header.split("=", 1)[1].strip().lower()
        if not _HEX64_RE.match(sig_hex):
            return WebhookVerificationResult(False, "sha256_prefix", "Malformed sha256= hex digest.")
        expected = _hmac_hex(secret, raw_body).encode("ascii")
        if hmac.compare_digest(sig_hex.encode("ascii"), expected):
            return WebhookVerificationResult(True, "sha256_prefix", "Signature matched.", replay_protected=False)
        return WebhookVerificationResult(False, "sha256_prefix", "Signature mismatch.")

    # Format 3: bare 64-char ASCII hex digest
    if "," not in header and "=" not in header:
        sig_hex = header.lower()
        if _HEX64_RE.match(sig_hex):
            if allowed_modes is not None and "raw_hex" not in allowed_modes:
                return WebhookVerificationResult(False, "raw_hex", "Signature mode 'raw_hex' is not allowed.")
            if require_timestamp:
                return WebhookVerificationResult(False, "raw_hex", "Timestamped signature is required.")
            expected = _hmac_hex(secret, raw_body).encode("ascii")
            if hmac.compare_digest(sig_hex.encode("ascii"), expected):
                return WebhookVerificationResult(True, "raw_hex", "Signature matched.", replay_protected=False)
            return WebhookVerificationResult(False, "raw_hex", "Signature mismatch.")
        return WebhookVerificationResult(False, "unknown", "Unrecognized signature header format.")

    # Format 1: timestamped "t=<unix>,v1=<hex>[,v1=<hex>...]"
    t_values: list[str] = []
    v1_values: list[str] = []
    has_kv_format = False
    malformed = False
    for raw_part in header.split(","):
        part = raw_part.strip()
        if not part or "=" not in part:
            malformed = True
            continue
        k, v = part.split("=", 1)
        key = k.strip()
        val = v.strip()
        if key == "t":
            has_kv_format = True
            t_values.append(val)
        elif key == "v1":
            has_kv_format = True
            v1_values.append(val.lower())

    if not has_kv_format:
        return WebhookVerificationResult(False, "unknown", "Unrecognized signature header format.")
    if allowed_modes is not None and "timestamped_v1" not in allowed_modes:
        return WebhookVerificationResult(False, "timestamped_v1", "Signature mode 'timestamped_v1' is not allowed.")
    if malformed or len(t_values) != 1 or not v1_values:
        return WebhookVerificationResult(False, "timestamped_v1", "Malformed t=/v1= signature header.")

    ts_raw = t_values[0]
    if not ts_raw or not ts_raw.isascii() or not ts_raw.isdigit() or len(ts_raw) > MAX_TIMESTAMP_DIGITS:
        return WebhookVerificationResult(False, "timestamped_v1", "Malformed t= timestamp value.")
    ts_val = int(ts_raw)
    if len(v1_values) > MAX_V1_CANDIDATES:
        return WebhookVerificationResult(
            False,
            "timestamped_v1",
            f"Too many v1= signature candidates (max {MAX_V1_CANDIDATES}).",
            timestamp=ts_val,
        )
    if tolerance_seconds is not None:
        ref: int | float = (time.time_ns() // 1_000_000_000) if now is None else now
        if isinstance(ref, float) and not math.isfinite(ref):
            raise ValueError("now must be a finite number.")
        low = ts_val - tolerance_seconds
        high = ts_val + tolerance_seconds
        if ref < low or ref > high:
            return WebhookVerificationResult(
                False,
                "timestamped_v1",
                f"Timestamp outside replay tolerance window ({tolerance_seconds}s).",
                timestamp=ts_val,
            )

    valid_candidates = [cand for cand in v1_values if _HEX64_RE.match(cand)]
    if not valid_candidates:
        return WebhookVerificationResult(False, "timestamped_v1", "Malformed v1= hex digest.", timestamp=ts_val)

    expected = _hmac_hex(secret, ts_raw.encode("ascii") + b"." + raw_body).encode("ascii")
    matched = False
    for cand in valid_candidates:
        if hmac.compare_digest(cand.encode("ascii"), expected):
            matched = True
    if matched:
        return WebhookVerificationResult(
            True,
            "timestamped_v1",
            "Signature matched.",
            timestamp=ts_val,
            replay_protected=(tolerance_seconds is not None),
        )
    return WebhookVerificationResult(False, "timestamped_v1", "Signature mismatch.", timestamp=ts_val)
