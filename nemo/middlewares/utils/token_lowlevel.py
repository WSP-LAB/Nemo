"""
Low-level token signing and verification primitives.

Shared by the task and data authorization managers to issue and validate the
tokens they attach to agent state and tool call requests. This module has no
knowledge of task/data semantics; it only signs and verifies opaque claims.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import time
from typing import Any

_SIGNING_KEY_ENV_VAR = "NEMO_TOKEN_SIGNING_KEY"
_DEFAULT_TTL_SECONDS = 300


def _get_signing_key() -> bytes:
    """Return the process-wide signing key, raising if none is configured."""
    key = os.environ.get(_SIGNING_KEY_ENV_VAR)
    if not key:
        raise RuntimeError(
            f"Environment variable '{_SIGNING_KEY_ENV_VAR}' must be set to sign or verify tokens."
        )
    return key.encode("utf-8")


def sign_claims(claims: dict[str, Any]) -> str:
    """
    Compute an HMAC-SHA256 signature over a claims mapping.

    Args:
        claims: Ordered mapping of claim names to JSON-serializable values.

    Returns:
        Hex-encoded signature binding the claims.
    """
    canonical = "&".join(f"{key}={claims[key]!r}" for key in sorted(claims))
    return hmac.new(_get_signing_key(), canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_signature(claims: dict[str, Any], signature: str) -> bool:
    """
    Check that signature matches the HMAC computed over claims.

    Args:
        claims: The claims the signature was supposedly computed over.
        signature: Hex-encoded signature to verify.

    Returns:
        True when the signature is valid for claims, False otherwise.
    """
    expected = sign_claims(claims)
    return hmac.compare_digest(expected, signature)


def issue_timestamps(ttl_seconds: int = _DEFAULT_TTL_SECONDS) -> tuple[float, float]:
    """
    Compute an (issued_at, expires_at) pair for a token with the given TTL.

    Args:
        ttl_seconds: How long the token should remain valid for, in seconds.

    Returns:
        Tuple of (issued_at, expires_at) unix timestamps.
    """
    issued_at = time.time()
    return issued_at, issued_at + ttl_seconds


def is_expired(expires_at: float) -> bool:
    """Return True when expires_at is in the past relative to now."""
    return time.time() >= expires_at
