"""Authentication handler for LangGraph Agent Server.

Register it in ``langgraph.json`` next to the custom app::

    "auth": {"path": "./src/agent/auth.py:auth"}

with ``src/agent/auth.py`` naming the same policy file ``app.py`` advertises::

    from pathlib import Path
    from lc.a2a.auth import build_auth

    auth = build_auth(policy_path=Path(__file__).with_name("security_policy.json"))

── What it checks is what the card promised ────────────────────────────
One policy file feeds both sides: ``lc.a2a.app`` renders it onto the agent
card, and this handler enforces it. A worker that drops ``apiKey`` from its
card stops demanding one here in the same edit, so the card cannot advertise
something nobody checks, nor reject a caller that prepared exactly what the
card asked for.

``requirements`` is a list of alternatives. Each is tried in turn and the first
one the caller satisfies wins. When none does, the **first** alternative's
failure is returned: a stable answer, rather than one that lets a caller probe
which combination the server would have preferred.

Fetching the public agent card stays open. Peers read it to learn how to
authenticate, so they cannot already hold a token.

── Per-scheme ──────────────────────────────────────────────────────────
``oauth2`` / ``http`` / ``openIdConnect``
    ``Authorization: Bearer <jwt>``, verified against the realm's JWKS for
    signature, issuer, audience and expiry, then the scopes the requirement
    names must all be present on the token.

``mtls``
    Who terminates TLS decides what can be checked, so the scheme says::

        {"type": "mtls", "verify": "sidecar"}   default; the mesh enforced it
        {"type": "mtls", "verify": "xfcc", "allowedPeers": ["spiffe://..."]}

    ``sidecar`` means this process never saw a certificate and says so in the
    result rather than claiming a check it did not make. ``xfcc`` reads the
    peer SPIFFE ID out of the header Envoy sets, which is only trustworthy
    where a sidecar is guaranteed to be in front and to overwrite it.

``apiKey``
    Taken from the header the card names and compared against the keys this
    deployment shares (``A2A_API_KEY``, or ``NEMO_A2A_API_KEYS`` for a list).
    One key is shared, so it says the caller belongs to this deployment, not
    which caller it is -- the token and mTLS schemes answer that. An agent
    whose card asks for a key it has none configured for does not start.

The verified token is kept on the user object so the middlewares can exchange
it further down the delegation chain.
"""

from __future__ import annotations

import asyncio
import hmac
import logging
import os
from pathlib import Path
from urllib.parse import unquote

from langgraph_sdk import Auth

from lc.a2a.agent_card import A2APaths
from lc.a2a.policy import SecurityPolicy
from lc.oauth import JwtVerifier, OAuthSettings, TokenVerificationError

LOGGER = logging.getLogger("lc.a2a.auth")

# ASGI header names arrive lowercase, as bytes.
_XFCC_HEADER = b"x-forwarded-client-cert"

# Scheme types that put a name on the caller by themselves.
_TOKEN_TYPES = frozenset({"oauth2", "http", "openIdConnect"})


class _Rejected(Exception):
    """One alternative was not satisfied. Carries the answer to send."""

    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


def _split_unquoted(text: str, separator: str) -> list[str]:
    """Split on ``separator`` while ignoring separators inside double quotes.

    A Subject DN contains commas, and Envoy quotes any value that holds one, so
    splitting naively would cut an element in half.
    """
    parts: list[str] = []
    current: list[str] = []
    quoted = escaped = False
    for char in text:
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif char == separator and not quoted:
            parts.append("".join(current))
            current = []
            continue
        current.append(char)
    parts.append("".join(current))
    return [part for part in parts if part.strip()]


def _peer_from_xfcc(raw: bytes | None) -> str:
    """Pull the immediate peer's SPIFFE ID out of Envoy's XFCC header.

    One element per proxy hop, separated by ``,``, outermost hop first. Only the
    LAST element was written by our own sidecar; the earlier ones were forwarded
    and a caller can put whatever it likes there. Reading the first element lets
    any peer claim any identity.

    This trusts the header only because the sidecar overwrites what it forwards.
    That holds under STRICT mTLS with SANITIZE_SET forwarding; under
    APPEND_FORWARD the last element is still ours, which is why we read it.
    """
    if not raw:
        raise _Rejected(401, "client certificate required")
    elements = _split_unquoted(raw.decode("latin-1"), ",")
    if not elements:
        raise _Rejected(401, "client certificate required")
    for part in _split_unquoted(elements[-1], ";"):
        key, _, value = part.partition("=")
        if key.strip().upper() == "URI":
            peer = unquote(value.strip().strip('"'))
            if peer.startswith("spiffe://"):
                return peer
    raise _Rejected(403, "client certificate carries no SPIFFE ID")


def _configured_api_keys() -> tuple[str, ...]:
    """Keys this agent accepts, newest configuration first.

    One key is shared across the deployment, so the value an agent sends
    (``A2A_API_KEY``, read by lc.a2a.client) is also the one it accepts, and
    the fallback keeps a single source of truth: two variables holding the
    same secret drift, and the drift only shows as a 403 under load.
    ``NEMO_A2A_API_KEYS`` still wins and takes a comma separated list, which
    is what a rotation or a move to per-caller keys needs.
    """
    raw = os.environ.get("NEMO_A2A_API_KEYS") or os.environ.get("A2A_API_KEY", "")
    return tuple(key.strip() for key in raw.split(",") if key.strip())


def _header_value(headers: dict[bytes, bytes], name: str) -> str | None:
    found = headers.get(name.lower().encode())
    return found.decode() if found is not None else None


def build_auth(
    policy: SecurityPolicy | None = None,
    *,
    policy_path: str | Path | None = None,
) -> Auth:
    """Build the handler that enforces this agent's own policy.

    Args:
        policy: An already-loaded policy. Wins over ``policy_path``.
        policy_path: JSON policy to load; the same file ``app.py`` renders onto
            the card. With neither, the built-in default applies.
    """
    if policy is None:
        policy = (
            SecurityPolicy.from_file(policy_path)
            if policy_path is not None
            else SecurityPolicy.default()
        )

    settings = OAuthSettings.from_env()
    verifier = JwtVerifier(settings)
    paths = A2APaths()
    allowed_keys = _configured_api_keys()

    # Refuse at startup anything this handler would advertise but not enforce
    # as written. A card that promises one check and gets another is the exact
    # drift the shared policy file exists to prevent.
    discovery = f"{settings.issuer}/.well-known/openid-configuration"
    for name, spec in policy.schemes.items():
        if spec["type"] == "http" and spec.get("scheme", "bearer").lower() != "bearer":
            raise ValueError(
                f"{policy.source}: scheme '{name}' advertises http "
                f"{spec.get('scheme')!r}, but this handler only verifies bearer "
                "tokens. Drop the scheme or implement it here first."
            )
        if spec["type"] == "openIdConnect":
            declared = spec.get("openIdConnectUrl")
            if declared and declared != discovery:
                raise ValueError(
                    f"{policy.source}: scheme '{name}' points callers at {declared}, "
                    f"but tokens are verified against {discovery} (NEMO_OAUTH_ISSUER). "
                    "A caller following the card would be rejected."
                )
        if spec["type"] == "apiKey":
            if spec.get("in", "header") != "header":
                raise ValueError(
                    f"{policy.source}: scheme '{name}' puts the key in "
                    f"{spec.get('in')!r}, but authenticate() is handed headers only, "
                    "so that is a check this handler cannot make."
                )
            if not allowed_keys:
                raise ValueError(
                    f"{policy.source}: scheme '{name}' is advertised as required, but "
                    "no key is configured (A2A_API_KEY, or NEMO_A2A_API_KEYS). The key "
                    "would be required to be present and compared against nothing, "
                    "which is a card asking for a credential this agent does not check."
                )

    # An alternative that wants an API key but establishes no identity in this
    # process has nothing to compare the key against, because the owner of a
    # key is decided from the identity another scheme proved.
    for index, entry in enumerate(policy.requirements):
        names_identity = any(
            policy.schemes[name]["type"] in _TOKEN_TYPES
            or (
                policy.schemes[name]["type"] == "mtls"
                and policy.schemes[name].get("verify", "sidecar") != "sidecar"
            )
            for name in entry
        )
        wants_key = any(policy.schemes[name]["type"] == "apiKey" for name in entry)
        if wants_key and not names_identity:
            raise ValueError(
                f"{policy.source}: securityRequirements[{index}] requires an API key "
                "but nothing in it establishes the caller's identity in this process. "
                "Add a token "
                'scheme, or set the mtls scheme to {"verify": "xfcc"}.'
            )
    auth = Auth()

    def _check_token(authorization: str | None):
        scheme, _, token = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise _Rejected(401, "Bearer token required")
        return token

    def _check_api_key(headers: dict[bytes, bytes], spec) -> str:
        # The location and the presence of a key were settled at startup, so
        # here the key is always compared and never merely required.
        presented = _header_value(headers, spec["name"])
        if not presented:
            raise _Rejected(401, "API key required")
        if not any(hmac.compare_digest(presented, known) for known in allowed_keys):
            raise _Rejected(403, "invalid API key")
        return presented

    async def _satisfy(entry, authorization, headers) -> Auth.types.MinimalUserDict:
        """Try one alternative. Returns the user, or raises _Rejected."""
        claims = token = api_key = peer = None
        verified: list[str] = []      # this process checked it
        trusted: list[str] = []       # the mesh was taken at its word

        for name, scopes in entry.items():
            spec = policy.schemes[name]
            kind = spec["type"]

            if kind in _TOKEN_TYPES:
                token = _check_token(authorization)
                try:
                    claims = await asyncio.to_thread(
                        verifier.verify, token, audience=settings.audience
                    )
                except TokenVerificationError as error:
                    raise _Rejected(401, str(error)) from error
                missing = [scope for scope in scopes if scope not in claims.scopes]
                if missing:
                    raise _Rejected(403, "token is missing scopes: " + ", ".join(missing))
                verified.append(name)

            elif kind == "mtls":
                if spec.get("verify", "sidecar") == "sidecar":
                    trusted.append(name)
                    continue
                peer = _peer_from_xfcc(headers.get(_XFCC_HEADER))
                allowed_peers = spec.get("allowedPeers")
                if allowed_peers and peer not in allowed_peers:
                    raise _Rejected(403, "peer is not allowed to call this agent")
                verified.append(name)

            elif kind == "apiKey":
                api_key = _check_api_key(headers, spec)
                verified.append(name)

            else:  # pragma: no cover - policy.py rejects unknown types
                raise _Rejected(500, f"cannot enforce scheme type {kind!r}")

        identity = (claims.subject if claims else None) or peer
        if not identity:
            raise _Rejected(403, "no scheme in this requirement identifies the caller")

        user: dict = {
            "identity": identity,
            "permissions": list(claims.scopes) if claims else [],
            "is_authenticated": True,
            # Honest about which layers this process actually inspected.
            "verified_schemes": verified,
            "trusted_schemes": trusted,
        }
        if token:
            user["access_token"] = token
        if api_key:
            user["api_key"] = api_key
        if peer:
            user["peer_spiffe_id"] = peer
        return user  # type: ignore[return-value]

    @auth.authenticate
    async def authenticate(
        authorization: str | None, path: str, method: str, headers: dict[bytes, bytes]
    ) -> Auth.types.MinimalUserDict:
        # Peers must be able to read the card before they can satisfy it.
        if paths.is_public_card_request(path, method):
            return {"identity": "anonymous", "permissions": [], "is_authenticated": False}

        first: _Rejected | None = None
        for entry in policy.requirements:
            try:
                return await _satisfy(entry, authorization, headers)
            except _Rejected as rejected:
                first = first or rejected
                LOGGER.info("requirement not satisfied: %s", rejected.detail)

        assert first is not None  # policy.py guarantees at least one requirement
        raise Auth.exceptions.HTTPException(status_code=first.status, detail=first.detail)

    return auth


_default: Auth | None = None


def __getattr__(name: str) -> Auth:
    """Build the default handler on first use, not on import.

    ``auth`` stays importable for a server registering this module directly,
    but an agent that imports :func:`build_auth` to pass its own policy no
    longer pays for the default one. Constructing it reads the environment and
    refuses a card it could not enforce, so at import time it failed agents
    over a policy they had replaced -- an agent whose own policy declares no
    API key was stopped by the default policy's.
    """
    global _default
    if name != "auth":
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    if _default is None:
        _default = build_auth()
    return _default
