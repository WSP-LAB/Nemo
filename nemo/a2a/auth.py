"""Authenticate A2A callers and describe that to peers on the agent card."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from typing import Any

from nemo.a2a.config import Authenticate
from nemo.oauth import Claims, JwtVerifier, OAuthSettings, TokenVerificationError

OAUTH2_SCHEME = "oauth2"
MTLS_SCHEME = "mtls"


def bearer_authenticator(verifier: JwtVerifier, audience: str) -> Authenticate:
    """Verify `Authorization: Bearer <jwt>` the same way nemo.server.auth does."""

    async def authenticate(headers: Mapping[str, str]) -> Claims | None:
        authorization = headers.get("authorization")
        if not authorization:
            return None
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise TokenVerificationError("Bearer token required")
        # verify() may fetch the JWKS over the network; keep it off the event loop.
        return await asyncio.to_thread(verifier.verify, token.strip(), audience=audience)

    return authenticate


def oauth2_security_scheme(settings: OAuthSettings) -> dict[str, Any]:
    """
    Advertise the realm peers get tokens from.

    Peers are agents, so they obtain tokens with the client credentials grant
    (or exchange one, RFC 8693, at the same token endpoint).
    """
    return {
        "type": "oauth2",
        "description": f"Access token issued by {settings.issuer} for audience '{settings.audience}'",
        "oauth2MetadataUrl": f"{settings.issuer}/.well-known/openid-configuration",
        "flows": {"clientCredentials": {"tokenUrl": settings.token_url, "scopes": {}}},
    }


def mtls_security_scheme() -> dict[str, Any]:
    """Advertise that callers must connect over mTLS (enforced by the mesh sidecar)."""
    return {
        "type": "mutualTLS",
        "description": "Workload identity (SPIFFE SVID) presented to the Istio sidecar",
    }
