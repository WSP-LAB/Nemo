"""Authentication handler for LangGraph Agent Server.

Register it in ``langgraph.json``::

    "auth": {"path": "./src/agent/auth.py:auth"}

with ``src/agent/auth.py`` containing ``from nemo.server.auth import auth``.

Every request (REST and A2A alike) must carry ``Authorization: Bearer <jwt>``
issued by the realm and addressed to this agent. The verified token is kept on
the user object so the middlewares can exchange it further down the chain.

The one exception is fetching the public A2A agent card: peers read it to
learn how to authenticate, so they cannot have a token yet.
"""

from __future__ import annotations

import asyncio

from langgraph_sdk import Auth

from nemo.a2a import A2APaths
from nemo.oauth import JwtVerifier, OAuthSettings, TokenVerificationError

auth = Auth()

_settings = OAuthSettings.from_env()
_verifier = JwtVerifier(_settings)
_a2a_paths = A2APaths()


@auth.authenticate
async def authenticate(
    authorization: str | None, path: str, method: str
) -> Auth.types.MinimalUserDict:
    if not authorization and _a2a_paths.is_public_card_request(path, method):
        return {"identity": "anonymous", "permissions": [], "is_authenticated": False}

    scheme, _, token = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise Auth.exceptions.HTTPException(status_code=401, detail="Bearer token required")
    try:
        # verify() may fetch the JWKS over the network; keep it off the event loop.
        claims = await asyncio.to_thread(_verifier.verify, token, audience=_settings.audience)
    except TokenVerificationError as error:
        raise Auth.exceptions.HTTPException(status_code=401, detail=str(error)) from error
    return {
        "identity": claims.subject,
        "permissions": claims.scopes,
        "is_authenticated": True,
        "access_token": token,
    }
