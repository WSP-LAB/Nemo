"""Custom HTTP app for LangGraph Agent Server that secures its A2A endpoints.

Register it in ``langgraph.json`` next to the auth handler::

    "http": {"app": "./src/agent/app.py:app"},
    "auth": {"path": "./src/agent/auth.py:auth"}

with ``src/agent/app.py`` containing ``from nemo.a2a.app import app``.

The middleware of a custom app wraps the built-in routes, so the A2A security
middleware sees every agent card response and adds the security schemes to it,
while the server keeps running the A2A protocol itself. Callers are
authenticated by nemo.a2a.auth, on /a2a and the native routes alike.

Callers must present an access token, mTLS and an API key; the card
advertises all three.
mTLS is enforced by the mesh sidecar, not by this app. Configuration comes
from the NEMO_OAUTH_* variables (see nemo.oauth.settings).
"""

from __future__ import annotations

from starlette.applications import Starlette
from starlette.middleware import Middleware

from nemo.oauth import OAuthSettings
from nemo.a2a.agent_card import API_KEY_HEADER, AgentCardMiddleware


def create_app() -> Starlette:
    settings = OAuthSettings.from_env()
    middleware = Middleware(
        AgentCardMiddleware,
        # A2A v1.0 SecurityScheme: each scheme is wrapped in its oneof field.
        security_schemes={
            # Peers are agents: they get a token with the client credentials
            # grant, or exchange one (RFC 8693) at the same token endpoint.
            "oauth2": {
                "oauth2SecurityScheme": {
                    "description": f"Access token issued by {settings.issuer} for audience '{settings.audience}'",
                    "flows": {"clientCredentials": {"tokenUrl": settings.token_url, "scopes": {}}},
                    "oauth2MetadataUrl": f"{settings.issuer}/.well-known/openid-configuration",
                }
            },
            "mtls": {
                "mtlsSecurityScheme": {
                    "description": "Workload identity (SPIFFE SVID) presented to the Istio sidecar",
                }
            },
            "apikey": {
                "apiKeySecurityScheme": {
                    "description": "API key issued to the calling agent",
                    "location": "header",
                    "name": API_KEY_HEADER,
                }
            },
        },
        # Schemes in one entry are all required: a token, mTLS and an API key.
        security_requirements=[
            {"schemes": {"oauth2": {"list": []}, "mtls": {"list": []}, "apikey": {"list": []}}}
        ],
    )
    return Starlette(middleware=[middleware])


app = create_app()
