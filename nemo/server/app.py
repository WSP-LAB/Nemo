"""Custom HTTP app for LangGraph Agent Server that secures its A2A endpoints.

Register it in ``langgraph.json`` next to the auth handler::

    "http": {"app": "./src/agent/app.py:app"},
    "auth": {"path": "./src/agent/auth.py:auth"}

with ``src/agent/app.py`` containing ``from nemo.server.app import app``, or,
to customize the cards of one agent, building its own app::

    from nemo.a2a import strip_skill_metadata
    from nemo.server.app import config_from_env, create_app

    app = create_app(config_from_env(
        public_card_filter=strip_skill_metadata,
        extended_card_overrides={"skills": [...]},
    ))

Routes of a custom app take precedence over the built-in ones, and its
middleware wraps them, so the A2A security middleware sees every /a2a request
and agent card response while the server keeps running the A2A protocol
itself. nemo.server.auth still guards the native routes (/runs, /threads, ...)
with the same Bearer tokens.

Environment variables (on top of the NEMO_OAUTH_* ones, see nemo.oauth.settings):

    NEMO_A2A_MTLS_REQUIRED        "1" to advertise that callers must use mTLS
                                  (enforced by the mesh sidecar, not by this app)
    NEMO_A2A_SIGNING_KEY          path to a PEM private key that signs agent cards
    NEMO_A2A_SIGNING_ALG          default ES256
    NEMO_A2A_SIGNING_KID          key id put in the signature header
    NEMO_A2A_SIGNING_JKU          URL of the JWKS holding the public key
    NEMO_A2A_ALLOWED_METHODS      comma-separated v1.0 method names (default: all)
    NEMO_A2A_REQUIRED_EXTENSIONS  comma-separated extension URIs callers must activate
"""

from __future__ import annotations

import os
from dataclasses import replace
from typing import Any

from starlette.applications import Starlette
from starlette.middleware import Middleware

from nemo.a2a import (
    MTLS_SCHEME,
    OAUTH2_SCHEME,
    A2ASecurityConfig,
    A2ASecurityMiddleware,
    Authorize,
    CardSigner,
    bearer_authenticator,
    mtls_security_scheme,
    oauth2_security_scheme,
)
from nemo.oauth import JwtVerifier, OAuthSettings


def config_from_env(
    authorize: Authorize | None = None, **overrides: Any
) -> A2ASecurityConfig:
    """Build the config from environment variables; `overrides` replace any A2ASecurityConfig field."""
    settings = OAuthSettings.from_env()
    mtls_required = os.environ.get("NEMO_A2A_MTLS_REQUIRED", "0") == "1"

    def security_schemes() -> dict:
        schemes = {OAUTH2_SCHEME: oauth2_security_scheme(settings)}
        if mtls_required:
            schemes[MTLS_SCHEME] = mtls_security_scheme()
        return schemes

    # Every requirement in one entry must be met: a token and, if set, mTLS.
    requirement = {OAUTH2_SCHEME: []}
    if mtls_required:
        requirement[MTLS_SCHEME] = []

    signer = None
    if key_path := os.environ.get("NEMO_A2A_SIGNING_KEY"):
        with open(key_path, encoding="utf-8") as f:
            signer = CardSigner(
                f.read(),
                algorithm=os.environ.get("NEMO_A2A_SIGNING_ALG", "ES256"),
                key_id=os.environ.get("NEMO_A2A_SIGNING_KID"),
                jku=os.environ.get("NEMO_A2A_SIGNING_JKU"),
            )

    allowed_methods = os.environ.get("NEMO_A2A_ALLOWED_METHODS")
    config = A2ASecurityConfig(
        authenticate=bearer_authenticator(JwtVerifier(settings), settings.audience),
        authorize=authorize,
        security_schemes=security_schemes,
        security=[requirement],
        allowed_methods=_split(allowed_methods) if allowed_methods else None,
        required_extensions=_split(os.environ.get("NEMO_A2A_REQUIRED_EXTENSIONS", "")),
        signer=signer,
    )
    return replace(config, **overrides)


def create_app(config: A2ASecurityConfig) -> Starlette:
    return Starlette(middleware=[Middleware(A2ASecurityMiddleware, config=config)])


def _split(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


app = create_app(config_from_env())
