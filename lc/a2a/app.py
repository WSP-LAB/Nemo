"""Custom HTTP app for LangGraph Agent Server that secures its A2A endpoints.

Register it in ``langgraph.json`` next to the auth handler::

    "http": {"app": "./src/agent/app.py:app"},
    "auth": {"path": "./src/agent/auth.py:auth"}

The middleware of a custom app wraps the built-in routes, so the A2A security
middleware sees every agent card response and adds the security schemes to it,
while the server keeps running the A2A protocol itself. Callers are
authenticated by lc.a2a.auth, on /a2a and the native routes alike.

── What each agent requires is its own ─────────────────────────────────
``src/agent/app.py`` names the agent's policy file::

    from pathlib import Path
    from lc.a2a.app import create_app

    app = create_app(policy_path=Path(__file__).with_name("security_policy.json"))

so an orchestrator open to users and a worker reachable only inside the mesh
can require different things. The format is in lc.a2a.policy. Calling
``create_app()`` with nothing keeps the old behaviour: a token, mTLS and an
API key, all required.

mTLS is enforced by the mesh sidecar, not by this app. The issuer and token
endpoint come from the NEMO_OAUTH_* variables (see lc.oauth.settings) and are
filled into the card here, so the policy files stay free of deployment
addresses.
"""

from __future__ import annotations

import logging
from pathlib import Path

import httpx
from starlette.applications import Starlette
from starlette.middleware import Middleware

from lc.oauth import OAuthSettings
from lc.a2a.agent_card import AgentCardMiddleware
from lc.a2a.policy import SecurityPolicy

LOGGER = logging.getLogger("lc.a2a.app")


def _authorization_url(issuer: str) -> str | None:
    """Where the realm sends a person to sign in, from its own metadata.

    Only a policy declaring the ``authorizationCode`` flow needs this, so a
    realm that does not publish the endpoint is not an error here: render()
    raises, with the scheme named, if such a policy is actually loaded. The
    lookup is its own request rather than a property on OAuthSettings so that
    the shared module keeps serving the agent-to-agent flow unchanged.
    """
    try:
        response = httpx.get(
            f"{issuer}/.well-known/openid-configuration", timeout=10
        )
        response.raise_for_status()
        return response.json().get("authorization_endpoint")
    except (httpx.HTTPError, ValueError) as error:
        LOGGER.warning(
            "could not read the authorization endpoint from %s (%s); a policy "
            "asking for the authorizationCode flow will fail to render",
            issuer,
            error,
        )
        return None


def create_app(
    policy: SecurityPolicy | None = None,
    *,
    policy_path: str | Path | None = None,
) -> Starlette:
    """Build the wrapping app that secures this agent's cards.

    Args:
        policy: An already-loaded policy. Wins over ``policy_path``.
        policy_path: JSON policy to load. When both are omitted the built-in
            default applies, which requires a token, mTLS and an API key.
    """
    if policy is None:
        policy = (
            SecurityPolicy.from_file(policy_path)
            if policy_path is not None
            else SecurityPolicy.default()
        )

    settings = OAuthSettings.from_env()
    card = policy.render(
        issuer=settings.issuer,
        token_url=settings.token_url,
        audience=settings.audience,
        authorization_url=_authorization_url(settings.issuer),
    )

    middleware = Middleware(
        AgentCardMiddleware,
        security_schemes=card["securitySchemes"],
        security_requirements=card["securityRequirements"],
    )
    return Starlette(middleware=[middleware])


app = create_app()
