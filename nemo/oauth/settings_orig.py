"""OAuth settings for one agent process, loaded from environment variables.

Every agent is a confidential OAuth client registered in Keycloak. It needs to
know where the authorization server is, who it is (client_id) and how to prove
it (an mTLS client certificate issued by SPIRE, or a client secret for local
development).

Environment variables:

    NEMO_OAUTH_ISSUER         e.g. https://keycloak.example.org/realms/agents
    NEMO_OAUTH_CLIENT_ID      e.g. agent-a
    NEMO_OAUTH_AUDIENCE       audience this agent accepts on incoming tokens
                              (defaults to NEMO_OAUTH_CLIENT_ID)
    NEMO_OAUTH_CLIENT_CERT    path to the mTLS client certificate (PEM)
    NEMO_OAUTH_CLIENT_KEY     path to the mTLS client private key (PEM)
    NEMO_OAUTH_CLIENT_SECRET  client secret, used only when no certificate is set
    NEMO_OAUTH_CA_CERT        optional CA bundle for the authorization server
"""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class OAuthSettings:
    issuer: str
    client_id: str
    audience: str
    client_cert: str | None = None
    client_key: str | None = None
    client_secret: str | None = None
    ca_cert: str | None = None

    @property
    def token_url(self) -> str:
        return f"{self.issuer}/protocol/openid-connect/token"

    @property
    def jwks_url(self) -> str:
        return f"{self.issuer}/protocol/openid-connect/certs"

    @property
    def uses_mtls(self) -> bool:
        return bool(self.client_cert and self.client_key)

    @classmethod
    def from_env(cls) -> OAuthSettings:
        issuer = _require("NEMO_OAUTH_ISSUER").rstrip("/")
        client_id = _require("NEMO_OAUTH_CLIENT_ID")
        settings = cls(
            issuer=issuer,
            client_id=client_id,
            audience=os.environ.get("NEMO_OAUTH_AUDIENCE", client_id),
            client_cert=os.environ.get("NEMO_OAUTH_CLIENT_CERT"),
            client_key=os.environ.get("NEMO_OAUTH_CLIENT_KEY"),
            client_secret=os.environ.get("NEMO_OAUTH_CLIENT_SECRET"),
            ca_cert=os.environ.get("NEMO_OAUTH_CA_CERT"),
        )
        if not settings.uses_mtls and not settings.client_secret:
            raise RuntimeError(
                "Set NEMO_OAUTH_CLIENT_CERT and NEMO_OAUTH_CLIENT_KEY (mTLS) "
                "or NEMO_OAUTH_CLIENT_SECRET to authenticate this agent to Keycloak."
            )
        return settings


def _require(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Environment variable '{name}' must be set.")
    return value
