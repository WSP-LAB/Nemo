


"""OAuth settings for one agent process, loaded from environment variables.

Every agent is a confidential OAuth client registered with the authorization
server. It needs to know where that server is, who it is (client_id), and how
to prove it -- one of three ways (`client_auth_method`):

    client_secret    a shared secret, sent in the token request body.
    mtls_local_cert  present an mTLS client certificate the app itself holds
                     (NEMO_OAUTH_CLIENT_CERT/_KEY, PEM files).
    mtls_proxy       no credential in the request at all -- the mesh sidecar's
                     transparent mTLS to the authorization server *is* the
                     credential, matched there against the caller's SPIFFE
                     SAN URI (see docker/authz). The app never touches a cert.

`token_url`/`jwks_url` are resolved via OIDC discovery
(`{issuer}/.well-known/openid-configuration`) rather than hardcoded, so this
works against any spec-compliant authorization server, not one specific
product's URL convention.

Environment variables:

    NEMO_OAUTH_ISSUER             e.g. http://authz:8080
    NEMO_OAUTH_CLIENT_ID          e.g. agent-a
    NEMO_OAUTH_AUDIENCE           audience this agent accepts on incoming tokens
                                  (defaults to NEMO_OAUTH_CLIENT_ID)
    NEMO_OAUTH_CLIENT_AUTH_METHOD one of client_secret/mtls_local_cert/mtls_proxy
                                  (inferred from which of the below are set if omitted)
    NEMO_OAUTH_CLIENT_CERT        path to the mTLS client certificate (PEM)
    NEMO_OAUTH_CLIENT_KEY         path to the mTLS client private key (PEM)
    NEMO_OAUTH_CLIENT_SECRET      client secret, used only when no certificate is set
    NEMO_OAUTH_CA_CERT            optional CA bundle for the authorization server
"""

from __future__ import annotations

import functools
import os
from dataclasses import dataclass

import httpx


@functools.lru_cache(maxsize=None)
def _discovery_document(issuer: str) -> dict:
    response = httpx.get(f"{issuer}/.well-known/openid-configuration", timeout=10)
    response.raise_for_status()
    return response.json()


@dataclass(frozen=True)
class OAuthSettings:
    issuer: str
    client_id: str
    audience: str
    client_cert: str | None = None
    client_key: str | None = None
    client_secret: str | None = None
    ca_cert: str | None = None
    client_auth_method: str = "client_secret"

    @property
    def token_url(self) -> str:
        return _discovery_document(self.issuer)["token_endpoint"]

    @property
    def jwks_url(self) -> str:
        return _discovery_document(self.issuer)["jwks_uri"]

    @property
    def uses_mtls(self) -> bool:
        return self.client_auth_method == "mtls_local_cert"

    @classmethod
    def from_env(cls) -> OAuthSettings:
        issuer = _require("NEMO_OAUTH_ISSUER").rstrip("/")
        client_id = _require("NEMO_OAUTH_CLIENT_ID")
        client_cert = os.environ.get("NEMO_OAUTH_CLIENT_CERT")
        client_key = os.environ.get("NEMO_OAUTH_CLIENT_KEY")
        client_secret = os.environ.get("NEMO_OAUTH_CLIENT_SECRET")

        client_auth_method = os.environ.get("NEMO_OAUTH_CLIENT_AUTH_METHOD")
        if not client_auth_method:
            if client_cert and client_key:
                client_auth_method = "mtls_local_cert"
            elif client_secret:
                client_auth_method = "client_secret"
            else:
                raise RuntimeError(
                    "Set NEMO_OAUTH_CLIENT_AUTH_METHOD=mtls_proxy (the mesh sidecar's mTLS "
                    "to the authorization server is the credential; see docker/authz), or "
                    "set NEMO_OAUTH_CLIENT_CERT/_KEY (mtls_local_cert), or "
                    "NEMO_OAUTH_CLIENT_SECRET, to authenticate this agent."
                )

        return cls(
            issuer=issuer,
            client_id=client_id,
            audience=os.environ.get("NEMO_OAUTH_AUDIENCE", client_id),
            client_cert=client_cert,
            client_key=client_key,
            client_secret=client_secret,
            ca_cert=os.environ.get("NEMO_OAUTH_CA_CERT"),
            client_auth_method=client_auth_method,
        )


def _require(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Environment variable '{name}' must be set.")
    return value
