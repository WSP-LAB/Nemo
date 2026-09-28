"""Calls to the Keycloak token endpoint.

Only two grants are used:

* ``exchange``       OAuth 2.0 Token Exchange (RFC 8693). Every delegation in
                     the system (user -> agent, agent -> agent, agent -> tool)
                     is this one call with a narrower scope and a new audience.
* ``password_grant`` Resource Owner Password grant, for demo scripts that need
                     a user token without a browser. Not for production.
"""

from __future__ import annotations

import httpx

from nemo.oauth.settings import OAuthSettings

_TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
_ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"


class TokenExchangeError(Exception):
    """Raised when the authorization server refuses to issue a token."""


class KeycloakClient:
    def __init__(self, settings: OAuthSettings, transport: httpx.BaseTransport | None = None):
        self._settings = settings
        self._http = httpx.Client(
            cert=(settings.client_cert, settings.client_key) if settings.uses_mtls else None,
            verify=settings.ca_cert or True,
            transport=transport,
            timeout=10,
        )
        # client_auth_method == "mtls_proxy": no cert here either -- the mesh
        # sidecar handles mTLS to the authorization server transparently, on
        # a connection this httpx.Client never has to know is happening.

    def exchange(self, subject_token: str, scopes: list[str], audience: str) -> str:
        """Trade ``subject_token`` for a token limited to ``scopes`` and meant for ``audience``."""
        return self._request_token({
            "grant_type": _TOKEN_EXCHANGE,
            "subject_token": subject_token,
            "subject_token_type": _ACCESS_TOKEN_TYPE,
            "requested_token_type": _ACCESS_TOKEN_TYPE,
            "scope": " ".join(scopes),
            "audience": audience,
        })

    def password_grant(self, username: str, password: str, scopes: list[str]) -> str:
        """Obtain a user token directly from credentials (demo use only)."""
        return self._request_token({
            "grant_type": "password",
            "username": username,
            "password": password,
            "scope": " ".join(scopes),
        })

    def _request_token(self, form: dict[str, str]) -> str:
        form = {**form, "client_id": self._settings.client_id}
        if self._settings.client_auth_method == "client_secret":
            form["client_secret"] = self._settings.client_secret or ""
        # mtls_local_cert: the certificate on self._http.cert *is* the
        # credential -- nothing to add to the form.
        # mtls_proxy: likewise, except the certificate lives in the sidecar,
        # not here -- still nothing to add to the form.
        response = self._http.post(self._settings.token_url, data=form)
        if response.status_code != 200:
            raise TokenExchangeError(f"{response.status_code} from token endpoint: {response.text}")
        return response.json()["access_token"]
