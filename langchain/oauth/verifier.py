"""Local verification of Keycloak-issued JWT access tokens."""

from __future__ import annotations

import jwt

from nemo.oauth.claims import Claims
from nemo.oauth.settings import OAuthSettings

_ALGORITHMS = ["RS256", "ES256"]


class TokenVerificationError(Exception):
    """Raised when a token is missing, malformed, expired, or not meant for us."""


class JwtVerifier:
    """Verifies signature, issuer, expiry and audience against the realm's JWKS."""

    def __init__(self, settings: OAuthSettings, jwks_client: jwt.PyJWKClient | None = None):
        self._issuer = settings.issuer
        self._jwks = jwks_client or jwt.PyJWKClient(settings.jwks_url, cache_keys=True)

    def verify(self, token: str | None, audience: str) -> Claims:
        if not token:
            raise TokenVerificationError("No access token was provided.")
        try:
            signing_key = self._jwks.get_signing_key_from_jwt(token).key
            payload = jwt.decode(
                token,
                signing_key,
                algorithms=_ALGORITHMS,
                issuer=self._issuer,
                audience=audience,
            )
        except jwt.PyJWTError as error:
            raise TokenVerificationError(str(error)) from error
        return Claims.from_payload(payload)
