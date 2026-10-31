"""Transport-agnostic authorization for data proxies.

Each request passes three checks, in this order:

1. Workload identity (certificate layer). The mesh sidecar terminates mTLS and
   tells the app who the peer is in ``X-Forwarded-Client-Cert`` (its SPIFFE ID
   in ``URI=``). The caller must be one of the configured workloads.
2. Access token (OAuth layer). ``Authorization: Bearer <jwt>`` is verified by
   the shared verifier (C): signature, issuer, expiry, and an audience equal to
   this proxy's resource server.
3. Binding. The token's ``azp`` (the client it was issued to) must be the
   OAuth client bound to the caller's workload identity, so a token leaked out
   of one agent is useless from any other workload.

Scope checks then happen per request in :meth:`DataAccessGuard.require_scopes`,
once the proxy knows what the request needs.

Checks 1 and 3 are skipped when no caller bindings are configured (local
development without a mesh). Only trust ``X-Forwarded-Client-Cert`` when the
sidecar is guaranteed to overwrite it: STRICT mTLS for the proxy pod and the
default SANITIZE_SET forwarding (see the example's k8s/mesh manifests).
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from lc.oauth import Claims, JwtVerifier, TokenVerificationError

XFCC_HEADER = "x-forwarded-client-cert"


class AccessDenied(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


@dataclass(frozen=True)
class Principal:
    """Who is calling: the verified token and the workload that presented it."""

    claims: Claims
    workload: str | None


class DataAccessGuard:
    def __init__(
        self,
        verifier: JwtVerifier,
        audience: str,
        caller_bindings: Mapping[str, str] | None = None,
    ):
        """
        Args:
            verifier: Shared OAuth token verifier (C).
            audience: This proxy's resource server name; tokens must be addressed to it.
            caller_bindings: SPIFFE ID of each allowed caller workload -> the OAuth
                client ID its tokens must be issued to. Empty disables checks 1 and 3.
        """
        self._verifier = verifier
        self._audience = audience
        self._bindings = dict(caller_bindings or {})

    @property
    def binds_workloads(self) -> bool:
        return bool(self._bindings)

    async def authenticate(self, headers: Mapping[str, str]) -> Principal:
        workload = self._caller_workload(headers)
        claims = await self._verify_token(headers)
        self._check_binding(workload, claims)
        return Principal(claims=claims, workload=workload)

    def require_scopes(self, principal: Principal, scopes: Iterable[str]) -> None:
        missing = [scope for scope in scopes if not principal.claims.has_scope(scope)]
        if missing:
            raise AccessDenied(
                403,
                f"Token lacks required scope(s) {missing}; granted: {principal.claims.scopes}",
            )

    def _caller_workload(self, headers: Mapping[str, str]) -> str | None:
        if not self._bindings:
            return None
        elements = parse_xfcc(headers.get(XFCC_HEADER, ""))
        # The last element was added by the hop nearest to us, our own sidecar.
        workload = elements[-1].get("uri") if elements else None
        if not workload:
            raise AccessDenied(403, "No mTLS workload identity was presented.")
        if workload not in self._bindings:
            raise AccessDenied(403, f"Workload '{workload}' is not allowed to call this proxy.")
        return workload

    async def _verify_token(self, headers: Mapping[str, str]) -> Claims:
        scheme, _, token = headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise AccessDenied(401, "Bearer token required.")
        try:
            # verify() may fetch the JWKS over the network; keep it off the event loop.
            return await asyncio.to_thread(self._verifier.verify, token, audience=self._audience)
        except TokenVerificationError as error:
            raise AccessDenied(401, f"Invalid access token: {error}") from error

    def _check_binding(self, workload: str | None, claims: Claims) -> None:
        if workload is None:
            return
        expected_client = self._bindings[workload]
        if claims.authorized_party != expected_client:
            raise AccessDenied(
                403,
                f"Token was issued to client '{claims.authorized_party}', but the caller "
                f"is workload '{workload}' (bound to client '{expected_client}').",
            )


def parse_xfcc(value: str) -> list[dict[str, str]]:
    """Parse an Envoy ``X-Forwarded-Client-Cert`` header.

    One element per proxy hop, separated by ``,``; ``key=value`` pairs within an
    element, separated by ``;``. Values may be double-quoted (a Subject DN
    contains commas). Keys are returned in lowercase.
    """
    elements = []
    for raw_element in _split_unquoted(value, ","):
        element: dict[str, str] = {}
        for pair in _split_unquoted(raw_element, ";"):
            key, sep, item = pair.partition("=")
            if not sep:
                continue
            item = item.strip()
            if len(item) >= 2 and item[0] == item[-1] == '"':
                item = item[1:-1].replace('\\"', '"')
            element[key.strip().lower()] = item
        if element:
            elements.append(element)
    return elements


def _split_unquoted(text: str, separator: str) -> list[str]:
    parts, current = [], []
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


def parse_caller_bindings(value: str) -> dict[str, str]:
    """Parse ``spiffe://td/ns/x/sa/a=client-a,spiffe://td/ns/x/sa/b=client-b``."""
    bindings = {}
    for entry in value.split(","):
        if not entry.strip():
            continue
        workload, sep, client_id = entry.strip().rpartition("=")
        if not sep or not workload or not client_id:
            raise ValueError(f"Invalid caller binding '{entry}', expected '<spiffe-id>=<client-id>'.")
        bindings[workload] = client_id
    return bindings
