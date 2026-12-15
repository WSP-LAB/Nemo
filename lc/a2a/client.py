"""Calling another agent over A2A, with the peer's card deciding what to send.

The mirror of :mod:`lc.a2a.app`: that module publishes what this agent requires,
this one reads what the *peer* requires and prepares exactly that. Both fold the
same A2A v1.0 shapes through :class:`lc.a2a.policy.SecurityPolicy`, so the format
is understood in one place rather than written in one file and parsed in another.

Agents use it through a one-line re-export, the way they already do for the
receiving side::

    # agent_a/src/agent/a2a_client.py
    from lc.a2a.client import send_a2a_message

── The order matters ───────────────────────────────────────────────────
    1. read the peer's public card          no credential needed; the card is
                                            what tells us which to bring
    2. fold it into a policy                which schemes, which scopes
    3. pick an alternative we can satisfy
    4. obtain only what that alternative asks for
    5. POST to the address on the card

Reading the card first removes guesswork that used to live in the caller: the
endpoint came from an extra round trip that itself needed a token, and the
scopes came from a hand-written table in an environment variable. Both are on
the card already. It also stops the caller handing a peer credentials the peer
never asked for.

── What is not read from the card ──────────────────────────────────────
Addresses the caller authenticates *itself* against -- the realm and its token
endpoint -- come from this process's own NEMO_OAUTH_* configuration, never from
a peer's card. A peer that could name its own issuer could point callers at an
authorization server it controls.
"""

from __future__ import annotations

import logging
import os
import time
import uuid
from typing import Any, Mapping
from urllib.parse import urlparse

import httpx

from lc.a2a.policy import PolicyError, SecurityPolicy
from lc.oauth import OAuthSettings

LOGGER = logging.getLogger("lc.a2a.client")

_TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
_ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"

# Scheme types satisfied by putting a bearer token on the request.
_TOKEN_TYPES = frozenset({"oauth2", "http", "openIdConnect"})

# The card lives at the well-known path; when a deployment serves it per
# assistant instead, this graph id names the one to ask for. Both are plain
# GETs that need no credential.
_PEER_GRAPH_ID = os.environ.get("A2A_PEER_GRAPH_ID", "agent")

# How long a peer's card is reused before being read again. A stale card is
# not a way in -- the peer enforces its current policy either way -- but it
# does mean a caller keeps bringing a credential the peer has since stopped
# asking for, which is the habit this module exists to break. A rejection also
# forces a re-read, so this bound only matters when the peer relaxed its
# requirements rather than tightened them.
_CARD_TTL_SECONDS = int(os.environ.get("A2A_CARD_TTL_SECONDS", "300"))

_card_cache: dict[str, tuple[str, SecurityPolicy, float]] = {}
_token_cache: dict[tuple[str, tuple[str, ...]], tuple[str, float]] = {}
_settings: OAuthSettings | None = None


class A2AError(RuntimeError):
    """The peer could not be reached, or could not be called as its card asks."""


class _CannotSatisfy(Exception):
    """This alternative is beyond what the caller can produce. Try the next."""


def _oauth() -> OAuthSettings:
    global _settings
    if _settings is None:
        _settings = OAuthSettings.from_env()
    return _settings


def _peer_name(base_url: str) -> str:
    """The peer's client id. By convention here it is its service hostname."""
    return urlparse(base_url).hostname or base_url


# ──────────────────────────────────────────────────────────────────────
# 1-2. The peer's card
# ──────────────────────────────────────────────────────────────────────


def fetch_card(base_url: str) -> Mapping[str, Any]:
    """Fetch the peer's public agent card. Needs no credential, by design.

    A caller cannot hold a token for a peer whose requirements it has not read
    yet, so this request has to work unauthenticated; the receiving side leaves
    exactly these paths open.
    """
    base = base_url.rstrip("/")
    attempts = (
        f"{base}/.well-known/agent-card.json",
        f"{base}/a2a/{_PEER_GRAPH_ID}",
    )
    problems = []
    for url in attempts:
        try:
            response = httpx.get(url, timeout=10)
        except httpx.HTTPError as error:
            problems.append(f"{url}: {error}")
            continue
        if response.status_code == 200:
            try:
                return response.json()
            except ValueError:
                problems.append(f"{url}: response was not JSON")
                continue
        problems.append(f"{url}: HTTP {response.status_code}")
    raise A2AError(
        "could not read the agent card of %s. Tried:\n  %s\n"
        "The public card must be reachable without a credential; check that the "
        "peer serves it and that A2A_PEER_GRAPH_ID matches its graph."
        % (base, "\n  ".join(problems))
    )


def peer_policy(base_url: str, *, refresh: bool = False) -> tuple[str, SecurityPolicy]:
    """Return the peer's A2A endpoint and the requirements it publishes."""
    base = base_url.rstrip("/")
    cached = _card_cache.get(base)
    if not refresh and cached and time.time() < cached[2]:
        return cached[0], cached[1]

    card = fetch_card(base)
    try:
        policy = SecurityPolicy.from_card(card, source=f"{base} agent card")
    except PolicyError as error:
        raise A2AError(f"{base} published a card this caller will not act on: {error}") from error

    # The card names where to send; falling back keeps a sparse card usable.
    endpoint = card.get("url") or f"{base}/a2a/{_PEER_GRAPH_ID}"
    LOGGER.info(
        "peer %s requires %s", base,
        " | ".join(
            "+".join(sorted(entry)) for entry in policy.requirements
        ),
    )
    _card_cache[base] = (endpoint, policy, time.time() + _CARD_TTL_SECONDS)
    return endpoint, policy


# ──────────────────────────────────────────────────────────────────────
# 4. Credentials, and only the ones asked for
# ──────────────────────────────────────────────────────────────────────


def _trusted_token_url(advertised: str | None) -> str:
    """The token endpoint to use for a peer that advertised ``advertised``.

    A2A v1.0 puts ``tokenUrl`` on the card so a caller does not need the peer's
    deployment configured in advance, and following it is what makes federation
    work. But a card is read before anything about its publisher is verified,
    so an address taken from one is an address an attacker may have chosen, and
    this client authenticates to the token endpoint with its own credential --
    a certificate here, a secret elsewhere. Handing that to whoever a card
    names is how a caller is phished into authenticating against the attacker.

    So the address is followed only when its issuer is one this deployment
    already trusts: its own, plus anything in ``A2A_TRUSTED_ISSUERS`` (comma
    separated origins) for a federated setup. Anything else falls back to the
    configured endpoint, which is what the peer's own verifier will insist on
    anyway, and says so in the log rather than failing silently.
    """
    configured = _oauth().token_url
    if not advertised or advertised == configured:
        return configured

    allowed = {_origin(configured)}
    allowed.update(
        _origin(raw.strip())
        for raw in os.environ.get("A2A_TRUSTED_ISSUERS", "").split(",")
        if raw.strip()
    )
    if _origin(advertised) in allowed:
        return advertised

    LOGGER.warning(
        "card advertises token endpoint %s, which is not a trusted issuer "
        "(%s); using %s instead",
        advertised, ", ".join(sorted(allowed)), configured,
    )
    return configured


def _origin(url: str) -> str:
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def _post_token(form: dict[str, str], token_url: str) -> dict[str, Any]:
    settings = _oauth()
    form = {**form, "client_id": settings.client_id}
    if settings.client_auth_method == "client_secret":
        form["client_secret"] = settings.client_secret or ""
    # mtls_local_cert / mtls_proxy: the certificate is the credential, in this
    # process or in the sidecar, so there is nothing to add to the form.
    response = httpx.post(token_url, data=form, timeout=10)
    if response.status_code != 200:
        raise A2AError(f"token endpoint refused the request ({response.status_code})")
    return response.json()


def _token_for(peer: str, scopes: tuple[str, ...], token_url: str) -> str:
    """A token for this peer, narrowed to the scopes its card asked for.

    Two calls: a token for ourselves, then an RFC 8693 exchange that narrows the
    audience to the peer. The ``aud-<peer>`` scope is Keycloak's way of allowing
    that audience; it is a property of the realm rather than of A2A, so it is
    added here and not expected on the card.
    """
    key = (peer, scopes, token_url)
    cached = _token_cache.get(key)
    if cached and cached[1] - 30 > time.time():
        return cached[0]

    own = _post_token({"grant_type": "client_credentials"}, token_url)
    exchanged = _post_token(
        {
            "grant_type": _TOKEN_EXCHANGE,
            "subject_token": own["access_token"],
            "subject_token_type": _ACCESS_TOKEN_TYPE,
            "requested_token_type": _ACCESS_TOKEN_TYPE,
            "audience": peer,
            "scope": " ".join([f"aud-{peer}", *scopes]),
        },
        token_url,
    )
    token = exchanged["access_token"]
    _token_cache[key] = (token, time.time() + int(exchanged.get("expires_in", 300)))
    return token


def prepare(policy: SecurityPolicy, peer: str) -> tuple[dict[str, str], list[str]]:
    """Build the headers one of the peer's alternatives asks for.

    Alternatives are tried in the order the card lists them and the first one
    this caller can produce wins, so a peer that accepts either of two
    combinations gets whichever this side is actually configured for.
    """
    problems: list[str] = []
    for index, entry in enumerate(policy.requirements):
        headers: dict[str, str] = {}
        brought: list[str] = []
        try:
            for name, scopes in entry.items():
                spec = policy.schemes[name]
                kind = spec["type"]

                if kind in _TOKEN_TYPES:
                    if kind == "http" and spec.get("scheme", "bearer").lower() != "bearer":
                        raise _CannotSatisfy(f"{name}: only http bearer is produced here")
                    # Each OAuth2 flow is a different way of getting a token,
                    # and this caller is a service with no person behind it:
                    # it can complete clientCredentials and nothing else.
                    # Sending a clientCredentials token to a peer that asked
                    # for authorizationCode would answer a question about a
                    # user with a credential that names no user.
                    flow = spec.get("flow", "clientCredentials")
                    if kind == "oauth2" and flow != "clientCredentials":
                        raise _CannotSatisfy(
                            f"{name}: the peer asks for the {flow!r} flow; this caller "
                            "can only complete clientCredentials"
                        )
                    headers["Authorization"] = "Bearer " + _token_for(
                        peer, tuple(scopes), _trusted_token_url(spec.get("tokenUrl"))
                    )
                    brought.append(name)

                elif kind == "apiKey":
                    if spec.get("in", "header") != "header":
                        raise _CannotSatisfy(f"{name}: only a header API key is produced here")
                    api_key = os.environ.get("A2A_API_KEY")
                    if not api_key:
                        raise _CannotSatisfy(f"{name}: A2A_API_KEY is not set")
                    headers[spec["name"]] = api_key
                    brought.append(name)

                elif kind == "mtls":
                    # The sidecar presents this agent's SVID; nothing to add to
                    # the request, and nothing this code could add if it tried.
                    brought.append(f"{name} (sidecar)")

                else:  # pragma: no cover - from_card rejects unknown types
                    raise _CannotSatisfy(f"{name}: scheme type {kind!r} is not supported")
        except _CannotSatisfy as error:
            problems.append(f"alternative {index}: {error}")
            continue
        return headers, brought

    raise A2AError(
        "none of the peer's requirements can be satisfied:\n  " + "\n  ".join(problems)
    )


# ──────────────────────────────────────────────────────────────────────
# 5. Send
# ──────────────────────────────────────────────────────────────────────


def _extract_text(result: Mapping[str, Any]) -> str:
    """Pull the reply text out of whichever shape the peer answered with."""
    for artifact in result.get("artifacts") or []:
        for part in artifact.get("parts", []):
            if part.get("text"):
                return part["text"]

    status_message = (result.get("status") or {}).get("message") or {}
    for part in status_message.get("parts", []):
        if part.get("text"):
            return part["text"]

    for part in result.get("parts", []):
        if part.get("text"):
            return part["text"]

    return str(result)


def send_a2a_message(base_url: str, text: str, *, timeout: float = 60.0) -> str:
    """Send ``text`` to the agent at ``base_url`` the way its card asks, and
    return its reply."""
    endpoint, policy = peer_policy(base_url)
    peer = _peer_name(base_url)
    headers, brought = prepare(policy, peer)
    LOGGER.info("calling %s with %s", endpoint, ", ".join(brought))

    payload = {
        "jsonrpc": "2.0",
        "id": str(uuid.uuid4()),
        "method": "message/send",
        "params": {
            "message": {
                "role": "user",
                "parts": [{"kind": "text", "text": text}],
                "messageId": str(uuid.uuid4()),
            }
        },
    }
    try:
        response = httpx.post(endpoint, json=payload, headers=headers, timeout=timeout)
    except httpx.HTTPError as error:
        raise A2AError(f"could not reach {endpoint}: {error}") from error

    if response.status_code in (401, 403):
        # The card and the peer's enforcement disagree, or this caller's
        # credentials went stale. Re-read the card once before giving up.
        LOGGER.warning("%s rejected the call (%s); re-reading its card",
                       endpoint, response.status_code)
        endpoint, policy = peer_policy(base_url, refresh=True)
        _token_cache.clear()
        headers, brought = prepare(policy, peer)
        response = httpx.post(endpoint, json=payload, headers=headers, timeout=timeout)

    if response.status_code != 200:
        raise A2AError(f"{endpoint} answered HTTP {response.status_code}")
    body = response.json()
    if "error" in body:
        raise A2AError(f"A2A error from {endpoint}: {body['error']}")
    return _extract_text(body.get("result") or {})
