"""Policy the A2A security middleware applies in front of an A2A server."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from nemo.a2a.signing import CardSigner
from nemo.oauth import Claims

# Resolve the caller from request headers. Returns None when no credentials are
# present and raises TokenVerificationError when they are present but invalid.
Authenticate = Callable[[Mapping[str, str]], Awaitable[Claims | None]]

# Decide whether a caller may use an A2A method on an agent.
# Called as authorize(claims, method, assistant_id); method uses v1.0 names.
Authorize = Callable[[Claims, str, str], Awaitable[bool] | bool]

# Return the public version of a card (e.g. with internal details removed).
CardFilter = Callable[[dict[str, Any]], dict[str, Any]]


@dataclass
class A2ASecurityConfig:
    """
    Attributes:
        authenticate: Resolves the caller. None disables authentication.
        require_auth: Reject JSON-RPC calls without credentials. Public agent
            card URLs stay open regardless.
        authorize: Optional per-call authorization hook.
        security_schemes: Card `securitySchemes`, keyed by scheme name. A
            callable is resolved on each card request, so schemes that need
            OIDC discovery do not have to reach the issuer at startup.
        security: Card `security` requirements. Schemes in one entry are all
            required; separate entries are alternatives.
        allowed_methods: JSON-RPC methods callers may use (v1.0 names).
            None allows every method.
        required_extensions: Extension URIs every call must activate via the
            A2A-Extensions header. They are also declared required on the card.
        supported_versions: A2A protocol versions accepted in the A2A-Version
            header. Requests without the header are accepted.
        max_body_bytes: Upper bound for JSON-RPC request bodies.
        signer: Signs every agent card the server returns.
        card_overrides: Fields merged into every card (e.g. provider).
        extended_card_overrides: Fields merged only into the authenticated
            extended card (e.g. extra skills).
        public_card_filter: Applied only to the public card, after the
            overrides and before security fields are added, so it can remove
            details reserved for the extended card but not the schemes
            callers need to authenticate.
        path_prefix: Prefix the A2A server is mounted under.
    """

    authenticate: Authenticate | None = None
    require_auth: bool = True
    authorize: Authorize | None = None
    security_schemes: (
        Mapping[str, dict[str, Any]] | Callable[[], Mapping[str, dict[str, Any]]]
    ) = field(default_factory=dict)
    security: list[dict[str, list[str]]] = field(default_factory=list)
    allowed_methods: Iterable[str] | None = None
    required_extensions: list[str] = field(default_factory=list)
    supported_versions: Iterable[str] = ("0.3", "1.0")
    max_body_bytes: int = 1024 * 1024
    signer: CardSigner | None = None
    card_overrides: dict[str, Any] = field(default_factory=dict)
    extended_card_overrides: dict[str, Any] = field(default_factory=dict)
    public_card_filter: CardFilter | None = None
    path_prefix: str = ""
