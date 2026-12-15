"""Per-agent A2A security policy: what this agent requires of its callers.

Each agent declares its own requirements in a small JSON file next to its
``app.py``; :func:`SecurityPolicy.from_file` loads it and the card middleware
puts the result on every agent card the server returns.

Why a file and not a literal in the code: the orchestrator and a worker have
different exposure, so they should be able to require different things without
anyone editing the shared library. The same file is also what the inbound
checks should read, so the card and the enforcement cannot drift apart.

── What goes in the file, and what does not ────────────────────────────
The file says **what to require**. It does not say where the authorization
server lives: the issuer and the token endpoint come from the environment
(``NEMO_OAUTH_*``) and are filled in when the card is rendered. Freezing them
into three agent files would mean editing all of them whenever the deployment
moves.

    {
      "securitySchemes": {
        "oauth2": {"type": "oauth2", "flow": "clientCredentials"},
        "mtls":   {"type": "mtls"},
        "apikey": {"type": "apiKey", "in": "header", "name": "API-Key"}
      },
      "securityRequirements": [
        {"oauth2": ["tool:query_database"], "mtls": [], "apikey": []}
      ]
    }

``securitySchemes`` maps a card-local name to a scheme. ``securityRequirements`` is a
list of
alternatives: every scheme inside one entry is required (AND), and separate
entries are alternatives (OR). The list next to a scheme name is its scopes.

── Saying what a scope is for ──────────────────────────────────────────
A scope list may be written as an object instead, mapping each scope to one
line about what it grants::

    "securityRequirements": [
      {"oauth2": {"tool:fetch_webpage": "Fetch a URL and return its visible text"},
       "mtls": []}
    ]

Both forms mean the same requirement; the object form also fills the card's
``flows.<flow>.scopes`` map, which is where OAuth2 says to describe a scope.
That makes the card carry *what this agent can do* next to *what it takes to
ask for it*, in one line that cannot drift from the other half. Discovery
reads it from there, so no second list of capabilities has to be kept in step.

── Rules the loader enforces ───────────────────────────────────────────
Two shapes are rejected rather than silently accepted, because both produce a
card that looks secured but is not:

* an empty ``securityRequirements`` list, or an empty entry in it — a card that
  requires nothing is an open endpoint;
* an entry that requires only ``apiKey`` — the receiver decides *whose* key it
  is from the identity another scheme established, so a key on its own has
  nothing to be checked against.

── A2A v1.0 proto-JSON ─────────────────────────────────────────────────
On the wire each scheme is wrapped once more in the field of its type
(``oauth2SecurityScheme`` and friends) and each requirement entry is wrapped in
``schemes`` with its scope list under ``list``. :meth:`SecurityPolicy.render`
does that expansion so the files stay short and hard to mistype.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

# Card-local scheme type -> the A2A v1.0 oneof field that wraps it.
_WRAPPER = {
    "apiKey": "apiKeySecurityScheme",
    "http": "httpAuthSecurityScheme",
    "oauth2": "oauth2SecurityScheme",
    "openIdConnect": "openIdConnectSecurityScheme",
    "mtls": "mtlsSecurityScheme",
}

# Types that tell the receiver who the caller is. An apiKey entry needs one of
# these alongside it; see the module docstring.
_IDENTITY_TYPES = frozenset({"http", "oauth2", "openIdConnect", "mtls"})

# The two grants this project issues. ``clientCredentials`` is how one agent
# gets a token for another; ``authorizationCode`` is how a person gets one,
# and it is the only way a card can tell a human-facing client where to send
# them. The rest (implicit, password, deviceCode) need endpoints this project
# does not discover, and a half-filled flow on a card is worse than a clear
# failure here.
_SUPPORTED_OAUTH2_FLOWS = frozenset({"clientCredentials", "authorizationCode"})

# A2A v1.0 §4.5.8: authorizationCode carries authorizationUrl alongside
# tokenUrl, so rendering one needs an address clientCredentials never does.
_FLOWS_NEEDING_AUTHORIZATION_URL = frozenset({"authorizationCode"})


class PolicyError(ValueError):
    """The policy file is missing, malformed, or declares something unusable."""


@dataclass(frozen=True)
class SecurityPolicy:
    schemes: Mapping[str, Mapping[str, Any]]
    requirements: Sequence[Mapping[str, Sequence[str]]]
    source: str = "<built-in>"
    # Scope name -> one line about what it grants. Kept beside the requirements
    # rather than inside them so that everything already reading
    # ``requirements`` keeps seeing plain scope names.
    scope_help: Mapping[str, str] = field(default_factory=dict)

    # ── Loading ────────────────────────────────────────────────────

    @classmethod
    def from_file(cls, path: str | Path) -> SecurityPolicy:
        target = Path(path)
        try:
            raw = json.loads(target.read_text(encoding="utf-8"))
        except FileNotFoundError as error:
            raise PolicyError(
                f"security policy not found: {target}. Every agent needs one next to "
                "its app.py; see lc/a2a/policy.py for the format."
            ) from error
        except json.JSONDecodeError as error:
            raise PolicyError(f"{target} is not valid JSON: {error}") from error
        return cls.from_dict(raw, source=str(target))

    @classmethod
    def from_dict(cls, raw: Any, *, source: str = "<dict>") -> SecurityPolicy:
        if not isinstance(raw, Mapping):
            raise PolicyError(f"{source}: policy must be an object")

        schemes = raw.get("securitySchemes")
        if not isinstance(schemes, Mapping) or not schemes:
            raise PolicyError(
                f"{source}: 'securitySchemes' must be a non-empty object"
            )
        for name, spec in schemes.items():
            if not isinstance(spec, Mapping):
                raise PolicyError(f"{source}: scheme '{name}' must be an object")
            kind = spec.get("type")
            if kind not in _WRAPPER:
                raise PolicyError(
                    f"{source}: scheme '{name}' has unknown type {kind!r}; "
                    f"expected one of {', '.join(sorted(_WRAPPER))}"
                )
            if kind == "oauth2":
                flow = spec.get("flow", "clientCredentials")
                if flow not in _SUPPORTED_OAUTH2_FLOWS:
                    raise PolicyError(
                        f"{source}: scheme '{name}' asks for the {flow!r} OAuth2 flow, "
                        f"which this project does not issue. Supported: "
                        f"{', '.join(sorted(_SUPPORTED_OAUTH2_FLOWS))}"
                    )
            if kind == "apiKey":
                if spec.get("in", "header") not in ("header", "query", "cookie"):
                    raise PolicyError(f"{source}: scheme '{name}' has an invalid 'in'")
                if not str(spec.get("name", "")).strip():
                    raise PolicyError(f"{source}: scheme '{name}' needs a 'name'")

        requirements = raw.get("securityRequirements")
        if not isinstance(requirements, Sequence) or isinstance(requirements, (str, bytes)):
            raise PolicyError(f"{source}: 'securityRequirements' must be a list")
        if not requirements:
            raise PolicyError(
                f"{source}: 'securityRequirements' is empty. A card that requires "
                "nothing leaves the endpoint open; declare at least one scheme."
            )

        checked: list[Mapping[str, Sequence[str]]] = []
        described: dict[str, str] = {}
        for index, entry in enumerate(requirements):
            if not isinstance(entry, Mapping) or not entry:
                raise PolicyError(
                    f"{source}: securityRequirements[{index}] is empty. Every alternative "
                    "must require at least one scheme."
                )
            kinds = set()
            normalized: dict[str, tuple[str, ...]] = {}
            for name, scopes in entry.items():
                if name not in schemes:
                    raise PolicyError(
                        f"{source}: securityRequirements[{index}] names '{name}', which is not "
                        "declared in 'schemes'"
                    )
                if scopes is None:
                    scopes = []
                if isinstance(scopes, Mapping):
                    # {scope: "what it grants"} — the described form.
                    for scope, help_text in scopes.items():
                        if not isinstance(help_text, str):
                            raise PolicyError(
                                f"{source}: the description of scope '{scope}' in "
                                f"securityRequirements[{index}] must be a string"
                            )
                        if help_text.strip():
                            described.setdefault(str(scope), help_text.strip())
                    scopes = list(scopes)
                elif isinstance(scopes, (str, bytes)) or not isinstance(scopes, Sequence):
                    raise PolicyError(
                        f"{source}: scopes for '{name}' in securityRequirements[{index}] "
                        "must be a list, or an object mapping each scope to a description"
                    )
                normalized[name] = tuple(str(scope) for scope in scopes)
                kinds.add(schemes[name]["type"])
            if "apiKey" in kinds and not (kinds & _IDENTITY_TYPES):
                raise PolicyError(
                    f"{source}: securityRequirements[{index}] requires only an API key. The "
                    "receiver decides whose key it is from the identity another scheme "
                    "establishes, so pair it with oauth2, http, openIdConnect or mtls."
                )
            checked.append(normalized)

        return cls(schemes=dict(schemes), requirements=tuple(checked), source=source,
                   scope_help=described)

    @classmethod
    def from_card(cls, card: Mapping[str, Any], *, source: str = "<peer card>") -> SecurityPolicy:
        """Read a *peer's* requirements off the card they published.

        The inverse of :meth:`render`: it folds the A2A v1.0 wrappers back into
        the short form, so a caller reasons about someone else's requirements
        with the same object it uses for its own.

        The addresses the peer publishes (``tokenUrl``, ``authorizationUrl``,
        ``oauth2MetadataUrl``, ``openIdConnectUrl``) are kept, because telling
        a caller where to get a credential is what the card is for: A2A v1.0
        puts them on the card precisely so the caller does not need the peer's
        deployment configured in advance. Whether to *follow* one is a separate
        decision the caller makes against its own trust settings -- see
        lc.a2a.client -- since a card is read before anything about it is
        verified.

        The same rules apply as to a policy read from disk, so a card that
        requires nothing, or only an API key, is refused rather than called:
        a caller that proceeds against it has no way to tell a misconfigured
        peer from an open one.
        """
        if not isinstance(card, Mapping):
            raise PolicyError(f"{source}: agent card must be an object")
        raw_schemes = card.get("securitySchemes")
        if not isinstance(raw_schemes, Mapping) or not raw_schemes:
            raise PolicyError(
                f"{source}: the card declares no securitySchemes, so there is nothing "
                "to prepare. A card that asks for nothing cannot be told apart from an "
                "endpoint left open."
            )

        folded: dict[str, dict[str, Any]] = {}
        # What the peer says each scope grants, from the card's own scopes map.
        published_help: dict[str, str] = {}
        for name, wrapped in raw_schemes.items():
            if not isinstance(wrapped, Mapping) or len(wrapped) != 1:
                raise PolicyError(
                    f"{source}: scheme '{name}' must hold exactly one typed field"
                )
            field_name, body = next(iter(wrapped.items()))
            kind = next((k for k, v in _WRAPPER.items() if v == field_name), None)
            if kind is None:
                raise PolicyError(f"{source}: scheme '{name}' uses unknown field {field_name!r}")
            if not isinstance(body, Mapping):
                raise PolicyError(f"{source}: scheme '{name}' has a malformed body")

            spec: dict[str, Any] = {"type": kind}
            if body.get("description"):
                spec["description"] = body["description"]
            if kind == "apiKey":
                spec["in"] = body.get("location", "header")
                spec["name"] = body.get("name", "")
            elif kind == "oauth2":
                flows = body.get("flows")
                if not isinstance(flows, Mapping) or not flows:
                    raise PolicyError(f"{source}: scheme '{name}' declares no OAuth2 flow")
                if len(flows) != 1:
                    # A2A v1.0 §4.5.7: OAuthFlows holds exactly one flow.
                    raise PolicyError(
                        f"{source}: scheme '{name}' declares {len(flows)} OAuth2 flows "
                        f"({', '.join(sorted(flows))}); exactly one is allowed"
                    )
                flow_name = next(iter(flows))
                flow = flows.get(flow_name) or {}
                spec["flow"] = flow_name
                # Where this peer says to get the credential, kept verbatim.
                for field in ("tokenUrl", "authorizationUrl", "refreshUrl"):
                    if flow.get(field):
                        spec[field] = flow[field]
                if flow.get("pkceRequired") is not None:
                    spec["pkceRequired"] = bool(flow["pkceRequired"])
                if body.get("oauth2MetadataUrl"):
                    spec["oauth2MetadataUrl"] = body["oauth2MetadataUrl"]
                published = flow.get("scopes")
                if isinstance(published, Mapping):
                    for scope, help_text in published.items():
                        if isinstance(help_text, str) and help_text.strip():
                            published_help.setdefault(str(scope), help_text.strip())
            elif kind == "http":
                spec["scheme"] = body.get("scheme", "bearer")
                if body.get("bearerFormat"):
                    spec["bearerFormat"] = body["bearerFormat"]
            elif kind == "openIdConnect":
                spec["openIdConnectUrl"] = body.get("openIdConnectUrl", "")
            folded[name] = spec

        requirements: list[dict[str, list[str]]] = []
        for index, entry in enumerate(card.get("securityRequirements") or []):
            schemes = (entry or {}).get("schemes") if isinstance(entry, Mapping) else None
            if not isinstance(schemes, Mapping):
                raise PolicyError(f"{source}: securityRequirements[{index}] is malformed")
            requirements.append(
                {
                    # Carried through in the described form so the descriptions
                    # survive the round trip; from_dict drops the empty ones.
                    name: {
                        scope: published_help.get(scope, "")
                        for scope in ((value or {}).get("list") or [])
                    }
                    for name, value in schemes.items()
                }
            )

        return cls.from_dict(
            {"securitySchemes": folded, "securityRequirements": requirements},
            source=source,
        )

    @classmethod
    def default(cls) -> SecurityPolicy:
        """What every agent advertised before policies were per-agent."""
        return cls.from_dict(
            {
                "securitySchemes": {
                    "oauth2": {"type": "oauth2", "flow": "clientCredentials"},
                    "mtls": {"type": "mtls"},
                    "apikey": {"type": "apiKey", "in": "header", "name": "API-Key"},
                },
                "securityRequirements": [{"oauth2": [], "mtls": [], "apikey": []}],
            },
            source="<built-in default>",
        )

    # ── Questions the inbound checks ask ───────────────────────────

    def requires(self, scheme_type: str) -> bool:
        """True when every alternative requires a scheme of this type.

        Only then may the receiver reject a caller that did not bring it. If
        one alternative does without it, rejecting would turn that alternative
        into a dead letter.
        """
        return all(
            any(self.schemes[name]["type"] == scheme_type for name in entry)
            for entry in self.requirements
        )

    def scheme_of_type(self, scheme_type: str) -> Mapping[str, Any] | None:
        for spec in self.schemes.values():
            if spec["type"] == scheme_type:
                return spec
        return None

    # ── What discovery reads ───────────────────────────────────────

    def capabilities(self) -> tuple[tuple[str, str], ...]:
        """Every scope this policy asks for, with its description.

        One pair per thing a caller can ask this agent to do, in the order the
        requirements name them. The description is whatever the policy said and
        may be empty; nothing is invented for a scope that was left undescribed,
        because a made-up line would read to a model exactly like a real one.
        """
        seen: dict[str, str] = {}
        for entry in self.requirements:
            for scopes in entry.values():
                for scope in scopes:
                    seen.setdefault(scope, self.scope_help.get(scope, ""))
        return tuple(seen.items())

    # ── Rendering onto the card ────────────────────────────────────

    def render(
        self,
        *,
        issuer: str,
        token_url: str,
        audience: str,
        authorization_url: str | None = None,
    ) -> dict[str, Any]:
        """Expand into the two card fields, in A2A v1.0 proto-JSON.

        ``authorization_url`` is where a person is sent to sign in. Only the
        ``authorizationCode`` flow puts it on the card, so it stays optional
        and rendering fails loudly when a policy asks for that flow without
        one -- a card naming a token endpoint and no authorization endpoint
        sends a human-facing client somewhere it cannot finish.
        """
        return {
            "securitySchemes": {
                name: self._render_scheme(
                    name, spec, issuer, token_url, audience, authorization_url
                )
                for name, spec in self.schemes.items()
            },
            "securityRequirements": [
                {"schemes": {name: {"list": list(scopes)} for name, scopes in entry.items()}}
                for entry in self.requirements
            ],
        }

    def _render_scheme(
        self,
        name: str,
        spec: Mapping[str, Any],
        issuer: str,
        token_url: str,
        audience: str,
        authorization_url: str | None = None,
    ) -> dict[str, Any]:
        kind = spec["type"]
        described = spec.get("description")

        if kind == "oauth2":
            flow = spec.get("flow", "clientCredentials")
            body = {
                "description": described
                or f"Access token issued by {issuer} for audience '{audience}'",
                "flows": {flow: self._render_flow(name, flow, token_url, authorization_url)},
                "oauth2MetadataUrl": f"{issuer}/.well-known/openid-configuration",
            }
        elif kind == "mtls":
            body = {
                "description": described
                or "Workload identity (SPIFFE SVID) presented to the Istio sidecar"
            }
        elif kind == "apiKey":
            body = {
                "description": described or "API key issued to the calling agent",
                "location": spec.get("in", "header"),
                "name": spec["name"],
            }
        elif kind == "http":
            body = {
                "description": described or "Bearer token in the Authorization header",
                "scheme": spec.get("scheme", "bearer"),
            }
            if spec.get("bearerFormat"):
                body["bearerFormat"] = spec["bearerFormat"]
        else:  # openIdConnect
            body = {
                "description": described or f"OpenID Connect provider at {issuer}",
                "openIdConnectUrl": spec.get("openIdConnectUrl")
                or f"{issuer}/.well-known/openid-configuration",
            }
        return {_WRAPPER[kind]: body}

    def _render_flow(
        self,
        scheme_name: str,
        flow: str,
        token_url: str,
        authorization_url: str | None,
    ) -> dict[str, Any]:
        """One OAuth2 flow object, with the fields A2A v1.0 defines for it.

        Each flow names different endpoints (§4.5.8, §4.5.9), so only the ones
        that flow actually has are emitted: a clientCredentials flow carrying
        an authorizationUrl would describe a sign-in page that does not exist.
        """
        spec = self.schemes[scheme_name]
        body: dict[str, Any] = {"tokenUrl": token_url, "scopes": self._scope_help(scheme_name)}
        if spec.get("refreshUrl"):
            body["refreshUrl"] = spec["refreshUrl"]
        if flow in _FLOWS_NEEDING_AUTHORIZATION_URL:
            if not authorization_url:
                raise PolicyError(
                    f"{self.source}: scheme '{scheme_name}' asks for the {flow!r} flow, "
                    "which must put an authorizationUrl on the card, but none was "
                    "supplied to render(). Pass authorization_url, or use "
                    "clientCredentials."
                )
            body["authorizationUrl"] = authorization_url
            # The clients that use this flow here are public (a person's
            # browser or CLI holds no secret), and A2A v1.0 §4.5.8 asks for
            # PKCE on those.
            body["pkceRequired"] = True
        return body

    def _scope_help(self, scheme_name: str) -> dict[str, str]:
        """Scopes this scheme is asked for anywhere, as the card's name->description map."""
        found: dict[str, str] = {}
        for entry in self.requirements:
            for scope in entry.get(scheme_name, ()):  # type: ignore[arg-type]
                found.setdefault(scope, self.scope_help.get(scope, ""))
        return found
