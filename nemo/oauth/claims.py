"""Verified claims of an access token, in the vocabulary this project uses."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class Claims(BaseModel):
    subject: str = Field(description="Principal the token was issued for (`sub`).")
    scopes: list[str] = Field(description="Space-separated `scope` claim, split into a list.")
    audiences: list[str] = Field(description="`aud` claim, normalized to a list.")
    authorized_party: str | None = Field(default=None, description="Client that requested the token (`azp`).")
    actors: list[str] = Field(
        default_factory=list,
        description="Delegation chain from the nested `act` claim (RFC 8693), nearest actor first.",
    )
    expires_at: int = Field(description="Expiry as a unix timestamp (`exp`).")
    raw: dict[str, Any] = Field(default_factory=dict, description="The full decoded payload.")

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes

    @classmethod
    def from_payload(cls, payload: dict[str, Any]) -> Claims:
        audience = payload.get("aud", [])
        return cls(
            subject=payload["sub"],
            scopes=str(payload.get("scope", "")).split(),
            audiences=[audience] if isinstance(audience, str) else list(audience),
            authorized_party=payload.get("azp"),
            actors=_actor_chain(payload.get("act")),
            expires_at=int(payload["exp"]),
            raw=payload,
        )


def _actor_chain(act: dict[str, Any] | None) -> list[str]:
    chain: list[str] = []
    while isinstance(act, dict) and "sub" in act:
        chain.append(act["sub"])
        act = act.get("act")
    return chain
