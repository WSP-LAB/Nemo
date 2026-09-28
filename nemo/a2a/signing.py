"""Agent card signing (A2A AgentCardSignature).

A card is signed as a JWS with a detached payload (RFC 7515 Appendix F). The
payload is the canonical JSON of the card without its `signatures` field, and
each signature is stored as {"protected": <b64url header>, "signature": <b64url>}.
"""

from __future__ import annotations

import base64
import json
from typing import Any

import jwt


def canonicalize(card: dict[str, Any]) -> bytes:
    """
    Serialize a card deterministically for signing.

    Sorted keys and compact separators match RFC 8785 (JCS) for the strings,
    integers, booleans and nested objects an agent card contains. Floats are
    not normalized the JCS way, so cards should not carry float values.
    """
    unsigned = {key: value for key, value in card.items() if key != "signatures"}
    return json.dumps(
        unsigned,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode()


class CardSigner:
    """Sign agent cards with a private key."""

    def __init__(
        self,
        private_key: str | bytes,
        *,
        algorithm: str = "ES256",
        key_id: str | None = None,
        jku: str | None = None,
    ):
        self.private_key = private_key
        self.algorithm = algorithm
        self.key_id = key_id
        self.jku = jku

    def sign(self, card: dict[str, Any]) -> dict[str, Any]:
        """Return a copy of the card with a single fresh signature."""
        headers: dict[str, Any] = {"typ": "JOSE"}
        if self.key_id:
            headers["kid"] = self.key_id
        if self.jku:
            headers["jku"] = self.jku
        # Sign a normal compact JWS, then drop the payload. PyJWT's own detached
        # mode switches to RFC 7797 unencoded payloads (b64=false), which many
        # verifiers do not support.
        token = jwt.api_jws.encode(
            canonicalize(card),
            self.private_key,
            algorithm=self.algorithm,
            headers=headers,
        )
        protected, _, signature = token.split(".")
        return {**card, "signatures": [{"protected": protected, "signature": signature}]}


def verify_card_signature(
    card: dict[str, Any], public_key: str | bytes, *, algorithms: list[str]
) -> bool:
    """Return True if any signature on the card verifies with the public key."""
    payload = base64.urlsafe_b64encode(canonicalize(card)).rstrip(b"=").decode()
    for entry in card.get("signatures") or []:
        token = f"{entry.get('protected', '')}.{payload}.{entry.get('signature', '')}"
        try:
            jwt.api_jws.decode_complete(token, public_key, algorithms=algorithms)
        except jwt.PyJWTError:
            continue
        return True
    return False
