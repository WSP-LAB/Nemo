# This middleware hijacks the /a2a routes
#
# public agent card requests -> respond with a card w/o securitySchemes
# extended agent card requests -> respond with a card w/ securitySchemes
# normal agent requests -> respond with the agent execution result w/ securitySchemes

from __future__ import annotations

import re
from typing import Any

import orjson
from starlette.types import ASGIApp, Message, Receive, Scope, Send

_EXTENDED_CARD_METHOD = "GetExtendedAgentCard"
# Header carrying the API key, as declared on the card (checked by nemo.a2a.auth).
API_KEY_HEADER = "API-Key"


class A2APaths:
    """URL patterns of an A2A server."""

    # JSON-RPC endpoint; a GET on it also returns the agent card.
    agent = re.compile(r"^/a2a/(?P<assistant_id>[^/]+)/?$")
    # Well-known card URLs, per agent and at the domain root.
    card = re.compile(r"^(?:/a2a/[^/]+)?/\.well-known/agent(?:-card)?\.json$")

    def is_public_card_request(self, path: str, method: str) -> bool:
        return method == "GET" and bool(self.agent.match(path) or self.card.match(path))


class AgentCardMiddleware:
    """Add the security schemes to every agent card the wrapped app returns.

    Args:
        security_schemes: Card `securitySchemes`, keyed by scheme name.
        security_requirements: Card `securityRequirements`. Schemes in one
            entry are all required; separate entries are alternatives.
    """

    def __init__(
        self,
        app: ASGIApp,
        security_schemes: dict[str, dict[str, Any]],
        security_requirements: list[dict[str, Any]],
    ):
        self.app = app
        self.security_schemes = security_schemes
        self.security_requirements = security_requirements
        self.paths = A2APaths()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope["path"]
        method = scope["method"]
        if self.paths.is_public_card_request(path, method):
            # respond "public agent card" w/o securitySchemes
            await self._forward_card(scope, receive, send)
        elif method == "POST" and self.paths.agent.match(path):
            # respond "extended agent card" or "agent execution" w/ securitySchemes
            await self._handle_rpc(scope, receive, send)
        else:
            await self.app(scope, receive, send)

    # ------------------------------------------------------------------
    # JSON-RPC
    # ------------------------------------------------------------------

    async def _handle_rpc(self, scope: Scope, receive: Receive, send: Send) -> None:
        # Authentication happens after this middleware, in nemo.a2a.auth;
        # here the body is only read to find the JSON-RPC method.
        body = await _read_body(receive)
        try:
            message = orjson.loads(body)
        except orjson.JSONDecodeError:
            message = None

        # is ExtendedAgentCard request?
        if isinstance(message, dict) and message.get("method") == _EXTENDED_CARD_METHOD:
            await self._forward_card(scope, _replay(body, receive), send, rpc=True)
            return

        # else it's a normal agent request (malformed JSON-RPC included:
        # the server produces the spec error response)
        await self.app(scope, _replay(body, receive), send)

    # ------------------------------------------------------------------
    # Agent cards
    # ------------------------------------------------------------------

    async def _forward_card(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
        *,
        rpc: bool = False,
    ) -> None:
        """Call the server, then secure the card in its response."""
        start: Message | None = None
        chunks: list[bytes] = []

        # prevent the server from sending the response directly to the client
        # and hijack the response
        async def capture(message: Message) -> None:
            nonlocal start
            if message["type"] == "http.response.start":
                start = message
            elif message["type"] == "http.response.body":
                chunks.append(message.get("body", b""))

        await self.app(scope, receive, capture)
        if start is None:
            return

        # inject the securitySchemes to the card (self._secure_card)
        body = b"".join(chunks)
        if start["status"] == 200:
            try:
                payload = orjson.loads(body)
            except orjson.JSONDecodeError:
                payload = None
            if rpc and isinstance(payload, dict) and isinstance(payload.get("result"), dict):
                payload["result"] = self._secure_card(payload["result"])
                body = orjson.dumps(payload)
            elif not rpc and isinstance(payload, dict):
                body = orjson.dumps(self._secure_card(payload))

        headers = [
            (name, value)
            for name, value in start.get("headers", [])
            if name.lower() != b"content-length"
        ]
        headers.append((b"content-length", str(len(body)).encode()))
        await send({**start, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    def _secure_card(self, card: dict[str, Any]) -> dict[str, Any]:
        # inject the securitySchemes to the card
        card["securitySchemes"] = self.security_schemes
        card["securityRequirements"] = self.security_requirements

        card["capabilities"]["extendedAgentCard"] = True
        # A2A v1.0 spec: capabilities 
        #     optional bool streaming = 1;              // SSE streaming
        #     optional bool push_notifications = 2;     // webhook push notifications
        #     repeated AgentExtension extensions = 3;   // agent-defined extensions
        #     optional bool extended_agent_card = 4;    // extended agent card support after applying securitySchemes
        # }
        # langgraph's card generation set only streaming and extensions.
        # we add extendedAgentCard capabilities. 
        return card


# ----------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------


async def _read_body(receive: Receive) -> bytes:
    """Read the whole request body."""
    chunks: list[bytes] = []
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            break
        chunks.append(message.get("body", b""))
        if not message.get("more_body", False):
            break
    return b"".join(chunks)


def _replay(body: bytes, receive: Receive) -> Receive:
    """Return a receive callable that yields the already-read body once."""
    sent = False

    async def replay() -> Message:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        # Later calls wait for the client disconnect, as streaming handlers expect.
        return await receive()

    return replay
