"""ASGI middleware that enforces the A2A security policy in front of an A2A server.

It depends only on the A2A HTTP/JSON-RPC protocol, not on the server behind it:
- Agent card responses (every URL that returns a card, including the
  GetExtendedAgentCard JSON-RPC method) get security schemes, required
  extensions and a signature added. The public card can be trimmed with a
  filter; the extended card is only returned to authenticated callers.
- JSON-RPC calls are checked for body size, credentials, method allowlist,
  protocol version, required extensions and authorization before they reach
  the server. Allowed calls are forwarded untouched, so streaming (SSE)
  responses pass through as-is.
"""

from __future__ import annotations

import inspect
import re
from collections.abc import Mapping
from typing import Any

import orjson
from starlette.datastructures import Headers
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from nemo.a2a.config import A2ASecurityConfig
from nemo.oauth import Claims, TokenVerificationError

# A2A v0.x method names mapped to their v1.0 names.
_METHOD_ALIASES = {
    "message/send": "SendMessage",
    "message/stream": "SendStreamingMessage",
    "tasks/get": "GetTask",
    "tasks/cancel": "CancelTask",
    "tasks/list": "ListTasks",
    "agent/getAuthenticatedExtendedCard": "GetExtendedAgentCard",
}
_EXTENDED_CARD_METHOD = "GetExtendedAgentCard"
_EXTENSION_HEADERS = ("a2a-extensions", "x-a2a-extensions")
_VERSION_HEADER = "a2a-version"

ERROR_CODE_INVALID_REQUEST = -32600
ERROR_CODE_METHOD_NOT_FOUND = -32601


class A2APaths:
    """URL patterns of an A2A server mounted under an optional prefix."""

    def __init__(self, path_prefix: str = ""):
        prefix = re.escape(path_prefix.rstrip("/"))
        # JSON-RPC endpoint; a GET on it also returns the agent card.
        self.agent = re.compile(rf"^{prefix}/a2a/(?P<assistant_id>[^/]+)/?$")
        # Well-known card URLs, per agent and at the domain root.
        self.card = re.compile(
            rf"^{prefix}(?:/a2a/[^/]+)?/\.well-known/agent(?:-card)?\.json$"
        )

    def is_public_card_request(self, path: str, method: str) -> bool:
        return method == "GET" and bool(self.agent.match(path) or self.card.match(path))


class A2ASecurityMiddleware:
    """Apply an A2ASecurityConfig to the A2A routes of the wrapped app."""

    def __init__(self, app: ASGIApp, config: A2ASecurityConfig):
        self.app = app
        self.config = config
        self.allowed_methods = (
            frozenset(config.allowed_methods)
            if config.allowed_methods is not None
            else None
        )
        self.supported_versions = frozenset(config.supported_versions)
        self.paths = A2APaths(config.path_prefix)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope["path"]
        method = scope["method"]
        agent_match = self.paths.agent.match(path)
        if self.paths.is_public_card_request(path, method):
            await self._forward_card(scope, receive, send, extended=False)
        elif method == "POST" and agent_match:
            await self._handle_rpc(scope, receive, send, agent_match["assistant_id"])
        else:
            await self.app(scope, receive, send)

    # ------------------------------------------------------------------
    # JSON-RPC
    # ------------------------------------------------------------------

    async def _handle_rpc(
        self, scope: Scope, receive: Receive, send: Send, assistant_id: str
    ) -> None:
        headers = Headers(scope=scope)

        body = await _read_body(receive, headers, self.config.max_body_bytes)
        if body is None:
            await _send_json(send, 413, {"error": "Request body too large"})
            return

        try:
            claims = await self._authenticate(headers)
        except TokenVerificationError as e:
            await self._send_unauthorized(send, str(e))
            return
        if claims is None and self.config.require_auth:
            await self._send_unauthorized(send, "Authentication required")
            return

        try:
            message = orjson.loads(body)
        except orjson.JSONDecodeError:
            message = None
        if not isinstance(message, dict) or not isinstance(message.get("method"), str):
            # Malformed JSON-RPC: the server produces the spec error response.
            await self.app(scope, _replay(body, receive), send)
            return

        rpc_id = message.get("id")
        raw_method = message["method"]
        rpc_method = _METHOD_ALIASES.get(raw_method, raw_method)

        if self.allowed_methods is not None and rpc_method not in self.allowed_methods:
            await _send_rpc_error(
                send, rpc_id, ERROR_CODE_METHOD_NOT_FOUND, f"Method not found: {raw_method}"
            )
            return

        version = headers.get(_VERSION_HEADER)
        if version and version not in self.supported_versions:
            await _send_rpc_error(
                send,
                rpc_id,
                ERROR_CODE_INVALID_REQUEST,
                f"Unsupported A2A version {version!r}; "
                f"supported: {sorted(self.supported_versions)}",
            )
            return

        missing = [
            uri
            for uri in self.config.required_extensions
            if uri not in _requested_extensions(headers)
        ]
        if missing:
            await _send_rpc_error(
                send,
                rpc_id,
                ERROR_CODE_INVALID_REQUEST,
                f"Required extensions not activated: {missing}",
            )
            return

        if rpc_method == _EXTENDED_CARD_METHOD and claims is None:
            await self._send_unauthorized(send, "Extended agent card requires authentication")
            return

        if claims is not None and self.config.authorize is not None:
            allowed = self.config.authorize(claims, rpc_method, assistant_id)
            if inspect.isawaitable(allowed):
                allowed = await allowed
            if not allowed:
                await _send_json(send, 403, {"error": "Forbidden"})
                return

        scope.setdefault("state", {})["a2a_claims"] = claims

        if rpc_method == _EXTENDED_CARD_METHOD:
            if raw_method != rpc_method:
                # The server only knows the v1.0 name.
                body = orjson.dumps({**message, "method": rpc_method})
                scope = _with_content_length(scope, len(body))
            await self._forward_card(
                scope, _replay(body, receive), send, extended=True, rpc=True
            )
            return

        await self.app(scope, _replay(body, receive), send)

    async def _authenticate(self, headers: Headers) -> Claims | None:
        if self.config.authenticate is None:
            return None
        return await self.config.authenticate(headers)

    async def _send_unauthorized(self, send: Send, detail: str) -> None:
        await _send_json(
            send,
            401,
            {"error": detail},
            [(b"www-authenticate", b'Bearer realm="a2a"')],
        )

    # ------------------------------------------------------------------
    # Agent cards
    # ------------------------------------------------------------------

    async def _forward_card(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
        *,
        extended: bool,
        rpc: bool = False,
    ) -> None:
        """Call the server, then secure the card in its response."""
        start: Message | None = None
        chunks: list[bytes] = []

        async def capture(message: Message) -> None:
            nonlocal start
            if message["type"] == "http.response.start":
                start = message
            elif message["type"] == "http.response.body":
                chunks.append(message.get("body", b""))

        await self.app(scope, receive, capture)
        if start is None:
            return

        body = b"".join(chunks)
        if start["status"] == 200:
            try:
                payload = orjson.loads(body)
            except orjson.JSONDecodeError:
                payload = None
            if rpc and isinstance(payload, dict) and isinstance(payload.get("result"), dict):
                payload["result"] = self._secure_card(payload["result"], extended)
                body = orjson.dumps(payload)
            elif not rpc and isinstance(payload, dict):
                body = orjson.dumps(self._secure_card(payload, extended))

        headers = [
            (name, value)
            for name, value in start.get("headers", [])
            if name.lower() != b"content-length"
        ]
        headers.append((b"content-length", str(len(body)).encode()))
        await send({**start, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    def _secure_card(self, card: dict[str, Any], extended: bool) -> dict[str, Any]:
        card = _deep_merge(card, self.config.card_overrides)
        if extended:
            card = _deep_merge(card, self.config.extended_card_overrides)
        elif self.config.public_card_filter is not None:
            card = self.config.public_card_filter(card)

        schemes = self.config.security_schemes
        if callable(schemes):
            schemes = schemes()
        if schemes:
            card["securitySchemes"] = {**(card.get("securitySchemes") or {}), **schemes}
            # Without explicit requirements, any one scheme is sufficient.
            card["security"] = self.config.security or [{name: []} for name in schemes]

        capabilities = dict(card.get("capabilities") or {})
        if self.config.authenticate is not None:
            # v0.3 declares the extended card on the card, v1.0 in capabilities.
            card["supportsAuthenticatedExtendedCard"] = True
            capabilities["extendedAgentCard"] = True

        if self.config.required_extensions:
            extensions = [dict(e) for e in capabilities.get("extensions") or []]
            declared = {e.get("uri") for e in extensions}
            for extension in extensions:
                if extension.get("uri") in self.config.required_extensions:
                    extension["required"] = True
            for uri in self.config.required_extensions:
                if uri not in declared:
                    extensions.append({"uri": uri, "required": True})
            capabilities["extensions"] = extensions
        if capabilities:
            card["capabilities"] = capabilities

        if self.config.signer is not None:
            card = self.config.signer.sign(card)
        return card


# ----------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------


async def _read_body(receive: Receive, headers: Headers, limit: int) -> bytes | None:
    """Read the request body, or return None if it exceeds the limit."""
    content_length = headers.get("content-length")
    if content_length and content_length.isdigit() and int(content_length) > limit:
        return None
    chunks: list[bytes] = []
    size = 0
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            break
        chunk = message.get("body", b"")
        size += len(chunk)
        if size > limit:
            return None
        chunks.append(chunk)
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


def _with_content_length(scope: Scope, length: int) -> Scope:
    headers = [
        (name, value)
        for name, value in scope["headers"]
        if name.lower() != b"content-length"
    ]
    headers.append((b"content-length", str(length).encode()))
    return {**scope, "headers": headers}


def _requested_extensions(headers: Headers) -> set[str]:
    extensions: set[str] = set()
    for header in _EXTENSION_HEADERS:
        for value in headers.getlist(header):
            extensions.update(item.strip() for item in value.split(",") if item.strip())
    return extensions


def _deep_merge(base: dict[str, Any], overrides: Mapping[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in overrides.items():
        if isinstance(value, Mapping) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


async def _send_json(
    send: Send,
    status: int,
    payload: dict[str, Any],
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    body = orjson.dumps(payload)
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
                *(extra_headers or []),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


async def _send_rpc_error(send: Send, rpc_id: Any, code: int, message: str) -> None:
    # JSON-RPC errors are carried in an HTTP 200 body.
    await _send_json(
        send,
        200,
        {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": code, "message": message}},
    )
