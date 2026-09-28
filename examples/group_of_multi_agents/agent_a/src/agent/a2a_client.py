"""Minimal A2A JSON-RPC client.

Used by the orchestrator (AGENT-A) to call peer LangGraph Agent Server
instances (AGENT-B / AGENT-C) over the A2A protocol:

1. `POST {base_url}/assistants/search` to discover the peer's assistant id.
2. `POST {base_url}/a2a/{assistant_id}` with a `message/send` JSON-RPC request.
3. Extract the reply text from the Task/Message result.

Every call carries the API key from `A2A_API_KEY` in the `API-Key` header.
The key is opaque to this client: it is issued out of band and sent as-is.
"""

from __future__ import annotations

import os
import uuid
from typing import Any

import httpx

from nemo.a2a.agent_card import API_KEY_HEADER

_assistant_id_cache: dict[str, str] = {}


def _headers() -> dict[str, str]:
    return {API_KEY_HEADER: os.environ["A2A_API_KEY"]}


def _resolve_assistant_id(base_url: str) -> str:
    if base_url in _assistant_id_cache:
        return _assistant_id_cache[base_url]

    response = httpx.post(
        f"{base_url}/assistants/search", json={}, headers=_headers(), timeout=10
    )
    response.raise_for_status()
    assistants = response.json()
    if not assistants:
        raise RuntimeError(f"No assistants registered at {base_url}")

    # Prefer the assistant for this project's "agent" graph; fall back to the
    # first result for servers that only expose one assistant anyway.
    assistant = next((a for a in assistants if a.get("graph_id") == "agent"), assistants[0])
    assistant_id = assistant["assistant_id"]
    _assistant_id_cache[base_url] = assistant_id
    return assistant_id


def _extract_text(result: dict[str, Any]) -> str:
    # Task response: reply lives under one of its completed artifacts.
    for artifact in result.get("artifacts") or []:
        for part in artifact.get("parts", []):
            if part.get("text"):
                return part["text"]

    # Task response: reply attached to the terminal status message instead.
    status_message = (result.get("status") or {}).get("message") or {}
    for part in status_message.get("parts", []):
        if part.get("text"):
            return part["text"]

    # Bare Message response (no wrapping Task).
    for part in result.get("parts", []):
        if part.get("text"):
            return part["text"]

    return str(result)


def send_a2a_message(base_url: str, text: str) -> str:
    """Send `text` to the agent hosted at `base_url` over A2A and return its reply."""
    assistant_id = _resolve_assistant_id(base_url)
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
    response = httpx.post(
        f"{base_url}/a2a/{assistant_id}", json=payload, headers=_headers(), timeout=60
    )
    response.raise_for_status()
    body = response.json()
    if "error" in body:
        raise RuntimeError(f"A2A error from {base_url}: {body['error']}")
    return _extract_text(body["result"])
