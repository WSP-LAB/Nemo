"""A2A calls to peer agents (see lc.a2a.client).

The peer's own agent card decides what this agent sends it, so there is nothing
agent-specific left here. Which peer to call is chosen in graph.py, where the
tools live.
"""

from lc.a2a.client import A2AError, fetch_card, peer_policy, send_a2a_message

__all__ = ["A2AError", "fetch_card", "peer_policy", "send_a2a_message"]
