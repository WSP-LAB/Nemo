"""Custom HTTP app that secures this agent's A2A endpoints (see lc.a2a.app).

The policy file next to this module says what this agent requires of its
callers; lc.a2a.app renders it onto every agent card the server returns.
Each agent keeps its own, so an entry point and an internal worker can differ.
"""

from pathlib import Path

from lc.a2a.app import create_app

app = create_app(policy_path=Path(__file__).with_name("security_policy.json"))

__all__ = ["app"]
