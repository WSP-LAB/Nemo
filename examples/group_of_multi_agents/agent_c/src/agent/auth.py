"""Bearer-token authentication for this agent's routes (see lc.a2a.auth).

The same policy file app.py advertises on the agent card is what this handler
enforces, so the card cannot promise a check nobody makes.
"""

from pathlib import Path

from lc.a2a.auth import build_auth

auth = build_auth(policy_path=Path(__file__).with_name("security_policy.json"))

__all__ = ["auth"]
