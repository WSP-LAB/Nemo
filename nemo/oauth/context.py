"""Where the caller's identity and access token come from at runtime.

Two sources, checked in order:

1. ``runtime.context`` typed as :class:`AuthContext`. Used when the agent is
   invoked in-process (scripts, tests): the caller passes the token explicitly.
2. ``runtime.server_info.user``. Used under LangGraph Agent Server: the
   ``@auth.authenticate`` handler in ``nemo.server.auth`` verified the Bearer
   token and stored it on the user object.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass
class AuthContext:
    user_id: str
    user_token: str


def get_auth_context(runtime: Any) -> AuthContext:
    context = getattr(runtime, "context", None)
    if isinstance(context, AuthContext):
        return context

    server_info = getattr(runtime, "server_info", None)
    user = getattr(server_info, "user", None)
    if user is not None and "access_token" in user:
        return AuthContext(user_id=user.identity, user_token=user["access_token"])

    raise RuntimeError(
        "No caller identity found. Pass context=AuthContext(...) when invoking the agent, "
        "or register nemo.server.auth under LangGraph Agent Server."
    )
