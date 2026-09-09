"""
Policy handler manager for the Nemo agent.

Maintains a string-indexed table of callable handlers keyed by an authorization
policy string (auth_policy) and dispatches to the registered handler on demand.

The manager is a process-wide singleton so every middleware and node shares the
same handler registry.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from typing import Any

from nemo.models.middleware_decision.decision import MiddlewareDecision

# Handler signature: called with arbitrary positional/keyword args supplied by
# the caller of dispatch(); returns an AuthorizeDecision.
PolicyHandler = Callable[..., MiddlewareDecision]


class PolicyHandlerManager:
    """
    Singleton registry mapping auth_policy strings to callable handlers.

    Use register()/unregister() to manage handlers and dispatch() to invoke the
    handler bound to a given auth_policy. Construction always returns the same
    instance, so the registry is shared across the whole process.
    """

    _instance: PolicyHandlerManager | None = None
    _lock: threading.Lock = threading.Lock()

    def __new__(cls) -> PolicyHandlerManager:
        # Double-checked locking so concurrent first-time construction is safe.
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    instance = super().__new__(cls)
                    instance._handlers = {}
                    cls._instance = instance
        return cls._instance

    def register(
        self,
        auth_policy: str,
        handler: PolicyHandler,
        *,
        override: bool = False,
    ) -> None:
        """
        Register a handler for an auth_policy string.

        Args:
            auth_policy: Policy key that selects this handler at dispatch time.
            handler: Callable invoked when dispatch() is called with this policy.
            override: When False, raises if a handler is already registered for
                the policy; when True, replaces the existing handler.

        Raises:
            TypeError: If handler is not callable.
            KeyError: If auth_policy is already registered and override is False.
        """
        if not callable(handler):
            raise TypeError(f"Handler for '{auth_policy}' must be callable.")
        if not override and auth_policy in self._handlers:
            raise KeyError(f"Handler already registered for policy '{auth_policy}'.")
        self._handlers[auth_policy] = handler

    def unregister(self, auth_policy: str) -> None:
        """
        Remove the handler registered for an auth_policy string.

        Args:
            auth_policy: Policy key whose handler should be removed.

        Raises:
            KeyError: If no handler is registered for auth_policy.
        """
        del self._handlers[auth_policy]

    def has_handler(self, auth_policy: str) -> bool:
        """Return True when a handler is registered for auth_policy."""
        return auth_policy in self._handlers

    def get_handler(self, auth_policy: str) -> PolicyHandler | None:
        """Return the handler for auth_policy, or None when not registered."""
        return self._handlers.get(auth_policy)

    def policies(self) -> list[str]:
        """Return the list of registered auth_policy keys."""
        return list(self._handlers)

    def dispatch(self, auth_policy: str, *args: Any, **kwargs: Any) -> MiddlewareDecision:
        """
        Invoke the handler registered for auth_policy.

        Args:
            auth_policy: Policy key selecting the handler to invoke.
            *args: Positional arguments forwarded to the handler.
            **kwargs: Keyword arguments forwarded to the handler.

        Returns:
            The MiddlewareDecision produced by the registered handler.

        Raises:
            KeyError: If no handler is registered for auth_policy.
        """
        try:
            handler = self._handlers[auth_policy]
        except KeyError:
            raise KeyError(f"No handler registered for policy '{auth_policy}'.") from None
        return handler(*args, **kwargs)

    def clear(self) -> None:
        """Remove all registered handlers (primarily useful for tests)."""
        self._handlers.clear()


def get_policy_handler_manager() -> PolicyHandlerManager:
    """Return the shared PolicyHandlerManager singleton instance."""
    return PolicyHandlerManager()
