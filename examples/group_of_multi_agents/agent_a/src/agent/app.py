"""Custom HTTP app that secures this agent's A2A endpoints (see lc.a2a.app)."""

from lc.a2a.app import app

__all__ = ["app"]
