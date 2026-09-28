"""Custom HTTP app that secures this agent's A2A endpoints (see nemo.a2a.app)."""

from nemo.a2a.app import app

__all__ = ["app"]
