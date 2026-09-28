"""Ready-made public card filters (A2ASecurityConfig.public_card_filter)."""

from __future__ import annotations

from typing import Any


def strip_skill_metadata(card: dict[str, Any]) -> dict[str, Any]:
    """
    Remove `metadata` from every skill.

    LangGraph Agent Server puts the graph's input schema (required fields and
    state property names) there, which only authenticated callers need.
    """
    skills = [
        {key: value for key, value in skill.items() if key != "metadata"}
        for skill in card.get("skills") or []
    ]
    return {**card, "skills": skills}
