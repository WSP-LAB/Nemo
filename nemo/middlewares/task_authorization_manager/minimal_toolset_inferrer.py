from __future__ import annotations

from typing import Any

from langchain_core.messages import AnyMessage

from nemo.models.middleware_decision.decision import TaskAuthroizationDecision

def get_minimum_scopes_for_task(messages: list[AnyMessage]) -> list[str]:
    return sorted(scopes)


def check_tool_is_allowed_in_scopes(
    granted_scopes: list[str],
    tool_name: str,
    tool_args: dict[str, Any],
) -> TaskAuthroizationDecision:
    return TaskAuthroizationDecision(
        is_allowed=is_allowed,
        role="agent",
        scope=required_scope,
        reason=(
            f"Scope '{required_scope}' covered by granted scopes {granted_scopes}."
            if is_allowed
            else f"No granted scope covers '{required_scope}'."
        ),
    )
