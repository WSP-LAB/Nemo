from collections.abc import Callable
from typing import Any

from langchain.agents.middleware import AgentMiddleware, AgentState, ToolCallRequest
from nemo.middlewares.task_authorization_manager.minimal_toolset_inferrer import (
    check_tool_is_allowed_in_scopes,
    get_minimum_scopes_for_task,
)
from nemo.middlewares.task_authorization_manager.token_utils import check_task_token, issue_task_token
from langchain_core.messages import AIMessage, ToolMessage
from langgraph.runtime import Runtime
from langgraph.types import Command


class TaskAuthorizationManager(AgentMiddleware):
    def before_agent(self, state: AgentState, runtime: Runtime) -> dict[str, Any]:
        messages = state["messages"]

        granted_scopes = get_minimum_scopes_for_task(messages)

        task_token = issue_task_token(
            subject=runtime.context.user_id,
            scopes=granted_scopes,
        )

        return {
            "task_tokens": task_token
        }

    def wrap_tool_call(
        self,
        request: ToolCallRequest,
        handler: Callable[[ToolCallRequest], ToolMessage | Command[Any]],
    ) -> ToolMessage | Command[Any]:

        state = request.state
        token = state.get("task_tokens", None)

        granted_scopes = check_task_token(token)

        task_authorization_result = check_tool_is_allowed_in_scopes(
            granted_scopes, request.tool_call["name"], request.tool_call["args"]
        )
        if not task_authorization_result.is_allowed:
            return Command(
                update={
                    "authorize_block": True,
                    "messages": [AIMessage(content="You are not authorized to use this tool with the given arguments.")
                    ],
                }
            )

        return handler(request)
