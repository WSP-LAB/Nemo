from collections.abc import Callable
from typing import Any

from langchain.agents.middleware import AgentMiddleware, ToolCallRequest
from nemo.middlewares.data_authorization_manager.policy_manager import get_policy_handler_manager
from nemo.middlewares.data_authorization_manager.token_utils import issue_data_token
from langchain_core.messages import ToolMessage
from langgraph.types import Command


class DataAuthorizationManager(AgentMiddleware):
    def wrap_tool_call(
        self,
        request: ToolCallRequest,
        handler: Callable[[ToolCallRequest], ToolMessage | Command[Any]],
    ) -> ToolMessage | Command[Any]:

        policy_manager = get_policy_handler_manager()

        tool_name = request.tool_call["name"]
        tool_args = request.tool_call["args"]
        decision = policy_manager.dispatch(tool_name, tool_args)

        data_token = issue_data_token(
            subject=request.runtime.context.user_id,
            scopes=[decision.scope] if decision.is_allowed else [],
            tool=tool_name,
            tool_args=tool_args,
        )
        request = request.override(state={**request.state, "data_token": data_token})

        return handler(request)