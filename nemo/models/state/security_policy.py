from typing import TypedDict,Literal
from typing_extensions import NotRequired

class SecurityPolicy(TypedDict):
    """
    Security Policy that defines the decison 

    Define a policy for a given task and the current context.
    """
    
    # Describe the current context
    user_role: NotRequired[str]
    
    # Describe the current scope for the assigned task
    task_scope: NotRequired[str]

    # Index name to determine the authorization policy
    auth_policy: NotRequired[str]

    guardrail_status: NotRequired[
        Literal["pending", "input_blocked", "output_blocked", "passed"]
    ]

    authorize_status: NotRequired[
        Literal["pending", "unauthorized", "authorized"]
    ]