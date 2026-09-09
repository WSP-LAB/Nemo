from __future__ import annotations

from pydantic import BaseModel, Field


class MiddlewareDecision(BaseModel):
    is_allowed: bool = Field(description="Whether the requested task or tool call is allowed.")
    role: str = Field(description="Role to use for the task, if allowed.")
    scope: str = Field(description="Capabilities permitted for the task, if allowed.")
    reason: str = Field(description="Brief explanation for the decision.")

class GuardrailDecision(MiddlewareDecision):
    pass

class TaskAuthroizationDecision(MiddlewareDecision):
    pass

class DataAuthorizationDecision(MiddlewareDecision):
    pass


    
