from __future__ import annotations

from pydantic import BaseModel, Field


class Token(BaseModel):
    """Signed authorization token carrying the scopes granted to a subject."""

    subject: str = Field(description="Identifier of the principal the token was issued to.")
    scopes: list[str] = Field(description="Capabilities granted to the subject.")
    issued_at: float = Field(description="Unix timestamp when the token was issued.")
    expires_at: float = Field(description="Unix timestamp when the token expires.")
    signature: str = Field(description="Signature binding the token's claims.")


class TaskToken(Token):
    """Token scoped to the task the agent was assigned."""


class DataToken(Token):
    """Token scoped to a single tool call's data access."""

    tool: str = Field(description="Name of the tool the token authorizes access for.")
    tool_args: dict = Field(description="Arguments of the tool call the token authorizes.")
