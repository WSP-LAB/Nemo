from __future__ import annotations

from nemo.middlewares.utils.token_lowlevel import (
    is_expired,
    issue_timestamps,
    sign_claims,
    verify_signature,
)
from nemo.models.token.token import DataToken


def issue_data_token(
    subject: str,
    scopes: list[str],
    tool: str,
    tool_args: dict,
) -> DataToken:
    issued_at, expires_at = issue_timestamps()
    claims = {
        "subject": subject,
        "scopes": scopes,
        "tool": tool,
        "tool_args": tool_args,
        "issued_at": issued_at,
        "expires_at": expires_at,
    }
    signature = sign_claims(claims)
    return DataToken(
        subject=subject,
        scopes=scopes,
        tool=tool,
        tool_args=tool_args,
        issued_at=issued_at,
        expires_at=expires_at,
        signature=signature,
    )


def check_data_token(token: DataToken | None) -> list[str]:
    if token is None:
        return []
    if is_expired(token.expires_at):
        return []
    claims = {
        "subject": token.subject,
        "scopes": token.scopes,
        "tool": token.tool,
        "tool_args": token.tool_args,
        "issued_at": token.issued_at,
        "expires_at": token.expires_at,
    }
    if not verify_signature(claims, token.signature):
        return []
    return token.scopes
