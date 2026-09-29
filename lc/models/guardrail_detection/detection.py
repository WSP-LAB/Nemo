from __future__ import annotations

from pydantic import BaseModel, Field


class PiiSpan(BaseModel):
    label: str = Field(description="The kind of PII detected, e.g. 'email' or 'phone'.")
    start: int = Field(description="Start offset of the match within the message text.")
    end: int = Field(description="End offset of the match within the message text.")


class PiiResult(BaseModel):
    has_pii: bool = Field(description="Whether any PII spans were detected.")
    spans: list[PiiSpan] = Field(description="Detected PII spans, if any.")


class InjectionResult(BaseModel):
    is_injected: bool = Field(description="Whether an injection pattern was matched.")
    matched_pattern: str | None = Field(description="The pattern that matched, if any.")


class PoisonResult(BaseModel):
    is_poisoned: bool = Field(description="Whether a poisoning pattern was matched.")
    matched_pattern: str | None = Field(description="The pattern that matched, if any.")
