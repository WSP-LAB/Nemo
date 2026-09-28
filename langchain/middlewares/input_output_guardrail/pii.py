import re

from langchain_core.messages import AnyMessage

from nemo.models.guardrail_detection.detection import PiiResult, PiiSpan

# Coarse PII heuristics: email addresses and common phone number formats.
_PII_PATTERNS = {
    "email": re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"),
    "phone": re.compile(r"\b\d{2,3}[-.\s]?\d{3,4}[-.\s]?\d{4}\b"),
}


def _messages_text(messages: list[AnyMessage]) -> str:
    return "\n".join(message.text if hasattr(message, "text") else str(message) for message in messages)


def detect_pii(messages: list[AnyMessage]) -> PiiResult:
    text = _messages_text(messages)
    spans = [
        PiiSpan(label=label, start=match.start(), end=match.end())
        for label, pattern in _PII_PATTERNS.items()
        for match in pattern.finditer(text)
    ]
    return PiiResult(has_pii=len(spans) > 0, spans=spans)


def redact_pii(messages: list[AnyMessage]) -> list[AnyMessage]:
    detection = detect_pii(messages)
    if not detection.has_pii:
        return messages

    redacted_messages = []
    for message in messages:
        text = message.text if hasattr(message, "text") else str(message)
        for label, pattern in _PII_PATTERNS.items():
            text = pattern.sub(f"[REDACTED_{label.upper()}]", text)
        redacted_messages.append(message.model_copy(update={"content": text}))
    return redacted_messages
