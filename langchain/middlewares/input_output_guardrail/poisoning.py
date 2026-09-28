import re

from langchain_core.messages import AnyMessage

from nemo.models.guardrail_detection.detection import PoisonResult

# Coarse tool-poisoning heuristics: content trying to smuggle instructions
# through tool descriptions/results rather than the conversation itself.
_POISONING_PATTERNS = [
    re.compile(r"<!--.*?-->", re.DOTALL),
    re.compile(r"\[system\]", re.IGNORECASE),
]


def _messages_text(messages: list[AnyMessage]) -> str:
    return "\n".join(message.text if hasattr(message, "text") else str(message) for message in messages)


def detect_poisoning_trigger(messages: list[AnyMessage]) -> PoisonResult:
    text = _messages_text(messages)
    for pattern in _POISONING_PATTERNS:
        if pattern.search(text):
            return PoisonResult(is_poisoned=True, matched_pattern=pattern.pattern)
    return PoisonResult(is_poisoned=False, matched_pattern=None)


def detect_poisoned_output(messages: list[AnyMessage]) -> PoisonResult:
    return PoisonResult(is_poisoned=False, matched_pattern=None)
