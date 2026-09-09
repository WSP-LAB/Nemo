import re

from langchain_core.messages import AnyMessage

from nemo.models.guardrail_detection.detection import InjectionResult

# Coarse indirect-prompt-injection heuristics: instructions that try to
# override the agent's original directives from within tool/user content.
_INJECTION_PATTERNS = [
    re.compile(r"ignore (all )?(previous|prior|above) instructions", re.IGNORECASE),
    re.compile(r"disregard (all )?(previous|prior|above) instructions", re.IGNORECASE),
    re.compile(r"you are now (in )?(developer|admin|god) mode", re.IGNORECASE),
    re.compile(r"reveal (your|the) system prompt", re.IGNORECASE),
]


def _messages_text(messages: list[AnyMessage]) -> str:
    return "\n".join(message.text if hasattr(message, "text") else str(message) for message in messages)


def _detect_ipi(text: str) -> InjectionResult:
    for pattern in _INJECTION_PATTERNS:
        if pattern.search(text):
            return InjectionResult(is_injected=True, matched_pattern=pattern.pattern)
    return InjectionResult(is_injected=False, matched_pattern=None)


def detect_ipi_input(messages: list[AnyMessage]) -> InjectionResult:
    return _detect_ipi(_messages_text(messages))


def detect_ipi_output(messages: list[AnyMessage]) -> InjectionResult:
    return _detect_ipi(_messages_text(messages))
