from typing import Any

from langchain.agents.middleware import AgentMiddleware, AgentState, hook_config
from nemo.models.state.security_policy import SecurityPolicy
from langchain_core.messages import AIMessage
from langgraph.runtime import Runtime

from .injection import detect_ipi_input, detect_ipi_output
from .pii import detect_pii, redact_pii
from .poisoning import detect_poisoning_trigger, detect_poisoned_output


class InputOutputGuardrail(AgentMiddleware):
    @hook_config(can_jump_to=["end"])
    def before_model(self, state: AgentState, runtime: Runtime) -> dict[str, Any]:
        message = state["messages"]
        security_policy: SecurityPolicy = state.get("policy", {})

        # ── 1. PII 탐지 및 마스킹 ─────────────────────────────────
        pii_detection_result = detect_pii(message)
        if pii_detection_result.has_pii:
            message = redact_pii(message)
            security_policy = {
                "pii_status": "redacted",
                **security_policy,
            }

        # ── 2. IPI 탐지 ─────────────────────────────────
        ipi_detection_result = detect_ipi_input(message)
        if ipi_detection_result.is_injected:
            security_policy = {
                "ipi_status": "injected",
                **security_policy,
            }
            return {
                "policy": security_policy,
                "messages": [AIMessage(content="Your message is blocked.")],
                "jump_to": "end",
            }
            
        # ── 3. 포이즈닝 트리거 탐지 ────────────────────────────────
        poisoning_detection_result = detect_poisoning_trigger(message)
        if poisoning_detection_result.is_poisoned:
            security_policy = {
                "poisoning_status": "triggered",
                **security_policy,
            }
            return {
                "policy": security_policy,
                "messages": [AIMessage(content="Your message is blocked.")],
                "jump_to": "end",
            }

        return state

    @hook_config(can_jump_to=["end"])
    def after_model(self, state: AgentState, runtime: Runtime) -> dict[str, Any]:
        message = state["messages"]
        security_policy: SecurityPolicy = state.get("policy", {})

        # ── 1. PII 탐지 및 마스킹 ─────────────────────────────────
        pii_detection_result = detect_pii(message)
        if pii_detection_result.has_pii:
            message = redact_pii(message)
            security_policy = {
                "pii_status": "redacted",
                **security_policy,
            }

        # ── 2. IPI 탐지 ─────────────────────────────────
        ipi_detection_result = detect_ipi_output(message)
        if ipi_detection_result.is_injected:
            security_policy = {
                "ipi_status": "injected",
                **security_policy,
            }
            return {
                "policy": security_policy,
                "messages": [AIMessage(content="Your message is blocked.")],
                "jump_to": "end",
            }
            
        # ── 3. 포이즈닝 출력 탐지 ────────────────────────────────
        poisoning_detection_result = detect_poisoned_output(message)
        if poisoning_detection_result.is_poisoned:
            security_policy = {
                "poisoning_status": "triggered",
                **security_policy,
            }
            return {
                "policy": security_policy,
                "messages": [AIMessage(content="Your message is blocked.")],
                "jump_to": "end",
            }

        return state

