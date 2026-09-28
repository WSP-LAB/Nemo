from .data_authorization_manager import DataAuthorizationManager
from .input_output_guardrail import InputOutputGuardrail
from .task_authorization_manager import TaskAuthorizationManager

middlewares = [
    TaskAuthorizationManager(),
    InputOutputGuardrail(),
    DataAuthorizationManager()
]
