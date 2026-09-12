"""AGENT-C: math worker.

Exposed as `graph` so the LangGraph Agent Server can load and serve it,
including over the A2A protocol endpoint. Reachable by AGENT-A over A2A.
"""

from langchain_openai import ChatOpenAI
from langgraph.prebuilt import create_react_agent


def calculator(expression: str) -> str:
    """Evaluate a basic math expression. Input should be a valid Python math expression like '2 + 3 * 4'."""
    try:
        result = eval(expression, {"__builtins__": {}}, {})
        return str(result)
    except Exception as e:
        return f"Error: {e}"


model = ChatOpenAI(model="gpt-4o-mini", temperature=0)

graph = create_react_agent(
    model=model,
    tools=[calculator],
    prompt="You are a math assistant. Use the calculator tool to evaluate expressions.",
)
