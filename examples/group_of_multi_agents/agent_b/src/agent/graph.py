"""AGENT-B: text-analysis worker.

Exposed as `graph` so the LangGraph Agent Server can load and serve it,
including over the A2A protocol endpoint. Reachable by AGENT-A over A2A.
"""

from langchain_openai import ChatOpenAI
from langgraph.prebuilt import create_react_agent


def get_word_length(word: str) -> str:
    """Return the number of characters in a word."""
    return str(len(word))


def reverse_string(text: str) -> str:
    """Reverse the given string."""
    return text[::-1]


model = ChatOpenAI(model="gpt-4o-mini", temperature=0)

graph = create_react_agent(
    model=model,
    tools=[get_word_length, reverse_string],
    prompt="You are a text-analysis assistant. Use your tools to answer questions about word length or reversing strings.",
)
