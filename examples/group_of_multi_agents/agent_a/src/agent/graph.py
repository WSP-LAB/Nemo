"""AGENT-A: orchestrator.

Exposed as `graph` so the LangGraph Agent Server can load and serve it,
including over the A2A protocol endpoint. Delegates web-search and
database-lookup sub-tasks to AGENT-B / AGENT-C over A2A (see `a2a_client.py`)
and combines their answers into one response.

Requires `AGENT_B_URL` / `AGENT_C_URL` env vars pointing at the peers'
LangGraph Agent Server base URLs (e.g. `http://agent-b:8000` in-cluster).
"""

import os

from langchain_openai import ChatOpenAI
from langgraph.prebuilt import create_react_agent

from .a2a_client import send_a2a_message


def ask_search_agent(query: str) -> str:
    """Delegate a question that needs up-to-date web information to the web-search agent over A2A."""
    try:
        return send_a2a_message(os.environ["AGENT_B_URL"], query)
    except Exception as e:
        return f"Error contacting search agent: {e}"


def ask_db_agent(query: str) -> str:
    """Delegate a question about employee records to the database agent over A2A."""
    try:
        return send_a2a_message(os.environ["AGENT_C_URL"], query)
    except Exception as e:
        return f"Error contacting database agent: {e}"


model = ChatOpenAI(model="gpt-4o-mini", temperature=0)

graph = create_react_agent(
    model=model,
    tools=[ask_search_agent, ask_db_agent],
    prompt=(
        "You are an orchestrator agent with no built-in tools of your own. "
        "For questions needing up-to-date web information, call ask_search_agent. "
        "For questions about employee records (names, departments, salaries), call ask_db_agent. "
        "Combine their answers into one final response for the user."
    ),
)
