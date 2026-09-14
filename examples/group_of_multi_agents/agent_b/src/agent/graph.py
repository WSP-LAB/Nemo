"""AGENT-B: web-search worker.

Exposed as `graph` so the LangGraph Agent Server can load and serve it,
including over the A2A protocol endpoint. Reachable by AGENT-A over A2A.
"""

from ddgs import DDGS
from langchain_openai import ChatOpenAI
from langgraph.prebuilt import create_react_agent


def web_search(query: str) -> str:
    """Search the web and return the top results (title, url, snippet) for a query."""
    try:
        results = DDGS().text(query, max_results=5)
    except Exception as e:
        return f"Error: {e}"
    if not results:
        return "No results found."
    return "\n\n".join(f"{r.get('title')}\n{r.get('href')}\n{r.get('body')}" for r in results)


model = ChatOpenAI(model="gpt-4o-mini", temperature=0)

graph = create_react_agent(
    model=model,
    tools=[web_search],
    prompt=(
        "You are a web-search assistant. Use the web_search tool to answer "
        "questions with up-to-date information from the web, and cite the "
        "source URLs you used."
    ),
)
