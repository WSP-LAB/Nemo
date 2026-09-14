"""AGENT-B: webpage-fetch worker.

Exposed as `graph` so the LangGraph Agent Server can load and serve it,
including over the A2A protocol endpoint. Reachable by AGENT-A over A2A.
"""

import httpx
from bs4 import BeautifulSoup
from langchain_openai import ChatOpenAI
from langgraph.prebuilt import create_react_agent

_MAX_CHARS = 5000


def fetch_webpage(url: str) -> str:
    """Fetch a webpage by URL and return its visible text content."""
    if not url.lower().startswith(("http://", "https://")):
        return "Error: only http:// and https:// URLs are supported."
    try:
        response = httpx.get(
            url, timeout=10, follow_redirects=True, headers={"User-Agent": "Mozilla/5.0"}
        )
        response.raise_for_status()
    except Exception as e:
        return f"Error: {e}"

    soup = BeautifulSoup(response.text, "html.parser")
    for tag in soup(["script", "style"]):
        tag.decompose()
    text = " ".join(soup.get_text(separator=" ").split())
    return text[:_MAX_CHARS]


model = ChatOpenAI(model="gpt-4o-mini", temperature=0)

graph = create_react_agent(
    model=model,
    tools=[fetch_webpage],
    prompt=(
        "You are a webpage-fetching assistant. Use the fetch_webpage tool with "
        "a URL to retrieve a page's content, then answer the user's question "
        "based on what you fetched."
    ),
)
