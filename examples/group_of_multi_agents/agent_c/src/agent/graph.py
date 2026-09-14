"""AGENT-C: database worker.

Exposed as `graph` so the LangGraph Agent Server can load and serve it,
including over the A2A protocol endpoint. Reachable by AGENT-A over A2A.

Requires `APP_DB_URI` pointing at the seeded `employees` table (see
`k8s/agent-c.yaml` / `k8s/agent-c-appdb-init.sql`). The connection is expected
to use a read-only role, and `query_database` additionally rejects any
statement that isn't a SELECT as defense in depth against an LLM-composed
destructive query.
"""

import os

import psycopg
from langchain_openai import ChatOpenAI
from langgraph.prebuilt import create_react_agent


def query_database(sql: str) -> str:
    """Run a read-only SELECT query against the employees table (columns: id, name, department, salary) and return the rows."""
    statement = sql.strip()
    if not statement.lower().startswith("select"):
        return "Error: only SELECT statements are allowed."
    try:
        with psycopg.connect(os.environ["APP_DB_URI"]) as conn:
            with conn.cursor() as cur:
                cur.execute(statement)
                columns = [desc.name for desc in cur.description]
                rows = cur.fetchall()
    except Exception as e:
        return f"Error: {e}"
    lines = [", ".join(columns)] + [", ".join(str(value) for value in row) for row in rows]
    return "\n".join(lines) if rows else "No rows returned."


model = ChatOpenAI(model="gpt-4o-mini", temperature=0)

graph = create_react_agent(
    model=model,
    tools=[query_database],
    prompt=(
        "You are a database assistant with read-only access to an `employees` "
        "table (columns: id, name, department, salary). Use the query_database "
        "tool with a SELECT statement to answer questions about employees."
    ),
)
