"""AGENT-C: database worker.

Exposed as `graph` so the LangGraph Agent Server can load and serve it,
including over the A2A protocol endpoint. Reachable by AGENT-A over A2A.

AGENT-C holds no database credentials. `query_database` sends each statement
to the data proxy (`lc.proxy`, deployed as `agent-c-dbproxy`) together with a
per-tool access token, and the proxy decides whether the statement may run.

The per-tool token is obtained here by exchanging the caller's token (RFC 8693)
for one limited to `data:employees:read` and addressed to the `employees-db`
resource server. This is a stand-in until the data authorization middleware
(B-1) issues that token for every tool call.

Requires `DATA_PROXY_URL` (e.g. `http://agent-c-dbproxy:8080`) and the
`NEMO_OAUTH_*` variables (see `lc/oauth/settings.py`).
"""

import functools
import os

from langchain_core.runnables import RunnableConfig
from langchain_openai import ChatOpenAI
from langgraph.prebuilt import create_react_agent

from lc.oauth import KeycloakClient, OAuthSettings, TokenExchangeError, data_scope, get_auth_context_from_config
from lc.proxy import DataProxyClient, DataProxyError

# Resource server name of the employees database (a bearer-only client in the realm).
DATA_AUDIENCE = os.environ.get("DATA_PROXY_AUDIENCE", "employees-db")
DATA_SCOPES = [data_scope("employees", "read")]


@functools.cache
def _authorization_server() -> KeycloakClient:
    return KeycloakClient(OAuthSettings.from_env())


@functools.cache
def _data_proxy() -> DataProxyClient:
    return DataProxyClient(os.environ["DATA_PROXY_URL"])


def _data_token(config: RunnableConfig) -> str:
    caller = get_auth_context_from_config(config)
    return _authorization_server().exchange(caller.user_token, DATA_SCOPES, DATA_AUDIENCE)


def query_database(sql: str, config: RunnableConfig) -> str:
    """Run a read-only SELECT query against the employees table (columns: id, name, department, salary) and return the rows."""
    try:
        result = _data_proxy().query(sql, _data_token(config))
    except (DataProxyError, TokenExchangeError, RuntimeError) as e:
        return f"Error: {e}"
    return result.to_text()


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
