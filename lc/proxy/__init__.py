"""Data access proxy (B-2): enforces per-tool OAuth tokens in front of data servers.

A tool never talks to a data server directly. It sends its request and the
per-tool access token (B-1) to the proxy; the proxy verifies the token with the
shared verifier (C, ``lc.oauth.JwtVerifier``) and only then touches the data
server with its own credentials.

Layout:

    guard.py       transport-agnostic checks: workload identity (mTLS),
                   token verification, token/workload binding, scopes
    sql_policy.py  which ``data:<table>:<action>`` scopes a SQL statement needs
    postgres.py    HTTP gateway in front of a Postgres database (ASGI app)
    settings.py    NEMO_PROXY_* environment variables
    client.py      what a tool uses to call the proxy

This package only imports the lightweight client side, so agents can depend on
it without pulling in the server-side dependencies (sqlglot, psycopg).
"""

from .client import DataProxyClient, DataProxyError
from .result import QueryResult

__all__ = ["DataProxyClient", "DataProxyError", "QueryResult"]
