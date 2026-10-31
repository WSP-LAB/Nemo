"""Proxy settings, loaded from environment variables.

    NEMO_PROXY_ISSUER               authorization server issuer (falls back to NEMO_OAUTH_ISSUER)
    NEMO_PROXY_AUDIENCE             resource server name tokens must be addressed to, e.g. employees-db
    NEMO_PROXY_CALLER_BINDINGS      allowed caller workloads and the OAuth client bound to each:
                                    spiffe://example.org/ns/default/sa/agent-c=agent-c[,...]
                                    (unset: no workload checks, for development without a mesh)
    NEMO_PROXY_DB_URI               upstream database the proxy connects to with its own credentials
    NEMO_PROXY_STATEMENT_TIMEOUT_MS per-statement timeout on the database (default 5000)
    NEMO_PROXY_MAX_ROWS             maximum rows returned per query (default 500)
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from lc.proxy.guard import parse_caller_bindings


@dataclass(frozen=True)
class ProxySettings:
    issuer: str
    audience: str
    db_uri: str
    caller_bindings: dict[str, str] = field(default_factory=dict)
    statement_timeout_ms: int = 5000
    max_rows: int = 500

    @classmethod
    def from_env(cls) -> ProxySettings:
        issuer = os.environ.get("NEMO_PROXY_ISSUER") or os.environ.get("NEMO_OAUTH_ISSUER")
        if not issuer:
            raise RuntimeError("Set NEMO_PROXY_ISSUER (or NEMO_OAUTH_ISSUER).")
        return cls(
            issuer=issuer.rstrip("/"),
            audience=_require("NEMO_PROXY_AUDIENCE"),
            db_uri=_require("NEMO_PROXY_DB_URI"),
            caller_bindings=parse_caller_bindings(os.environ.get("NEMO_PROXY_CALLER_BINDINGS", "")),
            statement_timeout_ms=int(os.environ.get("NEMO_PROXY_STATEMENT_TIMEOUT_MS", "5000")),
            max_rows=int(os.environ.get("NEMO_PROXY_MAX_ROWS", "500")),
        )


def _require(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Environment variable '{name}' must be set.")
    return value
