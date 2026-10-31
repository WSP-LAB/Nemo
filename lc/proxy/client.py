"""Client a tool uses to reach a data proxy.

The caller supplies the per-tool access token; how it was obtained (token
exchange, B-1) is not this module's concern.
"""

from __future__ import annotations

import httpx

from lc.proxy.result import QueryResult


class DataProxyError(Exception):
    """The proxy refused the request or the data server failed."""

    def __init__(self, status_code: int, detail: str):
        super().__init__(f"{status_code}: {detail}")
        self.status_code = status_code
        self.detail = detail


class DataProxyClient:
    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = 30,
        transport: httpx.BaseTransport | None = None,
    ):
        self._http = httpx.Client(base_url=base_url.rstrip("/"), timeout=timeout, transport=transport)

    def query(self, sql: str, token: str) -> QueryResult:
        response = self._http.post(
            "/query",
            json={"sql": sql},
            headers={"Authorization": f"Bearer {token}"},
        )
        if response.status_code != 200:
            raise DataProxyError(response.status_code, _error_detail(response))
        return QueryResult.from_dict(response.json())


def _error_detail(response: httpx.Response) -> str:
    try:
        return str(response.json().get("error", response.text))
    except ValueError:
        return response.text
