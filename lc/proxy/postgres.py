"""HTTP gateway in front of a Postgres database.

    POST /query   {"sql": "SELECT ..."}  with  Authorization: Bearer <per-tool token>
                  -> 200 {"columns": [...], "rows": [[...]], "truncated": false}
    GET  /healthz -> 200

Per request: authenticate the caller (lc.proxy.guard), derive the scopes the
statement needs (lc.proxy.sql_policy), check them against the token, then run
the statement with the proxy's own database credentials. Read statements run
in a READ ONLY transaction, every statement under a timeout.

Run it with:

    uvicorn --factory lc.proxy.postgres:create_app_from_env --host 0.0.0.0 --port 8080
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Protocol

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from lc.oauth import JwtVerifier, OAuthSettings
from lc.proxy.guard import AccessDenied, DataAccessGuard
from lc.proxy.result import QueryResult
from lc.proxy.settings import ProxySettings
from lc.proxy.sql_policy import SqlPolicyError, analyze

logger = logging.getLogger("lc.proxy")


class QueryError(Exception):
    """The database rejected or failed the statement."""


class QueryExecutor(Protocol):
    def execute(self, sql: str, *, read_only: bool) -> QueryResult: ...


class PostgresExecutor:
    def __init__(self, dsn: str, *, statement_timeout_ms: int = 5000, max_rows: int = 500):
        self._dsn = dsn
        self._options = f"-c statement_timeout={int(statement_timeout_ms)}"
        self._max_rows = max_rows

    def execute(self, sql: str, *, read_only: bool) -> QueryResult:
        import psycopg

        try:
            with psycopg.connect(self._dsn, options=self._options) as conn:
                conn.read_only = read_only
                with conn.cursor() as cur:
                    cur.execute(sql)
                    if cur.description is None:
                        return QueryResult()
                    columns = [column.name for column in cur.description]
                    rows = cur.fetchmany(self._max_rows + 1)
        except psycopg.Error as error:
            raise QueryError(str(error).strip()) from error

        return QueryResult(
            columns=columns,
            rows=[[_jsonable(value) for value in row] for row in rows[: self._max_rows]],
            truncated=len(rows) > self._max_rows,
        )


def create_app(guard: DataAccessGuard, executor: QueryExecutor) -> Starlette:
    async def query(request: Request) -> JSONResponse:
        try:
            principal = await guard.authenticate(request.headers)
        except AccessDenied as denied:
            logger.warning("denied: %s", denied.detail)
            return _error(denied.status_code, denied.detail)

        try:
            body = await request.json()
        except ValueError:
            return _error(400, "Request body must be JSON.")
        sql = body.get("sql") if isinstance(body, dict) else None
        if not isinstance(sql, str) or not sql.strip():
            return _error(400, "Field 'sql' must be a non-empty string.")

        who = f"sub={principal.claims.subject} azp={principal.claims.authorized_party} workload={principal.workload}"
        try:
            analyzed = analyze(sql)
            guard.require_scopes(principal, analyzed.required_scopes)
        except SqlPolicyError as error:
            logger.warning("denied %s: %s", who, error)
            return _error(400, str(error))
        except AccessDenied as denied:
            logger.warning("denied %s: %s", who, denied.detail)
            return _error(denied.status_code, denied.detail)

        logger.info("allowed %s action=%s resources=%s", who, analyzed.action, list(analyzed.resources))
        try:
            result = await asyncio.to_thread(executor.execute, analyzed.sql, read_only=analyzed.read_only)
        except QueryError as error:
            return _error(400, f"Database error: {error}")
        return JSONResponse(result.to_dict())

    async def healthz(_: Request) -> JSONResponse:
        return JSONResponse({"status": "ok"})

    return Starlette(routes=[
        Route("/query", query, methods=["POST"]),
        Route("/healthz", healthz, methods=["GET"]),
    ])


def create_app_from_env() -> Starlette:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    settings = ProxySettings.from_env()
    verifier = JwtVerifier(OAuthSettings(
        issuer=settings.issuer,
        client_id=settings.audience,
        audience=settings.audience,
    ))
    guard = DataAccessGuard(verifier, settings.audience, settings.caller_bindings)
    if not guard.binds_workloads:
        logger.warning("NEMO_PROXY_CALLER_BINDINGS is not set: caller workload identity is NOT checked.")
    executor = PostgresExecutor(
        settings.db_uri,
        statement_timeout_ms=settings.statement_timeout_ms,
        max_rows=settings.max_rows,
    )
    return create_app(guard, executor)


def _error(status_code: int, detail: str) -> JSONResponse:
    return JSONResponse({"error": detail}, status_code=status_code)


def _jsonable(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    return str(value)
