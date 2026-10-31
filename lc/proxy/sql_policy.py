"""Derive the data scopes a SQL statement needs.

A statement may run only if it is a single query (SELECT, UNION, ...) or a
single DML statement (INSERT, UPDATE, DELETE, MERGE). Everything else is
refused: DDL, COPY, SET, DO, EXPLAIN, multiple statements, and anything the
parser does not understand.

Every table the statement touches becomes a resource, and the statement needs
``data:<table>:read``, or ``data:<table>:write`` for all its tables if it
modifies data anywhere, including inside a CTE. Table functions
(``FROM generate_series(...)``) and statements that touch no table are refused,
because there is nothing to authorize them against.

The proxy runs ``AnalyzedSql.sql``, the statement re-rendered from the parse
tree, rather than the caller's text, so the database executes exactly what was
authorized even if the parser and Postgres would read the original differently.
"""

from __future__ import annotations

from dataclasses import dataclass

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError

from lc.oauth import data_scope

READ = "read"
WRITE = "write"

_WRITES = (exp.Insert, exp.Update, exp.Delete, exp.Merge)
_DIALECT = "postgres"


class SqlPolicyError(ValueError):
    """The statement cannot be authorized."""


@dataclass(frozen=True)
class AnalyzedSql:
    sql: str
    action: str
    resources: tuple[str, ...]

    @property
    def read_only(self) -> bool:
        return self.action == READ

    @property
    def required_scopes(self) -> list[str]:
        return [data_scope(resource, self.action) for resource in self.resources]


def analyze(sql: str) -> AnalyzedSql:
    try:
        statements = [s for s in sqlglot.parse(sql, read=_DIALECT) if s is not None]
    except ParseError as error:
        raise SqlPolicyError(f"Could not parse the SQL statement: {error}") from error

    if len(statements) != 1:
        raise SqlPolicyError(f"Exactly one SQL statement is allowed, got {len(statements)}.")
    statement = statements[0]

    if not isinstance(statement, (exp.Query, *_WRITES)):
        raise SqlPolicyError(f"'{statement.key.upper()}' statements are not allowed.")

    action = WRITE if statement.find(*_WRITES) is not None else READ
    resources = _tables(statement)
    if not resources:
        raise SqlPolicyError("The statement must reference at least one table.")

    return AnalyzedSql(sql=statement.sql(dialect=_DIALECT), action=action, resources=resources)


def _tables(statement: exp.Expression) -> tuple[str, ...]:
    cte_names = {cte.alias_or_name.lower() for cte in statement.find_all(exp.CTE)}
    tables = set()
    for table in statement.find_all(exp.Table):
        identifier = table.this
        if not isinstance(identifier, exp.Identifier):
            raise SqlPolicyError("Table functions are not allowed.")
        # Postgres folds unquoted identifiers to lowercase.
        name = identifier.this if identifier.quoted else identifier.this.lower()
        if not table.db and name.lower() in cte_names:
            continue
        tables.add(name)
    return tuple(sorted(tables))
