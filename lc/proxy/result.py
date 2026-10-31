"""Shape of a query result, shared by the proxy server and its client."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class QueryResult:
    columns: list[str] = field(default_factory=list)
    rows: list[list[Any]] = field(default_factory=list)
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {"columns": self.columns, "rows": self.rows, "truncated": self.truncated}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> QueryResult:
        return cls(
            columns=list(data.get("columns", [])),
            rows=[list(row) for row in data.get("rows", [])],
            truncated=bool(data.get("truncated", False)),
        )

    def to_text(self) -> str:
        """Render as comma-separated lines, header first (handy as a tool result)."""
        if not self.rows:
            return "No rows returned."
        lines = [", ".join(self.columns)]
        lines += [", ".join(str(value) for value in row) for row in self.rows]
        if self.truncated:
            lines.append(f"(truncated to the first {len(self.rows)} rows)")
        return "\n".join(lines)
