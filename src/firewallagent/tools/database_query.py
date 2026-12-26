"""Reads rows from the demo company's tables, using a read-only database login.

The agent sends a table name, columns and filters. It does not send SQL. That keeps the
resource exact ("this call reads employees") and leaves no SQL text to inject into.
"""

from typing import Annotated, Any

from pydantic import Field, StringConstraints
from pydantic_core import to_jsonable_python
from sqlalchemy import Engine, MetaData, Table, select
from sqlalchemy.exc import DBAPIError, NoSuchTableError

from firewallagent.tools.base import (
    PreparedCall,
    Tool,
    ToolArguments,
    ToolContext,
    ToolError,
    ToolResult,
)

SCHEMA = "company"
Identifier = Annotated[str, StringConstraints(pattern=r"^[a-z_][a-z0-9_]{0,62}$")]


class DatabaseQueryArguments(ToolArguments):
    table: Identifier = Field(description="Table name, for example products")
    columns: list[Identifier] | None = Field(
        default=None, min_length=1, max_length=50, description="Columns to return; all if left out"
    )
    filters: dict[Identifier, str | int | float | bool] = Field(
        default_factory=dict, description="Column values that must match exactly"
    )
    limit: int = Field(default=20, ge=1, le=100)


class DatabaseQueryTool(Tool):
    name = "database"
    operation = "select"
    description = "Read rows from one table of the company database."
    arguments_model = DatabaseQueryArguments

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def canonicalize(self, arguments: DatabaseQueryArguments) -> PreparedCall:
        return PreparedCall(
            arguments=arguments.model_dump(),
            resource=f"database:{SCHEMA}.{arguments.table}",
        )

    def execute(self, prepared: PreparedCall, context: ToolContext) -> ToolResult:
        args = prepared.arguments
        try:
            # Reflection asks PostgreSQL for the real columns, so only those can be named.
            table = Table(args["table"], MetaData(), schema=SCHEMA, autoload_with=self._engine)
        except NoSuchTableError:
            raise ToolError("not_found", "There is no such table.") from None

        names = args["columns"] or [column.name for column in table.columns]
        unknown = sorted({*names, *args["filters"]} - set(table.columns.keys()))
        if unknown:
            raise ToolError("not_found", f"There is no such column: {', '.join(unknown)}")

        query = select(*(table.c[name] for name in names)).limit(args["limit"])
        for name, value in args["filters"].items():
            query = query.where(table.c[name] == value)  # the value travels as a parameter
        try:
            with self._engine.connect() as connection:
                found = connection.execute(query).mappings().all()
        except (DBAPIError, ArithmeticError, ValueError, TypeError):
            raise ToolError("query_failed", "The database refused the query.") from None

        rows: list[dict[str, Any]] = to_jsonable_python([dict(row) for row in found])
        return ToolResult(
            output={"table": args["table"], "rows": rows, "row_count": len(rows)},
            summary={"row_count": len(rows)},
        )
