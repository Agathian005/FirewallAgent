import uuid

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

from firewallagent.tools.base import ToolContext, ToolError
from firewallagent.tools.database_query import DatabaseQueryTool


@pytest.fixture
def engine(settings, seeded):
    value = create_engine(settings.tool_database_url.get_secret_value())
    yield value
    value.dispose()


@pytest.fixture
def run(engine):
    tool = DatabaseQueryTool(engine)
    return lambda **args: tool.execute(tool.prepare(args), ToolContext(uuid.uuid4())).output


def test_selects_named_columns_with_a_filter(run):
    output = run(table="products", columns=["name"], filters={"sku": "ATL-001"})
    assert output == {"table": "products", "rows": [{"name": "Atlas Core"}], "row_count": 1}


def test_limit_is_applied(run):
    assert run(table="employees", limit=2)["row_count"] == 2


def test_resource_names_the_table(engine):
    prepared = DatabaseQueryTool(engine).prepare({"table": "employees"})
    assert prepared.resource == "database:company.employees"


def test_filter_value_is_data_not_sql(run):
    assert run(table="products", filters={"sku": "x' OR '1'='1"})["rows"] == []


@pytest.mark.parametrize(
    "table", ["employees; DROP TABLE x", "firewallagent.users", "Employees", ""]
)
def test_table_name_must_be_a_plain_identifier(engine, table):
    with pytest.raises(ToolError) as error:
        DatabaseQueryTool(engine).prepare({"table": table})
    assert error.value.code == "invalid_arguments"


@pytest.mark.parametrize(
    "args,code",
    [
        ({"table": "nothing"}, "not_found"),
        ({"table": "products", "columns": ["nope"]}, "not_found"),
        ({"table": "products", "filters": {"nope": 1}}, "not_found"),
        ({"table": "products", "filters": {"price": "not a number"}}, "query_failed"),
    ],
)
def test_bad_queries_are_tool_errors(run, args, code):
    with pytest.raises(ToolError) as error:
        run(**args)
    assert error.value.code == code


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM firewallagent.users",
        "INSERT INTO company.products (sku, name, price) VALUES ('X', 'X', 1)",
        "SET default_transaction_read_only = off; DELETE FROM company.employees",
    ],
)
def test_tool_login_itself_cannot_write_or_read_firewall_tables(engine, sql):
    """Defence in depth: this holds even if the tool's own code had an SQL injection bug."""
    with engine.connect() as conn, pytest.raises(DBAPIError):
        conn.execute(text(sql))
