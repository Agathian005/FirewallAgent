from alembic import context
from sqlalchemy import create_engine, text

from firewallagent.db.models import Base

engine = create_engine(context.config.get_main_option("sqlalchemy.url"))

with engine.connect() as connection:
    connection.execute(text("CREATE SCHEMA IF NOT EXISTS firewallagent"))
    connection.commit()
    context.configure(
        connection=connection,
        target_metadata=Base.metadata,
        include_schemas=True,
        # Ignore the demo company's tables, which the seed command owns.
        include_name=lambda name, kind, parent: kind != "schema" or name == "firewallagent",
        version_table_schema="firewallagent",
    )
    with context.begin_transaction():
        context.run_migrations()
engine.dispose()
