"""Run the Alembic migrations from Python: python -m firewallagent.db.migrate"""

from pathlib import Path

from alembic import command
from alembic.config import Config

MIGRATIONS = Path(__file__).resolve().parents[3] / "migrations"


def alembic_config(database_url: str) -> Config:
    config = Config()
    config.set_main_option("script_location", str(MIGRATIONS))
    # Alembic treats % as special in option values, so it has to be doubled.
    config.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))
    return config


def upgrade_to_head(database_url: str) -> None:
    command.upgrade(alembic_config(database_url), "head")


if __name__ == "__main__":
    from firewallagent.config import Settings

    upgrade_to_head(Settings().database_url.get_secret_value())
    print("Database is up to date.")
