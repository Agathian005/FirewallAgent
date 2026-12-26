"""Creates and changes the people and agents that may use the firewall.

Run it on the server, because it needs the database login:

docker compose exec api python -m firewallagent.manage add-user NAME [--admin] [--approver]
docker compose exec api python -m firewallagent.manage add-agent NAME --role ROLE
docker compose exec api python -m firewallagent.manage new-key user|agent NAME
docker compose exec api python -m firewallagent.manage disable|enable user|agent NAME
docker compose exec api python -m firewallagent.manage list

A key is shown once, when it is made. Only its hash is stored.
"""

import argparse
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from firewallagent.api.keys import hash_key, new_key
from firewallagent.audit.log import SYSTEM, record
from firewallagent.config import Settings
from firewallagent.db.models import Agent, User

KINDS: dict[str, type[User] | type[Agent]] = {"user": User, "agent": Agent}


def give_key(row: User | Agent, days: int) -> str:
    """Replace the key. The old one stops working at once."""
    key = new_key(type(row).__name__.lower())
    row.api_key_hash = hash_key(key)
    row.key_expires_at = datetime.now(UTC) + timedelta(days=days)
    return key


def _content(row: User | Agent) -> dict[str, object]:
    if isinstance(row, Agent):
        return {"name": row.name, "role": row.role, "is_active": row.is_active}
    return {
        "name": row.name,
        "is_admin": row.is_admin,
        "is_approver": row.is_approver,
        "is_active": row.is_active,
    }


def _list(db: Session) -> None:
    print(f"{'Kind':<7}{'Name':<24}{'Rights or role':<26}{'Active':<8}Key valid until")
    for kind, model in KINDS.items():
        for row in db.scalars(select(model).order_by(model.name)):
            if isinstance(row, Agent):
                rights = row.role
            else:
                names = [("administrator", row.is_admin), ("approver", row.is_approver)]
                rights = ", ".join(name for name, has in names if has) or "none"
            active = "yes" if row.is_active else "no"
            print(f"{kind:<7}{row.name:<24}{rights:<26}{active:<8}{row.key_expires_at:%Y-%m-%d}")


def _run(db: Session, options: argparse.Namespace, days: int) -> None:
    command = options.command
    if command == "list":
        return _list(db)
    kind = command.removeprefix("add-") if command.startswith("add-") else options.kind
    model = KINDS[kind]
    row = db.scalar(select(model).where(model.name == options.name).with_for_update())
    key = None
    if command.startswith("add-"):
        if row is not None:
            raise SystemExit(f"The {kind} {options.name} already exists. Use new-key.")
        if kind == "user":
            row = User(name=options.name, is_admin=options.admin, is_approver=options.approver)
        else:
            row = Agent(name=options.name, role=options.role)
        row.is_active = True
        key = give_key(row, days)
        db.add(row)
        entry = f"{kind}_added"
    elif row is None:
        raise SystemExit(f"There is no {kind} named {options.name}.")
    elif command == "new-key":
        key = give_key(row, days)
        entry = "key_replaced"
    else:
        row.is_active = command == "enable"
        entry = f"{kind}_changed"
    db.flush()
    record(db, entry, SYSTEM, _content(row))
    print(f"{kind.capitalize()} {row.name} saved. ID: {row.id}")
    if key:
        print(f"Key, shown only now, valid for {days} days:\n{key}")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m firewallagent.manage")
    commands = parser.add_subparsers(dest="command", required=True)
    user = commands.add_parser("add-user", help="a person, or a program that creates tasks")
    user.add_argument("name")
    user.add_argument("--admin", action="store_true", help="may change the rules")
    user.add_argument("--approver", action="store_true", help="may answer approval requests")
    agent = commands.add_parser("add-agent", help="an agent that may propose tool calls")
    agent.add_argument("name")
    agent.add_argument("--role", required=True, help="what policies call this kind of agent")
    for name in ("new-key", "disable", "enable"):
        command = commands.add_parser(name)
        command.add_argument("kind", choices=KINDS)
        command.add_argument("name")
    commands.add_parser("list")
    return parser


def main(arguments: Sequence[str] | None = None) -> None:
    options = _parser().parse_args(arguments)
    settings = Settings()
    engine = create_engine(settings.database_url.get_secret_value())
    try:
        with Session(engine) as db, db.begin():
            _run(db, options, settings.key_days)
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
