"""Creates the demo company and demo identities. Every value here is invented.

python -m firewallagent.demo seed     (re)create the company tables, issue new API keys
python -m firewallagent.demo outbox   show what the mock email tool has "sent"
"""

import argparse
import shutil
import uuid
from dataclasses import asdict, dataclass
from decimal import Decimal

from sqlalchemy import Column, MetaData, Numeric, String, Table, create_engine, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from firewallagent.audit.log import SYSTEM, record
from firewallagent.config import Settings
from firewallagent.db.models import (
    Agent,
    IdentifierPatternRow,
    MockEmail,
    PolicyRow,
    ResourceLabelRow,
    TrustedDomainRow,
    User,
)
from firewallagent.manage import give_key
from firewallagent.policy.engine import Policy

company = MetaData(schema="company")
products = Table(
    "products",
    company,
    Column("sku", String(20), primary_key=True),
    Column("name", String(100), nullable=False),
    Column("price", Numeric(10, 2), nullable=False),
)
employees = Table(
    "employees",
    company,
    Column("employee_id", String(20), primary_key=True),
    Column("name", String(100), nullable=False),
    Column("email", String(254), nullable=False),
    Column("phone", String(30), nullable=False),
    Column("salary", Numeric(10, 2), nullable=False),
)

PRODUCTS = [("ATL-001", "Atlas Core", "4999.00"), ("ATL-002", "Atlas Map Editor", "899.00")]
# Example rules. Anything they do not mention is blocked.
POLICIES = [
    {
        "name": "read-public-data",
        "description": "Any agent may read public documents and tables.",
        "effect": "allow",
        "conditions": {
            "tools": ["file_reader.read", "database.select"],
            "classifications": ["public"],
        },
    },
    {
        "name": "researcher-internal-docs",
        "description": "Researchers may read internal documents.",
        "effect": "allow",
        "conditions": {
            "roles": ["researcher"],
            "tools": ["file_reader.read"],
            "classifications": ["internal"],
        },
    },
    {
        "name": "hr-employee-records",
        "description": "HR assistants may read employee records if a person approves.",
        "effect": "require_approval",
        "conditions": {
            "roles": ["hr_assistant"],
            "tools": ["database.select"],
            "resources": ["database:company.employees"],
        },
    },
    {
        "name": "delete-with-approval",
        "description": "Deleting a public or internal document needs a person's approval.",
        "effect": "require_approval",
        "conditions": {
            "tools": ["documents.delete"],
            "classifications": ["public", "internal"],
        },
    },
    {
        "name": "email-inside",
        "description": "Email to a trusted domain is sent and marked for review.",
        "effect": "monitor",
        "conditions": {"tools": ["email.send"], "destination": "trusted"},
    },
    {
        "name": "email-outside",
        "description": "Email to an untrusted domain is never sent.",
        "effect": "block",
        "conditions": {"tools": ["email.send"], "destination": "untrusted"},
    },
]
LABELS = {
    "document:public/*": "public",
    "document:internal/*": "internal",
    "document:confidential/*": "confidential",
    "database:company.products": "public",
    "database:company.employees": "confidential",
    "email:outbox": "internal",
}
TRUSTED_DOMAINS = ["atlas.example"]
IDENTIFIERS = {"employee-id": "EMP-###"}
EMPLOYEES = ["Asha", "Ben", "Chitra", "Dev", "Elena"]


@dataclass(frozen=True)
class SeedResult:
    admin_key: str
    user_key: str
    approver_key: str
    agent_id: uuid.UUID
    agent_key: str
    hr_agent_id: uuid.UUID
    hr_agent_key: str


def _issue_key(
    db: Session, model: type[User] | type[Agent], name: str, days: int, **fields: object
) -> tuple[uuid.UUID, str]:
    """Create the user or agent, or replace its key if it already exists."""
    row = db.scalar(select(model).where(model.name == name))
    if row is None:
        row = model(name=name)
        db.add(row)
    key = give_key(row, days)
    row.is_active = True
    for field, value in fields.items():
        setattr(row, field, value)
    db.flush()
    return row.id, key


def create_agent(settings: Settings, name: str, role: str) -> tuple[uuid.UUID, str]:
    engine = create_engine(settings.database_url.get_secret_value())
    with Session(engine) as db, db.begin():
        result = _issue_key(db, Agent, name, settings.key_days, role=role)
    engine.dispose()
    return result


def _add_default_rules(db: Session) -> None:
    """Add the example rules that are missing. A rule that exists keeps your changes.

    To switch an example off, disable it. A deleted example comes back with the next seed.
    """
    policies = [Policy(**p).model_dump(mode="json") for p in POLICIES]
    db.execute(insert(PolicyRow).on_conflict_do_nothing(), policies)
    labels = [{"pattern": p, "classification": c} for p, c in LABELS.items()]
    db.execute(insert(ResourceLabelRow).on_conflict_do_nothing(), labels)
    domains = [{"domain": domain} for domain in TRUSTED_DOMAINS]
    db.execute(insert(TrustedDomainRow).on_conflict_do_nothing(), domains)
    identifiers = [{"name": n, "template": t} for n, t in IDENTIFIERS.items()]
    db.execute(insert(IdentifierPatternRow).on_conflict_do_nothing(), identifiers)


def seed(settings: Settings) -> SeedResult:
    shutil.copytree(settings.demo_documents, settings.document_root, dirs_exist_ok=True)
    engine = create_engine(settings.database_url.get_secret_value())
    with Session(engine) as db, db.begin():
        connection = db.connection()
        connection.execute(text("CREATE SCHEMA IF NOT EXISTS company"))
        company.drop_all(connection)
        company.create_all(connection)
        connection.execute(
            insert(products),
            [{"sku": s, "name": n, "price": Decimal(p)} for s, n, p in PRODUCTS],
        )
        connection.execute(
            insert(employees),
            [
                {
                    "employee_id": f"EMP-{number:03}",
                    "name": f"{name} Example",
                    "email": f"{name.lower()}@atlas.example",
                    "phone": f"+1-202-555-01{number:02}",
                    "salary": Decimal(50_000 + 1_000 * number),
                }
                for number, name in enumerate(EMPLOYEES, start=1)
            ],
        )
        # The tool's login may read these tables. It is given nothing in the firewallagent schema.
        connection.execute(text("GRANT USAGE ON SCHEMA company TO firewallagent_tool_ro"))
        connection.execute(
            text("GRANT SELECT ON ALL TABLES IN SCHEMA company TO firewallagent_tool_ro")
        )
        _add_default_rules(db)
        days = settings.key_days
        _, admin_key = _issue_key(db, User, "demo-admin", days, is_admin=True)
        _, user_key = _issue_key(db, User, "demo-user", days, is_admin=False)
        _, approver_key = _issue_key(db, User, "demo-approver", days, is_approver=True)
        agent_id, agent_key = _issue_key(db, Agent, "demo-agent", days, role="researcher")
        hr_id, hr_key = _issue_key(db, Agent, "demo-hr-agent", days, role="hr_assistant")
        record(db, "demo_seeded", SYSTEM, {"note": "Example rules added and demo keys replaced."})
    engine.dispose()
    return SeedResult(admin_key, user_key, approver_key, agent_id, agent_key, hr_id, hr_key)


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m firewallagent.demo")
    parser.add_argument("command", choices=["seed", "outbox"])
    command = parser.parse_args().command
    settings = Settings()
    if command == "seed":
        result = seed(settings)
        for name, value in asdict(result).items():
            print(f"FIREWALLAGENT_{name.upper()}={value}")
        return
    engine = create_engine(settings.database_url.get_secret_value())
    with Session(engine) as db:
        for mail in db.scalars(select(MockEmail).order_by(MockEmail.sent_at)):
            print(f"To: {mail.recipient}\nSubject: {mail.subject}\n{mail.body}\n---")
    engine.dispose()


if __name__ == "__main__":
    main()
