"""Reads the configured rules from the database."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from firewallagent.db.models import (
    IdentifierPatternRow,
    PolicyRow,
    ResourceLabelRow,
    TrustedDomainRow,
)
from firewallagent.dlp.detector import compile_template
from firewallagent.domain.decision import Classification
from firewallagent.policy.engine import Policy, PolicySet, ResourceLabel


def load_rules(db: Session) -> PolicySet:
    """Read fresh for every call, so a change takes effect at once.

    A stored rule that cannot be read raises an error. The gateway then blocks the call.
    Skipping the bad rule would be dangerous, because it might be the one that blocks.
    """
    return PolicySet(
        policies=[
            Policy(
                name=row.name,
                description=row.description,
                effect=row.effect,
                enabled=row.enabled,
                conditions=row.conditions,
            )
            for row in db.scalars(select(PolicyRow).order_by(PolicyRow.name))
        ],
        labels=[
            ResourceLabel(row.pattern, Classification(row.classification))
            for row in db.scalars(select(ResourceLabelRow))
        ],
        trusted_domains=frozenset(db.scalars(select(TrustedDomainRow.domain))),
        identifiers=[
            (row.name, compile_template(row.template))
            for row in db.scalars(select(IdentifierPatternRow).order_by(IdentifierPatternRow.name))
        ],
    )
