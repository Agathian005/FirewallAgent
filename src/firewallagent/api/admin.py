"""Endpoints for the rules and lists that decisions are based on.

Approvers and administrators may read them. Only administrators may change them.
"""

import uuid
from typing import Annotated, Any, Self

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from firewallagent.api.dependencies import CurrentAdmin, Db, require_reviewer
from firewallagent.audit.log import actor, record
from firewallagent.db.models import (
    Base,
    IdentifierPatternRow,
    PolicyRow,
    ResourceLabelRow,
    TrustedDomainRow,
    User,
)
from firewallagent.dlp.detector import compile_template
from firewallagent.domain.decision import Classification
from firewallagent.policy.engine import Policy

router = APIRouter(prefix="/api/v1", tags=["rules"], dependencies=[Depends(require_reviewer)])


class PolicyView(Policy):
    id: uuid.UUID

    @classmethod
    def of(cls, row: PolicyRow) -> Self:
        return cls(
            id=row.id,
            name=row.name,
            description=row.description,
            effect=row.effect,
            enabled=row.enabled,
            conditions=row.conditions,
        )


class LabelBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pattern: str = Field(min_length=1, max_length=500)
    classification: Classification


class LabelView(LabelBody):
    id: uuid.UUID


class DomainBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domain: Annotated[
        str,
        StringConstraints(
            to_lower=True, max_length=253, pattern=r"^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$"
        ),
    ]


class DomainView(DomainBody):
    id: uuid.UUID


def _usable_template(value: str) -> str:
    compile_template(value)
    return value


class IdentifierBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,49}$")
    template: Annotated[str, AfterValidator(_usable_template)] = Field(
        description="# is a digit, @ is a letter, the rest is itself. Example: EMP-###"
    )


class IdentifierView(IdentifierBody):
    id: uuid.UUID


def _content(row: Base) -> dict[str, Any]:
    return {c.key: getattr(row, c.key) for c in row.__table__.columns if c.key != "id"}


def _save(db: Session, admin: User, row: Base, before: dict[str, Any] | None = None) -> None:
    db.add(row)
    kind = "rule_changed" if before else "rule_added"
    try:
        db.flush()
        data = {"list": row.__tablename__, "before": before, "after": _content(row)}
        record(db, kind, actor(admin), data)
        db.commit()
    except IntegrityError:
        raise HTTPException(status.HTTP_409_CONFLICT, "That already exists.") from None


def _find[Row: Base](db: Session, model: type[Row], row_id: uuid.UUID) -> Row:
    row = db.get(model, row_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "There is no such entry.")
    return row


def _delete(db: Session, admin: User, model: type[Base], row_id: uuid.UUID) -> None:
    row = _find(db, model, row_id)
    data = {"list": row.__tablename__, "before": _content(row), "after": None}
    db.delete(row)
    record(db, "rule_removed", actor(admin), data)
    db.commit()


def _check_tools(policy: Policy, request: Request) -> None:
    """A misspelled tool in a blocking policy would silently protect nothing."""
    unknown = set(policy.conditions.tools or ()) - request.app.state.registry.names()
    if unknown:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, f"There is no such tool: {sorted(unknown)}"
        )


@router.get("/policies")
def list_policies(db: Db) -> list[PolicyView]:
    return [PolicyView.of(row) for row in db.scalars(select(PolicyRow).order_by(PolicyRow.name))]


@router.post("/policies", status_code=status.HTTP_201_CREATED)
def create_policy(body: Policy, db: Db, request: Request, admin: CurrentAdmin) -> PolicyView:
    _check_tools(body, request)
    row = PolicyRow(**body.model_dump(mode="json"))
    _save(db, admin, row)
    return PolicyView.of(row)


@router.put("/policies/{policy_id}")
def replace_policy(
    policy_id: uuid.UUID, body: Policy, db: Db, request: Request, admin: CurrentAdmin
) -> PolicyView:
    _check_tools(body, request)
    row = _find(db, PolicyRow, policy_id)
    before = _content(row)
    for field, value in body.model_dump(mode="json").items():
        setattr(row, field, value)
    _save(db, admin, row, before)
    return PolicyView.of(row)


@router.delete("/policies/{policy_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_policy(policy_id: uuid.UUID, db: Db, admin: CurrentAdmin) -> None:
    _delete(db, admin, PolicyRow, policy_id)


@router.get("/resource-labels")
def list_labels(db: Db) -> list[LabelView]:
    rows = db.scalars(select(ResourceLabelRow).order_by(ResourceLabelRow.pattern))
    return [LabelView(id=r.id, pattern=r.pattern, classification=r.classification) for r in rows]


@router.post("/resource-labels", status_code=status.HTTP_201_CREATED)
def create_label(body: LabelBody, db: Db, admin: CurrentAdmin) -> LabelView:
    row = ResourceLabelRow(pattern=body.pattern, classification=body.classification)
    _save(db, admin, row)
    return LabelView(id=row.id, pattern=row.pattern, classification=row.classification)


@router.delete("/resource-labels/{label_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_label(label_id: uuid.UUID, db: Db, admin: CurrentAdmin) -> None:
    _delete(db, admin, ResourceLabelRow, label_id)


@router.get("/trusted-domains")
def list_domains(db: Db) -> list[DomainView]:
    rows = db.scalars(select(TrustedDomainRow).order_by(TrustedDomainRow.domain))
    return [DomainView(id=r.id, domain=r.domain) for r in rows]


@router.post("/trusted-domains", status_code=status.HTTP_201_CREATED)
def create_domain(body: DomainBody, db: Db, admin: CurrentAdmin) -> DomainView:
    row = TrustedDomainRow(domain=body.domain)
    _save(db, admin, row)
    return DomainView(id=row.id, domain=row.domain)


@router.delete("/trusted-domains/{domain_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_domain(domain_id: uuid.UUID, db: Db, admin: CurrentAdmin) -> None:
    _delete(db, admin, TrustedDomainRow, domain_id)


@router.get("/identifier-patterns")
def list_identifiers(db: Db) -> list[IdentifierView]:
    rows = db.scalars(select(IdentifierPatternRow).order_by(IdentifierPatternRow.name))
    return [IdentifierView(id=r.id, name=r.name, template=r.template) for r in rows]


@router.post("/identifier-patterns", status_code=status.HTTP_201_CREATED)
def create_identifier(body: IdentifierBody, db: Db, admin: CurrentAdmin) -> IdentifierView:
    row = IdentifierPatternRow(name=body.name, template=body.template)
    _save(db, admin, row)
    return IdentifierView(id=row.id, name=row.name, template=row.template)


@router.delete("/identifier-patterns/{pattern_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_identifier(pattern_id: uuid.UUID, db: Db, admin: CurrentAdmin) -> None:
    _delete(db, admin, IdentifierPatternRow, pattern_id)
