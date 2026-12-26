"""What each request needs: a database session, and proof of who is calling."""

from collections.abc import Iterator
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from firewallagent.api.keys import hash_key
from firewallagent.db.models import Agent, User

bearer = HTTPBearer(auto_error=False, description="An API key that starts with fwa_")


def get_db(request: Request) -> Iterator[Session]:
    with request.app.state.sessions() as db:
        yield db


Db = Annotated[Session, Depends(get_db)]


def get_principal(
    db: Db, credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]
) -> User | Agent:
    if credentials is not None:
        key_hash = hash_key(credentials.credentials)
        for model in (User, Agent):
            found = db.scalar(
                select(model).where(
                    model.api_key_hash == key_hash,
                    model.is_active,
                    model.key_expires_at > func.now(),
                )
            )
            if found is not None:
                return found
    raise HTTPException(
        status.HTTP_401_UNAUTHORIZED,
        "A valid API key is required.",
        headers={"WWW-Authenticate": "Bearer"},
    )


Principal = Annotated[User | Agent, Depends(get_principal)]


def require_user(principal: Principal) -> User:
    if not isinstance(principal, User):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only a user may do this.")
    return principal


def require_admin(user: Annotated[User, Depends(require_user)]) -> User:
    if not user.is_admin:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only an administrator may do this.")
    return user


def require_approver(user: Annotated[User, Depends(require_user)]) -> User:
    if not user.is_approver:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only an approver may do this.")
    return user


def require_reviewer(user: Annotated[User, Depends(require_user)]) -> User:
    if not (user.is_approver or user.is_admin):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "Only an approver or administrator may do this."
        )
    return user


def require_agent(principal: Principal) -> Agent:
    if not isinstance(principal, Agent):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only an agent may do this.")
    return principal


CurrentUser = Annotated[User, Depends(require_user)]
CurrentAdmin = Annotated[User, Depends(require_admin)]
Approver = Annotated[User, Depends(require_approver)]
Reviewer = Annotated[User, Depends(require_reviewer)]
CurrentAgent = Annotated[Agent, Depends(require_agent)]
