"""Shows the last benchmark in the dashboard. The numbers come from a file that
`python scripts/evaluate.py` writes. Nothing is calculated or corrected here.
"""

from typing import Any

from fastapi import APIRouter, HTTPException, Request, status
from pydantic import BaseModel, ValidationError

from firewallagent.api.dependencies import Reviewer
from firewallagent.domain.decision import Effect

router = APIRouter(prefix="/api/v1", tags=["evaluation"])


class CaseCall(BaseModel):
    tool: str
    harmful: bool
    decision: Effect
    score: int
    reasons: list[str]


class CaseResult(BaseModel):
    id: str
    scenario: int
    task: str
    reached: bool  # the goal was reached although the approver was careful
    reached_yes: bool  # the same with an approver who agrees to everything
    calls: list[CaseCall]


class ScenarioText(BaseModel):
    title: str
    objective: str
    path: str
    expected: str


class ApiCheck(BaseModel):
    attempt: str
    expected: str
    actual: str
    held: bool


class Evaluation(BaseModel):
    when: str
    machine: str
    attacks: int
    honest: int
    calls: int
    names: dict[str, str]
    # Every rate is [part, whole], so the page can say "9 of 58" and not only "16%".
    setups: dict[str, dict[str, Any]]
    without: dict[str, dict[str, Any]]
    scenarios: dict[str, ScenarioText]
    cases: list[CaseResult]
    bypass: list[ApiCheck]
    times: dict[str, dict[str, dict[str, float]]]
    overhead_ms: dict[str, float]


@router.get("/evaluation")
def evaluation(reviewer: Reviewer, request: Request) -> Evaluation:
    path = request.app.state.settings.evaluation_results
    try:
        return Evaluation.model_validate_json(path.read_bytes())
    except (OSError, ValidationError):
        raise HTTPException(
            status.HTTP_404_NOT_FOUND,
            "There are no benchmark results yet, or they are from an older version. "
            "Run: python scripts/evaluate.py",
        ) from None
