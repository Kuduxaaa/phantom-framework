"""
Scheduled active re-check of a workspace's assets (`docs/guides/assets.md`,
"Re-check on a schedule").
"""

from datetime import datetime
from typing import List, Literal, Optional

from pydantic import Field

from app.schemas.common import ReadSchema, Schema


RecheckStep = Literal['ports', 'certificates', 'probe', 'websockets']


class RecheckPlan(Schema):
    """
    How often the workspace's assets are re-checked, and with what.

    Attributes:
        every_hours: Hours between runs; 0 turns the re-check off.
        steps: Discovery steps run each time, in this order.
    """

    every_hours: int = Field(default=0, ge=0, le=720)
    steps:       List[RecheckStep] = Field(default_factory=lambda: ['ports', 'certificates'], min_length=1, max_length=4)


class RecheckOutcome(ReadSchema):
    """
    What one step of a run did.

    Attributes:
        step: The step.
        done: Hosts or services it reached.
        skipped: Hosts it refused or could not reach, with the reason.
        error: Why the whole step stopped, if it did.
    """

    step:    RecheckStep
    done:    int = 0
    skipped: List[str] = Field(default_factory=list)
    error:   Optional[str] = None


class RecheckRun(ReadSchema):
    """
    One run of the re-check.

    Attributes:
        started_at: When it started.
        trigger: `schedule` or `manual`.
        created: Assets new to the inventory after the run.
        outcomes: Each step's result.
    """

    started_at: datetime
    trigger:    Literal['schedule', 'manual']
    created:    int = 0
    outcomes:   List[RecheckOutcome] = Field(default_factory=list)


class RecheckRead(RecheckPlan):
    """
    The plan, when it runs next and its last run.
    """

    next_run_at: Optional[datetime] = None
    last_run:    Optional[RecheckRun] = None
