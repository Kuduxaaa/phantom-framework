"""
Autopilot schemas (`docs/guides/autopilot.md`).
"""

from typing import Annotated, Any, Dict, List, Optional

from pydantic import Field, StringConstraints

from app.models import AutopilotStage, AutopilotStatus
from app.schemas.common import ReadSchema, Schema, UTCDateTime
from app.schemas.scan import HeaderName, HeaderValue


Goal = Annotated[str, StringConstraints(max_length=4000, strip_whitespace=True)]


class AutopilotCreate(Schema):
    """
    Start a whole assessment of a target: it drives a scan of its own,
    unattended, inside the current scope and engagement rules, and
    gathers what it proves into a report once the scan ends.
    """

    target_id: int = Field(ge=1)
    url: Optional[str] = Field(default=None, max_length=2048, description='Start URL; defaults to https://<target>, as scan_start does. Must be in scope.')
    goal: Optional[Goal] = Field(default=None, description='What to focus on, in your own words; told to the research as soon as it starts. Left out, it maps, tests and reports without direction.')
    unattended: bool = Field(default=True, description="Let the research approve its own data-changing test requests. Off, it waits for a yes in the scan's Research tab instead, same as a hand-started scan; the run itself still needs no attention.")
    session_profile_id: Optional[int] = Field(default=None, ge=1, description='Saved test account the scan signs in as.')
    headers: Optional[Dict[HeaderName, HeaderValue]] = Field(default=None, max_length=50, description="Extra headers the scan sends, instead of those in the scan defaults. Left out, the defaults' own are sent.")


class AutopilotRedirect(Schema):
    """
    Change what a run already in progress is asked to focus on.
    """

    goal: Optional[Goal] = Field(default=None, description='What to focus on now, in your own words; told to the research again as soon as it is reachable. Left out, the run stops focusing on anything in particular.')


class TimelineEntry(ReadSchema):
    """
    One moment of a run, oldest first.
    """

    ts:      UTCDateTime
    stage:   AutopilotStage
    message: str


class AutopilotSummary(ReadSchema):
    """
    What a finished run found, once verified.
    """

    findings_total:     int = 0
    findings_proven:    int = 0
    findings_tentative: int = 0
    checks_skipped:     List[str] = Field(default_factory=list)


class AutopilotRead(ReadSchema):
    """
    Autopilot run as returned by the API.
    """

    id:                 int
    target_id:          int
    target_identifier:  Optional[str] = None
    scan_id:            Optional[int] = None
    report_id:          Optional[int] = None
    goal:               Optional[str] = None
    goal_applied:       bool = False
    unattended:         bool = True
    status:             AutopilotStatus
    stage:              AutopilotStage
    actor:               str = 'user'
    timeline:           List[TimelineEntry] = Field(default_factory=list)
    summary:            AutopilotSummary = Field(default_factory=AutopilotSummary)
    error:              Optional[str] = None
    started_at:         Optional[UTCDateTime] = None
    finished_at:        Optional[UTCDateTime] = None
    created_at:         Optional[UTCDateTime] = None

    @classmethod
    def from_entity(cls, run: Any) -> 'AutopilotRead':
        """
        Build the representation of a run whose target is loaded.

        Args:
            run: AutopilotRun entity.

        Returns:
            API representation.
        """

        return cls(
            id                 = run.id,
            target_id          = run.target_id,
            target_identifier  = run.target.identifier if run.target is not None else None,
            scan_id            = run.scan_id,
            report_id          = run.report_id,
            goal               = run.goal,
            goal_applied       = bool(run.goal_applied),
            unattended         = bool(run.unattended),
            status             = run.status,
            stage              = run.stage,
            actor              = run.actor,
            timeline           = run.timeline or [],
            summary            = AutopilotSummary(**(run.summary or {})),
            error              = run.error,
            started_at         = run.started_at,
            finished_at        = run.finished_at,
            created_at         = run.created_at,
        )
