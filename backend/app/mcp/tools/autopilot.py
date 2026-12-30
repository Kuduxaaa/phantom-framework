"""
Autopilot tools: run a whole assessment from a goal and a scope — map,
test, verify and report — as one unit, inside the same engagement gate as
a manual scan.
"""

from typing import Annotated, Any, Dict, List, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.mcp.tools.params import AutopilotRunId, TargetId
from app.mcp.toolkit import Toolkit
from app.schemas.autopilot import AutopilotCreate
from app.schemas.scan import HeaderName, HeaderValue


def register(toolkit: Toolkit) -> None:
    """
    Register the autopilot tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('autopilot_start', requires=(Resource.TESTING, Action.EXECUTE), open_world=True)
    async def autopilot_start(
        target_id: TargetId,
        url:         Annotated[Optional[str], Field(description='Start URL; defaults to https://<target>, as scan_start does. Must be in scope.', max_length=2048)] = None,
        goal:        Annotated[Optional[str], Field(description='What to look for, in plain words, e.g. "Focus on auth and IDOR". Omit to let it decide.', max_length=4000)] = None,
        unattended:  Annotated[bool, Field(description="On (the default), the research approves its own data-changing test requests. Off, each one waits for a yes in the scan's Research tab instead; the run itself still needs no attention.")] = True,
        session_profile_id: Annotated[Optional[int], Field(ge=1, description='Saved test account the scan signs in as (from session_profile_list).')] = None,
        headers:     Annotated[Optional[Dict[HeaderName, HeaderValue]], Field(max_length=50, description="Extra headers the scan sends, by name. Omit to send those of the user's scan defaults.")] = None,
    ) -> Dict[str, Any]:
        """
        Run a whole assessment of a target: scan it with the research
        stage on, verify what it finds independently, then write a
        pentest report from the proven findings. Unattended by default;
        off, its data-changing test requests wait for a yes instead of
        approving themselves.

        It never leaves the target's scope and stops at once on Emergency
        Stop. A finding only counts once it is independently re-checked,
        not on the model's own say-so; what was tested but stayed
        unconfirmed is listed in the report instead of claimed. Follow it
        with autopilot_get; autopilot_stop ends it early.

        Returns:
            The run (status "running", stage "scan").
        """

        async with toolkit.services() as services:
            return (await services.autopilot.create(AutopilotCreate(target_id=target_id, url=url, goal=goal, unattended=unattended, session_profile_id=session_profile_id, headers=headers))).model_dump(mode='json')

    @toolkit.tool('autopilot_list', requires=(Resource.ENGAGEMENT, Action.READ), read_only=True)
    async def autopilot_list(
        target_id: Annotated[Optional[int], Field(description='Only runs of this target.')] = None,
    ) -> List[Dict[str, Any]]:
        """
        List the workspace's autopilot runs, newest first.

        Returns:
            [Run] with id, target_id, scan_id, report_id, goal, status,
            stage, summary, started_at, finished_at.
        """

        async with toolkit.services() as services:
            return [run.model_dump(mode='json') for run in await services.autopilot.list(target_id)]

    @toolkit.tool('autopilot_get', requires=(Resource.ENGAGEMENT, Action.READ), read_only=True)
    async def autopilot_get(run_id: AutopilotRunId) -> Dict[str, Any]:
        """
        Status and timeline of a run; the report id once it has written one.

        Poll this while a run is scanning or verifying.

        Returns:
            The run with its timeline [{ts, stage, message}] and summary
            {findings_total, findings_proven, findings_tentative,
            checks_skipped}.
        """

        async with toolkit.services() as services:
            return (await services.autopilot.read(run_id)).model_dump(mode='json')

    @toolkit.tool('autopilot_redirect', requires=(Resource.TESTING, Action.EXECUTE))
    async def autopilot_redirect(
        run_id: AutopilotRunId,
        goal: Annotated[Optional[str], Field(description='What to focus on now, in plain words. Omit to stop focusing on anything in particular.', max_length=4000)] = None,
    ) -> Dict[str, Any]:
        """
        Change what a run in progress is asked to focus on; told to the
        research again as soon as it is reachable, the same best-effort
        way the goal it started with was.

        Fails with "invalid_state" once the run already finished.

        Returns:
            The run as it is now, with the new goal.
        """

        async with toolkit.services() as services:
            return (await services.autopilot.redirect(run_id, goal)).model_dump(mode='json')

    @toolkit.tool('autopilot_pause', requires=(Resource.TESTING, Action.EXECUTE))
    async def autopilot_pause(run_id: AutopilotRunId) -> Dict[str, Any]:
        """
        Pause a run's scan before its next request.

        Fails with "invalid_state" once it has moved past scanning.

        Returns:
            The run as it is now (status "paused").
        """

        async with toolkit.services() as services:
            return (await services.autopilot.pause(run_id)).model_dump(mode='json')

    @toolkit.tool('autopilot_resume', requires=(Resource.TESTING, Action.EXECUTE))
    async def autopilot_resume(run_id: AutopilotRunId) -> Dict[str, Any]:
        """
        Resume a paused run.

        Returns:
            The run as it is now (status "running").
        """

        async with toolkit.services() as services:
            return (await services.autopilot.resume(run_id)).model_dump(mode='json')

    @toolkit.tool('autopilot_stop', requires=(Resource.TESTING, Action.EXECUTE))
    async def autopilot_stop(run_id: AutopilotRunId) -> Dict[str, Any]:
        """
        Stop a run; its scan is cancelled and no report is written.

        Fails with "invalid_state" once it already finished.

        Returns:
            The run as it is now (status "stopped").
        """

        async with toolkit.services() as services:
            return (await services.autopilot.stop(run_id)).model_dump(mode='json')

    @toolkit.tool('autopilot_delete', requires=(Resource.TESTING, Action.DELETE), destructive=True)
    async def autopilot_delete(run_id: AutopilotRunId) -> Dict[str, Any]:
        """
        Delete a finished run; its scan, findings and report are kept.

        Stop an active run first.

        Returns:
            {deleted: run_id}.
        """

        async with toolkit.services() as services:
            await services.autopilot.delete(run_id)

        return {'deleted': run_id}
