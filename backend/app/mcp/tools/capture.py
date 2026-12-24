"""
Capture settings, retention and storage statistics tools.

Agents can read what the proxy records, the retention policy and a
workspace's storage statistics, and preview a prune. Running a real prune is
its own destructive tool and needs the `http_evidence.delete` grant.
Changing the capture settings or the retention policy stays a user
decision, like the redaction policies (`docs/guides/proxy/capture.md`).
"""

from typing import Annotated, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.capture.limits import MAX_RETAINED_BODY_BYTES, MAX_RETAINED_FLOWS, MAX_RETENTION_DAYS
from app.mcp.toolkit import Toolkit
from app.schemas.capture import CaptureSettings
from app.schemas.retention import FlowStats, PruneRequest, PruneResult, RetentionLimits, RetentionSettings


MaxFlows = Annotated[Optional[int], Field(ge=1, le=MAX_RETAINED_FLOWS, description='Flows kept; the oldest go first.')]

MaxBodyBytes = Annotated[Optional[int], Field(ge=0, le=MAX_RETAINED_BODY_BYTES, description='Stored body bytes kept.')]

MaxAgeDays = Annotated[Optional[int], Field(ge=1, le=MAX_RETENTION_DAYS, description='Flows older than this go.')]

IncludeAnnotated = Annotated[Optional[bool], Field(description='Annotated flows may go too (default false).')]


def register(toolkit: Toolkit) -> None:
    """
    Register the capture and retention tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    runtime = toolkit.container.proxy

    @toolkit.tool('proxy_capture_get', requires=(Resource.ENGAGEMENT, Action.READ), read_only=True)
    async def proxy_capture_get() -> CaptureSettings:
        """
        What the proxy records in history and how many body bytes it keeps.

        Traffic the filter does not record is still relayed. Rules have
        intercept-rule semantics (include / exclude on host, method, path,
        extension or mime). Counters run since the backend started.

        Returns:
            {in_scope_only, exclude_static, rules, max_body_bytes,
            memory_budget_bytes, default_max_body_bytes, static_preset,
            counters {skipped, skipped_by_reason, dropped, buffered_bytes,
            budget_truncations}}.
        """

        return runtime.capture.settings()

    @toolkit.tool('proxy_retention_get', requires=(Resource.ENGAGEMENT, Action.READ), read_only=True)
    async def proxy_retention_get() -> RetentionSettings:
        """
        The history retention policy and the last scheduled run.

        Annotated flows are kept
        unless include_annotated is set.

        Returns:
            {policy {enabled, interval_minutes, max_flows, max_body_bytes,
            max_age_days, include_annotated}, last_run}.
        """

        return runtime.retention.settings()

    @toolkit.tool('flow_stats', requires=(Resource.HTTP_EVIDENCE, Action.READ), read_only=True)
    async def flow_stats() -> FlowStats:
        """
        Storage statistics of a workspace's HTTP history.

        Returns:
            {flows, body_bytes, request_body_bytes,
            response_body_bytes, oldest_at, newest_at, by_source, annotated,
            skipped_by_filter, skipped_by_reason}.
        """

        async with toolkit.services() as services:
            return await services.retention.stats()

    def limits_of(
        max_flows:         Optional[int],
        max_body_bytes:    Optional[int],
        max_age_days:      Optional[int],
        include_annotated: Optional[bool],
    ) -> Optional[RetentionLimits]:
        """
        Limits given as arguments, or None for the saved policy's.
        """

        if all(value is None for value in (max_flows, max_body_bytes, max_age_days, include_annotated)):
            return None

        return RetentionLimits(
            max_flows         = max_flows,
            max_body_bytes    = max_body_bytes,
            max_age_days      = max_age_days,
            include_annotated = bool(include_annotated),
        )

    @toolkit.tool('flow_prune', requires=(Resource.HTTP_EVIDENCE, Action.READ), read_only=True)
    async def flow_prune(
        max_flows:         MaxFlows = None,
        max_body_bytes:    MaxBodyBytes = None,
        max_age_days:      MaxAgeDays = None,
        include_annotated: IncludeAnnotated = None,
    ) -> PruneResult:
        """
        Preview which flows retention limits would delete from a workspace; nothing is deleted.

        Without any limit argument the saved policy's limits are used.
        flow_prune_apply runs the same prune for real.

        Returns:
            {dry_run, deleted, bytes, by_reason {age, count,
            bytes}, annotated_kept, remaining_flows, remaining_bytes, limits}.
        """

        limits = limits_of(max_flows, max_body_bytes, max_age_days, include_annotated)

        async with toolkit.services() as services:
            return await services.retention.prune(PruneRequest(dry_run=True, limits=limits))

    @toolkit.tool('flow_prune_apply', requires=(Resource.HTTP_EVIDENCE, Action.DELETE), destructive=True)
    async def flow_prune_apply(
        max_flows:         MaxFlows = None,
        max_body_bytes:    MaxBodyBytes = None,
        max_age_days:      MaxAgeDays = None,
        include_annotated: IncludeAnnotated = None,
    ) -> PruneResult:
        """
        Delete the flows retention limits select from a workspace's history, with their annotations; this cannot be undone.

        Without any limit argument the saved policy's limits are used.
        Preview the same call with flow_prune first.

        Returns:
            {dry_run, deleted, bytes, by_reason, annotated_kept,
            remaining_flows, remaining_bytes, limits}.
        """

        limits = limits_of(max_flows, max_body_bytes, max_age_days, include_annotated)

        async with toolkit.services() as services:
            return await services.retention.prune(PruneRequest(dry_run=False, limits=limits))
