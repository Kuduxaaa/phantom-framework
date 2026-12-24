"""
Planning a prune of the history.

The limits are applied in a fixed order, each to what the previous ones
left, and each deletes the oldest eligible flows first:

1. age: flows recorded more than `max_age_days` ago;
2. count: while more than `max_flows` flows remain, the oldest eligible
   ones, by id;
3. bytes: while the stored bytes (bodies and WebSocket frame payloads)
   exceed `max_body_bytes`, the oldest eligible ones, by id.

Annotated flows count towards the limits but are never eligible unless
`include_annotated` is set, so a workspace can stay above a limit. The plan
ends as one `PruneMatch` (a cutoff and a boundary id), which both the dry
run and the delete use.
"""

from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Dict

from app.core.capture.limits import PRUNE_PAGE
from app.repositories import FlowRetentionRepository, PruneMatch, WsSessionRepository
from app.schemas.retention import RetentionLimits


@dataclass
class PrunePlan:
    """
    What a prune deletes and why.

    Attributes:
        match: The flows deleted.
        deleted: Number of flows.
        bytes: Their stored bytes (bodies and frame payloads).
        by_reason: Flows per first matching limit (age, count, bytes).
        total_flows: Flows before the prune.
        total_bytes: Stored bytes before the prune.
    """

    match:       PruneMatch
    deleted:     int = 0
    bytes:       int = 0
    by_reason:   Dict[str, int] = field(default_factory=lambda: {'age': 0, 'count': 0, 'bytes': 0})
    total_flows: int = 0
    total_bytes: int = 0


async def plan_prune(
    flows:    FlowRetentionRepository,
    limits:   RetentionLimits,
    now:      datetime,
) -> PrunePlan:
    """
    Work out which flows a set of limits deletes.

    Args:
        flows: Repository bound to the unit of work.
        limits: Limits to apply.
        now: Current time (UTC).

    Returns:
        The plan.
    """

    total_flows, request_bytes, response_bytes, _oldest, _newest = await flows.totals()
    frame_bytes = await WsSessionRepository(flows.session).stored_bytes()
    match = PruneMatch(include_annotated=limits.include_annotated)

    if limits.max_age_days is not None:
        match = replace(match, cutoff=now - timedelta(days=limits.max_age_days))

    plan = PrunePlan(match=match, total_flows=total_flows, total_bytes=request_bytes + response_bytes + frame_bytes)
    plan.by_reason['age'] = (await flows.measure(match.doomed()))[0]

    if limits.max_flows is not None:
        excess = total_flows - plan.by_reason['age'] - limits.max_flows

        if excess > 0:
            boundary = await flows.nth_id(match.survivors(), excess - 1)
            match = replace(match, boundary=boundary) if boundary is not None else match

    after_count, after_count_bytes = await flows.measure(match.doomed())
    plan.by_reason['count'] = after_count - plan.by_reason['age']

    if limits.max_body_bytes is not None:
        over = plan.total_bytes - after_count_bytes - limits.max_body_bytes

        if over > 0:
            match = await _bytes_boundary(flows, match, over)

    plan.match = match
    plan.deleted, plan.bytes = await flows.measure(match.doomed())
    plan.by_reason['bytes'] = plan.deleted - after_count

    return plan


async def _bytes_boundary(flows: FlowRetentionRepository, match: PruneMatch, over: int) -> PruneMatch:
    """
    Extend a match with the oldest surviving flows until `over` body
    bytes are covered (or no eligible flow is left).

    Args:
        flows: Repository.
        match: Match after the age and count limits.
        over: Body bytes to free.

    Returns:
        The extended match.
    """

    conditions = match.survivors()
    freed = 0
    after_id = 0
    boundary = match.boundary

    while freed < over:
        page = await flows.sizes(conditions, after_id, PRUNE_PAGE)

        if not page:
            break

        for flow_id, size in page:
            boundary = flow_id
            freed += size

            if freed >= over:
                break

        after_id = page[-1][0]

    return replace(match, boundary=boundary)
