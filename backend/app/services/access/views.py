"""
Serialising access checks, their rows and a selection preview.

Rows are ordered for the eye: the states that need attention first
(accounts that got the owner's data, then data served signed out), each
by its score, then the rest in a stable order. Credentials in paths and
sizes are left as captured; the interface masks them like every other
request line.
"""

from typing import Any, Dict, List

from app.core.access.judge import STATE_ORDER
from app.models import AccessCheck, AccessRow
from app.schemas.access_checks import (
    AccessAccount, AccessCell, AccessCheckRead, AccessCheckSummary, AccessOptions, AccessRowRead,
)


RANK = {state: index for index, state in enumerate(STATE_ORDER)}


def row_read(row: AccessRow) -> AccessRowRead:
    """
    One row with every account's cell.
    """

    return AccessRowRead(
        id               = row.id,
        position         = row.position,
        flow_id          = row.flow_id,
        baseline_flow_id = row.baseline_flow_id,
        method           = row.method,
        scheme           = row.scheme,
        host             = row.host,
        port             = row.port,
        path             = row.path,
        query            = row.query,
        pattern          = row.pattern,
        status_code      = row.status_code,
        size             = row.size,
        owner            = row.owner,
        facts            = row.facts or {},
        cells            = {key: AccessCell(**cell) for key, cell in (row.cells or {}).items()},
        state            = row.state,
        score            = row.score,
        note             = row.note,
        change           = row.change if row.change in ('fixed', 'new', 'still') else None,
        finding_id       = row.finding_id,
    )


def row_order(row: AccessRow) -> tuple:
    """
    Sort key: state rank, then highest score, then capture order.
    """

    return (RANK.get(row.state, len(RANK)), -row.score, row.position)


def summary(check: AccessCheck) -> AccessCheckSummary:
    """
    A check without its rows.
    """

    return AccessCheckSummary(
        id          = check.id,
        vault_id    = check.vault_id,
        previous_id = check.previous_id,
        name        = check.name,
        status      = check.status,
        actor       = check.actor,
        accounts    = [AccessAccount(**account) for account in check.accounts or []],
        options     = AccessOptions(**(check.options or {})),
        skipped     = check.skipped or {},
        counts      = check.counts or {},
        total       = check.total or 0,
        sent        = check.sent or 0,
        error       = check.error,
        created_at  = check.created_at,
        finished_at = check.finished_at,
    )


def read(check: AccessCheck, rows: List[AccessRow]) -> AccessCheckRead:
    """
    A check with its rows, the ones that matter first.
    """

    base = summary(check)

    return AccessCheckRead(**base.model_dump(), rows=[row_read(row) for row in sorted(rows, key=row_order)])
