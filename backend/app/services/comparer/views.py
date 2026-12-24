"""
API representations of comparisons and the flow references they keep.
"""

from datetime import datetime
from typing import Any, Dict, Optional

from app.models import Comparison
from app.schemas.comparison import ComparisonFlow, ComparisonOptions, ComparisonRead


REF_FIELDS = ('method', 'scheme', 'host', 'port', 'path', 'status_code', 'request_size', 'response_size')


def stamp(value: Optional[datetime]) -> Optional[str]:
    """
    A capture time as stored in a reference.
    """

    return value.isoformat() if value is not None else None


def flow_ref(columns: Dict[str, Any]) -> Dict[str, Any]:
    """
    The reference a side keeps of the flow placed in it.

    Args:
        columns: Summary columns of the flow.

    Returns:
        Method, endpoint, path, status, sizes and capture time.
    """

    return {
        **{field: columns.get(field) for field in REF_FIELDS},
        'captured_at': stamp(columns.get('created_at')),
    }


def side(flow_id: Optional[int], ref: Optional[Dict[str, Any]], live: Optional[Dict[str, Any]]) -> Optional[ComparisonFlow]:
    """
    One side as shown: the live flow, or the kept reference flagged
    missing when the flow is gone or its id now names another flow.

    Args:
        flow_id: The side's flow id.
        ref: Reference kept when the flow was placed.
        live: Summary columns of the flow in history, if found.

    Returns:
        The side, or None when it is empty.
    """

    if flow_id is None:
        return None

    current = flow_ref(live) if live is not None else None
    same = current is not None and (ref is None or ref.get('captured_at') == current['captured_at'])

    if same:
        return ComparisonFlow(id=flow_id, missing=False, **current)

    kept = ref or {}

    return ComparisonFlow(
        id            = flow_id,
        method        = kept.get('method') or '',
        scheme        = kept.get('scheme') or '',
        host          = kept.get('host') or '',
        port          = kept.get('port') or 0,
        path          = kept.get('path') or '',
        status_code   = kept.get('status_code'),
        request_size  = kept.get('request_size') or 0,
        response_size = kept.get('response_size') or 0,
        captured_at   = kept.get('captured_at'),
        missing       = True,
    )


def options_of(comparison: Comparison) -> ComparisonOptions:
    """
    A comparison's stored options, unknown keys dropped and missing ones
    defaulted.
    """

    stored = comparison.options or {}

    return ComparisonOptions.model_validate({key: value for key, value in stored.items() if key in ComparisonOptions.model_fields})


def comparison_read(comparison: Comparison, flows: Dict[int, Dict[str, Any]]) -> ComparisonRead:
    """
    A comparison with both sides resolved.

    Args:
        comparison: The comparison.
        flows: Summary columns of the workspace's flows it references.

    Returns:
        ComparisonRead.
    """

    left, right = comparison.left_flow_id, comparison.right_flow_id

    return ComparisonRead(
        id            = comparison.id,
        title         = comparison.title,
        saved         = bool(comparison.saved),
        pinned        = bool(comparison.pinned),
        left_flow_id  = left,
        right_flow_id = right,
        left          = side(left, comparison.left_ref, flows.get(left) if left is not None else None),
        right         = side(right, comparison.right_ref, flows.get(right) if right is not None else None),
        options       = options_of(comparison),
        note          = comparison.note,
        actor         = comparison.actor,
        created_at    = comparison.created_at,
        updated_at    = comparison.updated_at,
    )
