"""
API representations of attacks and results.
"""

from typing import Any, Dict, List, Optional, Tuple

from app.core.intruder import Template, char_spans
from app.models import Attack, AttackResult
from app.runtime.flows import present_body
from app.schemas.intruder import AttackRead, AttackSummary, PositionRead, ResultDetail, ResultPayload, ResultSummary


def positions_of(template: Template) -> List[Dict[str, Any]]:
    """
    Stored form of a template's positions.

    Args:
        template: Parsed template.

    Returns:
        [{name, start, end, char_start, char_end, base}].
    """

    return [
        {
            'name':       position.name,
            'start':      position.start,
            'end':        position.end,
            'char_start': chars[0],
            'char_end':   chars[1],
            'base':       position.base,
        }
        for position, chars in zip(template.positions, char_spans(template))
    ]


def summary_values(attack: Attack, live: Tuple[Optional[float], bool] = (None, False)) -> Dict[str, Any]:
    """
    Summary fields of an attack.

    Args:
        attack: Attack entity.
        live: (achieved rate, a run is active) from the runtime.
    """

    return {
        'id':             attack.id,
        'name':           attack.name,
        'status':         attack.status,
        'actor':          attack.actor,
        'strategy':       attack.strategy,
        'source_flow_id': attack.source_flow_id,
        'scheme':         attack.scheme,
        'host':           attack.host,
        'port':           attack.port,
        'total':          attack.total or 0,
        'sent':           attack.sent or 0,
        'errors':         attack.errors or 0,
        'matched':        attack.matched or 0,
        'next_index':     attack.next_index or 0,
        'rate':           live[0],
        'active':         live[1],
        'error':          attack.error,
        'started_at':     attack.started_at,
        'finished_at':    attack.finished_at,
        'created_at':     attack.created_at,
        'updated_at':     attack.updated_at,
    }


def attack_summary(attack: Attack, live: Tuple[Optional[float], bool] = (None, False)) -> AttackSummary:
    """
    An attack for lists and events.
    """

    return AttackSummary(**summary_values(attack, live))


def attack_read(attack: Attack, live: Tuple[Optional[float], bool] = (None, False)) -> AttackRead:
    """
    An attack with its configuration.
    """

    return AttackRead(
        **summary_values(attack, live),
        template     = attack.template,
        positions    = [PositionRead(**position) for position in attack.positions or []],
        payload_sets = list(attack.payload_sets or []),
        matchers     = list(attack.matchers or []),
        options      = dict(attack.options or {}),
    )


def summary_fields(result: AttackResult) -> Dict[str, Any]:
    """
    Table fields of a result.
    """

    return {
        'index':       result.idx,
        'payloads':    [ResultPayload(**payload) for payload in result.payloads or []],
        'method':      result.method,
        'url':         result.url,
        'status_code': result.status_code or None,
        'length':      result.response_size or 0,
        'duration_ms': result.duration_ms if result.sent else None,
        'matched':     list(result.matched or []),
        'error':       result.error,
        'sent':        bool(result.sent),
        'attempts':    result.attempts or 0,
    }


def result_summary(result: AttackResult) -> ResultSummary:
    """
    One row of the results table.
    """

    return ResultSummary(**summary_fields(result))


def result_detail(result: AttackResult) -> ResultDetail:
    """
    One result with the request sent and the response received.
    """

    request_headers = [tuple(pair) for pair in result.request_headers or []]
    response_headers = [tuple(pair) for pair in result.response_headers or []]

    return ResultDetail(
        **summary_fields(result),
        request_headers    = request_headers,
        request_body       = present_body(result.request_body, result.request_size or 0, result.request_truncated, request_headers),
        request_size       = result.request_size or 0,
        request_truncated  = bool(result.request_truncated),
        response_headers   = response_headers,
        response_body      = present_body(result.response_body, result.response_size or 0, result.response_truncated, response_headers),
        response_truncated = bool(result.response_truncated),
        mime_type          = result.mime_type,
        observed_at        = result.observed_at,
    )
