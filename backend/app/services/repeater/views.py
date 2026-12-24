"""
API representations of Repeater tabs and sends.
"""

from typing import Any, Dict, Optional

from app.core.repeater import Draft, request_line
from app.models import RepeaterSend, RepeaterTab
from app.schemas.repeater import SendRead, SendSummary, TabRead, TabSettings, TabSummary


def settings_of(tab: RepeaterTab) -> Dict[str, Any]:
    """
    A tab's settings as stored on a send.
    """

    return {
        'follow_redirects':      bool(tab.follow_redirects),
        'timeout':               int(tab.timeout),
        'update_content_length': bool(tab.update_content_length),
    }


def draft_of(tab: RepeaterTab) -> Draft:
    """
    What a tab would send.
    """

    return Draft(raw=tab.raw or '', scheme=tab.scheme, host=tab.host, port=tab.port)


def send_summary(send: RepeaterSend) -> SendSummary:
    """
    A send without its request text.
    """

    return SendSummary.model_validate(send)


def send_read(send: RepeaterSend) -> SendRead:
    """
    A send with its request revision.
    """

    return SendRead.model_validate({
        **SendSummary.model_validate(send).model_dump(),
        'raw':     send.raw,
        'scheme':  send.scheme,
        'host':    send.host,
        'port':    send.port,
        'options': TabSettings.model_validate(send.options or {}),
    })


def tab_summary(tab: RepeaterTab, sending: bool, last: Optional[RepeaterSend], count: int) -> TabSummary:
    """
    A tab without its draft text.

    Args:
        tab: The tab.
        sending: A send is in flight.
        last: Its newest send.
        count: Sends kept.

    Returns:
        TabSummary.
    """

    return TabSummary(
        id             = tab.id,
        name           = tab.name,
        position       = tab.position,
        closed_at      = tab.closed_at,
        source_flow_id = tab.source_flow_id,
        actor          = tab.actor,
        scheme         = tab.scheme,
        host           = tab.host,
        port           = tab.port,
        request_line   = request_line(tab.raw or ''),
        note           = tab.note,
        session_profile_id = tab.session_profile_id,
        sending        = sending,
        send_count     = count,
        last_send      = send_summary(last) if last is not None else None,
        created_at     = tab.created_at,
        updated_at     = tab.updated_at,
    )


def tab_read(summary: TabSummary, tab: RepeaterTab) -> TabRead:
    """
    A tab with its draft and settings.
    """

    return TabRead(
        **summary.model_dump(),
        raw      = tab.raw or '',
        settings = TabSettings.model_validate(settings_of(tab)),
    )
