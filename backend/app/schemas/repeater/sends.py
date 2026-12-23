"""
Repeater send schemas: the revision history of a tab.
"""

from typing import List, Literal, Optional

from app.schemas.common import ReadSchema, Schema, UTCDateTime
from app.schemas.repeater.fields import DraftText, NoteText, Port, Scheme, TabSettings, TargetHost


SendStatusName = Literal['completed', 'failed', 'cancelled']


class SendSummary(ReadSchema):
    """
    One send of a tab, without its request text.

    `flow_id` is the replay flow in history (None when cancelled, or once
    the flow is deleted or pruned); `status_code` and `response_size` are
    kept on the send so the history stays readable without it. `changes`
    names what differs from the send before it (never the values); it is
    given on history pages, and null for the first send of a tab.
    """

    id:            int
    tab_id:        int
    flow_id:       Optional[int] = None
    status:        SendStatusName
    actor:         str
    method:        str
    url:           str
    status_code:   Optional[int] = None
    response_size: Optional[int] = None
    duration_ms:   int
    error:         Optional[str] = None
    note:          Optional[str] = None
    sent_at:       UTCDateTime
    changes:       Optional[List[str]] = None


class SendRead(SendSummary):
    """
    One send with the exact request revision it sent.
    """

    raw:     str
    scheme:  str
    host:    Optional[str] = None
    port:    Optional[int] = None
    options: TabSettings


class SendPage(ReadSchema):
    """
    A page of a tab's sends, newest first; pass `next_before_id` back as
    `before_id`.
    """

    tab_id:         int
    items:          List[SendSummary]
    next_before_id: Optional[int] = None


class SendRequest(Schema):
    """
    Draft changes saved before sending; omitted fields are unchanged and
    an explicit null clears `host` or `port`.
    """

    raw:    Optional[DraftText] = None
    scheme: Optional[Scheme] = None
    host:   Optional[TargetHost] = None
    port:   Optional[Port] = None


class SendUpdate(Schema):
    """
    A note on a send (null clears it).
    """

    note: Optional[NoteText] = None


class CancelResult(ReadSchema):
    """
    Whether a send in flight was cancelled.
    """

    tab_id:    int
    cancelled: bool
