"""
Repeater tab schemas (`docs/guides/repeater.md`).
"""

from typing import List, Optional

from pydantic import Field

from app.core.repeater.limits import MAX_OPEN_TABS
from app.schemas.common import ReadSchema, Schema, UTCDateTime
from app.schemas.proxy import FlowDetail
from app.schemas.repeater.fields import DraftText, NoteText, Port, Scheme, TabName, TabSettings, TabSettingsUpdate, TargetHost
from app.schemas.repeater.sends import SendRead, SendSummary


class TabCreate(Schema):
    """
    A new tab: empty, from a flow in history (`flow_id`: its stored
    request and endpoint), or from raw text. Given fields replace what
    the flow would fill in.
    """

    name:     Optional[TabName] = None
    flow_id:  Optional[int] = None
    raw:      Optional[DraftText] = None
    scheme:   Optional[Scheme] = None
    host:     Optional[TargetHost] = None
    port:     Optional[Port] = None
    settings: TabSettings = Field(default_factory=TabSettings)
    note:     Optional[NoteText] = None


class TabUpdate(Schema):
    """
    Changes to a tab; omitted fields are unchanged. An explicit null
    clears `name`, `host`, `port`, `note` or `session_profile_id`.
    `position` moves an open tab to that index among the open tabs;
    `session_profile_id` sends the tab as that test identity.
    """

    name:     Optional[TabName] = None
    raw:      Optional[DraftText] = None
    scheme:   Optional[Scheme] = None
    host:     Optional[TargetHost] = None
    port:     Optional[Port] = None
    settings: Optional[TabSettingsUpdate] = None
    note:     Optional[NoteText] = None
    position: Optional[int] = Field(default=None, ge=0)
    session_profile_id: Optional[int] = Field(default=None, ge=1)


class TabReorder(Schema):
    """
    Every open tab id of the workspace, in the new order.
    """

    ids: List[int] = Field(min_length=1, max_length=MAX_OPEN_TABS)


class TabSummary(ReadSchema):
    """
    A tab without its draft text: what a tab strip shows.

    `request_line` is the draft's first line; `sending` is true while a
    send is in flight; `last_send` is the newest send, if any.
    """

    id:             int
    name:           Optional[str] = None
    position:       int
    closed_at:      Optional[UTCDateTime] = None
    source_flow_id: Optional[int] = None
    actor:          str
    scheme:         str
    host:           Optional[str] = None
    port:           Optional[int] = None
    request_line:   str
    note:           Optional[str] = None
    session_profile_id: Optional[int] = None
    sending:        bool = False
    send_count:     int = 0
    last_send:      Optional[SendSummary] = None
    created_at:     Optional[UTCDateTime] = None
    updated_at:     Optional[UTCDateTime] = None


class TabRead(TabSummary):
    """
    A tab with its draft and settings.
    """

    raw:      str
    settings: TabSettings


class SendResult(ReadSchema):
    """
    The outcome of a send: the send, the flow recorded in history (None
    when cancelled) and the tab.
    """

    send: SendRead
    flow: Optional[FlowDetail] = None
    tab:  TabSummary
