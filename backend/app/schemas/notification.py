"""
In-app notifications (`docs/guides/notifications.md`).
"""

from typing import Annotated, List, Optional

from pydantic import Field, StringConstraints, field_validator

from app.core.notifications.quiet import zone
from app.schemas.common import ReadSchema, Schema, UTCDateTime


class NotificationRead(ReadSchema):
    """
    One notification: what changed, where it leads, how many times it
    repeated within the hour, and whether it was read.
    """

    id:         int
    kind:       str
    title:      str
    body:       Optional[str] = None
    link:       Optional[str] = None
    count:      int = 1
    created_at: Optional[UTCDateTime] = None
    updated_at: Optional[UTCDateTime] = None
    read_at:    Optional[UTCDateTime] = None


class MarkRead(Schema):
    """
    Notifications to mark read; leave `ids` out for every unread one.
    """

    ids: Optional[List[int]] = Field(default=None, max_length=500)


Clock = Annotated[str, StringConstraints(pattern=r'^([01][0-9]|2[0-3]):[0-5][0-9]$')]


class DailyWindow(Schema):
    """
    A daily maintenance window, `HH:MM` to `HH:MM` in the time zone `tz`
    (an end before the start runs past midnight).
    """

    start: Clock
    end:   Clock
    tz:    Annotated[str, StringConstraints(min_length=1, max_length=64)] = 'UTC'

    @field_validator('tz')
    @classmethod
    def known(cls, value: str) -> str:
        """
        Refuse a zone that does not exist: the window would silently be
        read in UTC.
        """

        if zone(value).key != value:
            raise ValueError(f'Unknown time zone: {value}')

        return value


class QuietHours(Schema):
    """
    Notifications are held while paused (`until`) or inside the daily
    window, and shown when that ends.
    """

    until: Optional[UTCDateTime] = None
    daily: Optional[DailyWindow] = None
