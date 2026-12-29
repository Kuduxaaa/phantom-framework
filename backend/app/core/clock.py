"""
The current time and stored times, always aware and in UTC.

SQLite returns times without a zone; they were written in UTC.
"""

from datetime import datetime, timezone
from typing import Optional, overload


def utc_now() -> datetime:
    """
    The current time in UTC.
    """

    return datetime.now(timezone.utc)


@overload
def aware(value: datetime) -> datetime: ...


@overload
def aware(value: None) -> None: ...


def aware(value: Optional[datetime]) -> Optional[datetime]:
    """
    A stored time with its zone; one that has a zone is unchanged.
    """

    if value is None or value.tzinfo is not None:
        return value

    return value.replace(tzinfo=timezone.utc)


def as_utc(value: datetime) -> datetime:
    """
    A time converted to UTC; one without a zone is taken to be in UTC.
    """

    return aware(value).astimezone(timezone.utc)
