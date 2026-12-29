"""
Shared schema building blocks.
"""

import re

from datetime import datetime, timezone
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, StringConstraints


HOST_PATTERN = re.compile(r'^[a-z0-9*?\[\]._-]+$')


class Schema(BaseModel):
    """
    Base for request schemas: rejects unknown fields and trims strings.
    """

    model_config = ConfigDict(
        extra                = 'forbid',
        str_strip_whitespace = True,
    )


class ReadSchema(BaseModel):
    """
    Base for response schemas built from ORM objects.
    """

    model_config = ConfigDict(from_attributes=True)


def _validate_host_pattern(value: str) -> str:
    """
    Validate a scope pattern such as `*.example.com`.

    Args:
        value: Raw pattern.

    Returns:
        The lower-cased pattern.

    Raises:
        ValueError: If the pattern contains characters a host cannot have.
    """

    pattern = value.strip().lower()

    if not HOST_PATTERN.match(pattern):
        raise ValueError(f'"{value}" is not a valid host pattern')

    return pattern


HostPattern = Annotated[
    str,
    StringConstraints(min_length=1, max_length=255),
    AfterValidator(_validate_host_pattern),
]

Name = Annotated[str, StringConstraints(min_length=1, max_length=255)]

LongText = Annotated[str, StringConstraints(max_length=100_000)]


def _ensure_utc(value: datetime) -> datetime:
    """
    Attach UTC to naive datetimes (SQLite drops timezone information).

    Args:
        value: Datetime read from the database.

    Returns:
        Timezone-aware datetime in UTC.

    Raises:
        ValueError: The moment does not exist in UTC (the first or last
            hours a date can express, in another time zone).
    """

    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)

    try:
        return value.astimezone(timezone.utc)

    except OverflowError as error:
        raise ValueError('The date is out of range') from error


UTCDateTime = Annotated[datetime, AfterValidator(_ensure_utc)]
