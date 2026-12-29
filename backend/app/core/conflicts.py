"""
Edit conflicts: whether the stored version moved on since an edit began
(`docs/guides/notes.md`, Edit conflicts).
"""

from datetime import datetime
from typing import Optional

from app.core.clock import as_utc


def changed_since(current: Optional[datetime], base: datetime) -> bool:
    """
    Whether a stored time differs from the one an edit started from,
    compared in UTC to the millisecond.
    """

    if current is None:
        return False

    return abs((as_utc(current) - as_utc(base)).total_seconds()) >= 0.001
