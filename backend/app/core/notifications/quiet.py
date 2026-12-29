"""
Quiet periods for notifications (`docs/guides/notifications.md`,
"Quiet hours"): a pause until a moment, and a daily maintenance window
in the user's time zone. A notification raised while either is in
effect is held until it ends: it is recorded, but not shown or counted.
"""

from datetime import datetime, time, timedelta, timezone
from typing import Any, Dict, Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


def parse_clock(value: Any) -> Optional[time]:
    try:
        hours, minutes = str(value).split(':')

        return time(int(hours), int(minutes))
    except (ValueError, TypeError):
        return None


def zone(name: Any) -> ZoneInfo:
    try:
        return ZoneInfo(str(name or 'UTC'))
    except (ZoneInfoNotFoundError, ValueError, OSError):
        return ZoneInfo('UTC')


def window_end(daily: Optional[Dict[str, Any]], moment: datetime) -> Optional[datetime]:
    """
    End of the daily window `moment` falls in, or None outside it. A
    window whose end is before its start runs past midnight.
    """

    if not daily:
        return None

    start, end = parse_clock(daily.get('start')), parse_clock(daily.get('end'))

    if start is None or end is None or start == end:
        return None

    local = moment.astimezone(zone(daily.get('tz')))
    today = local.date()

    for day in (today - timedelta(days=1), today):
        opens = datetime.combine(day, start, local.tzinfo)
        closes = datetime.combine(day if end > start else day + timedelta(days=1), end, local.tzinfo)

        if opens <= local < closes:
            return closes.astimezone(timezone.utc)

    return None


def held_until(quiet: Optional[Dict[str, Any]], moment: datetime) -> Optional[datetime]:
    """
    When a notification raised at `moment` may be shown, or None to
    show it now.
    """

    if not quiet:
        return None

    ends = []
    paused = quiet.get('until')

    if paused:
        try:
            until = datetime.fromisoformat(str(paused).replace('Z', '+00:00'))
            until = until if until.tzinfo else until.replace(tzinfo=timezone.utc)

            if until > moment:
                ends.append(until)
        except ValueError:
            pass

    daily = window_end(quiet.get('daily'), moment)

    if daily is not None:
        ends.append(daily)

    return max(ends) if ends else None
