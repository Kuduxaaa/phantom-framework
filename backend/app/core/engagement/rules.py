"""
Engagement rules of a vault (`docs/design/engagement-safety.md`, slice B).

What a vault allows beyond its scope: whether active testing is allowed
at all, the windows it may happen in (days of the week and hours in the
engagement's time zone), the dates the engagement runs, and how many
requests Phantom may originate per day. Rules are plain data stored on
the vault; `refusal` is the one decision every sender asks. Empty rules
allow everything, which is what every vault had before rules existed.
"""

from dataclasses import dataclass, field
from datetime import date, datetime, time
from typing import Any, Dict, FrozenSet, Mapping, Optional, Tuple
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from app.core.exceptions import InvalidValueError


MAX_WINDOWS = 14

MAX_DAILY_BUDGET = 100_000_000

DAY_NAMES = ('mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun')


@dataclass(frozen=True)
class Window:
    """
    Hours on some days of the week; `end` before `start` runs past
    midnight into the next day.
    """

    days:  FrozenSet[int]
    start: time
    end:   time

    def contains(self, moment: datetime) -> bool:
        """
        Whether a local time falls inside the window.
        """

        clock = moment.time().replace(tzinfo=None)
        today = moment.weekday()

        if self.start <= self.end:
            return today in self.days and self.start <= clock < self.end

        yesterday = (today - 1) % 7

        return (today in self.days and clock >= self.start) or (yesterday in self.days and clock < self.end)

    def to_json(self) -> Dict[str, Any]:
        return {'days': [DAY_NAMES[day] for day in sorted(self.days)], 'start': self.start.strftime('%H:%M'), 'end': self.end.strftime('%H:%M')}


@dataclass(frozen=True)
class Refusal:
    """
    Why active work is refused: a stable code and a sentence.
    """

    code:    str
    message: str


@dataclass(frozen=True)
class EngagementRules:
    """
    The rules of one vault.

    Attributes:
        active_testing: Whether Phantom may originate traffic at all.
        windows: When it may; empty means any time.
        timezone: IANA zone the windows and dates are read in.
        starts_on: First day of the engagement, inclusive.
        ends_on: Last day of the engagement, inclusive.
        daily_budget: Requests per day in that zone; None for no limit.
        paused_reason: Why active testing was turned off by Phantom (a
            program closed, unlisted or its account refused); cleared
            when active testing is turned on again.
    """

    active_testing: bool = True
    windows:        Tuple[Window, ...] = field(default_factory=tuple)
    timezone:       str = 'UTC'
    starts_on:      Optional[date] = None
    ends_on:        Optional[date] = None
    daily_budget:   Optional[int] = None
    paused_reason:  Optional[str] = None

    @property
    def zone(self) -> ZoneInfo:
        return ZoneInfo(self.timezone)

    def local(self, moment: datetime) -> datetime:
        """
        A UTC moment in the engagement's zone.
        """

        return moment.astimezone(self.zone)

    def day(self, moment: datetime) -> date:
        """
        The engagement day a moment counts toward (for the budget).
        """

        return self.local(moment).date()

    def refusal(self, moment: datetime, used_today: int) -> Optional[Refusal]:
        """
        Why active work is refused at a moment, None when it is allowed.

        Args:
            moment: Timezone-aware time of the request.
            used_today: Requests already originated on that engagement day.
        """

        if not self.active_testing:
            reason = f': {self.paused_reason}' if self.paused_reason else ''

            return Refusal('active_testing_off', f'Active testing is turned off for this workspace{reason}')

        local = self.local(moment)

        if self.starts_on is not None and local.date() < self.starts_on:
            return Refusal('before_engagement', f'The engagement starts on {self.starts_on.isoformat()}')

        if self.ends_on is not None and local.date() > self.ends_on:
            return Refusal('after_engagement', f'The engagement ended on {self.ends_on.isoformat()}')

        if self.windows and not any(window.contains(local) for window in self.windows):
            return Refusal('outside_window', f'Outside the testing windows ({self.timezone})')

        if self.daily_budget is not None and used_today >= self.daily_budget:
            return Refusal('budget_spent', f'The daily request budget of {self.daily_budget:,} is spent')

        return None

    def to_json(self) -> Dict[str, Any]:
        return {
            'active_testing': self.active_testing,
            'windows':        [window.to_json() for window in self.windows],
            'timezone':       self.timezone,
            'starts_on':      self.starts_on.isoformat() if self.starts_on else None,
            'ends_on':        self.ends_on.isoformat() if self.ends_on else None,
            'daily_budget':   self.daily_budget,
            **({'paused_reason': self.paused_reason} if self.paused_reason else {}),
        }


def parse_clock(value: Any, field_name: str) -> time:
    """
    An `HH:MM` time.
    """

    try:
        hours, minutes = str(value).split(':')
        return time(int(hours), int(minutes))

    except (ValueError, TypeError) as error:
        raise InvalidValueError(f'{field_name} must be HH:MM', details={'field': field_name}) from error


def parse_window(data: Mapping[str, Any], index: int) -> Window:
    """
    One window from its JSON form.
    """

    days = data.get('days') or []

    try:
        numbers = frozenset(DAY_NAMES.index(str(day).lower()[:3]) for day in days)

    except ValueError as error:
        raise InvalidValueError('Days are mon, tue, wed, thu, fri, sat, sun', details={'field': f'windows.{index}.days'}) from error

    if not numbers:
        raise InvalidValueError('A window needs at least one day', details={'field': f'windows.{index}.days'})

    start = parse_clock(data.get('start'), f'windows.{index}.start')
    end = parse_clock(data.get('end'), f'windows.{index}.end')

    if start == end:
        raise InvalidValueError('A window cannot start and end at the same time', details={'field': f'windows.{index}'})

    return Window(numbers, start, end)


def parse_date(value: Any, field_name: str) -> Optional[date]:
    if value in (None, ''):
        return None

    try:
        return date.fromisoformat(str(value))

    except ValueError as error:
        raise InvalidValueError(f'{field_name} must be YYYY-MM-DD', details={'field': field_name}) from error


def rules_from(data: Optional[Mapping[str, Any]]) -> EngagementRules:
    """
    Validated rules from their stored or submitted JSON form; None or an
    empty mapping gives the defaults (everything allowed).

    Raises:
        InvalidValueError: A field is malformed.
    """

    if not data:
        return EngagementRules()

    zone = str(data.get('timezone') or 'UTC')

    try:
        ZoneInfo(zone)

    except (ZoneInfoNotFoundError, ValueError) as error:
        raise InvalidValueError('Unknown time zone', details={'field': 'timezone', 'timezone': zone}) from error

    windows = data.get('windows') or []

    if len(windows) > MAX_WINDOWS:
        raise InvalidValueError(f'At most {MAX_WINDOWS} windows', details={'field': 'windows'})

    budget = data.get('daily_budget')

    if budget is not None and (isinstance(budget, bool) or not isinstance(budget, int) or not 1 <= budget <= MAX_DAILY_BUDGET):
        raise InvalidValueError(f'The daily budget is a whole number from 1 to {MAX_DAILY_BUDGET:,}', details={'field': 'daily_budget'})

    starts_on = parse_date(data.get('starts_on'), 'starts_on')
    ends_on = parse_date(data.get('ends_on'), 'ends_on')

    if starts_on and ends_on and ends_on < starts_on:
        raise InvalidValueError('The engagement cannot end before it starts', details={'field': 'ends_on'})

    active = bool(data.get('active_testing', True))
    reason = data.get('paused_reason')

    return EngagementRules(
        active_testing = active,
        paused_reason  = str(reason)[:300] if reason and not active else None,
        windows        = tuple(parse_window(item, index) for index, item in enumerate(windows)),
        timezone       = zone,
        starts_on      = starts_on,
        ends_on        = ends_on,
        daily_budget   = budget,
    )
