"""
Emergency stop of all active work (`docs/design/engagement-safety.md`).

While the stop is on, nothing Phantom originates reaches a target: scans
are cancelled, Intruder attacks paused at their place, Repeater sends in
flight cancelled, and every active entry point refuses with
`engagement_halted`. Capture and Intercept go on, since they carry the
researcher's own browser traffic. The state is kept in `app_settings`
(`safety.halt`) so a restart does not lift it, and is announced as
`safety.halt`.
"""

from datetime import datetime, timezone
from typing import Any, Dict, Optional

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.events import Event, EventBus
from app.core.exceptions import InvalidStateError
from app.repositories.app_setting import AppSettingRepository
from app.utils.logger import logger


HALT_KEY = 'safety.halt'

HALT_EVENT = 'safety.halt'


class EngagementHaltedError(InvalidStateError):
    """
    Raised when active work is asked for while the emergency stop is on.
    """

    code = 'engagement_halted'


def refuse_if_halted(safety: Optional['SafetyRuntime'], operation: str) -> None:
    """
    Refuse active work while the emergency stop is on; no-op without a
    safety runtime (components built alone in tests).
    """

    if safety is not None:
        safety.check(operation)


class SafetyRuntime:
    """
    The emergency stop of a running workstation.

    Attributes:
        state: `{reason, since}` while stopped, None otherwise.
    """

    def __init__(self, session_factory: async_sessionmaker[AsyncSession], bus: EventBus):
        self.state: Optional[Dict[str, Any]] = None
        self._session_factory = session_factory
        self._bus = bus

    @property
    def halted(self) -> bool:
        """
        Whether the emergency stop is on.
        """

        return self.state is not None

    async def load(self) -> None:
        """
        Read the stored state at start.
        """

        async with self._session_factory() as session:
            stored = await AppSettingRepository(session).get_by_key(HALT_KEY)

        value = stored.value if stored is not None else None
        self.state = value if isinstance(value, dict) and value.get('since') else None

        if self.state is not None:
            logger.warning('The emergency stop is on (since %s): active work stays refused until it is lifted', self.state['since'])

    def check(self, operation: str) -> None:
        """
        Refuse active work while stopped.

        Args:
            operation: What was asked for (`scan`, `attack`, `repeater`,
                `replay`, `browser`), for the error details.

        Raises:
            EngagementHaltedError: The emergency stop is on.
        """

        if self.state is not None:
            raise EngagementHaltedError(
                'The emergency stop is on: no traffic is sent to targets until it is lifted',
                details = {'operation': operation, 'reason': self.state.get('reason'), 'since': self.state.get('since')},
            )

    def read(self) -> Dict[str, Any]:
        """
        The state as the API returns it.
        """

        return {'halted': self.halted, 'reason': (self.state or {}).get('reason'), 'since': (self.state or {}).get('since'), 'stopped': (self.state or {}).get('stopped', {})}

    async def halt(self, reason: Optional[str], stopped: Dict[str, int]) -> Dict[str, Any]:
        """
        Turn the emergency stop on, recording what was stopped. Stopping
        twice keeps the first time and reason.

        Returns:
            The state.
        """

        if self.state is None:
            self.state = {'reason': (reason or '').strip()[:200] or None, 'since': datetime.now(timezone.utc).isoformat(timespec='seconds')}

        self.state = {**self.state, 'stopped': stopped}

        await self._store(self.state)
        logger.warning('Emergency stop: %s scans cancelled, %s attacks paused, %s Repeater sends cancelled', stopped.get('scans'), stopped.get('attacks'), stopped.get('repeater'))

        return self.read()

    async def resume(self) -> Dict[str, Any]:
        """
        Lift the emergency stop. Paused attacks stay paused until resumed.
        """

        self.state = None

        await self._store(None)

        return self.read()

    async def _store(self, value: Optional[Dict[str, Any]]) -> None:
        async with self._session_factory() as session:
            await AppSettingRepository(session).put(HALT_KEY, value or {})
            await session.commit()

        await self._bus.publish(Event(HALT_EVENT, self.read(), None))
