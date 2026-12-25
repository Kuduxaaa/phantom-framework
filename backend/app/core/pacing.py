"""
Spacing requests out: at most so many a second, however many are waiting.
"""

import asyncio
import time

from typing import Awaitable, Callable, Optional


Pace = Callable[[], Awaitable[None]]

MAX_RATE = 1000


class Pacer:
    """
    Gives each caller the next free moment, `rate` of them a second and
    never two at once, so many parallel workers make an even stream.
    """

    def __init__(self, rate: int):
        self.gap = 1 / rate
        self._next = 0.0

    async def wait(self) -> None:
        """
        Return when it is the caller's turn.
        """

        now = time.monotonic()
        turn = max(now, self._next)
        self._next = turn + self.gap

        if turn > now:
            await asyncio.sleep(turn - now)


def pace_of(rate: Optional[int]) -> Optional[Pace]:
    """
    The wait before each request of a job limited to `rate` a second, or
    None without a limit.
    """

    return Pacer(rate).wait if rate else None
