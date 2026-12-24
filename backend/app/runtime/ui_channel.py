"""
The interface side of agent interface control (`docs/agents/ui-control.md`).

Each realtime connection tells the channel which windows it carries (the
window ids of its workspace context messages). An action is sent to one
window as a `ui.action` event targeted at that window only; the window
answers `{"op": "ui.ack", action_id, status}` and the waiting caller gets
the outcome, or `timeout` when no answer comes in time. Only the
connection that carries the target window can answer for it.
"""

import asyncio
import secrets

from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Optional

from app.core.events import Event, EventBus


ACK_TIMEOUT_SECONDS = 5.0

MAX_PENDING = 64

ACK_STATUSES = frozenset({'done', 'declined', 'failed'})


@dataclass
class Pending:
    """
    One action waiting for its window's answer.

    Attributes:
        window: Target window.
        future: Resolved with the acknowledgement.
    """

    window: str
    future: 'asyncio.Future[Dict[str, Any]]'


@dataclass
class UiChannel:
    """
    Live windows and unanswered actions of this process.

    Attributes:
        timeout: Seconds to wait for an acknowledgement.
    """

    timeout:  float = ACK_TIMEOUT_SECONDS
    _windows: Counter = field(default_factory=Counter)
    _pending: Dict[str, Pending] = field(default_factory=dict)

    def attach(self, window: str) -> None:
        """
        A connection carries a window.
        """

        self._windows[window] += 1

    def detach(self, windows: Iterable[str]) -> None:
        """
        A connection closed: its windows are gone unless another
        connection carries them too.
        """

        for window in windows:
            self._windows[window] -= 1

            if self._windows[window] <= 0:
                del self._windows[window]

    def live(self, window: str) -> bool:
        """
        Whether an open connection carries a window.
        """

        return self._windows.get(window, 0) > 0

    def ack(self, action_id: Any, status: Any, detail: Any, windows: Iterable[str]) -> bool:
        """
        Resolve an action with its window's answer.

        Args:
            action_id: Action answered.
            status: `done`, `declined` or `failed`.
            detail: Optional object (what was found, why it failed).
            windows: Windows of the answering connection.

        Returns:
            True when it answered a pending action of one of its windows.
        """

        pending = self._pending.get(action_id) if isinstance(action_id, str) else None

        if pending is None or pending.window not in set(windows) or status not in ACK_STATUSES or pending.future.done():
            return False

        pending.future.set_result({'status': status, 'detail': detail if isinstance(detail, dict) else {}})

        return True

    async def send(self, bus: EventBus, window: str, data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Send one action to one window and wait for its answer.

        Args:
            bus: Event bus the realtime connections read.
            window: Target window.
            data: Event object; `action_id` and `window` are added.

        Returns:
            {status: done | declined | failed | timeout | busy, detail, action_id}.
        """

        if len(self._pending) >= MAX_PENDING:
            return {'status': 'busy', 'detail': {}, 'action_id': None}

        action_id = secrets.token_hex(8)
        future: 'asyncio.Future[Dict[str, Any]]' = asyncio.get_running_loop().create_future()

        self._pending[action_id] = Pending(window, future)

        try:
            await bus.publish(Event('ui.action', {**data, 'action_id': action_id, 'window': window}, window=window))

            answer = await asyncio.wait_for(future, self.timeout)

        except TimeoutError:
            answer = {'status': 'timeout', 'detail': {}}

        finally:
            self._pending.pop(action_id, None)

        return {**answer, 'action_id': action_id}

    def pending(self, action_id: str) -> Optional[Pending]:
        """
        One unanswered action.
        """

        return self._pending.get(action_id)
