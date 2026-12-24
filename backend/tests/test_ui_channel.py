"""
The interface side of agent interface control: live windows, answers
only from the connection that carries the window, timeouts, and events
aimed at one window reaching only that connection.
"""

import asyncio

from app.api.v1.realtime import ClientState
from app.core.events import Event, InMemoryEventBus
from app.runtime.ui_channel import MAX_PENDING, UiChannel


def test_live_windows_follow_their_connections() -> None:
    """
    A window stays live while any connection carries it.
    """

    channel = UiChannel()

    channel.attach('w1')
    channel.attach('w1')
    channel.detach(['w1'])

    assert channel.live('w1') is True

    channel.detach(['w1'])

    assert channel.live('w1') is False and channel.live('never') is False


def test_answer_resolves_only_from_the_target_window() -> None:
    """
    The event goes to the window; another window's answer, an unknown
    status or an unknown action are ignored; the window's answer counts.
    """

    async def scenario():
        """
        Send, answer wrongly, then rightly.
        """

        bus = InMemoryEventBus()
        channel = UiChannel(timeout=2)
        inbox = bus.subscribe()

        sent = asyncio.create_task(channel.send(bus, 'w1', {'action': 'open'}))
        event = await inbox.get()
        action_id = event.data['action_id']

        ignored = [
            channel.ack(action_id, 'done', {}, ['w2']),
            channel.ack(action_id, 'maybe', {}, ['w1']),
            channel.ack('nope', 'done', {}, ['w1']),
            channel.ack(None, 'done', {}, ['w1']),
        ]
        accepted = channel.ack(action_id, 'done', {'found': True}, ['w1'])

        return event, ignored, accepted, await sent, channel.pending(action_id)

    event, ignored, accepted, result, left = asyncio.run(scenario())

    assert event.type == 'ui.action' and event.window == 'w1' and event.data['window'] == 'w1'
    assert ignored == [False, False, False, False] and accepted is True
    assert result['status'] == 'done' and result['detail'] == {'found': True} and result['action_id'] == event.data['action_id']
    assert left is None


def test_no_answer_times_out_and_pending_is_bounded() -> None:
    """
    Without an answer the caller hears `timeout`; too many open actions
    answer `busy` at once.
    """

    async def scenario():
        """
        One timeout, then a full channel.
        """

        bus = InMemoryEventBus()
        channel = UiChannel(timeout=0.05)
        timed_out = await channel.send(bus, 'w1', {})

        channel.timeout = 5

        waiting = [asyncio.create_task(channel.send(bus, 'w1', {})) for _ in range(MAX_PENDING)]

        await asyncio.sleep(0)

        busy = await channel.send(bus, 'w1', {})

        for task in waiting:
            task.cancel()

        return timed_out, busy

    timed_out, busy = asyncio.run(scenario())

    assert timed_out['status'] == 'timeout' and busy['status'] == 'busy'


def test_window_events_reach_only_their_connection() -> None:
    """
    A connection receives an event aimed at a window only when it
    carries that window.
    """

    carrying = ClientState(windows={'w1'})
    other = ClientState(windows={'w2'})
    none = ClientState(windows=set())

    aimed = Event('ui.action', {}, window='w1')
    broadcast = Event('bridge.message', {})

    assert carrying.wants(aimed) is True and other.wants(aimed) is False and none.wants(aimed) is False
    assert carrying.wants(broadcast) is True and other.wants(broadcast) is True and none.wants(broadcast) is True
