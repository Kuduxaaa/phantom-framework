"""
One WebSocket session between the proxy and the database.

The proxy records messages into the session capture as it relays them;
the capture hands each finished message to `WsHandle.deliver`, which only
appends it to a pending list. The handshake flow is stored by the flow
writer first: until then the handle is unbound and keeps its messages;
a handshake the capture filter skips discards the handle, which stops
recording and frees what it held.
"""

from typing import Any, Dict, List, Optional, Tuple

from app.core.websocket import Direction, WsMessage, WsSessionCapture


class WsHandle:
    """
    Pending messages and stored counters of one session.

    Attributes:
        capture: The proxy-side session capture.
        flow_id: Handshake flow, once stored.
        discarded: The session is not recorded.
        finished: The close was stored and announced.
        pending: Messages waiting to be written.
        stored: Messages written per direction.
        stored_bytes: Payload bytes written.
        last_seq: Highest sequence number written.
        lost: Messages that failed to be written.
        unannounced: Messages written since the last frames event.
        announced_at: Loop time of the last frames event.
        written: Summary values last written.
        reported_drops: Drops already added to the capture counters.
    """

    def __init__(self, writer: Any):
        self.capture: Optional[WsSessionCapture] = None
        self.flow_id: Optional[int] = None
        self.discarded = False
        self.finished = False
        self.pending: List[WsMessage] = []
        self.stored: Dict[Direction, int] = {Direction.CLIENT: 0, Direction.SERVER: 0}
        self.stored_bytes = 0
        self.last_seq = 0
        self.lost = 0
        self.unannounced = 0
        self.announced_at = 0.0
        self.written: Optional[Dict[str, Any]] = None
        self.reported_drops = 0

        self._writer = writer

    @property
    def closed(self) -> bool:
        """
        Whether the relay ended.
        """

        return self.capture is not None and self.capture.closed_at is not None

    def deliver(self, message: WsMessage) -> bool:
        """
        Accept a finished message without blocking.

        Args:
            message: Captured message.

        Returns:
            False when the session is discarded or the writer is full.
        """

        if self.discarded or not self._writer.admit():
            return False

        self.pending.append(message)
        self._writer.queued(1)

        return True

    def bind(self, flow_id: int) -> None:
        """
        The handshake flow was stored.

        Args:
            flow_id: Its id.
        """

        self.flow_id = flow_id
        self._writer.wake()

    def discard(self) -> None:
        """
        Stop recording and free every pending message.
        """

        self.discarded = True

        if self.capture is not None:
            self.capture.stop()

        self.release(self.take())

    def take(self) -> List[WsMessage]:
        """
        Remove the pending messages for writing.

        Returns:
            Messages in sequence order.
        """

        taken, self.pending = self.pending, []
        self._writer.queued(-len(taken))

        return taken

    @staticmethod
    def release(messages: List[WsMessage]) -> None:
        """
        Return the payload memory of messages to the capture budget.
        """

        for message in messages:
            message.release()

    def account(self, messages: List[WsMessage]) -> None:
        """
        Count messages that were written.

        Args:
            messages: Written messages.
        """

        for message in messages:
            self.stored[message.direction] += 1
            self.stored_bytes += len(message.payload)
            self.last_seq = max(self.last_seq, message.seq)

        self.unannounced += len(messages)

    def checkpoint(self) -> Tuple[Any, ...]:
        """
        The written counters, to restore when a write fails.
        """

        return dict(self.stored), self.stored_bytes, self.last_seq, self.unannounced, self.written

    def rollback(self, checkpoint: Tuple[Any, ...]) -> None:
        """
        Restore the counters of a checkpoint.

        Args:
            checkpoint: From `checkpoint`.
        """

        self.stored, self.stored_bytes, self.last_seq, self.unannounced, self.written = checkpoint

    def summary_values(self) -> Dict[str, Any]:
        """
        The session's summary columns as they stand.

        Returns:
            Column values for `ws_sessions`.
        """

        capture = self.capture

        return {
            'client_frames':  self.stored[Direction.CLIENT],
            'server_frames':  self.stored[Direction.SERVER],
            'client_bytes':   capture.wire_bytes[Direction.CLIENT],
            'server_bytes':   capture.wire_bytes[Direction.SERVER],
            'stored_bytes':   self.stored_bytes,
            'dropped_frames': capture.dropped + self.lost,
            'closed_at':      capture.closed_at,
            'close_code':     capture.close_code,
            'close_reason':   capture.close_reason,
            'closed_by':      capture.closed_by.value if capture.closed_by else None,
            'error':          capture.error,
        }

    def new_drops(self) -> int:
        """
        Messages dropped since the last call, for the capture counters.
        """

        total = self.capture.dropped + self.lost
        fresh = total - self.reported_drops
        self.reported_drops = total

        return fresh

    def frames_event(self) -> Tuple[str, Dict[str, Any]]:
        """
        The `proxy.ws.frames` event for what was written since the last one.
        """

        data = {
            'flow_id':  self.flow_id,
            'count':    self.unannounced,
            'last_seq': self.last_seq,
            'total':    self.stored[Direction.CLIENT] + self.stored[Direction.SERVER],
        }

        return 'proxy.ws.frames', data

    def closed_event(self) -> Tuple[str, Dict[str, Any]]:
        """
        The `proxy.ws.closed` event.
        """

        values = self.summary_values()

        data = {
            'flow_id':        self.flow_id,
            'close_code':     values['close_code'],
            'close_reason':   values['close_reason'],
            'closed_by':      values['closed_by'],
            'client_frames':  values['client_frames'],
            'server_frames':  values['server_frames'],
            'dropped_frames': values['dropped_frames'],
            'error':          values['error'],
        }

        return 'proxy.ws.closed', data
