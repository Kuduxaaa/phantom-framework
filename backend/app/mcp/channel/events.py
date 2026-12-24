"""
Bridge events as the channel reads them: decoded from Server-Sent Events
or from a long-poll answer, in one shape.
"""

import json

from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Dict, List, Mapping, Optional


@dataclass
class BridgeEvent:
    """
    One Bridge event.

    Attributes:
        id: Stored event id (the resume cursor), None for ephemeral ones.
        type: Event type (`message.created`, `stream.closed`, ...).
        data: The event object (`{id, type, conversation_id,
            data}` for stored events, the payload for stream control).
    """

    id:   Optional[int]
    type: str
    data: Dict[str, Any] = field(default_factory=dict)

    @property
    def payload(self) -> Dict[str, Any]:
        """
        The stored payload with its attached object (`data.data`).
        """

        inner = self.data.get('data')

        return inner if isinstance(inner, dict) else {}


def decoded(event_id: Optional[str], event_type: str, lines: List[str]) -> Optional[BridgeEvent]:
    """
    One event from its SSE fields; None when its data is not JSON.
    """

    try:
        data = json.loads('\n'.join(lines))

    except ValueError:
        return None

    return BridgeEvent(int(event_id) if event_id and event_id.isdigit() else None, event_type, data if isinstance(data, dict) else {})


async def parse_stream(lines: AsyncIterator[str]) -> AsyncIterator[BridgeEvent]:
    """
    Decode Server-Sent Events; comment lines (heartbeats) are skipped.

    Args:
        lines: Lines of the stream, without line endings.

    Yields:
        The events.
    """

    event_id: Optional[str] = None
    event_type = 'message'
    data: List[str] = []

    async for line in lines:
        if line == '':
            event = decoded(event_id, event_type, data) if data else None

            if event is not None:
                yield event

            event_id, event_type, data = None, 'message', []
            continue

        if line.startswith(':'):
            continue

        name, _, value = line.partition(':')
        value = value[1:] if value.startswith(' ') else value

        if name == 'id':
            event_id = value

        elif name == 'event':
            event_type = value

        elif name == 'data':
            data.append(value)


def polled(item: Mapping[str, Any]) -> BridgeEvent:
    """
    One event of a long-poll answer.
    """

    return BridgeEvent(item.get('id'), str(item.get('type') or ''), dict(item))
