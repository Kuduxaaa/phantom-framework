"""
The Bridge event log: written in the transaction of each change,
announced after it commits.

`EventLog.record` adds an `agent_events` row in the current transaction
(so the change and its event commit or roll back together) and keeps what
the interface should receive. `announce` runs after the commit: it
forwards each event to the interface's WebSocket through the event bus
(`bridge.message`, `bridge.task`, ...) and wakes the open Bridge streams,
which re-read the log after their cursor. The bus is lossy; the log is the
source of truth.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.bridge.protocol import EventType, ui_type
from app.core.events import EventBus
from app.models import AgentConversation, AgentEvent
from app.runtime.bridge_hub import BridgeHub, Ephemeral


@dataclass
class EventLog:
    """
    Events of one unit of work.

    Attributes:
        session: Database session of the unit of work.
        pending: Recorded rows and their interface data, until announced.
        ephemeral: Ephemeral events to hand out after the commit.
    """

    session:   AsyncSession
    pending:   List[Tuple[AgentEvent, Dict[str, Any]]] = field(default_factory=list)
    ephemeral: List[Ephemeral] = field(default_factory=list)

    async def record(
        self,
        type:            EventType,
        payload:         Dict[str, Any],
        agent_id:        Optional[int] = None,
        conversation:    Optional[AgentConversation] = None,
        conversation_id: Optional[int] = None,
        data:            Optional[Dict[str, Any]] = None,
    ) -> AgentEvent:
        """
        Store one event in the current transaction.

        Args:
            type: Event type.
            payload: Stored payload: ids and small fields (objects are
                attached when the event is read).
            agent_id: Agent it concerns (who may read it).
            conversation: Its conversation, whose `last_event_id` moves.
            conversation_id: Its conversation id, without the object.
            data: What the interface receives (full objects).

        Returns:
            The stored row with its id.
        """

        row = AgentEvent(
            type            = type.value,
            payload         = payload,
            agent_id        = agent_id,
            conversation_id = conversation.id if conversation is not None else conversation_id,
        )

        self.session.add(row)

        await self.session.flush()

        if conversation is not None:
            conversation.last_event_id = row.id

        self.pending.append((row, {**payload, **(data or {})}))

        return row

    def attach(self, row: AgentEvent, data: Dict[str, Any]) -> None:
        """
        Add interface data to a recorded event (objects read after the
        event moved their `last_event_id`).
        """

        for recorded, existing in self.pending:
            if recorded is row:
                existing.update(data)

    def transient(self, event: Ephemeral) -> None:
        """
        Queue an ephemeral event for after the commit.
        """

        self.ephemeral.append(event)

    async def announce(self, bus: EventBus, hub: BridgeHub) -> None:
        """
        Forward the committed events to the interface and wake the open
        Bridge streams.
        """

        pending, self.pending = self.pending, []
        ephemeral, self.ephemeral = self.ephemeral, []

        for row, data in pending:
            await bus.emit(ui_type(row.type), {'event_id': row.id, 'type': row.type, **data})

        for event in ephemeral:
            hub.publish(event)
            await bus.emit(ui_type(event.type), {'type': event.type, **event.data})

        if pending:
            hub.notify()

    def discard(self) -> None:
        """
        Forget what a rolled back unit of work recorded.
        """

        self.pending.clear()
        self.ephemeral.clear()
