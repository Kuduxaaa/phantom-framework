"""
The Workspace Context Service (`docs/design/workspace-context.md`).

The interface publishes what the user is looking at over its WebSocket
(`apply`); the latest context of each window lives in memory and the
last one is persisted by the Bridge sweep (`flush`), never
full objects. An agent reads the context through `view`: only when one of
its conversations in that workspace shares context, only the references its
grants allow, credentials masked by the MCP redaction policy (unless the
policy reveals and the token holds `sensitive.read`), capped in size and
marked as untrusted data. `context.updated {window, version}`
tells sharing agents that something changed (ephemeral, references only).
"""

from datetime import datetime, timezone
from typing import Dict, Optional, Set

from sqlalchemy import select

from app.core.agents.permissions import Action, Resource
from app.core.agents.principal import Principal
from app.core.bridge.context_schema import ContextOp
from app.core.bridge.context_view import NOTICE, shape_view
from app.core.bridge.protocol import EventType
from app.core.redaction import mcp_reveals
from app.models import AgentConversation, WorkspaceContextRecord
from app.repositories import WorkspaceContextRepository
from app.runtime.bridge_hub import Ephemeral
from app.runtime.workspace_context import WindowContext
from app.schemas.bridge import ContextRead
from app.services.bridge.access import BridgeAccess, is_user
from app.services.setting_service import SettingService


class ContextService(BridgeAccess):
    """
    Workspace context use cases.
    """

    @property
    def records(self) -> WorkspaceContextRepository:
        """
        Persisted contexts.
        """

        return WorkspaceContextRepository(self.session)

    async def apply(self, op: ContextOp) -> Dict[str, object]:
        """
        Apply an update from the interface and tell sharing agents.

        Returns:
            The acknowledgement: {status: ok | stale | resync, window, version}.

        Raises:
            InvalidValueError: The merged context is invalid or too large.
        """

        outcome, entry = self.state.contexts.apply(op)

        if outcome == 'ok' and entry is not None:
            self.log.transient(Ephemeral(
                type      = EventType.CONTEXT_UPDATED.value,
                data      = {'window': entry.window, 'version': entry.version},
                agent_ids = frozenset(await self.sharing_agents()),
            ))

            await self.publish()

        return {'status': outcome, 'window': op.window, 'version': entry.version if entry is not None else op.version}

    async def sharing_agents(self) -> Set[int]:
        """
        Agents with an active conversation in a workspace that shares context.
        """

        query = select(AgentConversation.agent_id).where(
            AgentConversation.agent_id.is_not(None),
            AgentConversation.archived_at.is_(None),
            AgentConversation.share_context.is_(True),
        )

        return {row for row in (await self.session.execute(query)).scalars().all()}

    async def flush(self) -> int:
        """
        Persist the last context when it changed.

        Returns:
            Contexts written: 0 or 1.
        """

        entry = self.state.contexts.take_dirty()

        if entry is None:
            return 0

        record = await self.records.latest()
        values = {'window': entry.window, 'version': entry.version, 'context': entry.context, 'published_at': entry.updated_at}

        if record is None:
            await self.records.add(WorkspaceContextRecord(**values))
        else:
            await self.records.update(record, values)

        await self.commit()

        return 1

    async def view(self, principal: Optional[Principal], window: Optional[str] = None, conversation_id: Optional[int] = None) -> ContextRead:
        """
        The context one reader may see.

        Args:
            principal: Reader.
            window: Window id; the most recently updated one when omitted.
            conversation_id: The conversation asking (agents): its
                sharing switch decides.

        Returns:
            The view; `context` null when there is nothing to share.
        """

        self.check(principal, Action.READ)

        shared = await self.shares(principal, conversation_id)
        reveal = await self.reveals(principal)

        if not shared:
            return self.answer(None, None, shared=False, reveal=reveal)

        entry = await self.entry(window)

        if entry is None:
            return self.answer(None, None, shared=True, reveal=reveal)

        view = shape_view(entry.context, None if is_user(principal) else principal, reveal)

        return self.answer(entry, view, shared=True, reveal=reveal)

    async def shares(self, principal: Optional[Principal], conversation_id: Optional[int]) -> bool:
        """
        Whether a reader receives the context: the user always; an agent
        when the named conversation shares it, or any of its own does.
        """

        if is_user(principal):
            return True

        agent_id = self.agent_id_of(principal)

        if conversation_id is not None:
            conversation = await self.conversation(principal, conversation_id)

            return bool(conversation.share_context and conversation.archived_at is None)

        return bool(await self.conversations.shared_of(agent_id))

    async def entry(self, window: Optional[str]) -> Optional[WindowContext]:
        """
        The window context to show: in memory, else the persisted one.
        """

        contexts = self.state.contexts
        entry = contexts.get(window) if window else contexts.latest()

        if entry is not None:
            return entry

        record = await self.records.latest()

        if record is None or (window and record.window != window):
            return None

        published = record.published_at or datetime.now(timezone.utc)

        return WindowContext(record.window, record.version, dict(record.context or {}), published, 0.0)

    async def reveals(self, principal: Optional[Principal]) -> bool:
        """
        Whether the reader's view keeps credentials: always for the user;
        for an agent, only when the MCP policy reveals and the token holds
        `sensitive.read`.
        """

        if is_user(principal):
            return True

        policy = (await SettingService(self.session, self.bus).redaction()).mcp

        return mcp_reveals(policy.mode, policy.allow_reveal_argument, None) and principal.allows(Resource.SENSITIVE, Action.READ)

    @staticmethod
    def answer(entry: Optional[WindowContext], view: Optional[dict], shared: bool, reveal: bool) -> ContextRead:
        """
        The context answer.
        """

        return ContextRead(
            window     = entry.window if entry is not None else None,
            version    = entry.version if entry is not None else 0,
            updated_at = entry.updated_at if entry is not None else None,
            shared     = shared,
            redacted   = not reveal,
            notice     = NOTICE,
            context    = view,
        )
