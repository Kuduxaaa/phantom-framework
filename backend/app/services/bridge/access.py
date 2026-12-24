"""
Shared plumbing of the Bridge services: repositories, who the caller is,
the access rules and the event log.

The caller is a `Principal`: the user of the interface (None, or kind
`user`) or an agent. The user sees and may do everything except what
needs an agent identity (claiming tasks, requesting approvals). An agent
needs the `bridge` grant for the action and the conversation's vault, and
sees only conversations it takes part in; another agent's conversation is
reported exactly like one that does not exist.
"""

from typing import Dict, Iterable, Optional

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.agents.permissions import Action, Resource
from app.core.agents.principal import Principal, PrincipalKind
from app.core.events import EventBus
from app.core.exceptions import NotFoundError, PermissionDeniedError
from app.models import Agent, AgentConversation, AgentTask
from app.repositories import VaultRepository
from app.runtime.agents import AgentRuntime
from app.runtime.bridge_state import BridgeState
from app.services.base import BaseService
from app.services.bridge.events import EventLog
from app.services.bridge.repositories import BridgeRepositories


def is_user(principal: Optional[Principal]) -> bool:
    """
    Whether the caller is the user of the interface.
    """

    return principal is None or principal.kind == PrincipalKind.USER


def sender_key(principal: Optional[Principal]) -> str:
    """
    The sender key of a caller (idempotency scope).
    """

    return 'user' if is_user(principal) else f'agent:{principal.agent_id}'


class BridgeAccess(BridgeRepositories, BaseService):
    """
    Base of the Bridge services.

    Attributes:
        runtime: Agent runtime (settings, hub, open streams).
        state: Bridge state (window contexts, open text streams).
        log: Events of this unit of work.
    """

    def __init__(self, session: AsyncSession, bus: EventBus, runtime: AgentRuntime, state: Optional[BridgeState] = None):
        super().__init__(session, bus)

        self.runtime = runtime
        self.state = state or BridgeState()
        self.log = EventLog(session)
        self._public: Dict[int, str] = {}

    def share(self, cls):
        """
        Another Bridge service in the same unit of work, recording into
        the same event log.

        Args:
            cls: Service class.

        Returns:
            The service.
        """

        helper = cls(self.session, self.bus, self.runtime, self.state)
        helper.log = self.log
        helper._public = self._public

        return helper

    async def publish(self) -> None:
        """
        Announce what this unit of work recorded (after its commit).
        """

        await self.log.announce(self.bus, self.runtime.hub)

    async def commit_and_publish(self) -> None:
        """
        Commit, then announce.
        """

        await self.commit()
        await self.publish()

    @staticmethod
    def check(principal: Optional[Principal], action: Action, vault_id: Optional[int]) -> None:
        """
        Refuse an agent without the `bridge` grant or the vault.

        Raises:
            PermissionDeniedError: `permission_denied`.
        """

        if not is_user(principal):
            principal.check(Resource.BRIDGE, action, vault_id)

    @staticmethod
    def agent_id_of(principal: Optional[Principal]) -> int:
        """
        The registry id of the calling agent.

        Raises:
            PermissionDeniedError: The caller is the user, or an agent
                without an identity (development mode).
        """

        if is_user(principal) or principal.agent_id is None:
            raise PermissionDeniedError(
                'This Bridge operation needs an agent identity: connect with a token and POST /bridge/hello first',
                details = {'reason': 'agent_identity'},
            )

        return principal.agent_id

    @staticmethod
    def user_only(principal: Optional[Principal], operation: str) -> None:
        """
        Refuse an agent.

        Raises:
            PermissionDeniedError: Called on an agent's behalf.
        """

        if not is_user(principal):
            raise PermissionDeniedError(f'Only the user can {operation}', details={'operation': operation, 'reason': 'user_only'})

    async def vault_exists(self, vault_id: int) -> None:
        """
        Refuse an unknown vault.

        Raises:
            NotFoundError: It does not exist.
        """

        if await VaultRepository(self.session).get(vault_id) is None:
            raise NotFoundError('Workspace', vault_id)

    async def conversation(self, principal: Optional[Principal], conversation_id: int, action: Action = Action.READ) -> AgentConversation:
        """
        A conversation the caller may act on.

        Raises:
            NotFoundError: Unknown, or another agent's conversation.
            PermissionDeniedError: The grant or the vault is missing.
        """

        found = await self.conversations.get(conversation_id)

        if found is None or (not is_user(principal) and found.agent_id != principal.agent_id):
            raise NotFoundError('Conversation', conversation_id)

        self.check(principal, action, found.vault_id)

        return found

    async def task(self, principal: Optional[Principal], task_id: int, action: Action = Action.READ) -> AgentTask:
        """
        A task the caller may act on: the user any; an agent its own,
        and unassigned tasks of its vaults.

        Raises:
            NotFoundError: Unknown, or another agent's task.
            PermissionDeniedError: The grant or the vault is missing.
        """

        found = await self.tasks.get(task_id)

        if found is None:
            raise NotFoundError('Task', task_id)

        if not is_user(principal):
            mine = found.assigned_agent_id in (None, principal.agent_id)

            if not mine or not principal.reaches(found.vault_id):
                raise NotFoundError('Task', task_id)

            self.check(principal, action, found.vault_id)

        return found

    async def agent_by_public_id(self, public_id: str) -> Agent:
        """
        A registry agent by public id.

        Raises:
            NotFoundError: Unknown agent.
        """

        agent = await self.agents.by_public_id(public_id)

        if agent is None:
            raise NotFoundError('Agent', public_id)

        return agent

    async def public_ids(self, ids: Iterable[Optional[int]]) -> Dict[int, str]:
        """
        Public ids of registry agents, cached for the unit of work.
        """

        missing = {agent_id for agent_id in ids if agent_id is not None and agent_id not in self._public}

        for agent_id in missing:
            agent = await self.agents.get(agent_id)

            if agent is not None:
                self._public[agent_id] = agent.public_id

        return self._public

    async def public_id(self, agent_id: Optional[int]) -> Optional[str]:
        """
        One agent's public id.
        """

        if agent_id is None:
            return None

        return (await self.public_ids([agent_id])).get(agent_id)
