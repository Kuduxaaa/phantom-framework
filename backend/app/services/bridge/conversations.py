"""
Conversation use cases: create, list and search, read, and the user's
changes (rename, pin, archive, context sharing).

An agent opens conversations with itself only, in vaults it may reach
with `bridge.create`; it lists only its own. Renaming, pinning, archiving
and pausing context sharing are the user's, and so are a provider
conversation's model, its confirmation of what is shared and its tool
allowlist.
"""

from typing import Optional

from app.core.agents.permissions import Action, GrantSet
from app.core.agents.presets import matching_preset
from app.core.agents.principal import Principal
from app.core.bridge.protocol import MAX_PAGE, EventType
from app.core.exceptions import InvalidValueError
from app.models import AgentConversation
from app.repositories import AgentTokenRepository, AiProviderRepository, ConversationFilter
from app.schemas.bridge import ConversationCreate, ConversationPage, ConversationRead, ConversationUpdate
from app.services.agents.status import utc_now
from app.services.bridge.access import BridgeAccess, is_user
from app.services.bridge.views import conversation_read


DEFAULT_TITLE = 'New conversation'


def provider_key(agent) -> Optional[str]:
    """
    The provider id of a provider agent (its client key), else None.
    """

    if agent.connection_type != 'provider':
        return None

    return agent.client_key.removeprefix('provider:') or None


class ConversationService(BridgeAccess):
    """
    Conversation use cases.
    """

    async def read(self, conversation: AgentConversation) -> ConversationRead:
        """
        API representation.
        """

        return conversation_read(conversation, await self.public_ids([conversation.agent_id, conversation.created_by_agent_id]))

    async def create(self, principal: Optional[Principal], payload: ConversationCreate) -> ConversationRead:
        """
        Open a conversation.

        Raises:
            PermissionDeniedError: An agent without `bridge.create` or the vault.
            NotFoundError: Unknown vault or agent.
            InvalidValueError: Both an agent and a provider.
        """

        self.check(principal, Action.CREATE, payload.vault_id)

        await self.vault_exists(payload.vault_id)

        if payload.agent_id and payload.provider_id:
            raise InvalidValueError('A conversation is with an agent or a provider, not both', details={'field': 'provider_id'})

        if is_user(principal):
            agent = await self.agent_by_public_id(payload.agent_id) if payload.agent_id else None
            agent_id = agent.id if agent is not None else None
            provider_id = provider_key(agent) if agent is not None else payload.provider_id
            share = True if payload.share_context is None else payload.share_context
        else:
            agent_id = self.agent_id_of(principal)
            provider_id = None
            share = bool(payload.share_context)

        conversation = await self.conversations.add(AgentConversation(
            vault_id             = payload.vault_id,
            title                = (payload.title or '').strip() or DEFAULT_TITLE,
            agent_id             = agent_id,
            provider_id          = provider_id,
            share_context        = share,
            model                = payload.model if is_user(principal) else None,
            sharing_confirmed_at = utc_now() if is_user(principal) and payload.confirm_sharing else None,
            bypass_approvals     = is_user(principal) and await self.asks_nothing(payload, agent_id),
            created_by_kind      = 'user' if is_user(principal) else 'agent',
            created_by_agent_id  = None if is_user(principal) else agent_id,
        ))

        return await self.changed(conversation, EventType.CONVERSATION_CREATED, 'created')

    async def asks_nothing(self, payload: ConversationCreate, agent_id: Optional[int]) -> bool:
        """
        Whether a new conversation runs its calls without asking: as the
        user said, else when its model was given everything.
        """

        if payload.bypass_approvals is not None:
            return payload.bypass_approvals

        provider = await AiProviderRepository(self.session).of_agent(agent_id) if agent_id is not None else None
        token = await AgentTokenRepository(self.session).get(provider.token_id) if provider is not None and provider.token_id else None

        return token is not None and matching_preset(GrantSet.parse(token.grants or {})) == 'full_access'

    async def changed(self, conversation: AgentConversation, type: EventType, action: str) -> ConversationRead:
        """
        Record a conversation event, commit and announce.
        """

        row = await self.log.record(
            type,
            {'conversation_id': conversation.id, 'action': action},
            vault_id     = conversation.vault_id,
            agent_id     = conversation.agent_id,
            conversation = conversation,
        )

        await self.conversations.update(conversation, {})

        read = await self.read(conversation)

        self.log.attach(row, {'conversation': read.model_dump(mode='json')})

        await self.commit_and_publish()

        return read

    async def page(
        self,
        principal: Optional[Principal],
        vault_id:  int,
        search:    Optional[str] = None,
        pinned:    Optional[bool] = None,
        archived:  bool = False,
        offset:    int = 0,
        limit:     int = 50,
    ) -> ConversationPage:
        """
        Conversations of a vault: pinned first, then by recent activity;
        an agent sees only its own.
        """

        self.check(principal, Action.READ, vault_id)

        criteria = ConversationFilter(
            vault_id  = vault_id,
            agent_id  = None if is_user(principal) else self.agent_id_of(principal),
            search    = search,
            pinned    = pinned,
            archived  = archived,
            limit     = min(max(limit, 1), MAX_PAGE),
            offset    = max(offset, 0),
        )

        rows = await self.conversations.page(criteria)

        await self.public_ids([agent for row in rows for agent in (row.agent_id, row.created_by_agent_id)])

        items = [conversation_read(row, self._public) for row in rows]

        return ConversationPage(items=items, next_offset=criteria.offset + len(rows) if len(rows) == criteria.limit else None)

    async def get(self, principal: Optional[Principal], conversation_id: int) -> ConversationRead:
        """
        One conversation.
        """

        return await self.read(await self.conversation(principal, conversation_id))

    async def update(self, principal: Optional[Principal], conversation_id: int, payload: ConversationUpdate) -> ConversationRead:
        """
        Rename, pin, archive or restore, switch context sharing or
        run without asking (user only).

        Raises:
            PermissionDeniedError: Called on an agent's behalf.
        """

        self.user_only(principal, 'change a conversation')

        conversation = await self.conversation(principal, conversation_id)
        fields = payload.model_fields_set
        changes = {}

        if 'title' in fields and payload.title:
            changes['title'] = payload.title

        if 'pinned' in fields and payload.pinned is not None:
            changes['pinned'] = payload.pinned

        if 'archived' in fields and payload.archived is not None:
            changes['archived_at'] = (conversation.archived_at or utc_now()) if payload.archived else None

        if 'share_context' in fields and payload.share_context is not None:
            changes['share_context'] = payload.share_context

        if 'model' in fields:
            changes['model'] = payload.model

        if payload.confirm_sharing and conversation.sharing_confirmed_at is None:
            changes['sharing_confirmed_at'] = utc_now()

        if 'allowed_tools' in fields:
            changes['allowed_tools'] = sorted(set(payload.allowed_tools)) if payload.allowed_tools is not None else None

        if 'bypass_approvals' in fields and payload.bypass_approvals is not None:
            changes['bypass_approvals'] = payload.bypass_approvals

        if not changes:
            return await self.read(conversation)

        await self.conversations.update(conversation, changes)

        return await self.changed(conversation, EventType.CONVERSATION_UPDATED, ','.join(sorted(changes)))
