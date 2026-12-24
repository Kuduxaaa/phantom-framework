"""
Agent interface control (`docs/agents/ui-control.md`): an agent opens,
highlights, selects or navigates to something in the user's window.

An action is planned here, in one unit of work: the agent's own
conversation (named, or its most recent one sharing context in the
vault), the read grant for what it shows, the object resolved in the
conversation's vault, and the target window: a live window showing that
vault, the one named or the most recently updated. Sending and waiting
for the window's answer happen outside the database session
(`app.runtime.ui_channel`).
"""

from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional

from app.core.agents.permissions import Action, Resource
from app.core.agents.principal import Principal
from app.core.bridge.refs import KIND_RESOURCES
from app.core.bridge.ui_actions import HIGHLIGHTABLE, NAVIGATION, SELECTABLE, Highlight, UiRef
from app.core.exceptions import InvalidValueError
from app.models import AgentConversation
from app.services.bridge.access import BridgeAccess
from app.services.bridge.ui_refs import resolve


Payload = Callable[[AgentConversation], Awaitable[Dict[str, Any]]]


@dataclass
class Planned:
    """
    An action ready to send, or the reason it cannot be.

    Attributes:
        status: None when ready; else `no_window`.
        reason: Why not (`no_conversation`, `not_shared`, `no_window`).
        vault_id: Vault of the conversation.
        window: Target window.
        data: The `ui.action` event object.
    """

    status:   Optional[str] = None
    reason:   Optional[str] = None
    vault_id: Optional[int] = None
    window:   Optional[str] = None
    data:     Dict[str, Any] = field(default_factory=dict)


class UiControlService(BridgeAccess):
    """
    Interface control use cases.
    """

    async def open(self, principal: Principal, ref: UiRef, highlight: Optional[Highlight], **target: Any) -> Planned:
        """
        Plan opening (and optionally highlighting in) an object.

        Raises:
            InvalidValueError: Highlighting in a kind that has no text.
            NotFoundError: Unknown conversation or object.
            PermissionDeniedError: The read grant for the object is missing.
        """

        if highlight is not None and ref.kind not in HIGHLIGHTABLE:
            raise InvalidValueError(f'Text cannot be highlighted in a {ref.kind}', details={'field': 'ref'})

        if highlight is not None and highlight.part is not None and ref.kind != 'flow':
            raise InvalidValueError('part applies to requests only', details={'field': 'part'})

        async def payload(conversation: AgentConversation) -> Dict[str, Any]:
            """
            The resolved object and highlight.
            """

            principal.check(KIND_RESOURCES[ref.kind], Action.READ, conversation.vault_id)
            resolved = await resolve(self.session, ref.kind, ref.id, conversation.vault_id)

            return {'ref': resolved.payload(), 'highlight': highlight.model_dump(exclude_none=True) if highlight else None}

        return await self.plan(principal, 'highlight' if highlight else 'open', payload, **target)

    async def select(self, principal: Principal, module: str, ids: List[int], **target: Any) -> Planned:
        """
        Plan selecting rows of a module.

        Raises:
            InvalidValueError: A module without selectable rows.
            NotFoundError: Unknown conversation, or a row of another vault.
            PermissionDeniedError: The read grant for the rows is missing.
        """

        kind = SELECTABLE.get(module)

        if kind is None:
            raise InvalidValueError(f'Rows of {module} cannot be selected', details={'field': 'module'})

        async def payload(conversation: AgentConversation) -> Dict[str, Any]:
            """
            The rows, each checked in the conversation's vault.
            """

            principal.check(KIND_RESOURCES[kind], Action.READ, conversation.vault_id)

            rows = [(await resolve(self.session, kind, row_id, conversation.vault_id)).payload() for row_id in dict.fromkeys(ids)]

            return {'module': module, 'refs': rows}

        return await self.plan(principal, 'select', payload, **target)

    async def navigate(self, principal: Principal, target_page: str, **target: Any) -> Planned:
        """
        Plan bringing up a page of the allow-list.

        Raises:
            InvalidValueError: A page outside the allow-list.
            PermissionDeniedError: The read grant for its module is missing.
        """

        entry = NAVIGATION.get(target_page)

        if entry is None:
            raise InvalidValueError(f'{target_page} is not a page agents may open', details={'field': 'target', 'allowed': sorted(NAVIGATION)})

        async def payload(conversation: AgentConversation) -> Dict[str, Any]:
            """
            The page.
            """

            principal.check(entry[1], Action.READ, conversation.vault_id)

            return {'target': target_page, 'module': entry[0]}

        return await self.plan(principal, 'navigate', payload, **target)

    async def plan(self, principal: Principal, action: str, payload: Payload, conversation_id: Optional[int] = None, vault_id: Optional[int] = None, window: Optional[str] = None) -> Planned:
        """
        The conversation, the payload and the target window of an action.

        Raises:
            PermissionDeniedError: No agent identity, or `bridge.execute`
                missing on the conversation's vault.
            NotFoundError: The named conversation is not the agent's.
            InvalidValueError: It is in another vault than `vault_id`.
        """

        agent_id = self.agent_id_of(principal)
        conversation = await self.pick(principal, agent_id, conversation_id, vault_id)

        if conversation is None:
            return Planned('no_window', 'no_conversation')

        data = {
            'action':          action,
            'conversation_id': conversation.id,
            'agent':           {'id': await self.public_id(agent_id), 'name': await self.agent_name(agent_id)},
            **(await payload(conversation)),
        }

        if not conversation.share_context or conversation.archived_at is not None:
            return Planned('no_window', 'not_shared', conversation.vault_id, None, data)

        live = [entry.window for entry in self.state.contexts.of_vault(conversation.vault_id) if self.state.ui.live(entry.window)]
        chosen = window if window in live else (None if window else next(iter(live), None))

        if chosen is None:
            return Planned('no_window', 'no_window', conversation.vault_id, None, data)

        return Planned(None, None, conversation.vault_id, chosen, data)

    async def pick(self, principal: Principal, agent_id: int, conversation_id: Optional[int], vault_id: Optional[int]) -> Optional[AgentConversation]:
        """
        The named conversation, or the agent's most recent one sharing
        context (in `vault_id` when given).
        """

        if conversation_id is not None:
            found = await self.conversation(principal, conversation_id, Action.EXECUTE)

            if vault_id is not None and found.vault_id != vault_id:
                raise InvalidValueError('The conversation is in another workspace', details={'field': 'conversation_id'})

            return found

        if vault_id is not None:
            self.check(principal, Action.EXECUTE, vault_id)

        allowed = [vault_id] if vault_id is not None else (None if principal.vault_ids is None else list(principal.vault_ids))
        shared = [row for row in await self.conversations.shared_of(agent_id, allowed) if principal.reaches(row.vault_id)]

        if not shared:
            return None

        found = max(shared, key=lambda row: (row.last_message_at is not None, row.last_message_at or row.created_at, row.id))

        principal.check(Resource.BRIDGE, Action.EXECUTE, found.vault_id)

        return found

    async def agent_name(self, agent_id: int) -> str:
        """
        The agent's display name, for the user's toast.
        """

        agent = await self.agents.get(agent_id)

        return agent.display_name if agent is not None else 'An agent'
