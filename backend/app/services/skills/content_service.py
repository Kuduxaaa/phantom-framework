"""
Progressive disclosure of skills to readers (`docs/design/skills-engine.md`,
"How skills reach a conversation", steps 3 and 4).

`content` returns one part of one skill (metadata, the core, or a
section) cut to a token budget the engine enforces and wrapped as
reference material. Suggestions (step 1) live in `suggest_service`. With a conversation, the part is recorded
in `skill_usage` and counts against the conversation's budget; when the
budget is spent, only metadata is returned.
"""

from typing import Callable, List, Optional

from app.core.agents.context import current_principal, in_agent_call, require
from app.core.agents.permissions import Action, Resource
from app.core.exceptions import InvalidStateError, InvalidValueError, NotFoundError
from app.core.skills.disclosure import NOTICE, core_text, fit, section_list, wrap
from app.core.skills.limits import CONVERSATION_BUDGET, DEFAULT_BUDGET, MAX_BUDGET, MIN_BUDGET
from app.models import AgentConversation, SkillUsage
from app.schemas.skills import ContentRead, UsageRead
from app.services.skills.access import Entry, Library, SkillAccess
from app.services.skills.checks import ReferenceResolver, checks
from app.services.skills.views import usage_read


Redactor = Callable[[str], str]

def plain(text: str) -> str:
    """
    The identity redactor, for readers that see text as stored.
    """

    return text


class SkillContentService(SkillAccess):
    """
    Disclosure and usage.
    """

    async def conversation(self, conversation_id: int, library: Library) -> AgentConversation:
        """
        The conversation a disclosure is recorded for.

        Raises:
            NotFoundError: Unknown, or another agent's conversation.
            InvalidValueError: It belongs to another vault than the library.
            PermissionDeniedError: The reader lacks the vault or bridge.read.
        """

        found = await self.session.get(AgentConversation, conversation_id)
        principal = current_principal()

        if found is None or (principal is not None and principal.is_agent and found.agent_id != principal.agent_id):
            raise NotFoundError('Conversation', conversation_id)

        if library.vault_id is not None and found.vault_id != library.vault_id:
            raise InvalidValueError('The conversation belongs to another workspace', details={'field': 'conversation_id'})

        require(Resource.BRIDGE, Action.READ, found.vault_id)

        return found

    async def content(
        self,
        library:         Library,
        slug:            str,
        part:            str = 'core',
        max_tokens:      Optional[int] = None,
        conversation_id: Optional[int] = None,
        scope:           Optional[str] = None,
        redact:          Redactor = plain,
    ) -> ContentRead:
        """
        One part of a skill under a budget, wrapped as reference material.

        Args:
            library: The library.
            slug: Skill id.
            part: `metadata`, `core` or `section:<name>`.
            max_tokens: Budget asked for (bounded by the engine).
            conversation_id: Conversation to record the part for.
            scope: A specific layer instead of the visible skill.
            redact: Applied to text and labels the reader receives.

        Raises:
            NotFoundError: No such skill or section.
            InvalidStateError: An agent asked for a disabled skill.
            InvalidValueError: The part is not valid.
        """

        conversation = await self.conversation(conversation_id, library) if conversation_id is not None else None
        library = Library(conversation.vault_id) if conversation is not None else library
        entry = await self.entry(library, slug, scope)

        if in_agent_call() and not entry.enabled:
            raise InvalidStateError(f'Skill {slug} is turned off here', details={'id': slug})

        document = entry.document
        visible = {item.skill.slug: item for item in await self.entries(library)}
        budget = max(MIN_BUDGET, min(max_tokens or DEFAULT_BUDGET, MAX_BUDGET))
        spent = await self.usage.tokens_of(conversation.id) if conversation is not None else 0
        budget = min(budget, CONVERSATION_BUDGET - spent) if conversation is not None else budget

        references = await ReferenceResolver(self.session).resolve(document, entry.skill.vault_id or library.vault_id, visible)
        result = ContentRead(
            id             = entry.skill.slug,
            scope          = entry.skill.scope,
            version        = document.version,
            number         = entry.version.number,
            part           = part,
            notice         = NOTICE,
            budget         = max(budget, 0),
            sections       = [{'name': name, 'tokens': tokens} for name, tokens in section_list(document)],
            references     = [item.model_copy(update={'label': redact(item.label) if item.label else None}) for item in references],
            missing_grants = checks(document, visible).missing_grants,
        )

        text = self.part_text(entry, part)

        if text is None:
            return result

        if budget < MIN_BUDGET:
            return result.model_copy(update={'budget_exhausted': True})

        excerpt = fit(redact(text), budget)

        if conversation is not None:
            await self.record(conversation, entry, part, excerpt.tokens)

        return result.model_copy(update={
            'text':         wrap(excerpt.text, entry.skill.slug, document.version, part),
            'tokens':       excerpt.tokens,
            'total_tokens': excerpt.total_tokens,
            'truncated':    excerpt.truncated,
        })

    @staticmethod
    def part_text(entry: Entry, part: str) -> Optional[str]:
        """
        The text of a part; None for metadata.

        Raises:
            InvalidValueError: Not `metadata`, `core` or `section:<name>`.
            NotFoundError: No such section.
        """

        if part == 'metadata':
            return None

        if part == 'core':
            return core_text(entry.document)

        if not part.startswith('section:'):
            raise InvalidValueError('part is metadata, core or section:<name>', details={'field': 'part'})

        section = entry.document.section(part.removeprefix('section:'))

        if section is None:
            raise NotFoundError('Skill section', part.removeprefix('section:'))

        return section.body

    async def record(self, conversation: AgentConversation, entry: Entry, part: str, tokens: int) -> None:
        """
        Record a disclosed part for a conversation.
        """

        principal = current_principal()

        self.session.add(SkillUsage(
            conversation_id = conversation.id,
            skill_id        = entry.skill.id,
            vault_id        = conversation.vault_id,
            slug            = entry.skill.slug,
            scope           = entry.skill.scope,
            number          = entry.version.number,
            version         = entry.version.version,
            part            = part[:96],
            tokens          = tokens,
            actor           = 'agent' if principal is not None and principal.is_agent else 'user',
            agent_id        = principal.agent_id if principal is not None else None,
        ))
        await self.commit()

    async def used(self, library: Library, conversation_id: int) -> List[UsageRead]:
        """
        The skill parts a conversation received, oldest first.
        """

        conversation = await self.conversation(conversation_id, library)

        return [usage_read(row) for row in await self.usage.of_conversation(conversation.id)]
