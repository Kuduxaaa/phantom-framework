"""
Suggesting skills for a workspace context (`docs/design/skills-engine.md`,
"How skills reach a conversation", step 1).

The enabled skills of a library are ranked by what they apply to
(`app.core.skills.ranking`); only metadata is returned. When the context
names a finding or a report by id only, its state is read, if the reader
may read that kind, so a deterministic match (a finding in `triaging`)
still preselects.
"""

from sqlalchemy import select

from app.core.agents.permissions import Action, Resource
from app.core.skills.limits import MAX_SUGGESTIONS
from app.core.skills.ranking import Candidate, SuggestContext, rank
from app.models import Finding, Report, Target
from app.schemas.skills import SuggestionRead, SuggestRead
from app.services.skills.access import Entry, SkillAccess
from app.services.skills.checks import checks, holds


STATE_LOOKUPS = {'finding': Resource.FINDINGS, 'report': Resource.REPORTS}
"""
Object kinds whose state the engine reads when the context names only
an id, with the grant the reader needs for it.
"""


class SkillSuggestService(SkillAccess):
    """
    Suggestions from a context.
    """

    async def states(self, context: SuggestContext) -> None:
        """
        Fill in the status of findings and reports named by id only, when
        the reader may read them.
        """

        for item in context.objects:
            resource = STATE_LOOKUPS.get(item.kind)

            if item.status is not None or item.id is None or resource is None or holds(resource, Action.READ) is False:
                continue

            if item.kind == 'finding':
                query = select(Finding.status).join(Target, Finding.target_id == Target.id).where(Finding.id == item.id)

            else:
                query = select(Report.status).where(Report.id == item.id)

            found = (await self.session.execute(query)).scalar_one_or_none()
            item.status = getattr(found, 'value', found)

    async def suggest(self, context: SuggestContext, limit: int = 5) -> SuggestRead:
        """
        The enabled skills relevant to a context, metadata only.

        Args:
            context: Module, objects and their states, technologies, topic.
            limit: Most suggestions.

        Returns:
            Ranked suggestions, deterministic state matches first.
        """

        entries = [entry for entry in await self.entries() if entry.enabled]

        await self.states(context)

        candidates = [
            Candidate(entry, entry.document.name, entry.document.summary, entry.document.category,
                      entry.document.applies_to.model_dump(mode='json'), [item.model_dump() for item in entry.document.requires_context])
            for entry in entries
        ]

        visible = {entry.skill.slug: entry for entry in entries}
        items = []

        for ranked in rank(candidates, context, min(limit, MAX_SUGGESTIONS)):
            entry: Entry = ranked.candidate.key

            items.append(SuggestionRead(
                id              = entry.skill.slug,
                scope           = entry.skill.scope,
                name            = entry.document.name,
                summary         = entry.document.summary,
                category        = entry.document.category,
                version         = entry.document.version,
                score           = ranked.score,
                reasons         = ranked.reasons,
                preselect       = ranked.preselect,
                missing_context = ranked.missing_context,
                missing_grants  = checks(entry.document, visible).missing_grants,
            ))

        return SuggestRead(items=items)
