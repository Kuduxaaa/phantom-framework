"""
Skill library reads: discovery, search and categories, and one skill
with its references, flags and checks.
"""

from typing import List, Optional

from app.core.skills.limits import MAX_SEARCH_CHARS
from app.core.skills.vocabulary import CATEGORIES
from app.schemas.skills import CategoryRead, SkillPage, SkillRead
from app.services.skills.access import Entry, SkillAccess
from app.services.skills.checks import ReferenceResolver, checks
from app.services.skills.views import read, summary


def matches(entry: Entry, terms: List[str]) -> bool:
    """
    Whether every search term appears in the id, name, summary or category.
    """

    haystack = ' '.join((entry.skill.slug, entry.document.name, entry.document.summary, entry.document.category)).lower()

    return all(term in haystack for term in terms)


class SkillRegistryService(SkillAccess):
    """
    The skill library.
    """

    async def list(
        self,
        search:   Optional[str] = None,
        category: Optional[str] = None,
        scope:    Optional[str] = None,
        enabled:  Optional[bool] = None,
    ) -> SkillPage:
        """
        The visible skills, filtered, ordered by name.

        Args:
            search: Words that must each appear in id, name, summary or category.
            category: Only this category.
            scope: Only skills of this scope (shadowed ones included).
            enabled: Only enabled (true) or disabled (false) skills.

        Returns:
            Summaries and their number.
        """

        terms = (search or '')[:MAX_SEARCH_CHARS].lower().split()
        entries = await self.entries(every_layer=scope is not None)

        found = [
            entry for entry in entries
            if matches(entry, terms)
            and (category is None or entry.document.category == category)
            and (scope is None or entry.skill.scope == scope)
            and (enabled is None or entry.enabled == enabled)
        ]
        found.sort(key=lambda entry: (entry.document.name.lower(), entry.skill.slug))

        return SkillPage(items=[summary(entry) for entry in found], total=len(found))

    async def categories(self) -> List[CategoryRead]:
        """
        Every category with its number of visible skills.
        """

        entries = await self.entries()

        return [
            CategoryRead(id=key, label=label, count=sum(1 for entry in entries if entry.document.category == key))
            for key, label in CATEGORIES
        ]

    async def get(self, slug: str, scope: Optional[str] = None) -> SkillRead:
        """
        One skill with its content, references, flags and checks.

        Args:
            slug: Skill id.
            scope: A specific layer instead of the visible skill.

        Raises:
            NotFoundError: No such skill.
        """

        entry = await self.entry(slug, scope)

        return await self.present(entry)

    async def present(self, entry: Entry) -> SkillRead:
        """
        The full representation of an entry.
        """

        visible = {item.skill.slug: item for item in await self.entries()}

        references = await ReferenceResolver(self.session).resolve(entry.document, visible)
        count = len(await self.versions.history(entry.skill.id))

        return read(entry, references, checks(entry.document, visible), count)
