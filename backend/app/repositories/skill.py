"""
Queries of the skill registry: skills by scope and id, their versions,
per-workspace switches and usage records.
"""

from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from sqlalchemy import func, or_, select

from app.models import Skill, SkillUsage, SkillVersion
from app.repositories.base import BaseRepository


class SkillRepository(BaseRepository[Skill]):
    """
    Skills with their current version.
    """

    model = Skill

    async def find(self, scope: str, slug: str) -> Optional[Skill]:
        """
        One skill of a scope by id.
        """

        query = select(Skill).where(Skill.scope == scope, Skill.slug == slug)

        return (await self.session.execute(query)).scalar_one_or_none()

    async def visible(self) -> List[Tuple[Skill, SkillVersion]]:
        """
        Every skill with its current version.
        """

        query = (
            select(Skill, SkillVersion)
            .join(SkillVersion, (SkillVersion.skill_id == Skill.id) & (SkillVersion.number == Skill.current_number))
            .order_by(Skill.slug, Skill.id)
        )

        return [(skill, version) for skill, version in (await self.session.execute(query)).all()]

    async def by_slugs(self, slugs: Iterable[str]) -> List[Tuple[Skill, SkillVersion]]:
        """
        Visible skills with one of these ids, every scope.
        """

        wanted = set(slugs)

        return [(skill, version) for skill, version in await self.visible() if skill.slug in wanted]

    async def builtin_slugs(self) -> Dict[str, Skill]:
        """
        Every built-in skill by id.
        """

        rows = await self.list(Skill.scope == 'builtin')

        return {row.slug: row for row in rows}


class SkillVersionRepository(BaseRepository[SkillVersion]):
    """
    Immutable versions of skills.
    """

    model = SkillVersion

    async def number(self, skill_id: int, number: int) -> Optional[SkillVersion]:
        """
        One version by number.
        """

        query = select(SkillVersion).where(SkillVersion.skill_id == skill_id, SkillVersion.number == number)

        return (await self.session.execute(query)).scalar_one_or_none()

    async def history(self, skill_id: int) -> List[SkillVersion]:
        """
        Every version, newest first.
        """

        return await self.list(SkillVersion.skill_id == skill_id, order_by=(SkillVersion.number.desc(),))

    async def latest_number(self, skill_id: int) -> int:
        """
        The highest version number, 0 when there is none.
        """

        query = select(func.max(SkillVersion.number)).where(SkillVersion.skill_id == skill_id)

        return (await self.session.execute(query)).scalar() or 0


class SkillUsageRepository(BaseRepository[SkillUsage]):
    """
    Skill parts received by conversations.
    """

    model = SkillUsage

    async def of_conversation(self, conversation_id: int, limit: int = 200) -> List[SkillUsage]:
        """
        A conversation's usage, oldest first.
        """

        return await self.list(SkillUsage.conversation_id == conversation_id, order_by=(SkillUsage.id,), limit=limit)

    async def tokens_of(self, conversation_id: int) -> int:
        """
        Tokens of skill text a conversation has received.
        """

        query = select(func.coalesce(func.sum(SkillUsage.tokens), 0)).where(SkillUsage.conversation_id == conversation_id)

        return int((await self.session.execute(query)).scalar() or 0)

    async def newest_first(self, conversation_ids: Optional[Sequence[int]] = None, limit: int = 200) -> List[SkillUsage]:
        """
        Usage of conversations, newest first.
        """

        conditions = []

        if conversation_ids:
            conditions.append(or_(*(SkillUsage.conversation_id == item for item in conversation_ids)))

        return await self.list(*conditions, order_by=(SkillUsage.id.desc(),), limit=limit)
