"""
Data access for Slack and Linear.
"""

from datetime import datetime
from typing import Dict, List, Optional, Sequence

from sqlalchemy import delete, func, select

from app.core.integrations.linear import workspace_of
from app.models import FindingTicket
from app.models.integration import Integration, IntegrationQuestion
from app.repositories.base import BaseRepository


class IntegrationRepository(BaseRepository[Integration]):
    """
    The connections.
    """

    model = Integration

    async def of(self, kind: str) -> Optional[Integration]:
        """
        The connection to a service.
        """

        return (await self.session.execute(select(Integration).where(Integration.kind == kind))).scalar_one_or_none()


class LinearTicketRepository(BaseRepository[FindingTicket]):
    """
    The Linear issues made from findings.
    """

    model = FindingTicket

    async def newest(self, limit: int) -> List[FindingTicket]:
        """
        The issues made last.
        """

        return await self.all(select(FindingTicket).where(FindingTicket.tracker_kind == 'linear').order_by(FindingTicket.id.desc()).limit(limit))


class IntegrationQuestionRepository(BaseRepository[IntegrationQuestion]):
    """
    The questions and answers.
    """

    model = IntegrationQuestion

    async def recent(self, kind: str, limit: int) -> List[IntegrationQuestion]:
        """
        The newest questions of a service.
        """

        return await self.all(select(IntegrationQuestion).where(IntegrationQuestion.kind == kind).order_by(IntegrationQuestion.id.desc()).limit(limit))

    async def last(self) -> Dict[str, datetime]:
        """
        When each service was last asked something.
        """

        rows = await self.session.execute(select(IntegrationQuestion.kind, func.max(IntegrationQuestion.asked_at)).group_by(IntegrationQuestion.kind))

        return {row[0]: row[1] for row in rows}

    async def known(self, kind: str, event_ids: Sequence[str]) -> List[str]:
        """
        Those of the events that were taken before.
        """

        query = select(IntegrationQuestion.event_id).where(IntegrationQuestion.kind == kind, IntegrationQuestion.event_id.in_(event_ids))

        return list((await self.session.execute(query)).scalars())

    async def taken_since(self, kind: str, moment: datetime) -> int:
        """
        How many questions were answered, or tried, since a moment.
        """

        query = select(func.count(IntegrationQuestion.id)).where(
            IntegrationQuestion.kind == kind, IntegrationQuestion.asked_at >= moment, IntegrationQuestion.state != 'refused',
        )

        return (await self.session.execute(query)).scalar_one()

    async def earlier(self, row: IntegrationQuestion, limit: int) -> List[IntegrationQuestion]:
        """
        The questions answered before in the same thread, oldest first. A
        private one is never among them: others read the thread.
        """

        if row.thread is None:
            return []

        found = await self.all(
            select(IntegrationQuestion)
            .where(
                IntegrationQuestion.kind == row.kind,
                IntegrationQuestion.place_id == row.place_id,
                IntegrationQuestion.thread == row.thread,
                IntegrationQuestion.state == 'answered',
                IntegrationQuestion.private.is_(False),
                IntegrationQuestion.id < row.id,
            )
            .order_by(IntegrationQuestion.id.desc())
            .limit(limit)
        )

        return found[::-1]

    async def unfinished(self, before: datetime) -> List[IntegrationQuestion]:
        """
        Questions asked before a moment whose answer never came.
        """

        return await self.all(select(IntegrationQuestion).where(IntegrationQuestion.state == 'answering', IntegrationQuestion.asked_at < before))

    async def prune(self, kind: str, keep: int, before: datetime) -> None:
        """
        Forget old questions of a service: refused ones and others apart,
        so that many refusals push out nothing that was answered. What was
        taken since `before` stays, since limits are counted from it, and
        so does what is being answered.
        """

        refused = (IntegrationQuestion.kind == kind, IntegrationQuestion.state == 'refused')
        ended = (IntegrationQuestion.kind == kind, IntegrationQuestion.state.in_(('answered', 'failed')), IntegrationQuestion.asked_at < before)

        for group in (refused, ended):
            oldest = select(IntegrationQuestion.id).where(*group).order_by(IntegrationQuestion.id.desc()).offset(keep).limit(1).scalar_subquery()

            await self.session.execute(delete(IntegrationQuestion).where(*group, IntegrationQuestion.id <= oldest).execution_options(synchronize_session=False))

    async def finding_of_issue(self, keys: Sequence[str], url: str) -> Optional[int]:
        """
        The finding a Linear issue was made from. A key alone is not
        enough: another Linear workspace can have the same one.
        """

        workspace = workspace_of(url)

        if not workspace:
            return None

        query = select(FindingTicket.finding_id).where(
            FindingTicket.tracker_kind == 'linear', FindingTicket.key.in_(keys), FindingTicket.url.startswith(f'{workspace}/issue/', autoescape=True),
        ).order_by(FindingTicket.id.desc()).limit(1)

        return (await self.session.execute(query)).scalar_one_or_none()
