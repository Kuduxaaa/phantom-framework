"""
Managing the Slack and Linear connections (`docs/design/integrations.md`).
"""

from typing import List

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import InvalidStateError
from app.schemas.integration import (
    IntegrationKind,
    IntegrationPlace,
    IntegrationQuestionRead,
    IntegrationRead,
    IntegrationTest,
    IntegrationUpdate,
    LinearConnect,
    LinearIssueCreate,
    LinearIssueDraft,
    SlackConnect,
)
from app.schemas.tracker import TicketRead


class NotConnectedError(InvalidStateError):
    """
    Raised when a service is used before the user connected it.
    """

    code = 'integration_not_connected'


def not_connected(kind: str) -> NotConnectedError:
    return NotConnectedError(f'{kind.capitalize()} is not connected', details={'kind': kind})


class IntegrationService:
    """
    The connections of this workstation.
    """

    def __init__(self, session: AsyncSession):
        self.session = session

    async def list(self) -> List[IntegrationRead]:
        return [IntegrationRead(kind=kind, state='not_connected') for kind in ('slack', 'linear')]

    async def connect_slack(self, payload: SlackConnect) -> IntegrationRead:
        raise not_connected('slack')

    async def connect_linear(self, payload: LinearConnect) -> IntegrationRead:
        raise not_connected('linear')

    async def update(self, kind: IntegrationKind, payload: IntegrationUpdate) -> IntegrationRead:
        raise not_connected(kind)

    async def disconnect(self, kind: IntegrationKind) -> None:
        raise not_connected(kind)

    async def test(self, kind: IntegrationKind) -> IntegrationTest:
        raise not_connected(kind)

    async def places(self, kind: IntegrationKind) -> List[IntegrationPlace]:
        raise not_connected(kind)

    async def questions(self, kind: IntegrationKind, limit: int) -> List[IntegrationQuestionRead]:
        return []

    async def draft(self, finding_id: int, team_id: str) -> LinearIssueDraft:
        raise not_connected('linear')

    async def create_issue(self, payload: LinearIssueCreate) -> TicketRead:
        raise not_connected('linear')
