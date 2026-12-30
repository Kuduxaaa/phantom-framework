"""
Linear issues made from findings: drafted, reviewed by the user, then
created and kept as a ticket of the finding.
"""

from typing import Optional, Sequence

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.clock import utc_now
from app.core.exceptions import InvalidValueError, NotFoundError, ProviderFailedError
from app.core.findings.standards import standards_of
from app.core.integrations import linear
from app.core.integrations.outgoing import masked
from app.core.trackers import ticket_body
from app.models import Finding
from app.models.integration import Integration
from app.models.tracker import FindingTicket
from app.repositories.integration import LinearTicketRepository
from app.schemas.integration import LinearIssueCreate, LinearIssueDraft
from app.schemas.tracker import TicketRead
from app.services.integrations.clients import LinearClient
from app.services.integrations.service import IntegrationService, allows, secrets_of
from app.services.trackers import TrackerService, severity_of


SYNCED = 100

MAX_TITLE = 250

MAX_BODY = 60_000


async def sync_closed(session: AsyncSession, client: LinearClient, key: str, teams: Sequence[str]) -> bool:
    """
    Read whether the issues made last are done or cancelled in Linear. An
    issue that moved to another team, or is gone, keeps its last state.

    Returns:
        Whether any of them changed.
    """

    tickets = await LinearTicketRepository(session).newest(SYNCED)
    numbers = sorted({linear.issue_number(ticket.key) for ticket in tickets} - {0})

    if not numbers:
        return False

    await session.commit()
    closed = linear.closed_issues(await client.pages(key, linear.ISSUES, 'issues', teams=list(teams), numbers=numbers))
    changed = False

    for ticket in tickets:
        now = closed.get((linear.workspace_of(ticket.url), ticket.key))

        if now is not None:
            changed = changed or ticket.closed != now
            ticket.closed, ticket.synced_at = now, utc_now()

    await session.commit()

    return changed


class LinearIssues:
    """
    Drafting and creating Linear issues.
    """

    def __init__(self, integrations: IntegrationService, tickets: TrackerService):
        self.integrations = integrations
        self.tickets = tickets
        self.session = integrations.session

    async def finding(self, finding_id: int) -> Finding:
        finding = await self.session.get(Finding, finding_id)

        if finding is None:
            raise NotFoundError('Finding', finding_id)

        return finding

    async def connection(self, team_id: str) -> Integration:
        """
        The connection, for a team the user allowed.

        Raises:
            InvalidValueError: The team is not one of them.
        """

        row = await self.integrations.row('linear')

        if not allows(row, team_id):
            raise InvalidValueError('Allow this Linear team in the integration first', details={'field': 'team_id'})

        return row

    async def draft(self, finding_id: int, team_id: str) -> LinearIssueDraft:
        """
        The issue to review, masked. Nothing is sent.
        """

        row = await self.connection(team_id)
        finding = await self.finding(finding_id)
        link: Optional[str] = f'{row.link_base_url}/findings/{finding.id}' if row.link_base_url else None

        return LinearIssueDraft(
            finding_id  = finding.id,
            team_id     = team_id,
            title       = masked(finding.title)[:MAX_TITLE],
            description = masked(ticket_body(finding, standards_of(finding.cwe_id), link))[:MAX_BODY],
            priority    = linear.PRIORITIES.get(severity_of(finding), 0),
            existing    = [ticket for ticket in await self.tickets.tickets(finding.id) if ticket.tracker_kind == 'linear'],
        )

    async def create(self, payload: LinearIssueCreate) -> TicketRead:
        """
        Create the reviewed issue and link it to the finding.
        """

        row = await self.connection(payload.team_id)
        finding = await self.finding(payload.finding_id)
        wanted = {
            'teamId':      payload.team_id,
            'title':       masked(payload.title),
            'description': masked(payload.description),
            'priority':    payload.priority,
        }

        made = linear.record((await self.integrations.linear().call(secrets_of(row, self.integrations.settings)['key'], linear.CREATE, input=wanted)).get('issueCreate'))
        issue = linear.record(made.get('issue'))

        if made.get('success') is not True or not issue.get('identifier') or not str(issue.get('url') or '').startswith('https://'):
            raise ProviderFailedError('Linear did not create the issue', code='bad_request')

        ticket = FindingTicket(finding_id=finding.id, tracker_kind='linear', key=str(issue['identifier'])[:60], url=str(issue['url'])[:500], closed=False, synced_at=utc_now())

        self.session.add(ticket)
        await self.session.commit()
        await self.session.refresh(ticket)

        return TicketRead.model_validate(ticket, from_attributes=True)
