"""
Turning findings into tickets (`docs/guides/trackers.md`).

The user configures a tracker once (its credential encrypted with the
configuration key, its address checked like a webhook's). For a finding,
`draft` builds the ticket to review: title, Markdown body and labels with
credentials masked. Nothing is sent until the user confirms it with
`create`; the body is masked again then, so a credential never reaches a
tracker. GitHub and GitLab tickets can be synced on request to read
whether the issue was closed; the finding itself is never changed by a
tracker.
"""

import json

from datetime import datetime, timezone
from typing import Any, FrozenSet, List, Optional

import httpx

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.providers.transport import guarded_client
from app.config import Settings
from app.core.agents.egress import EgressRule
from app.core.exceptions import EgressRefusedError, InvalidValueError, NotFoundError, ProviderFailedError
from app.core.findings.standards import standards_of
from app.core.redaction import redact_text
from app.core.trackers import DEFAULT_BASES, Issue, Request, Ticket, TrackerError, create_request, created_issue, issue_closed, state_request, ticket_body
from app.models import Finding, Target
from app.models.tracker import FindingTicket, Tracker
from app.schemas.tracker import TicketDraft, TicketRead, TrackerCreate, TrackerRead
from app.services.plugins import PluginCalls, PluginRegistry
from app.services.webhooks.service import checked_url, cipher


TIMEOUT_SECONDS = 15.0



def severity_of(finding: Any) -> str:
    """
    The finding's severity as a lower-case word.
    """

    return str(getattr(finding.severity, 'value', finding.severity) or 'medium').lower()


def cwe_number(finding: Any) -> Optional[int]:
    """
    The number of the finding's CWE, if it has one.
    """

    digits = ''.join(char for char in str(finding.cwe_id or '') if char.isdigit())

    return int(digits) if digits else None


class TrackerService:
    """
    Trackers, ticket drafts, tickets and their sync.
    """

    def __init__(self, session: AsyncSession, settings: Settings, refused_ports: FrozenSet[int], transport: Optional[httpx.AsyncBaseTransport] = None):
        self.session = session
        self.settings = settings
        self.refused_ports = refused_ports
        self.transport = transport

    @staticmethod
    def read(tracker: Tracker, token: str) -> TrackerRead:
        return TrackerRead(
            id         = tracker.id,
            name       = tracker.name,
            kind       = tracker.kind,
            base_url   = tracker.base_url,
            project    = tracker.project,
            account    = tracker.account,
            issue_type = tracker.issue_type,
            adapter    = tracker.adapter,
            labels     = [item for item in (tracker.labels or '').split(',') if item],
            token_hint = token[-4:] if len(token) >= 8 else '',
            created_at = tracker.created_at,
        )

    def token_of(self, tracker: Tracker) -> str:
        return cipher(self.settings).decrypt(tracker.token.encode('ascii')).decode('utf-8')

    async def tracker(self, tracker_id: int) -> Tracker:
        tracker = await self.session.get(Tracker, tracker_id)

        if tracker is None:
            raise NotFoundError('Tracker', tracker_id)

        return tracker

    async def list(self) -> List[TrackerRead]:
        rows = (await self.session.execute(select(Tracker).order_by(Tracker.name, Tracker.id))).scalars()

        return [self.read(row, self.token_of(row)) for row in rows]

    async def create(self, payload: TrackerCreate) -> TrackerRead:
        base = (payload.base_url or DEFAULT_BASES.get(payload.kind) or '').strip()

        if not base:
            raise InvalidValueError(f'{payload.kind} needs the address of its site, for example https://tracker.example.com', details={'field': 'base_url'})

        if payload.kind == 'jira' and not payload.account:
            raise InvalidValueError('Jira needs the account email the token belongs to', details={'field': 'account'})

        if payload.kind == 'plugin':
            await self.adapter_of(payload.adapter)

        if payload.kind == 'defectdojo' and not (payload.project.strip().isdigit() and (payload.issue_type or '').strip().isdigit()):
            raise InvalidValueError('DefectDojo needs the numeric test ID as the project and the test type ID', details={'field': 'issue_type'})

        endpoint = checked_url(base, payload.local_confirmed, self.refused_ports)

        tracker = Tracker(
            name       = payload.name.strip(),
            kind       = payload.kind,
            base_url   = endpoint.base_url.rstrip('/'),
            mode       = endpoint.mode,
            host       = endpoint.host,
            port       = endpoint.port,
            project    = payload.project.strip(),
            account    = (payload.account or '').strip() or None,
            issue_type = (payload.issue_type or '').strip() or None,
            adapter    = payload.adapter if payload.kind == 'plugin' else None,
            labels     = ','.join(item.strip() for item in payload.labels if item.strip()) or None,
            token      = cipher(self.settings).encrypt(payload.token.encode('utf-8')).decode('ascii'),
        )

        self.session.add(tracker)
        await self.session.commit()
        await self.session.refresh(tracker)

        return self.read(tracker, payload.token)

    async def delete(self, tracker_id: int) -> None:
        await self.session.delete(await self.tracker(tracker_id))
        await self.session.commit()

    async def finding(self, finding_id: int) -> Finding:
        finding = (await self.session.execute(
            select(Finding).join(Target, Finding.target_id == Target.id).where(Finding.id == finding_id)
        )).scalar_one_or_none()

        if finding is None:
            raise NotFoundError('Finding', finding_id)

        return finding

    async def draft(self, finding_id: int, tracker_id: int) -> TicketDraft:
        """
        The ticket to review, masked.
        """

        finding = await self.finding(finding_id)
        tracker = await self.tracker(tracker_id)
        severity = getattr(finding.severity, 'value', finding.severity)
        labels = [item for item in (tracker.labels or '').split(',') if item] + ['security', f'severity:{severity}']

        return TicketDraft(
            tracker_id = tracker.id,
            title      = redact_text(f'[{severity.upper()}] {finding.title}')[:250],
            body       = redact_text(ticket_body(finding, standards_of(finding.cwe_id), None))[:60_000],
            labels     = list(dict.fromkeys(labels))[:10],
        )

    def rule(self, tracker: Tracker) -> EgressRule:
        if tracker.mode == 'local':
            return EgressRule('local', tracker.host, tracker.port, self.refused_ports)

        return EgressRule('remote', refused_ports=self.refused_ports)

    async def send(self, tracker: Tracker, request: Request) -> dict:
        """
        Send one request through the egress guard and read its JSON.

        Raises:
            ProviderFailedError: Refused, unreachable, or not a success.
        """

        content = json.dumps(request.body).encode('utf-8') if request.method != 'GET' else None

        try:
            if self.transport is not None:
                async with httpx.AsyncClient(transport=self.transport, timeout=TIMEOUT_SECONDS, follow_redirects=False) as client:
                    response = await client.request(request.method, request.url, headers=request.headers, content=content)

            else:
                async with guarded_client(tracker.base_url, self.rule(tracker), TIMEOUT_SECONDS) as client:
                    response = await client.request(request.method, request.url, headers=request.headers, content=content)

        except EgressRefusedError as refused:
            raise ProviderFailedError(f'{tracker.name}: {refused.message}', code='bad_request') from refused

        except httpx.HTTPError as error:
            raise ProviderFailedError(f'{tracker.name} could not be reached: {type(error).__name__}', code='unavailable') from error

        if response.status_code in (401, 403):
            raise ProviderFailedError(f'{tracker.name} refused the credential ({response.status_code})', code='auth')

        if not 200 <= response.status_code < 300:
            raise ProviderFailedError(f'{tracker.name} answered {response.status_code}: {response.text[:300]}', code='bad_request')

        try:
            return response.json()

        except ValueError as error:
            raise ProviderFailedError(f'{tracker.name} answered without JSON', code='bad_request') from error

    async def adapter_of(self, adapter: Optional[str]):
        """
        The enabled plugin service adapter `plugin-id/adapter-id` names.

        Raises:
            InvalidValueError: Missing, unknown, or its plugin is disabled.
        """

        plugin_id, _, adapter_id = (adapter or '').partition('/')
        known = await PluginRegistry(self.session, self.settings.PLUGINS_DIR).contributions('service_adapter')

        if not any(item.plugin == plugin_id and item.id == adapter_id for item in known):
            raise InvalidValueError('Choose a service adapter of an enabled plugin', details={'field': 'adapter'})

        return plugin_id, adapter_id

    async def through_plugin(self, tracker: Tracker, ticket: Ticket) -> Issue:
        """
        Create the ticket with the tracker's plugin service adapter.
        """

        plugin_id, adapter_id = await self.adapter_of(tracker.adapter)
        payload = {
            'ticket': {'title': ticket.title, 'body': ticket.body, 'labels': list(ticket.labels), 'severity': ticket.severity, 'cwe': ticket.cwe},
            'config': {'base_url': tracker.base_url, 'project': tracker.project, 'account': tracker.account},
        }

        return await PluginCalls(self.session, self.settings.PLUGINS_DIR).adapter(
            plugin_id, adapter_id, payload, lambda request: self.send(tracker, request), tracker.base_url, self.token_of(tracker), tracker.account,
        )

    async def create_ticket(self, finding_id: int, draft: TicketDraft) -> TicketRead:
        """
        Create the reviewed ticket and link it to the finding.
        """

        finding = await self.finding(finding_id)
        tracker = await self.tracker(draft.tracker_id)
        ticket = Ticket(redact_text(draft.title)[:250], redact_text(draft.body), tuple(draft.labels), severity_of(finding), cwe_number(finding))

        if tracker.kind == 'plugin':
            issue = await self.through_plugin(tracker, ticket)

        else:
            request = create_request(tracker.kind, tracker.base_url, tracker.project, self.token_of(tracker), ticket, tracker.account, tracker.issue_type)

            try:
                issue = created_issue(tracker.kind, tracker.base_url, await self.send(tracker, request))

            except TrackerError as error:
                raise ProviderFailedError(f'{tracker.name}: {error}', code='bad_request') from error

        row = FindingTicket(finding_id=finding.id, tracker_id=tracker.id, tracker_kind=tracker.kind, key=issue.key, url=issue.url, closed=issue.closed, synced_at=datetime.now(timezone.utc))

        self.session.add(row)
        await self.session.commit()
        await self.session.refresh(row)

        return TicketRead.model_validate(row, from_attributes=True)

    async def tickets(self, finding_id: int) -> List[TicketRead]:
        await self.finding(finding_id)

        rows = (await self.session.execute(select(FindingTicket).where(FindingTicket.finding_id == finding_id).order_by(FindingTicket.id))).scalars()

        return [TicketRead.model_validate(row, from_attributes=True) for row in rows]

    async def sync(self, finding_id: int, ticket_id: int) -> TicketRead:
        """
        Read whether a GitHub or GitLab issue is closed now.

        Raises:
            InvalidValueError: The tracker does not sync, or is gone.
        """

        await self.finding(finding_id)
        row = await self.session.get(FindingTicket, ticket_id)

        if row is None or row.finding_id != finding_id:
            raise NotFoundError('Ticket', ticket_id)

        if row.tracker_id is None:
            raise InvalidValueError('The tracker of this ticket was removed', details={'field': 'tracker_id'})

        tracker = await self.tracker(row.tracker_id)
        request = state_request(tracker.kind, tracker.base_url, tracker.project, self.token_of(tracker), row.key, tracker.account)

        if request is None:
            raise InvalidValueError(f'{tracker.kind} tickets are not synced; open the issue to see its state', details={'kind': tracker.kind})

        answer = await self.send(tracker, request)
        row.closed = issue_closed(tracker.kind, answer)
        row.synced_at = datetime.now(timezone.utc)

        await self.session.commit()
        await self.session.refresh(row)

        return TicketRead.model_validate(row, from_attributes=True)
