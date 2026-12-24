"""
Evidence requests of findings: link a request of the workspace's HTTP
history to a finding with an optional note, list them with their request
lines, and unlink them. A request is linked to a finding at most once
(linking again updates the note and the digest). A link keeps the
SHA-256 of the exchange and the application version; listing compares
the digest with the stored request (`intact`). At most `MAX_REQUESTS`
per finding.

Report Studio takes these first when it gathers a finding's evidence.
"""

from typing import List, Optional

from sqlalchemy import delete, func, select

from app.config import settings
from app.core.agents.context import in_agent_call
from app.core.evidence.digest import exchange_sha256
from app.core.exceptions import InvalidValueError, NotFoundError
from app.models import FindingRequest, ProxyFlow
from app.schemas.finding import FindingRequestRead
from app.services.finding_service import FindingService


MAX_REQUESTS = 50


def digest(flow: ProxyFlow) -> str:
    """
    The SHA-256 of a stored exchange (`app.core.evidence.digest`).
    """

    return exchange_sha256(flow.method, flow.url, flow.status_code, flow.request_headers, flow.request_body, flow.response_headers, flow.response_body)


class FindingRequestService(FindingService):
    """
    Requests linked to findings.
    """

    async def flow(self, flow_id: int) -> ProxyFlow:
        flow = await self.session.get(ProxyFlow, flow_id)

        if flow is None:
            raise NotFoundError('Request', flow_id)

        return flow

    async def requests(self, finding_id: int) -> List[FindingRequestRead]:
        """
        The requests linked to a finding, in the order they were linked.
        """

        finding = await self.get(finding_id)
        rows = (await self.session.execute(
            select(FindingRequest, ProxyFlow)
            .join(ProxyFlow, ProxyFlow.id == FindingRequest.flow_id)
            .where(FindingRequest.finding_id == finding.id)
            .order_by(FindingRequest.id)
        )).all()

        return [
            FindingRequestRead(
                flow_id     = link.flow_id,
                note        = link.note,
                actor       = link.actor,
                linked_at   = link.created_at,
                method      = flow.method,
                url         = flow.url,
                status_code = flow.status_code,
                captured_at = flow.created_at,
                sha256      = link.sha256,
                intact      = None if link.sha256 is None else link.sha256 == digest(flow),
                app_version = link.app_version,
            )
            for link, flow in rows
        ]

    async def ids(self, finding_id: int) -> List[int]:
        """
        Ids of the requests linked to a finding, oldest link first.
        """

        return list((await self.session.execute(select(FindingRequest.flow_id).where(FindingRequest.finding_id == finding_id).order_by(FindingRequest.id))).scalars().all())

    async def link(self, finding_id: int, flow_id: int, note: Optional[str]) -> List[FindingRequestRead]:
        """
        Link a request of the workspace to a finding; linking again updates
        the note.

        Raises:
            NotFoundError: The finding or request is not in the workspace.
            InvalidValueError: The finding already has 50 requests.
        """

        finding = await self.get(finding_id)
        flow = await self.flow(flow_id)

        existing = (await self.session.execute(select(FindingRequest).where(FindingRequest.finding_id == finding.id, FindingRequest.flow_id == flow_id))).scalar_one_or_none()

        if existing is not None:
            existing.note = note
            existing.sha256 = digest(flow)
            existing.app_version = settings.VERSION
        else:
            count = (await self.session.execute(select(func.count()).select_from(FindingRequest).where(FindingRequest.finding_id == finding.id))).scalar_one()

            if count >= MAX_REQUESTS:
                raise InvalidValueError(f'At most {MAX_REQUESTS} requests per finding', details={'limit': MAX_REQUESTS})

            self.session.add(FindingRequest(finding_id=finding.id, flow_id=flow_id, note=note, actor='agent' if in_agent_call() else 'user', sha256=digest(flow), app_version=settings.VERSION))

        await self.commit()
        await self.changed(finding.id)

        return await self.requests(finding.id)

    async def unlink(self, finding_id: int, flow_id: int) -> List[FindingRequestRead]:
        """
        Unlink a request from a finding; the request itself stays.

        Raises:
            NotFoundError: The finding is not in the workspace, or the request
                is not linked to it.
        """

        finding = await self.get(finding_id)
        result = await self.session.execute(delete(FindingRequest).where(FindingRequest.finding_id == finding.id, FindingRequest.flow_id == flow_id))

        if not result.rowcount:
            raise NotFoundError('Linked request', flow_id)

        await self.commit()
        await self.changed(finding.id)

        return await self.requests(finding.id)

    async def changed(self, finding_id: int) -> None:
        await self.announce('finding.updated', self.serialize(await self.get(finding_id)).model_dump(mode='json'))
