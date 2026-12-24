"""
Issue trackers and finding tickets (`docs/guides/trackers.md`): the user
configures trackers, reviews a ticket drafted from a finding, creates it
and syncs its state. Agents cannot, since a ticket leaves the machine.
"""

from typing import List

from fastapi import APIRouter, Depends, Request, Response, status

from app.api.deps import ContainerDep, SessionDep
from app.api.v1.settings import refuse_agent_transport
from app.runtime.webhooks import refused_ports
from app.schemas.tracker import TicketDraft, TicketRead, TrackerCreate, TrackerRead
from app.services.trackers import TrackerService


def user_only(request: Request) -> None:
    """
    Refuse requests that arrive through an agent transport.
    """

    refuse_agent_transport(request, 'trackers', 'Issue trackers')


router = APIRouter(tags=['trackers'], dependencies=[Depends(user_only)])


def service(session: SessionDep, container: ContainerDep) -> TrackerService:
    return TrackerService(session, container.settings, refused_ports(container), getattr(container, 'tracker_transport', None))


@router.get('/trackers', response_model=List[TrackerRead])
async def list_trackers(session: SessionDep, container: ContainerDep) -> List[TrackerRead]:
    return await service(session, container).list()


@router.post('/trackers', response_model=TrackerRead, status_code=status.HTTP_201_CREATED)
async def create_tracker(payload: TrackerCreate, session: SessionDep, container: ContainerDep) -> TrackerRead:
    """
    Add a GitHub, GitLab, Jira or Linear project; the token is encrypted
    and never returned.
    """

    return await service(session, container).create(payload)


@router.delete('/trackers/{tracker_id}', status_code=status.HTTP_204_NO_CONTENT)
async def delete_tracker(tracker_id: int, session: SessionDep, container: ContainerDep) -> Response:
    await service(session, container).delete(tracker_id)

    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get('/findings/{finding_id}/tickets', response_model=List[TicketRead])
async def list_tickets(finding_id: int, session: SessionDep, container: ContainerDep) -> List[TicketRead]:
    return await service(session, container).tickets(finding_id)


@router.get('/findings/{finding_id}/tickets/draft', response_model=TicketDraft)
async def draft_ticket(finding_id: int, tracker_id: int, session: SessionDep, container: ContainerDep) -> TicketDraft:
    """
    The ticket to review: title, Markdown body and labels, credentials
    masked. Nothing is sent.
    """

    return await service(session, container).draft(finding_id, tracker_id)


@router.post('/findings/{finding_id}/tickets', response_model=TicketRead, status_code=status.HTTP_201_CREATED)
async def create_ticket(finding_id: int, payload: TicketDraft, session: SessionDep, container: ContainerDep) -> TicketRead:
    """
    Create the reviewed ticket in its tracker (masked again) and link it.
    """

    return await service(session, container).create_ticket(finding_id, payload)


@router.post('/findings/{finding_id}/tickets/{ticket_id}/sync', response_model=TicketRead)
async def sync_ticket(finding_id: int, ticket_id: int, session: SessionDep, container: ContainerDep) -> TicketRead:
    """
    Read whether a GitHub or GitLab issue is closed now.
    """

    return await service(session, container).sync(finding_id, ticket_id)
