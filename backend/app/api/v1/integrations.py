"""
Slack and Linear (`docs/guides/integrations.md`): the user connects them,
chooses where Phantom may be asked, and makes Linear issues from findings.
Agents cannot, since what is said there leaves the machine.
"""

from typing import Annotated, List

from fastapi import APIRouter, Depends, Query, Request, Response, status

from app.api.deps import ContainerDep, SessionDep
from app.api.v1.settings import refuse_agent_transport
from app.runtime.webhooks import refused_ports
from app.schemas.integration import (
    IntegrationKind,
    IntegrationPlace,
    IntegrationQuestionRead,
    IntegrationRead,
    IntegrationSetup,
    IntegrationTest,
    IntegrationUpdate,
    LinearConnect,
    LinearIssueCreate,
    LinearIssueDraft,
    SlackConnect,
)
from app.schemas.tracker import TicketRead
from app.services.integrations.issues import LinearIssues
from app.services.integrations.service import IntegrationService
from app.services.trackers import TrackerService


def user_only(request: Request) -> None:
    """
    Refuse requests that arrive through an agent transport.
    """

    refuse_agent_transport(request, 'integrations', 'Slack and Linear')


router = APIRouter(prefix='/integrations', tags=['integrations'], dependencies=[Depends(user_only)])


def service(session: SessionDep, container: ContainerDep) -> IntegrationService:
    return IntegrationService(session, container.bus, container.settings, container.integrations)


Integrations = Annotated[IntegrationService, Depends(service)]


def issues(integrations: Integrations, container: ContainerDep) -> LinearIssues:
    return LinearIssues(integrations, TrackerService(integrations.session, container.settings, refused_ports(container)))


Issues = Annotated[LinearIssues, Depends(issues)]


@router.get('', response_model=List[IntegrationRead])
async def list_integrations(integrations: Integrations) -> List[IntegrationRead]:
    """
    Both services with their state, connected or not.
    """

    return await integrations.list()


@router.put('/slack', response_model=IntegrationRead)
async def connect_slack(payload: SlackConnect, integrations: Integrations) -> IntegrationRead:
    """
    Connect Slack, or replace its tokens. They are checked with Slack
    first, then stored encrypted. No channel is allowed until one is chosen.
    """

    return await integrations.connect_slack(payload)


@router.put('/linear', response_model=IntegrationRead)
async def connect_linear(payload: LinearConnect, integrations: Integrations) -> IntegrationRead:
    """
    Connect Linear, or replace its key. It is checked with Linear first,
    then stored encrypted. No team is allowed until one is chosen.
    """

    return await integrations.connect_linear(payload)


@router.patch('/{kind}', response_model=IntegrationRead)
async def update_integration(kind: IntegrationKind, payload: IntegrationUpdate, integrations: Integrations) -> IntegrationRead:
    """
    Choose the channels or teams, the model that answers, pause it, or set
    the address answers link to.
    """

    return await integrations.update(kind, payload)


@router.delete('/{kind}', status_code=status.HTTP_204_NO_CONTENT)
async def disconnect_integration(kind: IntegrationKind, integrations: Integrations) -> Response:
    """
    Forget the credentials and stop listening. Issues already made stay
    linked to their findings.
    """

    await integrations.disconnect(kind)

    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post('/{kind}/test', response_model=IntegrationTest)
async def test_integration(kind: IntegrationKind, integrations: Integrations) -> IntegrationTest:
    """
    Whether the service accepts the stored credentials now.
    """

    return await integrations.test(kind)


@router.get('/{kind}/setup', response_model=IntegrationSetup)
async def integration_setup(kind: IntegrationKind, integrations: Integrations) -> IntegrationSetup:
    """
    What to create at the service before connecting: for Slack a ready app
    manifest, for Linear the permissions of the key. Works unconnected.
    """

    return integrations.setup(kind)


@router.get('/{kind}/places', response_model=List[IntegrationPlace])
async def list_places(kind: IntegrationKind, integrations: Integrations) -> List[IntegrationPlace]:
    """
    The Slack channels or Linear teams to choose from, read from the
    service now.
    """

    return await integrations.places(kind)


@router.get('/{kind}/questions', response_model=List[IntegrationQuestionRead])
async def list_questions(kind: IntegrationKind, integrations: Integrations, limit: Annotated[int, Query(ge=1, le=100)] = 30) -> List[IntegrationQuestionRead]:
    """
    What was asked there and what Phantom answered, newest first.
    """

    return await integrations.questions(kind, limit)


@router.get('/linear/issues/draft', response_model=LinearIssueDraft)
async def draft_linear_issue(finding_id: int, team_id: str, linear_issues: Issues) -> LinearIssueDraft:
    """
    The Linear issue of a finding to review: title, Markdown description
    and priority, credentials masked. Nothing is sent.
    """

    return await linear_issues.draft(finding_id, team_id)


@router.post('/linear/issues', response_model=TicketRead, status_code=status.HTTP_201_CREATED)
async def create_linear_issue(payload: LinearIssueCreate, linear_issues: Issues) -> TicketRead:
    """
    Create the reviewed issue in Linear (masked again) and link it to the
    finding, next to its other tickets.
    """

    return await linear_issues.create(payload)
