"""
Workspace and target endpoints.
"""

from typing import List, Optional

from fastapi import APIRouter, Query, Response, status

from app.api.deps import ContainerDep, SessionDep, Targets, WorkspaceDep
from app.api.v1.connections.guard import UserOnly
from app.services.sample_data import SampleDataService
from app.services.executive_summary import ExecutiveSummary, ExecutiveSummaryService, summary_markdown
from app.services.data_policy import DataPolicyService
from app.models import TargetStatus
from app.schemas.target import TargetCreate, TargetRead, TargetUpdate
from app.schemas.workspace import DataPolicy, WorkspaceRead, WorkspaceUpdate


router = APIRouter(prefix='/workspace', tags=['workspace'])

targets_router = APIRouter(prefix='/targets', tags=['targets'])


@router.post('/sample', response_model=WorkspaceRead, status_code=status.HTTP_201_CREATED, dependencies=UserOnly)
async def add_sample_data(session: SessionDep, container: ContainerDep, workspace: WorkspaceDep) -> WorkspaceRead:
    """
    Add the sample lab (a target, three findings, a linked note and a report
    draft) to explore Phantom; 409 when it is already there.
    """

    await SampleDataService(session, container.bus).create()

    return await workspace.read(await workspace.get())


@router.get('', response_model=WorkspaceRead)
async def get_workspace(workspace: WorkspaceDep) -> WorkspaceRead:
    """
    The workspace with statistics.
    """

    return await workspace.read(await workspace.get())


@router.patch('', response_model=WorkspaceRead)
async def update_workspace(payload: WorkspaceUpdate, workspace: WorkspaceDep) -> WorkspaceRead:
    """
    Update the workspace.
    """

    return await workspace.update(payload)


@targets_router.get('', response_model=List[TargetRead])
async def list_targets(
    targets:       Targets,
    target_status: Optional[TargetStatus] = Query(default=None, alias='status'),
    search:        Optional[str] = Query(default=None, max_length=255),
) -> List[TargetRead]:
    """
    List the targets.
    """

    return await targets.list(target_status, search)


@targets_router.post('', response_model=TargetRead, status_code=status.HTTP_201_CREATED)
async def create_target(payload: TargetCreate, targets: Targets) -> TargetRead:
    """
    Add a target; rejected with 422 when it is outside the workspace scope.
    """

    return await targets.create(payload)


@targets_router.patch('/{target_id}', response_model=TargetRead)
async def update_target(target_id: int, payload: TargetUpdate, targets: Targets) -> TargetRead:
    """
    Update a target.
    """

    return await targets.update(target_id, payload)


@targets_router.delete('/{target_id}', status_code=status.HTTP_204_NO_CONTENT)
async def delete_target(target_id: int, targets: Targets) -> None:
    """
    Delete a target with its scans and findings.
    """

    await targets.delete(target_id)


@router.get('/data-policy', response_model=DataPolicy)
async def get_data_policy(session: SessionDep, container: ContainerDep) -> DataPolicy:
    """
    The workspace's retention and secure deletion settings.
    """

    return await DataPolicyService(session, container.bus, container.files.storage).read()


@router.put('/data-policy', response_model=DataPolicy, dependencies=UserOnly)
async def set_data_policy(payload: DataPolicy, session: SessionDep, container: ContainerDep) -> DataPolicy:
    """
    Change the workspace's data policy (user only); its retention applies at
    once.
    """

    return await DataPolicyService(session, container.bus, container.files.storage).change(payload)


@router.get('/executive-summary', response_model=ExecutiveSummary)
async def executive_summary(session: SessionDep, container: ContainerDep) -> ExecutiveSummary:
    """
    Open risk, the twelve-week trend, remediation progress, coverage and
    scope of a workspace, computed from its records now.
    """

    return await ExecutiveSummaryService(session, container.bus).summary()


@router.get('/executive-summary/export')
async def export_executive_summary(session: SessionDep, container: ContainerDep) -> Response:
    """
    The executive summary as a Markdown document.
    """

    summary = await ExecutiveSummaryService(session, container.bus).summary()

    return Response(
        content    = summary_markdown(summary).encode('utf-8'),
        media_type = 'text/markdown; charset=utf-8',
        headers    = {'Content-Disposition': 'attachment; filename="executive-summary.md"', 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store'},
    )
