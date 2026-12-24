"""
Governed workflows of a workspace (`docs/guides/workflows.md`): the user's
interface only; agents are refused.
"""

from typing import Any, Dict, List

from fastapi import APIRouter, Query

from app.api.deps import ContainerDep, SessionDep
from app.api.v1.connections.guard import UserOnly
from app.core.workflows import NODES
from app.core.workflows.graph import EVENTS, problems
from app.schemas.workflow import RunStart, TemplateRead, WorkflowPatch, WorkflowRead, WorkflowRunRead, WorkflowVersionRead, WorkflowWrite
from app.services.workflows.definitions import WorkflowService, plain
from app.services.workflows.engine import engine
from app.services.workflows.templates import templates


router = APIRouter(tags=['workflows'], dependencies=UserOnly)


def service(session: SessionDep, container: ContainerDep) -> WorkflowService:
    return WorkflowService(session, container.bus)


@router.get('/workflows/nodes')
async def workflow_nodes() -> Dict[str, Any]:
    """
    The nodes a workflow may use, with typed inputs, outputs and
    parameters, and the events a workflow can start on.
    """

    return {'nodes': [spec.describe() for spec in NODES.values()], 'events': list(EVENTS)}


@router.get('/workflows/templates', response_model=List[TemplateRead])
async def workflow_templates() -> List[TemplateRead]:
    """
    Ready-made workflows with their capabilities, provenance and needs.
    """

    return templates()


@router.post('/workflows/check')
async def check_workflow(payload: WorkflowWrite) -> Dict[str, Any]:
    """
    The problems of a definition, without saving it.
    """

    return {'problems': problems(plain(payload.steps), plain(payload.triggers))}


@router.get('/workflows', response_model=List[WorkflowRead])
async def list_workflows(session: SessionDep, container: ContainerDep) -> List[WorkflowRead]:
    return await service(session, container).list()


@router.post('/workflows', response_model=WorkflowRead, status_code=201)
async def create_workflow(payload: WorkflowWrite, session: SessionDep, container: ContainerDep) -> WorkflowRead:
    return await service(session, container).create(payload)


@router.post('/workflows/from-template/{key}', response_model=WorkflowRead, status_code=201)
async def create_from_template(key: str, session: SessionDep, container: ContainerDep) -> WorkflowRead:
    """
    Copy a template into the workspace, disabled until you turn it on.
    """

    return await service(session, container).from_template(key)


@router.get('/workflows/{workflow_id}', response_model=WorkflowRead)
async def get_workflow(workflow_id: int, session: SessionDep, container: ContainerDep) -> WorkflowRead:
    return await service(session, container).get(workflow_id)


@router.patch('/workflows/{workflow_id}', response_model=WorkflowRead)
async def update_workflow(workflow_id: int, payload: WorkflowPatch, session: SessionDep, container: ContainerDep) -> WorkflowRead:
    return await service(session, container).update(workflow_id, payload)


@router.delete('/workflows/{workflow_id}', status_code=204)
async def delete_workflow(workflow_id: int, session: SessionDep, container: ContainerDep) -> None:
    await service(session, container).delete(workflow_id)


@router.get('/workflows/{workflow_id}/versions', response_model=List[WorkflowVersionRead])
async def workflow_versions(workflow_id: int, session: SessionDep, container: ContainerDep) -> List[WorkflowVersionRead]:
    return await service(session, container).versions(workflow_id)


@router.post('/workflows/{workflow_id}/versions/{version}/restore', response_model=WorkflowRead)
async def restore_version(workflow_id: int, version: int, session: SessionDep, container: ContainerDep) -> WorkflowRead:
    """
    Make an earlier version current again, as a new version.
    """

    return await service(session, container).restore(workflow_id, version)


@router.get('/workflows/{workflow_id}/runs', response_model=List[WorkflowRunRead])
async def workflow_runs(workflow_id: int, session: SessionDep, container: ContainerDep, limit: int = Query(default=50, ge=1, le=200)) -> List[WorkflowRunRead]:
    return await service(session, container).runs(workflow_id, limit)


@router.post('/workflows/{workflow_id}/runs', response_model=WorkflowRunRead, status_code=202)
async def start_run(workflow_id: int, payload: RunStart, session: SessionDep, container: ContainerDep) -> WorkflowRunRead:
    """
    Start a run now; a dry run changes nothing and skips approvals.
    """

    await service(session, container).owned(workflow_id)
    run, _ = await engine(container).start(workflow_id, 'manual', dry_run=payload.dry_run)

    return WorkflowRunRead.model_validate(run)


@router.get('/workflow-runs/{run_id}', response_model=WorkflowRunRead)
async def get_run(run_id: int, session: SessionDep, container: ContainerDep) -> WorkflowRunRead:
    return WorkflowRunRead.model_validate(await service(session, container).run(run_id))


@router.post('/workflow-runs/{run_id}/approve', response_model=WorkflowRunRead)
async def approve_run(run_id: int, session: SessionDep, container: ContainerDep) -> WorkflowRunRead:
    """
    Approve the step the run waits on and continue.
    """

    await service(session, container).run(run_id)

    return WorkflowRunRead.model_validate(await engine(container).approve(run_id))


@router.post('/workflow-runs/{run_id}/cancel', response_model=WorkflowRunRead)
async def cancel_run(run_id: int, session: SessionDep, container: ContainerDep) -> WorkflowRunRead:
    await service(session, container).run(run_id)

    return WorkflowRunRead.model_validate(await engine(container).cancel(run_id))


@router.post('/workflow-runs/{run_id}/resume', response_model=WorkflowRunRead)
async def resume_run(run_id: int, session: SessionDep, container: ContainerDep) -> WorkflowRunRead:
    """
    Continue a failed or cancelled run from its first unfinished step.
    """

    await service(session, container).run(run_id)

    return WorkflowRunRead.model_validate(await engine(container).resume(run_id))
