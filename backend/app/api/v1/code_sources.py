"""
Code sources (`docs/guides/findings.md`, "Source code"). User only:
agents and requests with agent headers are refused.
"""

from typing import List

from fastapi import APIRouter, Response, status

from app.api.deps import ContainerDep, SessionDep
from app.api.v1.connections.guard import UserOnly
from app.schemas.code_source import CodeSourceCheck, CodeSourceCreate, CodeSourceRead
from app.schemas.finding_transfer import FindingImportResult
from app.services.code_source import CodeSourceService


router = APIRouter(prefix='/code-sources', tags=['findings'], dependencies=UserOnly)


def service(session: SessionDep, container: ContainerDep) -> CodeSourceService:
    return CodeSourceService(session, container.bus, container.settings)


@router.get('', response_model=List[CodeSourceRead])
async def list_code_sources(session: SessionDep, container: ContainerDep) -> List[CodeSourceRead]:
    """
    Saved repositories, never their credentials.
    """

    return await service(session, container).list_sources()


@router.post('', response_model=CodeSourceRead, status_code=status.HTTP_201_CREATED)
async def add_code_source(payload: CodeSourceCreate, session: SessionDep, container: ContainerDep) -> CodeSourceRead:
    """
    Save a repository to check source code from.
    """

    return await service(session, container).add(payload)


@router.post('/{source_id}/check', response_model=FindingImportResult)
async def check_code_source(source_id: int, payload: CodeSourceCheck, session: SessionDep, container: ContainerDep) -> FindingImportResult:
    """
    Clone one ref of a saved repository and check it like an uploaded
    zip; `dry_run` previews without saving.
    """

    return await service(session, container).check(source_id, payload.ref, payload.target_id, payload.dry_run)


@router.delete('/{source_id}', status_code=status.HTTP_204_NO_CONTENT)
async def remove_code_source(source_id: int, session: SessionDep, container: ContainerDep) -> Response:
    """
    Forget a repository.
    """

    await service(session, container).remove(source_id)

    return Response(status_code=status.HTTP_204_NO_CONTENT)
